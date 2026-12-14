"""Isolate pure-Python mock UT/IT tests from hardware/nightly pytest runs.

Mock tests (under it/ and ut/) are standalone pure-Python suites for MMU probe
development:
- UT: Unit tests for individual probe components (tests/saitests/mock/ut)
- IT: Integration tests for probe algorithms with mocked PTF (tests/saitests/mock/it)

Invocation modes:
1. Standalone mock mode (invoked from within tests/saitests/mock/{ut,it} without
   sonic-mgmt hardware options, or with an explicit mock -c config):
   Tests execute normally using the local pytest.ini configuration.
2. Hardware / sonic-mgmt mode (invoked from tests/ or repo root, or with
   sonic-mgmt hardware options such as --testbed / --inventory / --topology):
   - General directory discovery (no explicit target under tests/saitests/mock):
     ignored completely during collection (0 mock items collected).
   - Explicit mock file/directory/node selection (e.g. nightly selecting
     saitests/mock/it/test_pfc_xoff_probing.py):
     re-enters pytest with tests/pytest.ini if a nested mock pytest.ini would
     otherwise shadow tests/conftest.py (avoiding exit code 4 without swallowing
     unknown CLI flags), and AST-collects targeted mock tests as SKIPPED with a
     traceable reason without importing mock modules or touching DUTs / PTF.

Related: https://msazure.visualstudio.com/One/_workitems/edit/38000718
"""

import ast
from pathlib import Path
import types

import pytest


MOCK_DIR = Path(__file__).resolve().parent
TESTS_DIR = MOCK_DIR.parent.parent
TESTS_INI = TESTS_DIR / "pytest.ini"

MOCK_SKIP_REASON = (
    "Standalone pure-Python mock test under tests/saitests/mock is excluded from "
    "hardware/nightly pytest runs; run standalone from tests/saitests/mock/{ut,it} "
    "(see .azure-pipelines/probe-tests/steps/run-probe-tests.yml)."
)

_SONIC_MGMT_FLAGS = frozenset({
    "--allow_acl_modification",
    "--allow_recover",
    "--asic",
    "--completeness_level",
    "--connection_type",
    "--device_type",
    "--disable_loganalyzer",
    "--dynamic_update_skip_reason",
    "--enable_macsec",
    "--feature",
    "--host-pattern",
    "--ignore_conditional_mark",
    "--inventory",
    "--kube_master",
    "--post_check",
    "--py_saithrift_url",
    "--sad_case_list",
    "--skip_pre_sanity",
    "--skip_sanity",
    "--testbed",
    "--testbed_file",
    "--topology",
})

_NON_TEST_DIRS = frozenset({"__pycache__", ".pytest_cache", "htmlcov"})


def _is_within(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


def _has_sonic_mgmt_args(raw_args) -> bool:
    for arg in raw_args:
        arg_str = str(arg)
        if arg_str.startswith("--"):
            flag = arg_str.split("=", 1)[0]
            if flag in _SONIC_MGMT_FLAGS:
                return True
    return False


def _has_explicit_config_arg(raw_args) -> bool:
    for arg in raw_args:
        arg_str = str(arg)
        if arg_str in ("-c", "--config-file") or arg_str.startswith("--config-file="):
            return True
    return False


def is_standalone_mock_config(config) -> bool:
    """Return True iff pytest was invoked as a standalone mock UT/IT run."""
    raw_args = tuple(getattr(config.invocation_params, "args", ()) or ())
    if _has_sonic_mgmt_args(raw_args):
        return False

    inv_dir = Path(str(config.invocation_params.dir)).resolve()
    rootpath = Path(str(getattr(config, "rootpath", inv_dir))).resolve()
    inipath_raw = getattr(config, "inipath", None)
    inipath = Path(str(inipath_raw)).resolve() if inipath_raw else None

    if _has_explicit_config_arg(raw_args):
        return inipath is not None and _is_within(inipath, MOCK_DIR)

    return _is_within(inv_dir, MOCK_DIR) and _is_within(rootpath, MOCK_DIR)


def redirect_to_sonic_mgmt_if_needed(early_config) -> None:
    """Re-invoke pytest with tests/pytest.ini when a nested mock pytest.ini hijacked rootdir."""
    if is_standalone_mock_config(early_config):
        return

    raw_args = tuple(getattr(early_config.invocation_params, "args", ()) or ())
    if _has_explicit_config_arg(raw_args):
        return

    inipath_raw = getattr(early_config, "inipath", None)
    inipath = Path(str(inipath_raw)).resolve() if inipath_raw else None
    if inipath is None or not _is_within(inipath, MOCK_DIR) or not TESTS_INI.is_file():
        return

    plugins = getattr(early_config.invocation_params, "plugins", None)
    new_args = ["-c", str(TESTS_INI), *raw_args]
    rc = pytest.main(new_args, plugins=list(plugins) if plugins else None)
    raise SystemExit(int(rc))


def _explicit_mock_targets(config):
    inv_dir = Path(str(config.invocation_params.dir)).resolve()
    targets = []
    for raw in getattr(config, "args", ()) or ():
        path_part = str(raw).split("::", 1)[0]
        if not path_part:
            continue
        candidate = Path(path_part)
        if not candidate.is_absolute():
            candidate = inv_dir / candidate
        resolved = candidate.resolve()
        if _is_within(resolved, MOCK_DIR):
            targets.append(resolved)
    return targets


def _extract_literal_parametrize(decorator_list):
    """Extract literal @pytest.mark.parametrize specs without importing user code."""
    specs = []
    param_names = []
    for dec in decorator_list:
        if not isinstance(dec, ast.Call) or len(dec.args) < 2:
            continue
        func = dec.func
        if not (
            isinstance(func, ast.Attribute)
            and func.attr == "parametrize"
            and isinstance(func.value, ast.Attribute)
            and func.value.attr == "mark"
            and isinstance(func.value.value, ast.Name)
            and func.value.value.id == "pytest"
        ):
            continue
        try:
            argnames = ast.literal_eval(dec.args[0])
            argvalues = ast.literal_eval(dec.args[1])
        except Exception:
            continue
        if isinstance(argnames, str):
            names = [n.strip() for n in argnames.split(",") if n.strip()]
        elif isinstance(argnames, (list, tuple)) and all(isinstance(n, str) for n in argnames):
            names = [n.strip() for n in argnames if n.strip()]
        else:
            continue
        for name in names:
            if name not in param_names:
                param_names.append(name)
        specs.append((argnames, argvalues))
    return specs, param_names


def _make_stub_function_ast(node, *, is_method: bool, param_names):
    arg_names = (["self"] if is_method else []) + list(param_names)
    args = ast.arguments(
        posonlyargs=[],
        args=[
            ast.arg(
                arg=name,
                lineno=node.lineno,
                col_offset=node.col_offset,
                end_lineno=node.lineno,
                end_col_offset=node.col_offset,
            )
            for name in arg_names
        ],
        vararg=None,
        kwonlyargs=[],
        kw_defaults=[],
        kwarg=None,
        defaults=[],
    )
    fn = ast.FunctionDef(
        name=node.name,
        args=args,
        body=[
            ast.Pass(
                lineno=node.lineno,
                col_offset=node.col_offset,
                end_lineno=node.lineno,
                end_col_offset=node.col_offset + 4,
            )
        ],
        decorator_list=[],
        returns=None,
        lineno=node.lineno,
        col_offset=node.col_offset,
        end_lineno=node.lineno,
        end_col_offset=node.col_offset + 4,
    )
    return fn


def _build_skipped_stub_module(module_path: Path, config) -> types.ModuleType:
    source = module_path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(module_path))

    stub_body = []
    pending_parametrize = []

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test_"):
            specs, param_names = _extract_literal_parametrize(node.decorator_list)
            stub_body.append(_make_stub_function_ast(node, is_method=False, param_names=param_names))
            if specs:
                pending_parametrize.append((None, node.name, specs))
        elif isinstance(node, ast.ClassDef) and node.name.startswith("Test"):
            methods = []
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name.startswith("test_"):
                    specs, param_names = _extract_literal_parametrize(item.decorator_list)
                    methods.append(_make_stub_function_ast(item, is_method=True, param_names=param_names))
                    if specs:
                        pending_parametrize.append((node.name, item.name, specs))
            cls_body = methods or [
                ast.Pass(
                    lineno=node.lineno,
                    col_offset=node.col_offset,
                    end_lineno=node.lineno,
                    end_col_offset=node.col_offset + 4,
                )
            ]
            end_line = cls_body[-1].end_lineno
            stub_body.append(
                ast.ClassDef(
                    name=node.name,
                    bases=[],
                    keywords=[],
                    body=cls_body,
                    decorator_list=[],
                    lineno=node.lineno,
                    col_offset=node.col_offset,
                    end_lineno=end_line,
                    end_col_offset=node.col_offset + 4,
                )
            )

    stub_tree = ast.Module(body=stub_body, type_ignores=[])
    ast.fix_missing_locations(stub_tree)

    try:
        rel_parts = module_path.relative_to(config.rootpath).with_suffix("").parts
        mod_name = ".".join(rel_parts)
    except ValueError:
        mod_name = module_path.stem

    mod = types.ModuleType(mod_name)
    mod.__file__ = str(module_path)
    exec(compile(stub_tree, filename=str(module_path), mode="exec"), mod.__dict__)

    for cls_name, fn_name, specs in pending_parametrize:
        owner = getattr(mod, cls_name) if cls_name else mod
        target_fn = getattr(owner, fn_name)
        for argnames, argvalues in reversed(specs):
            target_fn = pytest.mark.parametrize(argnames, argvalues)(target_fn)
        setattr(owner, fn_name, target_fn)

    topos = ["any"]
    try:
        raw_topo = config.getoption("--topology")
    except ValueError:
        raw_topo = None
    if raw_topo:
        for topo in str(raw_topo).split(","):
            topo = topo.strip()
            if topo and topo not in topos:
                topos.append(topo)

    mod.pytestmark = [
        pytest.mark.topology(*topos),
        pytest.mark.skip(reason=MOCK_SKIP_REASON),
    ]
    return mod


class SkippedMockModule(pytest.Module):
    """Collect mock test declarations via AST and mark every item skipped."""

    def _getobj(self):
        return _build_skipped_stub_module(Path(str(self.path)).resolve(), self.config)


def pytest_load_initial_conftests(early_config, args, parser):
    redirect_to_sonic_mgmt_if_needed(early_config)


def pytest_ignore_collect(collection_path, config):
    """Ignore mock suites during directory walks; allow AST-skip collection when explicitly targeted."""
    if is_standalone_mock_config(config):
        return None

    explicit_targets = _explicit_mock_targets(config)
    if not explicit_targets:
        return True

    path = Path(str(collection_path)).resolve()
    if path.name in _NON_TEST_DIRS or path.name.startswith("."):
        return True
    if path.is_file() and not (path.name.startswith("test_") and path.suffix == ".py"):
        return True

    for target in explicit_targets:
        if path == target or path in target.parents or target in path.parents:
            return None
    return True


def pytest_pycollect_makemodule(module_path, parent):
    if is_standalone_mock_config(parent.config):
        return None

    path = Path(str(module_path)).resolve()
    if _is_within(path, MOCK_DIR) and path.name.startswith("test_") and path.suffix == ".py":
        return SkippedMockModule.from_parent(parent, path=path)
    return None

