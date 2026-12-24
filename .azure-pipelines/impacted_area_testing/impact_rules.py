"""
    Select the test scripts that the changes of a PR can impact.

    select_impacted_scripts() diffs HEAD against the PR base and keeps, from each PR checker's
    full list, the scripts that the changed files can impact. Files matching EXCLUDED_PATHS are
    ignored. Each other file is classified by the first matching rule:

    1. Unit tests of the pipelines select nothing. The files that build and run the PR test
       plans select every script.
    2. .azure-pipelines/pr_test_scripts.yaml selects the scripts added to a test set, and the
       scripts of a changed specific_param entry, on the checkers that read the test set.
    3. Files that do not affect a test run, such as linter settings, other pipelines, spytest
       and the unit tests of ansible modules, select nothing.
    4. A topology file selects the full lists of the checkers deploying it, directly or through
       a symlink. Unless one of these checkers has scripts and a required job
       (REQUIRED_PR_CHECKER_JOBS) that INCLUDE_JOBS enables, the topology selects every script
       if a testbed of ansible/vtestbed.yaml uses it, or if that file cannot be read, since
       tests/common/testbed.py parses the topology of every testbed. A HwSKU topology file,
       without a topology key, selects every script.
    5. A template of the eos role selects the full lists of the cEOS neighbour checkers whose
       topologies render it. Other files of the role select all cEOS neighbour checkers.
    6. The sonic role selects the full lists of the SONiC neighbour checkers.
    7. Files under tests:
       a. tests_mark_conditions*.yaml selects the scripts matched by the changed keys.
       b. A script in a checker's list selects itself.
       c. Another test module, or a unit test, selects nothing by itself.
       d. Shared code, at the top of tests, under common* or scripts, or in a folder without
          test scripts, such as saitests, selects every script. Unit tests are not test scripts.
       e. Any other file selects the scripts of its feature folder.
       A file also selects what the files depending on it select, transitively: the python files
       importing it, by an import statement, the pytest_plugins of a conftest file, or an
       import_module, __import__ or importorskip call, including the submodules that a star
       import or the fromlist of __import__ may load, and, for a file of a feature folder, the
       files that have its path relative to tests, such as arp/files/ferret.py.
       A file that a symlink under tests points to is also classified as the symlink's path.
    8. Any other file selects every script.

    An empty diff, or a failure to classify the changes, selects every script.
"""
import ast
import json
import logging
import os
import re
import subprocess
import warnings

import yaml

from constant import (CEOS_NEIGHBOR_CHECKERS, EXCLUDE_TEST_SCRIPTS, EXCLUDED_PATHS, PR_CHECKER_TOPOLOGIES,
                      REQUIRED_PR_CHECKER_JOBS, SONIC_NEIGHBOR_CHECKERS)

logger = logging.getLogger(__name__)

PR_TEST_SCRIPTS_FILE = ".azure-pipelines/pr_test_scripts.yaml"
SPECIFIC_PARAM_KEY = "specific_param"
EOS_ROLE = "ansible/roles/eos/"
EOS_TEMPLATES = "ansible/roles/eos/templates"
SONIC_ROLE = "ansible/roles/sonic/"
TOPO_FILE = "ansible/vars/topo_{}.yml"
# The testbed file of the PR test plans, which run pytest with --testbed_file ../ansible/vtestbed.yaml.
TESTBED_FILE = "ansible/vtestbed.yaml"
MAX_LINK_HOPS = 10

# Unit tests of the pipeline scripts. test_plan.py is not one, it creates the test plans.
PIPELINE_TEST = re.compile(r"^\.azure-pipelines/(?!test_plan\.py$)(.+/)?(test_[^/]*|[^/]*_test)\.py$")
PIPELINE_RUNNER = re.compile(
    r"^(azure-pipelines\.yml|setup-container\.sh)$"
    r"|^\.azure-pipelines/(impacted_area_testing|recover_testbed)/"
    r"|^\.azure-pipelines/(pr_test_template|run-test-elastictest-template|elastictest-template-source)\.yml$"
    r"|^\.azure-pipelines/cancel-previous-elastictest-testplan\.yml$"
    r"|^\.azure-pipelines/[^/]+\.py$")
NO_IMPACT = re.compile(
    r"^\.azure-pipelines/|^\.hooks/|^\.pre-commit|^\.markdownlint|(^|/)\.gitignore$"
    r"|^(\.flake8|pylintrc|pyproject\.toml|renovate\.json|sonic_dictionary\.txt|Makefile)$"
    r"|^(spytest|test_reporting|tools)/"
    r"|^ansible/roles/fanout/|^ansible/vars/configdb_jsons/7nodes_|^ansible/TestbedProcessing\.py$"
    r"|^ansible/(.+/)?(tests|[^/]*unit_tests)/")
TOPO_PATH = re.compile(r"^ansible/vars/topo_[^/]+\.yml$")
EOS_TEMPLATE = re.compile(r"^ansible/roles/eos/templates/[^/]+$")
MARK_FILE = re.compile(r"^common/plugins/conditional_mark/tests_mark_conditions[^/]*\.yaml$")

SWROLE = re.compile(r"""\bswrole:\s*['"]?([\w-]+)""")
JINJA_REFERENCE = re.compile(r"\{%-?\s*(?:include|import|extends|from)\s+(.*?)-?%\}", re.DOTALL)
QUOTED_NAME = re.compile(r"""\s*(['"])([^'"]+)\1""")
# The folders and the start of the file name that every nodeid matched by a regex starts with.
REGEX_LITERAL = re.compile(r"((?:[\w\-]+/)+[\w\-]*)")
IMPORT_LINE = re.compile(r"^[ \t]*(?:from[ \t]+(\.*)([\w.]*)[ \t]+import[ \t]+\(?([\w \t,*]+)"
                         r"|import[ \t]+([\w. \t,]+))", re.MULTILINE)
# The functions importing the module named by their first argument, and the keyword of that argument.
DYNAMIC_IMPORTS = {"import_module": "name", "__import__": "name", "importorskip": "modname"}
DYNAMIC_IMPORT_CALL = re.compile(rb"\b(?:import_module|__import__|importorskip)\s*\(")
# The fields that the % operator and str.format fill in.
PERCENT_FIELD = re.compile(r"%(?:\([^)]*\))?[-#0 +]*(?:\*|\d+)?(?:\.(?:\*|\d+))?[a-zA-Z%]")
FORMAT_FIELD = re.compile(r"\{[^{}]*\}")
MAX_TRACE_DEPTH = 4
MAX_PATTERNS = 16


class Impact(object):
    """The scripts selected by the changed files."""

    def __init__(self):
        self.all_reasons = []
        self.scripts = set()
        self.features = set()
        self.checkers = set()
        self.checker_scripts = {}

    def select(self, full_lists):
        if self.all_reasons:
            return {checker: list(scripts) for checker, scripts in full_lists.items() if scripts}

        selected = {}
        for checker, scripts in full_lists.items():
            if checker in self.checkers:
                kept = list(scripts)
            else:
                added = self.checker_scripts.get(checker, set())
                kept = [script for script in scripts
                        if script in self.scripts or script in added or script.split("/", 1)[0] in self.features]
            if kept:
                selected[checker] = kept
        return selected


def job_enabled(job, include_jobs):
    """Mirror RUN_BY_INCLUDE_JOBS in pr_test_template.yml (ADO eq/contains ignore case)."""
    include_jobs = include_jobs.lower()
    return include_jobs == "all" or job.lower() in include_jobs


def _read_text(path):
    with open(path, "rb") as f:
        return f.read().decode("utf-8", "replace")


def _split_alternatives(pattern):
    """Split a regex on the | outside groups and character classes."""
    branches = []
    depth = 0
    start = 0
    in_class = False
    i = 0
    while i < len(pattern):
        char = pattern[i]
        if char == "\\":
            i += 2
            continue
        if in_class:
            in_class = char != "]"
        elif char == "[":
            in_class = True
            if pattern[i + 1:i + 2] == "^":
                i += 1
            if pattern[i + 1:i + 2] == "]":
                i += 1
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
        elif char == "|" and depth == 0:
            branches.append(pattern[start:i])
            start = i + 1
        i += 1
    branches.append(pattern[start:])
    return branches


def _parse_python(source):
    """The syntax tree of a python source, or None for a python 2 module, such as some PTF tests."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            return ast.parse(source)
    except (SyntaxError, ValueError):
        return None


def _str_literal(node):
    """The value of a str literal node, or None."""
    if type(node).__name__ not in ("Constant", "Str"):
        return None
    # ast.Constant has value, the ast.Str of python 3.7 has s.
    value = node.value if hasattr(node, "value") else node.s
    return value if isinstance(value, str) else None


def _int_literal(node):
    """The value of an int literal node, or None."""
    if type(node).__name__ not in ("Constant", "Num"):
        return None
    # ast.Constant has value, the ast.Num of python 3.7 has n.
    value = node.value if hasattr(node, "value") else node.n
    return value if type(value) is int else None


def _is_false_literal(node):
    """Whether node is a literal of a false value, such as None or an empty list."""
    try:
        return not ast.literal_eval(node)
    except (ValueError, TypeError):
        return False


def _argument(call, position, keyword):
    """
    The node of a call's argument, given by position or keyword, or of the *args or **kwargs that may give it.
    None if the call does not give it.
    """
    for node in call.args[:position + 1]:
        if isinstance(node, ast.Starred):
            return node
    if position < len(call.args):
        return call.args[position]
    nodes = [item.value for item in call.keywords if item.arg == keyword]
    # The keyword node of **kwargs, whose values the analysis cannot trace.
    nodes.extend(item for item in call.keywords if item.arg is None)
    return nodes[0] if nodes else None


def _parse_imports(source):
    """
    Return the imports of a python source, as (level, module, names), and the modules that its dynamic import
    calls name, as (level, pattern). A pattern has * for the parts the analysis cannot tell, or is None if it
    may be any module.
    """
    tree = _parse_python(source)
    if tree is None:
        imports = []
        for match in IMPORT_LINE.finditer(source.decode("utf-8", "replace")):
            if match.group(4) is not None:
                imports.extend((0, item.split()[0], ()) for item in match.group(4).split(",") if item.split())
            else:
                names = tuple(item.split()[0] for item in match.group(3).split(",") if item.split())
                imports.append((len(match.group(1)), match.group(2), names))
        return imports, [(0, "*")] if DYNAMIC_IMPORT_CALL.search(source) else []

    imports = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imports.extend((0, alias.name, ()) for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imports.append((node.level or 0, node.module or "", tuple(alias.name for alias in node.names)))
    imports.extend((0, name, ()) for name in _plugin_names(tree))
    if not any(name.encode() in source for name in DYNAMIC_IMPORTS):
        return imports, []
    return imports, _DynamicImports(tree).patterns()


def _plugin_names(tree):
    """The modules that a pytest_plugins variable of the module, such as in tests/conftest.py, loads."""
    names = []
    for node in tree.body:
        if isinstance(node, ast.Assign):
            targets = node.targets
        elif isinstance(node, (ast.AugAssign, ast.AnnAssign)):
            targets = [node.target]
        else:
            continue
        if not any(isinstance(target, ast.Name) and target.id == "pytest_plugins" for target in targets):
            continue
        values = node.value.elts if isinstance(node.value, (ast.Tuple, ast.List)) else [node.value]
        names.extend(name for name in map(_str_literal, values) if name is not None)
    return names


def _string_literals(tree):
    """The str literals of a python module, without the strings of expression statements, such as docstrings."""
    literals = []
    pending = [tree]
    while pending:
        node = pending.pop()
        if isinstance(node, ast.Expr) and (_str_literal(node.value) is not None
                                           or isinstance(node.value, ast.JoinedStr)):
            continue
        value = _str_literal(node)
        if value is not None:
            literals.append(value)
        pending.extend(ast.iter_child_nodes(node))
    return literals


def _limit(patterns):
    patterns = set(re.sub(r"\*+", "*", pattern) for pattern in patterns)
    return patterns if len(patterns) <= MAX_PATTERNS else None


def _resolve_names(patterns, packages):
    """
    Make the relative names of the module name patterns that import_module gets absolute, against the patterns
    of the package it gets. Return None if they may be any module.
    """
    if patterns is None:
        return None
    resolved = set()
    for pattern in patterns:
        name = pattern.lstrip(".")
        level = len(pattern) - len(name)
        if not level and pattern != "*":
            resolved.add(pattern)
            continue
        # A name that the analysis cannot tell at all may be relative.
        if pattern == "*" or packages is None:
            return None
        for package in packages:
            parts = package.split(".")
            if level > 1 and "*" in package:
                # The * may stand for any number of parts.
                base = "*"
            elif len(parts) < level:
                # A relative import beyond the top-level package fails.
                continue
            else:
                base = ".".join(parts[:len(parts) - level + 1])
            absolute = base + "." + name if name else base
            if absolute == "*":
                return None
            resolved.add(absolute)
    return _limit(resolved)


class _DynamicImports(ast.NodeVisitor):
    """
    The modules named by the dynamic import calls of a module.

    A call's argument is traced through the assignments of the names it uses, in the scopes that python looks
    them up in. A name bound otherwise, such as a parameter or the target of a for loop, is unknown.
    """

    def __init__(self, tree):
        self.scopes = []
        # The values assigned to each name of a scope, or None if the name is bound otherwise.
        self.bindings = {}
        self.calls = []
        self.visit_scope(tree, tree.body)

    def visit_scope(self, scope, body, parameters=None):
        self.scopes.append(scope)
        self.bindings[scope] = {}
        if parameters is not None:
            for arg in getattr(parameters, "posonlyargs", []) + parameters.args + parameters.kwonlyargs \
                    + [parameters.vararg, parameters.kwarg]:
                if arg is not None:
                    self.unknown(arg.arg)
        for node in body:
            self.visit(node)
        self.scopes.pop()

    def bind(self, name, value):
        values = self.bindings[self.scopes[-1]].setdefault(name, [])
        if values is not None:
            values.append(value)

    def unknown(self, name):
        self.bindings[self.scopes[-1]][name] = None

    def visit_defaults(self, parameters):
        for node in parameters.defaults + [default for default in parameters.kw_defaults if default is not None]:
            self.visit(node)

    def visit_FunctionDef(self, node):
        self.unknown(node.name)
        for decorator in node.decorator_list:
            self.visit(decorator)
        self.visit_defaults(node.args)
        self.visit_scope(node, node.body, node.args)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Lambda(self, node):
        self.visit_defaults(node.args)
        self.visit_scope(node, [node.body], node.args)

    def visit_ClassDef(self, node):
        self.unknown(node.name)
        for child in node.decorator_list + node.bases + [keyword.value for keyword in node.keywords]:
            self.visit(child)
        self.visit_scope(node, node.body)

    def visit_Assign(self, node):
        for target in node.targets:
            if isinstance(target, ast.Name):
                self.bind(target.id, node.value)
            else:
                self.visit(target)
        self.visit(node.value)

    def visit_AnnAssign(self, node):
        if not isinstance(node.target, ast.Name):
            self.visit(node.target)
        elif node.value is not None:
            self.bind(node.target.id, node.value)
        if node.value is not None:
            self.visit(node.value)

    def visit_Name(self, node):
        # The targets of for loops, with statements, augmented assignments, walruses, comprehensions and del.
        if isinstance(node.ctx, (ast.Store, ast.Del)):
            self.unknown(node.id)

    def visit_Global(self, node):
        # A function may assign the module's name.
        for name in node.names:
            self.unknown(name)
            self.bindings[self.scopes[0]][name] = None

    def visit_Nonlocal(self, node):
        for name in node.names:
            for scope in self.scopes[1:]:
                self.bindings[scope][name] = None

    def visit_Import(self, node):
        for alias in node.names:
            self.unknown(alias.asname or alias.name.split(".")[0])

    visit_ImportFrom = visit_Import

    def visit_ExceptHandler(self, node):
        if node.name:
            self.unknown(node.name)
        self.generic_visit(node)

    def visit_MatchAs(self, node):
        if node.name:
            self.unknown(node.name)
        self.generic_visit(node)

    visit_MatchStar = visit_MatchAs

    def visit_MatchMapping(self, node):
        if node.rest:
            self.unknown(node.rest)
        self.generic_visit(node)

    def visit_Call(self, node):
        func = node.func
        name = func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else None
        if name in DYNAMIC_IMPORTS:
            self.calls.append((node, name, self.scopes[::-1]))
        self.generic_visit(node)

    def patterns(self):
        """Return (level, pattern) for each module that the calls may import."""
        found = set()
        for call, function, scopes in self.calls:
            argument = _argument(call, 0, DYNAMIC_IMPORTS[function])
            if argument is None:
                continue
            patterns = self.str_patterns(argument, scopes, 0)
            level = _argument(call, 4, "level") if function == "__import__" else None
            package = _argument(call, 1, "package") if function == "import_module" else None
            if level is not None and _int_literal(level) != 0:
                # __import__ resolves the name against the package of the globals it gets, which may be any.
                patterns = None
            elif package is not None and not (isinstance(package, ast.Name) and package.id == "__package__"):
                # import_module resolves a relative name against the package it gets, not the module's.
                patterns = _resolve_names(patterns, self.str_patterns(package, scopes, 0))
            elif function == "__import__":
                patterns = self.fromlist_patterns(patterns, _argument(call, 3, "fromlist"), scopes)
            if patterns is None:
                found.add((0, None))
                continue
            for pattern in patterns:
                name = pattern.lstrip(".")
                found.add((len(pattern) - len(name), name))
        return sorted(found, key=lambda item: (item[0], item[1] is None, item[1] or ""))

    def fromlist_patterns(self, patterns, fromlist, scopes):
        """
        Add the submodules that the fromlist of an __import__ call may import to the patterns of the module it
        imports. Return None if they may be any module.
        """
        if patterns is None or fromlist is None or _is_false_literal(fromlist):
            return patterns
        # A * imports the submodules that the __all__ of the package names, which may be any.
        names = {"*"}
        if isinstance(fromlist, (ast.List, ast.Tuple, ast.Set)):
            traced = [self.str_patterns(item, scopes, 0) for item in fromlist.elts]
            if None not in traced:
                names = set().union(*traced)
        # A name that the analysis cannot tell at all already matches any module under the caller's folder.
        return _limit(patterns.union(pattern + "." + name for pattern in patterns if pattern != "*" for name in names))

    def str_patterns(self, node, scopes, depth):
        """The patterns of the str values of node, or None if there are too many."""
        value = _str_literal(node)
        if value is not None:
            return {value}
        if isinstance(node, ast.JoinedStr):
            parts = [_str_literal(part) for part in node.values]
            return _limit(["".join("*" if part is None else part for part in parts)])
        if isinstance(node, ast.IfExp):
            body = self.str_patterns(node.body, scopes, depth)
            orelse = self.str_patterns(node.orelse, scopes, depth)
            return None if body is None or orelse is None else _limit(body | orelse)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left = self.str_patterns(node.left, scopes, depth)
            right = self.str_patterns(node.right, scopes, depth)
            if left is None or right is None:
                return None
            return _limit(first + second for first in left for second in right)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
            template = self.str_patterns(node.left, scopes, depth)
            return None if template is None else _limit(PERCENT_FIELD.sub("*", item) for item in template)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
            template = self.str_patterns(node.func.value, scopes, depth)
            return None if template is None else _limit(FORMAT_FIELD.sub("*", item) for item in template)
        if isinstance(node, ast.Name) and depth < MAX_TRACE_DEPTH:
            for index, scope in enumerate(scopes):
                # The names of a class body are not visible in its methods.
                if (index and isinstance(scope, ast.ClassDef)) or node.id not in self.bindings[scope]:
                    continue
                values = self.bindings[scope][node.id]
                if values is None:
                    return {"*"}
                patterns = set()
                for value in values:
                    traced = self.str_patterns(value, scopes[index:], depth + 1)
                    if traced is None:
                        return None
                    patterns.update(traced)
                return _limit(patterns)
        return {"*"}


def _is_unit_test(rel):
    """Whether a path relative to tests is a unit test, or its helper, that no testbed runs."""
    parts = rel.split("/")
    return parts[-1].startswith("unit_test_") or "unit_tests" in parts[:-1] or "mock" in parts[:-1]


def _module_files(base, module, names):
    """The files that `from <module> import <names>` may load, relative to the folder base."""
    parts = module.split(".") if module else []
    prefix = [base] if base else []
    # Importing a.b.c runs a/__init__.py, a/b/__init__.py and a/b/c/__init__.py if a.b.c is a package.
    files = [os.path.join(*(prefix + parts[:i] + ["__init__.py"])) for i in range(1, len(parts) + 1)]
    if parts:
        files.append(os.path.join(*(prefix + parts)) + ".py")
    elif prefix:
        # `from . import name` may get name from the package's __init__.py.
        files.append(os.path.join(base, "__init__.py"))
    for name in names:
        files.append(os.path.join(*(prefix + parts + [name])) + ".py")
        files.append(os.path.join(*(prefix + parts + [name, "__init__.py"])))
    return files


def _is_under(path, folder):
    """Whether path is the folder or under it. The root folder of the repository is ""."""
    return not folder or path == folder or path.startswith(folder + "/")


def _dynamic_bases(path, anchor, pattern, regex):
    """
    List the folders that a dynamic import of a module name matching pattern, by a file whose bare imports are
    relative to the folder anchor, may load the python file path from. The root folder of the repository is "".
    """
    stem = path[:-len(".py")]
    if stem.endswith("/__init__"):
        stem = stem[:-len("/__init__")]
    parts = stem.split("/")
    bases = []
    for index in range(len(parts)):
        base = "/".join(parts[:index])
        # A name that the analysis cannot tell at all is taken as a module under the anchor, such as a plugin
        # in the folder of the file. A partly known one may also be relative to a folder above the anchor.
        if (_is_under(base, anchor) or (pattern != "*" and _is_under(anchor, base))) \
                and regex.fullmatch(".".join(parts[index:])):
            bases.append(base)
    return bases


class _Analyzer(object):

    def __init__(self, full_lists, diff_base, location, include_jobs):
        self.full_lists = full_lists
        self.listed = set(script for scripts in full_lists.values() for script in scripts)
        # The checkers whose scripts run on a job that INCLUDE_JOBS enables and whose failures fail the build.
        self.required_checkers = set(
            checker for checker, scripts in full_lists.items()
            if scripts and any(job_enabled(job, include_jobs) for job in REQUIRED_PR_CHECKER_JOBS.get(checker, [])))
        self.diff_base = diff_base
        toplevel = subprocess.check_output(["git", "-C", location, "rev-parse", "--show-toplevel"])
        self.root = os.path.realpath(os.fsdecode(toplevel.strip()))
        self.tests = os.path.relpath(os.path.realpath(location), self.root)
        if self.tests == os.curdir or self.tests == os.pardir or self.tests.startswith(os.pardir + os.sep):
            raise ValueError("{} is not a folder in the repository {}".format(location, self.root))
        self.impact = Impact()
        # The changed files under tests, and the paths of the changed files through the symlinks under tests,
        # whose dependents may be impacted.
        self.changed_files = []
        self._feature_folders = {}
        self._eos_templates = {}
        self._tests_links = None
        self._test_files = None
        self._importers = None
        self._dynamic_imports = None
        self._python_files = None

    def git(self, *args):
        return subprocess.check_output(["git", "-C", self.root] + list(args))

    def head_text(self, status, path):
        if status == "D":
            return None
        with open(os.path.join(self.root, path), "rb") as f:
            return f.read().decode("utf-8")

    def base_text(self, status, path):
        if status == "A":
            return None
        return self.git("show", "{}:{}".format(self.diff_base, path)).decode("utf-8")

    def run(self):
        fields = self.git("diff", "--name-status", "--no-renames", "-z", self.diff_base, "HEAD").split(b"\0")
        changes = [(fields[i].decode(), os.fsdecode(fields[i + 1])) for i in range(0, len(fields) - 1, 2)]
        if not changes:
            # A pipeline building a commit of the target branch, such as the baseline, has an empty diff.
            self.select_all(self.diff_base, "empty diff")
            return self.impact

        excluded = re.compile(EXCLUDED_PATHS)
        for status, path in changes:
            if excluded.search(path):
                logger.info("%s %s: excluded", status, path)
                continue
            logger.info("%s %s: %s", status, path, self.classify(status, path))
            for alias in self.tests_aliases(path):
                logger.info("%s %s as %s: %s", status, path, alias,
                            self.classify_tests(status, path, alias[len(self.tests) + 1:]))
        self.select_dependents()
        return self.impact

    def select_all(self, path, reason):
        self.impact.all_reasons.append("{}: {}".format(path, reason))
        return "every script, {}".format(reason)

    def select_checkers(self, checkers, reason):
        self.impact.checkers.update(checkers)
        return "full lists of {}, {}".format(", ".join(sorted(checkers)) or "no checker", reason)

    def classify(self, status, path):
        if PIPELINE_TEST.search(path):
            return "pipeline unit test"
        if PIPELINE_RUNNER.search(path):
            return self.select_all(path, "runs the PR tests")
        if path == PR_TEST_SCRIPTS_FILE:
            return self.classify_pr_test_scripts(status, path)
        if NO_IMPACT.search(path):
            return "no impact"
        if TOPO_PATH.search(path):
            return self.classify_topo(status, path)
        if EOS_TEMPLATE.search(path):
            name = os.path.basename(path)
            checkers = [checker for checker in CEOS_NEIGHBOR_CHECKERS
                        if any(self.eos_template_used(topology, path) for topology in PR_CHECKER_TOPOLOGIES[checker])]
            return self.select_checkers(checkers, "rendering {}".format(name))
        if path.startswith(EOS_ROLE):
            return self.select_checkers(CEOS_NEIGHBOR_CHECKERS, "cEOS neighbour role")
        if path.startswith(SONIC_ROLE):
            return self.select_checkers(SONIC_NEIGHBOR_CHECKERS, "SONiC neighbour role")
        if path.startswith(self.tests + "/"):
            return self.classify_tests(status, path, path[len(self.tests) + 1:])
        return self.select_all(path, "shared file")

    @staticmethod
    def test_set_checkers(test_set):
        # test_plan.py reads the test set named by the job's topology. The VPP checkers also take their full lists
        # from it.
        return set(checker for checker, topologies in PR_CHECKER_TOPOLOGIES.items() if test_set in topologies)

    def classify_pr_test_scripts(self, status, path):
        head = yaml.safe_load(self.head_text(status, path) or "")
        base_text = self.base_text(status, path)
        base = yaml.safe_load(base_text) if base_text is not None else None
        base = {} if base is None else base
        if not isinstance(head, dict) or not isinstance(base, dict):
            return self.select_all(path, "not a mapping")

        for test_set in sorted(set(head) | set(base), key=str):
            checkers = self.test_set_checkers(test_set)
            if test_set == SPECIFIC_PARAM_KEY or not checkers:
                continue
            head_scripts = head.get(test_set, [])
            base_scripts = base.get(test_set, [])
            if not isinstance(head_scripts, list) or not isinstance(base_scripts, list):
                return self.select_all(path, "test set {} is not a list".format(test_set))
            added = set(head_scripts) - set(base_scripts)
            for checker in checkers:
                self.impact.checker_scripts.setdefault(checker, set()).update(added)

        head_params = head.get(SPECIFIC_PARAM_KEY, {})
        base_params = base.get(SPECIFIC_PARAM_KEY, {})
        if not isinstance(head_params, dict) or not isinstance(base_params, dict):
            return self.select_all(path, "{} is not a mapping".format(SPECIFIC_PARAM_KEY))
        for test_set in sorted(set(head_params) | set(base_params), key=str):
            checkers = self.test_set_checkers(test_set)
            if not checkers:
                continue
            head_entries = head_params.get(test_set, [])
            base_entries = base_params.get(test_set, [])
            if not isinstance(head_entries, list) or not isinstance(base_entries, list):
                return self.select_all(path, "{} of {} is not a list".format(SPECIFIC_PARAM_KEY, test_set))
            head_keys = set(json.dumps(entry, sort_keys=True) for entry in head_entries)
            base_keys = set(json.dumps(entry, sort_keys=True) for entry in base_entries)
            for entry in head_entries + base_entries:
                if json.dumps(entry, sort_keys=True) not in head_keys ^ base_keys:
                    continue
                name = entry.get("name") if isinstance(entry, dict) else None
                if not isinstance(name, str) or not name:
                    return self.select_all(path, "{} entry without a name".format(SPECIFIC_PARAM_KEY))
                for checker in checkers:
                    self.impact.checker_scripts.setdefault(checker, set()).update(
                        script for script in self.full_lists.get(checker, []) if script.startswith(name))
        return "added scripts and changed {}".format(SPECIFIC_PARAM_KEY)

    def resolve_link(self, path):
        """The path that the symlink path points to, relative to the repository."""
        full = os.path.join(self.root, path)
        target = os.path.normpath(os.path.join(os.path.dirname(full), os.readlink(full)))
        return os.path.relpath(target, self.root)

    def link_chain(self, path):
        chain = [path]
        while os.path.islink(os.path.join(self.root, path)) and len(chain) <= MAX_LINK_HOPS:
            path = self.resolve_link(path)
            chain.append(path)
        return chain

    def classify_topo(self, status, path):
        # tests/common/testbed.py loads the topology of every testbed in the testbed file.
        if status == "D":
            return self.select_all(path, "deleted topology")
        head = yaml.safe_load(self.head_text(status, path))
        if not isinstance(head, dict):
            return self.select_all(path, "topology is not a mapping")
        base_text = self.base_text(status, path)
        base = yaml.safe_load(base_text) if base_text is not None else None
        # topo_facts.py also loads topo_<hwsku>.yml, the ASIC layout of the DUTs of that HwSKU. It has no topology key.
        if "topology" not in head or (isinstance(base, dict) and "topology" not in base):
            return self.select_all(path, "HwSKU topology")
        checkers = [checker for checker, topologies in PR_CHECKER_TOPOLOGIES.items()
                    if any(path in self.link_chain(TOPO_FILE.format(topology)) for topology in topologies)]
        # Every test plan parses the topology of every testbed, so a broken topology goes unnoticed unless an
        # enabled job that can fail the build runs.
        if not self.required_checkers.intersection(checkers):
            topologies = self.testbed_topologies()
            if topologies is None:
                return self.select_all(path, "cannot read the topologies of {}".format(TESTBED_FILE))
            if path in topologies:
                reason = "topology of a testbed in {}".format(TESTBED_FILE)
                if checkers:
                    reason += " that no enabled required job deploys"
                return self.select_all(path, reason)
        return self.select_checkers(checkers, "deploying the topology")

    def testbed_topologies(self):
        """The topology files, and the files their symlinks point to, of the testbeds of TESTBED_FILE, or None."""
        full = os.path.join(self.root, TESTBED_FILE)
        testbeds = yaml.safe_load(_read_text(full)) if os.path.isfile(full) else None
        if not isinstance(testbeds, list) \
                or not all(isinstance(testbed, dict) and isinstance(testbed.get("topo"), str) for testbed in testbeds):
            return None
        return set(path for testbed in testbeds for path in self.link_chain(TOPO_FILE.format(testbed["topo"])))

    def eos_template_used(self, topology, path):
        """Whether the cEOS neighbours of a topology render the template path."""
        if topology not in self._eos_templates:
            self._eos_templates[topology] = self.eos_templates(topology)
        used = self._eos_templates[topology]
        return used is None or path in used

    def eos_templates(self, topology):
        """The templates rendered for the cEOS neighbours of a topology, or None if unknown."""
        topo_file = os.path.join(self.root, TOPO_FILE.format(topology))
        if not os.path.isfile(topo_file):
            return None
        roles = set(SWROLE.findall(_read_text(topo_file)))
        if not roles:
            return None

        # ansible/roles/eos/tasks/ceos_config.yml
        base_topo = topology.split("_")[0]
        pending = ["{}/{}-{}.j2".format(EOS_TEMPLATES, base_topo, role) for role in roles]
        pending.append("{}/ceos_bp_compat.j2".format(EOS_TEMPLATES))
        used = set()
        while pending:
            path = pending.pop()
            if path in used:
                continue
            used.add(path)
            full = os.path.join(self.root, path)
            if os.path.islink(full):
                pending.append(self.resolve_link(path))
            elif os.path.isfile(full):
                for reference in JINJA_REFERENCE.finditer(_read_text(full)):
                    name = QUOTED_NAME.match(reference.group(1))
                    if not name:
                        return None
                    pending.append("{}/{}".format(EOS_TEMPLATES, name.group(2)))
        return used

    def tests_aliases(self, path):
        """The paths of path through the symlinks under tests that point to it or to a folder above it."""
        if self._tests_links is None:
            self._tests_links = []
            for dirpath, dirnames, filenames in os.walk(os.path.join(self.root, self.tests)):
                for name in dirnames + filenames:
                    full = os.path.join(dirpath, name)
                    if os.path.islink(full):
                        target = os.path.relpath(os.path.realpath(full), self.root)
                        if target != os.pardir and not target.startswith(os.pardir + os.sep):
                            self._tests_links.append((os.path.relpath(full, self.root), target))
        return [link + path[len(target):] for link, target in self._tests_links
                if path == target or path.startswith(target + "/")]

    def test_files(self):
        """Every test_*.py under tests, relative to tests."""
        if self._test_files is None:
            self._test_files = set()
            tests_dir = os.path.join(self.root, self.tests)
            for dirpath, _, filenames in os.walk(tests_dir):
                self._test_files.update(os.path.relpath(os.path.join(dirpath, name), tests_dir)
                                        for name in filenames if name.startswith("test_") and name.endswith(".py"))
        return self._test_files

    def is_feature_folder(self, top):
        """
        Whether the folder top of tests has test scripts, so its files only impact its own scripts.
        Folders without them, such as saitests, hold code that other folders use.
        """
        if top not in self._feature_folders:
            folder = os.path.join(self.root, self.tests, top)
            if os.path.lexists(folder):
                test_files = self.test_files()
            else:
                # A folder removed by the PR.
                listed = self.git("ls-tree", "-r", "-z", "--name-only", self.diff_base, "--",
                                  "{}/{}".format(self.tests, top))
                test_files = [os.fsdecode(path)[len(self.tests) + 1:] for path in listed.split(b"\0") if path]
                test_files = [path for path in test_files
                              if os.path.basename(path).startswith("test_") and path.endswith(".py")]
            self._feature_folders[top] = any(path.startswith(top + "/") and not _is_unit_test(path)
                                             for path in test_files)
        return self._feature_folders[top]

    def tests_kind(self, rel):
        """Return the kind of a path relative to tests: script, test_module, shared or feature."""
        if rel in self.listed:
            return "script"
        parts = rel.split("/")
        name = parts[-1]
        if _is_unit_test(rel) or (len(parts) > 1 and name.startswith("test_") and name.endswith(".py")):
            return "test_module"
        if len(parts) == 1 or parts[0] == "scripts" or parts[0].startswith("common") \
                or not self.is_feature_folder(parts[0]):
            return "shared"
        return "feature"

    def classify_tests(self, status, path, rel):
        if MARK_FILE.search(rel):
            return self.classify_marks(status, path)
        kind = self.tests_kind(rel)
        if kind == "shared":
            return self.select_all(path, "shared test code")
        self.changed_files.append("{}/{}".format(self.tests, rel))
        if kind == "script":
            self.impact.scripts.add(rel)
            return "the script"
        if kind == "feature":
            self.impact.features.add(rel.split("/", 1)[0])
            return "feature {}".format(rel.split("/", 1)[0])
        return "test module"

    def classify_marks(self, status, path):
        if status == "D":
            head = {}
        else:
            head = yaml.safe_load(self.head_text(status, path))
        base_text = self.base_text(status, path)
        base = yaml.safe_load(base_text) if base_text is not None else None
        base = {} if base is None else base
        # The conditional_mark plugin fails every test on an empty file.
        if not isinstance(head, dict) or not isinstance(base, dict):
            return self.select_all(path, "not a mapping")

        # A key without a value is null, which the plugin fails on, so it differs from a missing key.
        changed = set(key for key in set(base) | set(head)
                      if key not in base or key not in head or base[key] != head[key])
        # A script matched by several keys may get the marks of another key if they are reordered.
        base_order = [key for key in base if key in head]
        head_order = [key for key in head if key in base]
        changed.update(key for keys in zip(base_order, head_order) if keys[0] != keys[1] for key in keys)

        for key in sorted(changed, key=str):
            if not isinstance(key, str):
                return self.select_all(path, "key {!r} is not a string".format(key))
            for conditions in (mapping[key] for mapping in (base, head) if key in mapping):
                reason = self.select_marked(key, conditions)
                if reason:
                    return self.select_all(path, "key {}, {}".format(key, reason))
        return "scripts of {} changed keys".format(len(changed))

    def select_marked(self, key, conditions):
        """Select the scripts that a mark conditions key matches. Return why it cannot, if so."""
        if not isinstance(conditions, dict):
            return "conditions are not a mapping"
        if "regex" not in conditions:
            if not isinstance(conditions.get("use_longest", False), bool):
                return "use_longest is not a bool"
            matched = set(script for script in self.listed.union(EXCLUDE_TEST_SCRIPTS)
                          if script.startswith(key) or key.startswith(script))
        elif conditions["regex"] is False:
            return None
        elif conditions["regex"] is not True:
            return "regex is not a bool"
        else:
            try:
                re.compile(key)
            except re.error:
                return "invalid regex"
            matched = set()
            for branch in _split_alternatives(key):
                anchored = branch.startswith("^")
                branch = branch[1:] if anchored else branch
                literal = REGEX_LITERAL.match(branch)
                literal = literal.group(1) if literal else ""
                if branch[len(literal):len(literal) + 1] in ("?", "*", "+", "{") and literal:
                    literal = literal[:-1]
                hits = set(script for script in self.test_files()
                           if (script.startswith(literal) if anchored else literal in script)) if literal else set()
                if not hits:
                    return "cannot tell the scripts matched by {}".format(branch)
                matched.update(hits)
        if matched.intersection(EXCLUDE_TEST_SCRIPTS):
            return "matches a script run by every test plan"
        self.impact.scripts.update(matched)
        return None

    def index_imports(self):
        """
        Map each python file under tests, and each changed one, to the files under tests that import it, and
        list the dynamic imports of the files under tests as (module, anchor, pattern, regex).
        """
        modules = set()
        for dirpath, dirnames, filenames in os.walk(os.path.join(self.root, self.tests)):
            dirnames[:] = [name for name in dirnames if name != "__pycache__"]
            modules.update(os.path.relpath(os.path.join(dirpath, name), self.root)
                           for name in filenames if name.endswith(".py"))
        self._python_files = modules.union(path for path in self.changed_files if path.endswith(".py"))
        # The submodules of each package, which a star import of it may load: its python files and the
        # __init__.py of its subpackages.
        submodules = {}
        for path in self._python_files:
            package = os.path.dirname(path)
            if os.path.basename(path) == "__init__.py":
                package = os.path.dirname(package)
            submodules.setdefault(package, []).append(path)

        self._importers = {}
        self._dynamic_imports = []
        for module in sorted(modules):
            folder = os.path.dirname(module)
            parts = folder.split("/") if folder else []
            # Bare imports may resolve against any folder on sys.path, which pytest sets to an ancestor.
            ancestors = [folder]
            while ancestors[-1]:
                ancestors.append(os.path.dirname(ancestors[-1]))
            with open(os.path.join(self.root, module), "rb") as f:
                imports, patterns = _parse_imports(f.read())
            for level, name, names in imports:
                if level:
                    if level - 1 > len(parts):
                        continue
                    bases = ["/".join(parts[:len(parts) - level + 1])]
                else:
                    bases = ancestors
                for base in bases:
                    targets = _module_files(base, name, names)
                    if "*" in names:
                        # A star import of a package imports the submodules that its __all__ names.
                        targets.extend(submodules.get(os.path.join(base, *name.split(".")) if name else base, []))
                    for target in targets:
                        if target in self._python_files and target != module:
                            self._importers.setdefault(target, set()).add(module)
            for level, pattern in patterns:
                if level - 1 > len(parts):
                    continue
                # A relative name is relative to a package of the module, a bare one to a folder on sys.path.
                anchor = "/".join(parts[:len(parts) - level + 1]) if level else folder
                regex = None if pattern is None else re.compile(".*".join(map(re.escape, pattern.split("*"))))
                self._dynamic_imports.append((module, anchor, pattern, regex))

    def dynamic_importers(self, target):
        """The python files under tests whose dynamic imports may load the python file target."""
        package = os.path.dirname(target) if os.path.basename(target) == "__init__.py" else None
        importers = set()
        for module, anchor, pattern, regex in self._dynamic_imports:
            if module == target or module in importers:
                continue
            if pattern is None or _dynamic_bases(target, anchor, pattern, regex):
                importers.add(module)
            elif package is not None:
                # Importing a module also runs the __init__.py of the packages between the sys.path folder and it.
                if any(_is_under(package, base) and package != base
                       for path in self._python_files if path.startswith(package + "/") and path != module
                       for base in _dynamic_bases(path, anchor, pattern, regex)):
                    importers.add(module)
        return importers

    def path_referrers(self, paths):
        """List (referrer, path) for the files under tests that name a path of paths relative to tests."""
        names = [(path, path[len(self.tests) + 1:]) for path in sorted(set(paths))]
        if not names:
            return []
        command = ["git", "-C", self.root, "grep", "-I", "-l", "-z", "-F"]
        for _, rel in names:
            command.extend(["-e", rel])
        command.extend(["--", self.tests])
        result = subprocess.run(command, stdout=subprocess.PIPE)
        # git grep exits with 1 if no file matches.
        if result.returncode not in (0, 1):
            raise subprocess.CalledProcessError(result.returncode, command)

        excluded = re.compile(EXCLUDED_PATHS)
        boundaries = [(path, rel, re.compile(r"(?<![\w.-])" + re.escape(rel) + r"(?![\w-])")) for path, rel in names]
        found = []
        for referrer in sorted(os.fsdecode(item) for item in result.stdout.split(b"\0") if item):
            # The conditional mark files name the scripts they mark. git grep searches the path a symlink
            # points to, which tests_aliases follows.
            if excluded.search(referrer) or NO_IMPACT.search(referrer) \
                    or MARK_FILE.search(referrer[len(self.tests) + 1:]) \
                    or os.path.islink(os.path.join(self.root, referrer)):
                continue
            texts = self.searchable_texts(referrer)
            found.extend((referrer, path) for path, rel, boundary in boundaries
                         if referrer != path and any(rel in text and boundary.search(text) for text in texts))
        return found

    def searchable_texts(self, path):
        """The texts of a file that may name a path: the str literals of a python file, without docstrings."""
        with open(os.path.join(self.root, path), "rb") as f:
            source = f.read()
        tree = _parse_python(source) if path.endswith(".py") else None
        return [source.decode("utf-8", "replace")] if tree is None else _string_literals(tree)

    def dependents(self, frontier):
        """List (dependent, verb, path) for the files under tests that import or load a path of frontier."""
        if self._importers is None:
            self.index_imports()
        found = []
        for path in frontier:
            if path.endswith(".py"):
                importers = self._importers.get(path, set()).union(self.dynamic_importers(path))
                found.extend((importer, "imports", path) for importer in sorted(importers))
        # A file that is not in a feature folder selects every script, or nothing if it is a test module.
        loaded = [path for path in frontier if self.tests_kind(path[len(self.tests) + 1:]) == "feature"]
        found.extend((referrer, "loads", path) for referrer, path in self.path_referrers(loaded))
        return found

    def select_dependents(self):
        """Select what the files depending on the changed files select, transitively."""
        if self.impact.all_reasons or not self.changed_files:
            return
        seen = set(self.changed_files)
        frontier = sorted(seen)
        while frontier:
            dependents = []
            for dependent, verb, path in self.dependents(frontier):
                if dependent in seen:
                    continue
                seen.add(dependent)
                rel = dependent[len(self.tests) + 1:]
                kind = self.tests_kind(rel)
                logger.info("%s %s %s: %s", dependent, verb, path, kind)
                if kind == "shared":
                    self.select_all(dependent, "shared test code that {} {}".format(verb, path))
                    return
                if kind == "script":
                    self.impact.scripts.add(rel)
                elif kind == "feature":
                    self.impact.features.add(rel.split("/", 1)[0])
                dependents.append(dependent)
            frontier = dependents


def select_impacted_scripts(full_lists, diff_base, location, include_jobs="all"):
    """
    Keep the scripts of full_lists that the changes from diff_base to HEAD can impact.

    Args:
        full_lists: Every script of each checker, relative to location.
        diff_base: The commit the PR is diffed against.
        location: The tests folder of the repository.
        include_jobs: The INCLUDE_JOBS of the pipeline, which enables the jobs of pr_test_template.yml.

    Returns:
        Dict: The impacted scripts of each checker, without the checkers that have none.
    """
    try:
        impact = _Analyzer(full_lists, diff_base, location, include_jobs).run()
    except Exception:
        logger.warning("Cannot classify the changes from %s, selecting every script", diff_base, exc_info=True)
        impact = Impact()
        impact.all_reasons.append("cannot classify the changes")
    for reason in impact.all_reasons:
        logger.info("Every script is selected for %s", reason)
    return impact.select(full_lists)
