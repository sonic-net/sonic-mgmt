"""Exercise SpyTest Redis commands with an offline terminal."""

import ast
from collections import OrderedDict
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
from textwrap import dedent
from types import ModuleType, SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[3]


def source_members(path, names, namespace=None, class_name=None):
    """Load production methods without starting SpyTest's testbed framework."""
    path = ROOT / path
    tree = ast.parse(path.read_text())
    if class_name:
        tree = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == class_name)
    nodes = [node for node in tree.body if getattr(node, "name", None) in names]
    namespace = {} if namespace is None else namespace
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(path), "exec"), namespace)
    return {name: namespace[name] for name in names}


@pytest.fixture
def dispatch():
    """Run st.config through WorkArea, Net, and Netmiko's fast CLI."""
    spytest = "spytest/spytest/"
    methods = source_members(spytest + "access/utils.py", ["is_scmd", "get_delay_factor", "max_time_to_delay_factor"],
                             {"os": os, "math": math})
    spytest_dict = source_members(spytest + "dicts.py", ["SpyTestDict"],
                                  {"OrderedDict": OrderedDict})

    def no_op(*args, **kwargs):
        pass

    connection_members = source_members(
        spytest + "access/netmiko_connection.py", ["send_command_new", "remove_spaces"],
        {**methods, "re": re, "time": SimpleNamespace(sleep=no_op)}, class_name="NetmikoConnection")

    class Terminal(type("NetmikoMethods", (), connection_members)):
        timeout = 10
        fix_control_chars = False
        clear_buffer = clear_cached_read_data = dmsg_append = no_op

        def __init__(self, shell):
            self.shell = shell
            self.commands = []

        def write_channel(self, command):
            self.commands.append(command)
            self.result = self.shell(command)

        def read_channel(self):
            result = self.result
            return self.commands[-1] + (result.stdout + result.stderr).decode(errors="surrogateescape") + "\ndut#"

        def normalize_cmd(self, command):
            return command.rstrip() + "\n"

        def remove_duplicate_prompt(self, output, expect):
            return output.removesuffix("\ndut#")

        select_delay_factor = normalize_linefeeds = dmsg_fmt = lambda self, value: value

    net_members = source_members(
        spytest + "net.py",
        ["config", "_config", "_build_cmd_list", "_parse_cli_opts", "_parse_confirm",
         "_send_cmd_opts", "_send_command", "_try", "get_fcli"],
        {**methods, **spytest_dict, "nl": "\n", "re": re, "env": os.environ,
         "utils": SimpleNamespace(get_line_number=lambda: 1, make_list=list, string_list=str.splitlines),
         "profile": SimpleNamespace(start=no_op)}, class_name="Net")
    workarea_members = source_members(spytest + "framework.py", ["config"],
                                      {"apis_instrument": no_op}, class_name="WorkArea")

    def connect(shell):
        terminal = Terminal(shell)
        access = {"devname": "dut", "dut_name": "dut", "conf_session": False, "force_conf_terminal": False}
        net = type("Net", (), net_members)()
        workarea = type("WorkArea", (), workarea_members)()
        workarea.net = net
        workarea.hooks = SimpleNamespace(
            verify_ui_support=lambda dut, cli_type, cmd: cli_type, verify_command=lambda dut, cmd, cli_type: cmd,
            audit=no_op)
        workarea.get_ifname_type = lambda dut: None
        net.wa = workarea
        net.default_trace_log = 2
        net.devices_used_collection = False
        net.module_faster_cli = net.function_faster_cli = 1
        net.is_filemode = net.is_any_fastpath_device = lambda dut: False
        net._cmd_lock = lambda dut, cmd: True
        net._check_devname = lambda dut: dut
        net._get_dev_access = lambda dut: access
        net._change_mode = lambda *args: ("", "", "normal-user")
        net.get_prompt_for_mode = lambda *args: "dut#"
        net._simulate_errors = lambda devname, command=None: command
        net._try_prepare = lambda *args: terminal
        net._check_error = lambda access, cmd, output, *args, **kwargs: output
        for name in ("_cmd_unlock", "_cli_lock", "_cli_unlock", "_trace_cli", "trace_callback_set_debug",
                     "profiling_stop", "cli_log", "check_timeout"):
            setattr(net, name, no_op)
        api = source_members(spytest + "infra.py", ["config"], {"getwa": lambda: workarea})
        return api["config"], terminal

    return connect


@pytest.fixture
def client(monkeypatch):
    class SpyTest:
        mode = "1"
        metadata = ""
        transport = "unix"
        dry_run = False

        def get_dut_var(self, dut, name):
            return self.mode

        def config(self, dut, command, **kwargs):
            self.command = command
            self.options = kwargs
            return self.metadata[dut] if command.startswith("cat ") else command

        def show(self, dut, command, **kwargs):
            return command

        def upload_file_to_dut(self, dut, source, destination):
            self.upload_path = Path(source)
            self.uploaded = self.upload_path.read_text()

        def is_dry_run(self):
            return self.dry_run

        def warn(self, message, **kwargs):
            pass

        def error(self, message, **kwargs):
            pass

        def getenv(self, name, default):
            return self.transport if name == "SPYTEST_REDIS_DB_TRANSPORT" else os.getenv(name, default)

        def remove_prompt(self, dut, text):
            return text

    spytest = ModuleType("spytest")
    spytest.st = SpyTest()
    utilities = ModuleType("utilities.utils")
    utilities.remove_last_line_from_string = lambda text: text
    monkeypatch.setitem(sys.modules, "spytest", spytest)
    monkeypatch.setitem(sys.modules, "utilities.utils", utilities)
    spec = importlib.util.spec_from_file_location("local_redis_cli", ROOT / "spytest/apis/common/redis.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.db_port_map = {"CONFIG_DB": 0, "STATE_DB": 6400}
    module.db_socket_map = {"dut": {"CONFIG_DB": "/run/redis/primary.sock", "STATE_DB": "/run/redis/bmp.sock"}}
    return module


def test_database_metadata_keeps_each_process_endpoint(client):
    client.st.metadata = {"dut": json.dumps({
        "INSTANCES": {"redis": {"port": 0, "unix_socket_path": "/primary.sock"},
                      "redis_bmp": {"port": 6400, "unix_socket_path": "/bmp.sock"}},
        "DATABASES": {"CONFIG_DB": {"instance": "redis"}, "STATE_DB": {"instance": "redis_bmp"}}})}
    client.db_map_read("dut")
    assert client.db_port_map == {"CONFIG_DB": 0, "STATE_DB": 6400}
    assert client.db_socket_map == {"dut": {"CONFIG_DB": "/primary.sock", "STATE_DB": "/bmp.sock"}}


def test_unix_endpoints_follow_each_dut_even_with_default_tcp_ports(client, monkeypatch):
    monkeypatch.setenv("SPYTEST_REDIS_DB_USE_DEFAULT_PORTMAP", "1")
    client.st.metadata = {
        dut: json.dumps({
            "INSTANCES": {"redis": {"port": 0, "unix_socket_path": "/run/{}.sock".format(dut)}},
            "DATABASES": {"APPL_DB": {"instance": "redis"}},
        })
        for dut in ("dut", "other")
    }
    client.db_map_read("dut")
    client.db_map_read("other")
    assert " -s /run/dut.sock " in client.scan("dut", "APPL_DB", "*")
    assert " -s /run/other.sock " in client.scan("other", "APPL_DB", "*")
    client.st.transport = "tcp"
    assert " -p 63792 " in client.scan("dut", "APPL_DB", "*")


@pytest.mark.parametrize("dry_run", [False, True])
def test_unix_discovery_drops_only_the_unavailable_duts_socket_map(client, dry_run):
    client.db_socket_map["other"] = {"CONFIG_DB": "/run/other.sock"}
    client.st.dry_run = dry_run
    client.st.metadata = {"dut": json.dumps({
        "INSTANCES": {"redis": {"port": 6379, "unix_socket_path": "/partial.sock"}},
        "DATABASES": {"CONFIG_DB": {"instance": "redis"}, "STATE_DB": {"instance": "missing"}},
    })}
    client.db_map_read("dut")
    with pytest.raises(ValueError, match="Missing Unix socket"):
        client.scan("dut", "CONFIG_DB", "*")
    assert " -s /run/other.sock " in client.scan("other", "CONFIG_DB", "*")


@pytest.mark.parametrize("mode", ["0", "1", "2"])
def test_existing_cli_preferences(client, mode):
    client.st.mode = mode
    assert client._prefix("dut", "CONFIG_DB") == {
        "0": "redis-cli -s /run/redis/primary.sock -n 4",
        "1": "redis-cli -s /run/redis/primary.sock -n 4",
        "2": "sonic-db-cli -s CONFIG_DB"}[mode]


def test_positive_port_stays_explicit_tcp(client):
    client.st.transport = "tcp"
    assert client._prefix("dut", "STATE_DB") == "redis-cli -p 6400 -n 6"


def test_socket_is_quoted_and_missing_socket_fails(client):
    client.db_socket_map["dut"]["CONFIG_DB"] = "/run/redis/socket with spaces.sock"
    assert shlex.split(client._prefix("dut", "CONFIG_DB")) == [
        "redis-cli", "-s", "/run/redis/socket with spaces.sock", "-n", "4"]
    del client.db_socket_map["dut"]["CONFIG_DB"]
    with pytest.raises(ValueError, match="Missing Unix socket"):
        client._prefix("dut", "CONFIG_DB")


@pytest.mark.parametrize('mode', ['0', '1', '2'])
def test_writers_use_named_cli_without_quoting_the_entire_command(client, mode):
    client.st.mode = mode
    command = 'HSET "PORT|test" field "value with spaces"'
    assert client.config('dut', 'CONFIG_DB', command) == 'sonic-db-cli -s --authenticate CONFIG_DB ' + command


@pytest.mark.parametrize("mode", ["0", "1", "2"])
def test_tcp_multi_keeps_the_configured_port(client, mode):
    client.st.mode = mode
    client.st.transport = "tcp"
    client.db_port_map["CONFIG_DB"] = 6400
    command = client.multi("dut", "CONFIG_DB", ['SET "my key" "value with spaces"'], skip_error_check=True)
    assert command.startswith("redis-cli -p 6400 -n 4 -x < ")
    assert command.endswith(" | tee")
    assert client.st.uploaded == 'multi\nSET "my key" "value with spaces"\nexec'
    assert client.st.options == {"skip_error_check": True}


@pytest.fixture
def transaction_runner(client, dispatch, monkeypatch, tmp_path):
    package = tmp_path / "swsscommon"
    package.mkdir()
    (package / "__init__.py").touch()
    (package / "redis.py").write_text(dedent("""\
        import json
        import os
        from pathlib import Path

        def record(*event):
            with Path(os.environ["EVENTS"]).open("a") as stream:
                stream.write(json.dumps(event) + "\\n")

        class UnixConnection:
            def __init__(self, *, path, db):
                record("open", path, db)
                self.replies = iter([b"OK", b"QUEUED", b"QUEUED",
                                     [1, [b'value with "quotes"', b"\\xff", None, []]]])

            def connect(self):
                record("connect")
                if os.environ["FAILURE"] == "connect":
                    raise RuntimeError("could not authenticate")

            def send_packed_command(self, commands):
                record("send", [command.decode() for command in commands])

            def read_response(self):
                record("read")
                reply = next(self.replies)
                if os.environ["FAILURE"] == "response" and reply == b"QUEUED":
                    raise RuntimeError("Redis rejected a queued command")
                return reply

            def disconnect(self):
                record("disconnect")
        """))
    socket_path = str(tmp_path / "redis 'writer  socket'.sock")
    upload_dir = tmp_path / "uploaded 'commands'"
    upload_dir.mkdir()
    event_path = tmp_path / "events.jsonl"
    client.st.metadata = {
        dut: json.dumps({
            "INSTANCES": {"redis": {"port": 0, "unix_socket_path": path}},
            "DATABASES": {"CONFIG_DB": {"instance": "redis"}},
        })
        for dut, path in (("dut", socket_path), ("other", "/run/redis/other.sock"))
    }
    client.db_map_read("dut")
    client.db_map_read("other")
    monkeypatch.setattr(client.tempfile, "tempdir", str(upload_dir))
    commands = [r'HSET "PORT|test" field "value with \"quotes\""', "", 'HMGET "PORT|test" field missing']
    payload = "multi\n" + "\n".join(commands) + "\nexec"

    def run(failure):
        env = {**os.environ, "PYTHONPATH": str(tmp_path), "EVENTS": str(event_path), "FAILURE": failure}
        upload = client.st.upload_file_to_dut
        staged_script = tmp_path / "uploaded.py"

        def upload_script(dut, source, destination):
            upload(dut, source, destination)
            assert client.st.upload_path.parent == upload_dir
            staged_script.write_bytes(client.st.upload_path.read_bytes())
            env["UPLOADED_PATH"] = destination
            env["STAGED_SCRIPT"] = str(staged_script)

        def shell(command):
            sudo = (
                'sudo() {\n'
                '  if [[ "$1" == python3 && "$2" == "$UPLOADED_PATH" ]]; then\n'
                '    shift 2; python3 "$STAGED_SCRIPT" "$@"\n'
                '  else\n'
                '    "$@"\n'
                '  fi\n'
                '}\n'
            )
            return subprocess.run(["bash", "-c", sudo + command], env=env, capture_output=True, timeout=10)

        config, terminal = dispatch(shell)
        monkeypatch.setattr(client.st, "upload_file_to_dut", upload_script)
        monkeypatch.setattr(client.st, "config", config)
        output = client.multi("dut", "CONFIG_DB", commands, skip_error_check=True)
        result = terminal.result
        assert output.encode(errors="surrogateescape") == result.stdout + result.stderr
        assert len(terminal.commands) == 1
        assert len(terminal.commands[0].splitlines()) == 1, result.stderr.decode()
        events = [json.loads(line) for line in event_path.read_text().splitlines()]
        return result, events

    return run, socket_path, payload


@pytest.mark.parametrize("mode", ["0", "1", "2"])
def test_unix_multi_executes_the_transaction(client, transaction_runner, mode):
    client.st.mode = mode
    run, socket_path, payload = transaction_runner
    result, events = run("")
    assert result.returncode == 0
    assert result.stderr == b""
    assert result.stdout == b'OK\nQUEUED\nQUEUED\n1\nvalue with "quotes"\n\xff\n\n\n'
    assert events == [
        ["open", socket_path, 4], ["connect"], ["send", [payload + "\n"]],
        ["read"], ["read"], ["read"], ["read"], ["disconnect"],
    ]


@pytest.mark.parametrize("failure,stdout,message", [
    ("connect", b"", b"could not authenticate"),
    ("response", b"OK\n", b"Redis rejected a queued command"),
])
def test_unix_multi_disconnects_on_error(transaction_runner, failure, stdout, message):
    run, socket_path, payload = transaction_runner
    result, events = run(failure)
    assert result.returncode == 1
    assert result.stdout == stdout
    assert message in result.stderr
    expected = [["open", socket_path, 4], ["connect"]]
    if failure == "response":
        expected.extend([["send", [payload + "\n"]], ["read"], ["read"]])
    assert events == expected + [["disconnect"]]


@pytest.mark.parametrize("mode,transport,endpoint", [
    ("0", "tcp", ""),
    ("1", "tcp", " -p 63792"),
    ("2", "tcp", " -p 63792"),
    ("0", "unix", " -s /run/redis/appl.sock"),
    ("1", "unix", " -s /run/redis/appl.sock"),
    ("2", "unix", " -s /run/redis/appl.sock"),
])
def test_scan_preserves_cli_endpoint_selection(client, mode, transport, endpoint):
    client.st.mode = mode
    client.st.transport = transport
    client.db_port_map["APPL_DB"] = 63792
    client.db_socket_map["dut"]["APPL_DB"] = "/run/redis/appl.sock"
    assert client.scan("dut", "APPL_DB", "PORT|*", skip_error_check=True) == (
        "redis-cli{} -n 0 --scan --pattern 'PORT|*'".format(endpoint))
    assert client.st.options == {"skip_error_check": True}


@pytest.mark.parametrize("mode", ["1", "2"])
def test_named_dump_uses_database_option(client, mode):
    client.st.mode = mode
    assert client.dump("dut", "CONFIG_DB", "PORT|*") == \
        "sonic-db-dump -t unix_socket -n CONFIG_DB -k 'PORT|*' -y"


@pytest.mark.parametrize("stdout,stderr,status,expected", [
    ("TRANSCEIVER_DOM_SENSOR|Ethernet0\n", "", 0, True),
    ("", "", 0, False),
    (" \n", "", 0, False),
    ("OTHER_TABLE|Ethernet0\nTRANSCEIVER_DOM_SENSOR|\n", "", 0, False),
    ("", "Could not connect to Redis\n", 1, False),
    ("TRANSCEIVER_DOM_SENSOR|Ethernet0\n", "Redis command failed\n", 1, False),
])
def test_snmp_requires_a_key_from_a_successful_native_query(dispatch, stdout, stderr, status, expected):
    def shell(command):
        script = """\
sudo() { "$@"; }
sonic-db-cli() {
    [ "$#" -eq 4 ] && [ "$1" = -s ] && [ "$2" = STATE_DB ] && [ "$3" = keys ] &&
        [[ "$4" == 'TRANSCEIVER_DOM_SENSOR|'* ]] || return 2
    printf '%s' "$REDIS_STDOUT"
    printf '%s' "$REDIS_STDERR" >&2
    return "$REDIS_STATUS"
}
"""
        env = {**os.environ, "REDIS_STDOUT": stdout, "REDIS_STDERR": stderr, "REDIS_STATUS": str(status)}
        return subprocess.run(["bash", "-c", script + command], env=env, capture_output=True, timeout=10)

    config, terminal = dispatch(shell)
    verify = source_members(
        "spytest/apis/system/snmp.py", ["verify_trans_info"],
        {"st": SimpleNamespace(config=config, log=lambda output: None), "re": re},
    )["verify_trans_info"]
    assert verify("dut") is expected
    assert terminal.result.returncode == status


@pytest.mark.parametrize('output,expected', [
    ('OK', True),
    ('NOPERM denied', False),
    ('NOAUTH Authentication required', False),
    ('WRONGPASS invalid', False),
    ('Permission denied', False),
])
def test_interactive_writer_reports_redis_errors(client, monkeypatch, output, expected):
    monkeypatch.setattr(client.st, 'log', lambda message: None, raising=False)
    connection = SimpleNamespace(find_prompt=lambda: '#', send_command=lambda *a, **kw: output)
    assert client.config_redis_db(connection, 'SET key value') is expected


def test_copied_legacy_writer_preserves_the_copy_and_status_check(client, monkeypatch):
    def show(dut, command, **options):
        assert command == "[ ! -e /tmp/std_redisclient/redis-cli ]; echo $?"
        assert options == {"skip_tmpl": True}
        return "0"

    monkeypatch.setenv("SPYTEST_REDIS_PROTECTION_MODE", "enforce")
    monkeypatch.setattr(client.st, "show", show)
    assert client.build_std_redis_cli("dut", skip_error_check=True) == 0
    assert "docker cp database:/usr/bin/redis-cli ." in client.st.command
    assert client.st.options == {"skip_error_check": True}
