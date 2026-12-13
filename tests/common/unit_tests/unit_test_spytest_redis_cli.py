"""Check SpyTest Redis commands without testbed fixtures."""

import importlib.util
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
from textwrap import dedent
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[3]


@pytest.fixture
def client(monkeypatch):
    class SpyTest:
        mode = "1"
        metadata = ""
        transport = "unix"

        def get_dut_var(self, dut, name):
            return self.mode

        def config(self, dut, command, **kwargs):
            self.command = command
            self.options = kwargs
            return self.metadata if command.startswith("cat ") else command

        def show(self, dut, command, **kwargs):
            return command

        def upload_file_to_dut(self, dut, source, destination):
            self.upload_path = Path(source)
            self.uploaded = self.upload_path.read_text()

        def is_dry_run(self):
            return False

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
    module.db_socket_map = {"CONFIG_DB": "/run/redis/primary.sock", "STATE_DB": "/run/redis/bmp.sock"}
    return module


def test_database_metadata_keeps_each_process_endpoint(client):
    client.st.metadata = json.dumps({
        "INSTANCES": {"redis": {"port": 0, "unix_socket_path": "/primary.sock"},
                      "redis_bmp": {"port": 6400, "unix_socket_path": "/bmp.sock"}},
        "DATABASES": {"CONFIG_DB": {"instance": "redis"}, "STATE_DB": {"instance": "redis_bmp"}}})
    client.db_map_read("dut")
    assert client.db_port_map == {"CONFIG_DB": 0, "STATE_DB": 6400}
    assert client.db_socket_map == {"CONFIG_DB": "/primary.sock", "STATE_DB": "/bmp.sock"}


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
    client.db_socket_map["CONFIG_DB"] = "/run/redis/socket with spaces.sock"
    assert shlex.split(client._prefix("dut", "CONFIG_DB")) == [
        "redis-cli", "-s", "/run/redis/socket with spaces.sock", "-n", "4"]
    del client.db_socket_map["CONFIG_DB"]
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
def transaction_runner(client, monkeypatch, tmp_path):
    # Run the exact shell command and heredoc. The test double replaces only
    # sudo and the connector, so the shell still parses every argument.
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
    socket_path = str(tmp_path / "redis 'writer'.sock")
    upload_dir = tmp_path / "uploaded 'commands'"
    upload_dir.mkdir()
    event_path = tmp_path / "events.jsonl"
    client.db_socket_map["CONFIG_DB"] = socket_path
    monkeypatch.setattr(client.tempfile, "tempdir", str(upload_dir))
    commands = [r'HSET "PORT|test" field "value with \"quotes\""', "", 'HMGET "PORT|test" field missing']
    payload = "multi\n" + "\n".join(commands) + "\nexec"

    def run(failure):
        env = {**os.environ, "PYTHONPATH": str(tmp_path), "EVENTS": str(event_path), "FAILURE": failure}

        def config(dut, command, **options):
            assert client.st.uploaded == payload
            assert options == {"skip_error_check": True, "sudo": False, "split_cmds": False}
            assert client.st.upload_path.parent == upload_dir
            return subprocess.run(["bash", "-c", 'sudo() { "$@"; }\n' + command],
                                  env=env, capture_output=True, timeout=10)

        monkeypatch.setattr(client.st, "config", config)
        result = client.multi("dut", "CONFIG_DB", commands, skip_error_check=True)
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
    client.db_socket_map["APPL_DB"] = "/run/redis/appl.sock"
    assert client.scan("dut", "APPL_DB", "PORT|*", skip_error_check=True) == (
        "redis-cli{} -n 0 --scan --pattern 'PORT|*'".format(endpoint))
    assert client.st.options == {"skip_error_check": True}


@pytest.mark.parametrize("mode", ["1", "2"])
def test_named_dump_uses_database_option(client, mode):
    client.st.mode = mode
    assert client.dump("dut", "CONFIG_DB", "PORT|*") == \
        "sonic-db-dump -t unix_socket -n CONFIG_DB -k 'PORT|*' -y"


@pytest.mark.parametrize('output,expected', [
    ('OK', True),
    ('NOPERM denied', False),
    ('NOAUTH Authentication required', False),
    ('WRONGPASS invalid', False),
    ('Permission denied', False),
])
def test_interactive_writer_reports_redis_errors(client, monkeypatch, output, expected):
    from types import SimpleNamespace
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
