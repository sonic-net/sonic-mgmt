"""Helpers for testing the export of high frequency telemetry to ClickHouse."""

import base64
import json
import os
import re

import yaml
from natsort import natsorted

from tests.common.cert_utils import TlsCertificateGenerator
from tests.common.helpers.assertions import pytest_assert
from tests.common.helpers.minikube_utils import NO_PROXY, get_k8s_node_name
from tests.common.helpers.sonic_db import redis_cli_argv
from tests.common.utilities import wait_until
from tests.high_frequency_telemetry.counter_profiles import CounterObjectType, get_support_counter_list
from tests.high_frequency_telemetry.utilities import (
    cleanup_hft_config,
    get_available_ports,
    render_otel_collector_config as render,
    setup_hft_config,
)

HERE = os.path.dirname(__file__)
INTERVAL_US = 10_000
INTERVAL_NS = INTERVAL_US * 1000
SECOND_NS = 10**9

CLICKHOUSE_VERSION = "26.8.2.7"
CLICKHOUSE_URL = "https://packages.clickhouse.com/tgz/stable/clickhouse-common-static-{}-{}.tgz"
TABLES = "/usr/share/swss/clickhouse/tables.sql"
SERVER_DIR = "/tmp/hft_clickhouse"
SERVER_PORT = 8443
USER = "countersyncd"


def name_in_tables(duthost, name):
    """Return the name that countersyncd uses for this switch. It adds the MAC address to the default host name."""
    if name != "sonic":
        return name
    mac = duthost.command("sonic-db-cli CONFIG_DB HGET DEVICE_METADATA|localhost mac")["stdout"]
    return f"{name}-{mac.strip().replace(':', '').lower()}"


class ClickHouse:
    """A server in the PTF container, with the tables and an account for the DUT."""

    def __init__(self, ptfhost, vmhost, tbinfo, duthost, creds, password):
        self.ptfhost = ptfhost
        self.vmhost = vmhost
        self.ptf_container = f"ptf_{tbinfo['group-name']}"
        self.duthost = duthost
        self.proxy = creds.get("proxy_env", {}).get("https_proxy", "")
        self.password = password
        address = ptfhost.mgmt_ip
        self.url = f"https://{f'[{address}]' if ':' in address else address}:{SERVER_PORT}"
        # countersyncd names its counters after the switch.
        self.source = name_in_tables(duthost, duthost.command("hostname")["stdout"].strip())
        self.program = f"{SERVER_DIR}/clickhouse"
        self.certificates = {name: TlsCertificateGenerator(server_ip=address).get_cert_bytes()
                             for name in ("trusted", "untrusted")}
        self.ca = self.certificates["trusted"]["ca_cert"].decode()

    def _download(self, url, path):
        """The test server downloads the file, because the PTF container may have no connection to the internet."""
        proxy = f"--proxy {self.proxy}" if self.proxy else ""
        copy = f"/tmp/{self.ptf_container}_{os.path.basename(path)}"
        self.vmhost.shell(f"trap 'rm -f {copy}' EXIT; curl -fsSL --retry 3 --max-time 600 {proxy} -o {copy} {url} && "
                          f"docker cp {copy} {self.ptf_container}:{path}")

    def install(self):
        """Use the program of the PTF image, or download it. Then create the tables and the account."""
        self.remove()
        self.ptfhost.file(path=SERVER_DIR, state="directory", mode="0700")
        installed = self.ptfhost.shell(f"program=$(command -v clickhouse) && ln -s $program {self.program}",
                                       module_ignore_errors=True)
        if installed["rc"] != 0:
            architecture = self.ptfhost.command("dpkg --print-architecture")["stdout"].strip()
            archive = f"{SERVER_DIR}/clickhouse.tgz"
            self._download(CLICKHOUSE_URL.format(CLICKHOUSE_VERSION, architecture), archive)
            self.ptfhost.command(f"tar -xzf {archive} -C {SERVER_DIR} --strip-components=3 --wildcards "
                                 "*/usr/bin/clickhouse")
            self.ptfhost.file(path=archive, state="absent")
        # The image of the DUT has the tables that match its countersyncd.
        tables = self.duthost.command(f"docker run --rm --entrypoint cat docker-hft:latest {TABLES}")["stdout"]
        self.ptfhost.copy(content=tables, dest=f"{SERVER_DIR}/tables.sql")
        config = render(f"{HERE}/clickhouse_server.xml.j2", address=self.ptfhost.mgmt_ip, port=SERVER_PORT)
        self.ptfhost.copy(content=config, dest=f"{SERVER_DIR}/config.xml")
        self.use_certificate("trusted")
        # Otherwise every start of the client waits for a DNS server, which a PTF container may not have.
        self.ptfhost.shell('getent hosts "$(hostname)" || echo "127.0.0.1 $(hostname)" >> /etc/hosts')
        self.start()
        self.query("CREATE DATABASE hft")
        self.ptfhost.command(f"{self.program} client --database hft --queries-file {SERVER_DIR}/tables.sql")
        self.query(f"CREATE USER {USER} IDENTIFIED BY '{self.password}' HOST IP '{self.duthost.mgmt_ip}';"
                   f"GRANT INSERT ON hft.layouts TO {USER}; GRANT INSERT ON hft.samples TO {USER}")

    def remove(self):
        """Also ends the server of an interrupted run."""
        self.stop()
        self.ptfhost.file(path=SERVER_DIR, state="absent")

    def use_certificate(self, name):
        """The server reads its certificate when it starts."""
        for file_name, key in (("server.crt", "server_cert"), ("server.key", "server_key")):
            self.ptfhost.copy(content=self.certificates[name][key].decode(), dest=f"{SERVER_DIR}/{file_name}",
                              mode="0600", verbose=False)

    def start(self):
        # Without its watchdog, the server is a single process, which pause() can stop.
        self.ptfhost.shell(f"cd {SERVER_DIR}; CLICKHOUSE_WATCHDOG_ENABLE=0 nohup {self.program} server "
                           "--config-file=config.xml > server.out 2>&1 < /dev/null & echo $! > server.pid")

        def is_ready():
            result = self.ptfhost.command(f"{self.program} client --query 'SELECT 1'", module_ignore_errors=True)
            return result["rc"] == 0

        if not wait_until(60, 1, 0, is_ready):
            log = self.ptfhost.shell(f"cd {SERVER_DIR}; tail -n 50 server.out error.log", module_ignore_errors=True)
            pytest_assert(False, f"ClickHouse did not start: {log['stdout']}")

    def stop(self):
        self.ptfhost.shell(f"cd {SERVER_DIR} && pid=$(cat server.pid) && rm server.pid && kill $pid && "
                           "timeout 60 tail --pid=$pid -f /dev/null", module_ignore_errors=True)

    def pause(self, seconds):
        self.ptfhost.shell(f"pid=$(cat {SERVER_DIR}/server.pid); kill -STOP $pid; sleep {seconds}; kill -CONT $pid")

    def query(self, statements):
        """Return the rows as dictionaries."""
        result = self.ptfhost.command(argv=[self.program, "client", "--output-format=JSONEachRow",
                                            "--output_format_json_named_tuples_as_objects=0"],
                                      stdin=statements, verbose=False)
        return [json.loads(line) for line in result["stdout_lines"]]

    def query_from_dut(self, statement, password):
        """Run a statement with the account of the DUT. Return the name of the error, or an empty string."""
        path = "/tmp/hft_clickhouse_curl"
        self.duthost.copy(content=f'url = "{self.url}"\nuser = "{USER}:{password}"\ndata = "{statement}"\n',
                          dest=path, mode="0600", verbose=False)
        output = self.duthost.shell(f"trap 'rm {path}' EXIT; curl -sSk --max-time 20 -K {path}")["stdout"]
        error = re.search(r"DB::Exception: .*\(([A-Z_]+)\)", output, re.DOTALL)
        return error.group(1) if error else ""

    def newest_sample(self, source=None):
        """Return the time of the newest sample in nanoseconds, and the run of countersyncd that sent it."""
        rows = self.query("SELECT last_ns AS time, run_id AS run FROM hft.times WHERE run_id IN (SELECT run_id "
                          f"FROM hft.layouts WHERE source = '{source or self.source}') ORDER BY time DESC LIMIT 1")
        return (rows[0]["time"], rows[0]["run"]) if rows else (0, "")

    def wait_for_samples(self, first=None, seconds=2, timeout=90):
        """Wait until there are samples for some seconds after the first one, by default the newest. Return the end."""
        last = (self.newest_sample()[0] if first is None else first) + seconds * SECOND_NS
        pytest_assert(wait_until(timeout, 1, 0, lambda: self.newest_sample()[0] >= last),
                      f"The export of {self.source} did not continue within {timeout} s")
        return last

    def wait_for_new_run(self, old_run, source=None, timeout=180):
        """Wait until countersyncd exports after a new start. Every start has its own ID."""
        pytest_assert(wait_until(timeout, 2, 0, lambda: self.newest_sample(source)[1] not in ("", old_run)),
                      f"countersyncd did not export within {timeout} s after its start")

    def _query_view(self, view, counters, first, last, columns="*", more_parameters="", clauses=""):
        objects, stats = (sorted(set(names)) for names in zip(*counters))
        return self.query(f"SELECT {columns} FROM hft.{view}(sources = ['{self.source}'], objects = {objects}, "
                          f"stats = {stats}, from_ns = {first}, to_ns = {last}{more_parameters}) {clauses}")

    def series(self, counters, first, last):
        """Return all samples of each counter between two times, as pairs of time and value."""
        rows = self._query_view("series", counters, first, last, clauses="GROUP BY ALL", columns="object_name, "
                                "stat_name, arraySort(groupArray((timestamp_ns, value))) AS samples")
        return {(row["object_name"], row["stat_name"]): row["samples"] for row in rows}

    def overview(self, counters, first, last):
        """Return the rows of each counter between two times, one per second."""
        result = {}
        for row in self._query_view("overview", counters, first, last, more_parameters=f", step_ns = {SECOND_NS}"):
            result.setdefault((row["object_name"], row["stat_name"]), []).append(row)
        return result


class Asic:
    """Samples from the ASIC."""

    PROFILE = "clickhouse_profile"

    def __init__(self, duthost, tbinfo):
        self.duthost = duthost
        self.ports = get_available_ports(duthost, tbinfo, desired_ports=2, min_ports=1)
        self.stats = get_support_counter_list(duthost, CounterObjectType.PORT)
        self.counters = [(port, f"SAI_PORT_STAT_{stat}") for port in self.ports for stat in self.stats]

    def start(self):
        self.stop()
        setup_hft_config(self.duthost, self.PROFILE, "PORT", self.ports, self.stats, poll_interval=INTERVAL_US)

    def start_after_reboot(self):
        """The profile is a part of the saved configuration."""

    def stop(self):
        cleanup_hft_config(self.duthost, self.PROFILE, ["PORT"])

    def check(self, clickhouse, first, last):
        """Every counter has its samples between two times, and does not decrease."""
        series = clickhouse.series(self.counters, first, last)
        expected = (last - first) / INTERVAL_NS
        for counter in self.counters:
            times, values = zip(*series.get(counter, [(0, 0)]))
            pytest_assert(len(set(times)) == len(times) and abs(len(times) - expected) < 0.05 * expected,
                          f"{counter} has {len(times)} samples at {len(set(times))} times, instead of {expected:.0f}")
            pytest_assert(list(values) == sorted(values), f"{counter} decreased")

    def check_overview(self, clickhouse, first, last):
        """The rows of every counter begin before the first sample, and reach the value of the last one."""
        series = clickhouse.series(self.counters, first, last)
        overview = clickhouse.overview(self.counters, first, last)
        for counter in self.counters:
            rows = overview.get(counter, [])
            pytest_assert(rows and min(row["step_start_ns"] for row in rows) <= first
                          and max(row["highest_value"] for row in rows) >= series[counter][-1][1],
                          f"The overview of {counter} is not complete: {rows}")


class Generator:
    """Samples from hft_generator.py on the DUT. It defines every value."""

    UNIT = "hft-generator"
    STATS = {"SAI_PORT_STAT_IF_IN_OCTETS": 0, "SAI_PORT_STAT_IF_IN_UCAST_PKTS": 1,
             "SAI_PORT_STAT_IF_OUT_OCTETS": 9, "SAI_PORT_STAT_IF_OUT_UCAST_PKTS": 10}

    def __init__(self, duthost):
        self.duthost = duthost
        config = duthost.config_facts(host=duthost.hostname, source="running")["ansible_facts"]
        self.ports = natsorted(config["PORT"])[:2]
        self.counters = [(port, stat) for port in self.ports for stat in self.STATS]
        self.constants = Backup(duthost, "/etc/sonic/constants.yml")

    def start(self):
        content = yaml.safe_load(self.constants.save())
        content["constants"]["high_frequency_telemetry"] = {
            "genl_family": "VFS_DQUOT", "genl_multicast_group": "events"}
        self.duthost.copy(content=yaml.safe_dump(content), dest=self.constants.path)
        self.start_after_reboot()

    def start_after_reboot(self):
        self.duthost.command(f"systemctl stop {self.UNIT}", module_ignore_errors=True)
        self.duthost.copy(src=f"{HERE}/hft_generator.py", dest="/tmp/hft_generator.py")
        self.duthost.command(argv=[
            "systemd-run", f"--unit={self.UNIT}", "--collect", "python3", "/tmp/hft_generator.py",
            f"--ports={','.join(self.ports)}", f"--stats={','.join(map(str, self.STATS.values()))}",
            f"--interval-us={INTERVAL_US}", *redis_cli_argv(self.duthost, "STATE_DB", use_tcp=False)])

    def stop(self):
        self.duthost.command(f"systemctl stop {self.UNIT}", module_ignore_errors=True)
        self.duthost.file(path="/tmp/hft_generator.py", state="absent")
        self.constants.restore()

    def check(self, clickhouse, first, last):
        """Between two samples, no other sample is missing, wrong or stored twice."""
        series = clickhouse.series(self.counters, first, last)
        numbers = range(first // INTERVAL_NS, last // INTERVAL_NS + 1)
        for factor, counter in enumerate(self.counters, 1):
            samples = series.get(counter, [])
            expected = [[number * INTERVAL_NS, number * factor] for number in numbers]
            missing = [sample for sample in expected if sample not in samples] if samples != expected else []
            pytest_assert(samples == expected, f"{counter} has {len(samples)} samples instead of {len(expected)}. "
                                               f"{len(missing)} are missing or wrong, the first are {missing[:3]}")

    def check_overview(self, clickhouse, first, last):
        """The values grow steadily, so every row has the same increase. Each row continues where the last one ended."""
        overview = clickhouse.overview(self.counters, first, last)
        for factor, counter in enumerate(self.counters, 1):
            rows = sorted(overview.get(counter, []), key=lambda row: row["step_start_ns"])
            pytest_assert(rows and rows[0]["step_start_ns"] <= first, f"{counter} has no row for the first sample")
            # A row has the samples of the blocks that start in its second. A busy DUT can send blocks of many seconds.
            block_start = rows[0]["step_start_ns"]
            for row in rows:
                number, rest = divmod(row["highest_value"], factor)
                pytest_assert(
                    row["largest_increase"] == factor and rest == 0
                    and row["step_start_ns"] == block_start // SECOND_NS * SECOND_NS
                    and abs(row["per_second"] * INTERVAL_NS / SECOND_NS / factor - 1) < 1e-6, f"{counter}: {row}")
                block_start = (number + 1) * INTERVAL_NS
            pytest_assert(block_start > last, f"{counter} has no row for the last sample")


class Backup:
    """The original of a file on the DUT. It survives a run that was interrupted."""

    def __init__(self, duthost, path):
        self.duthost = duthost
        self.path = path

    def save(self):
        """Return the original content."""
        return self.duthost.shell(f"[ -e {self.path}.orig ] || cp -a {self.path} {self.path}.orig; "
                                  f"cat {self.path}.orig")["stdout"]

    def restore(self):
        self.duthost.shell(f"[ ! -e {self.path}.orig ] || mv {self.path}.orig {self.path}")


class Deployment:
    """The container with countersyncd on the DUT."""

    def __init__(self, duthost, clickhouse, container_filter, ca_file, password_file):
        self.duthost = duthost
        self.clickhouse = clickhouse
        self.container_filter = container_filter
        self.options = {
            "ENABLE_CLICKHOUSE": "true",
            "CLICKHOUSE_ENDPOINT": clickhouse.url,
            "CLICKHOUSE_CA_FILE": ca_file,
            "CLICKHOUSE_PASSWORD_FILE": password_file,
            "CLICKHOUSE_TRANSPORT_ERROR_POLICY": "drop-and-reconnect",
        }

    def container(self):
        return self.duthost.command(f"docker ps -q {self.container_filter}")["stdout"].strip()

    def _start_time(self):
        """Return an empty string if the container does not run."""
        return self.duthost.shell(f"docker inspect $(docker ps -q {self.container_filter}) | grep StartedAt",
                                  module_ignore_errors=True)["stdout"]

    def crash(self):
        """Kill countersyncd, and wait until its container has started again.

        supervisord also starts countersyncd again in the old container. This process can export for some seconds,
        because the old container may take that long to end.
        """
        old = self._start_time()
        self.duthost.command(f"docker exec {self.container()} supervisorctl signal KILL countersyncd")
        pytest_assert(wait_until(120, 1, 0, lambda: self._start_time() not in ("", old)),
                      "The container did not start again after countersyncd had crashed")

    def stop(self):
        """Stop the container, and return its log."""
        path = "/tmp/hft_clickhouse.log"
        reader = self.duthost.shell(f"nohup docker logs -f {self.container()} > {path} 2>&1 < /dev/null & echo $!")
        self._stop()
        # The log ends with the container.
        self.duthost.command(f"timeout 90 tail --pid={reader['stdout']} -f /dev/null")
        return self.duthost.shell(f"cat {path}; rm {path}", verbose=False)["stdout"]

    def other_places(self):
        """Return what is visible about the container outside of the DUT."""
        return {}


class LocalDeployment(Deployment):
    """SONiC starts the container, and hft.env configures it."""

    def __init__(self, duthost, clickhouse):
        # Files with other names than usual do not replace those of a DUT that already exports to ClickHouse.
        super().__init__(duthost, clickhouse, "--filter name=^/hft$", "/etc/sonic/hft/clickhouse_test_ca.crt",
                         "/etc/sonic/hft/clickhouse_test.key")
        self.options["CLICKHOUSE_USER"] = USER
        self.settings = Backup(duthost, "/etc/sonic/hft/hft.env")
        self.history = []

    def deploy(self, password, **options):
        self.history.append((password, options))
        self.settings.save()
        for option, content, mode in (("CLICKHOUSE_CA_FILE", self.clickhouse.ca, "0644"),
                                      ("CLICKHOUSE_PASSWORD_FILE", f"{password}\n", "0600")):
            self.duthost.copy(content=content, dest=self.options[option], mode=mode, verbose=False)
        lines = [f"COUNTERSYNCD_{name}={value}\n" for name, value in {**self.options, **options}.items()]
        self.duthost.copy(content="".join(lines), dest=self.settings.path)
        self.start()

    def undo(self):
        self.history.pop()
        password, options = self.history.pop()
        self.deploy(password, **options)

    def start(self):
        # systemd limits the number of starts. The tests need more.
        self.duthost.command("systemctl reset-failed hft.service", module_ignore_errors=True)
        if self.container():
            self.duthost.command("systemctl restart hft.service")
        else:
            self.duthost.command("config feature state hft enabled")

    def _stop(self):
        self.duthost.command("config feature state hft disabled")

    def remove(self):
        try:
            self._stop()
            pytest_assert(wait_until(90, 2, 0, lambda: not self.container()), "The hft container did not stop")
        finally:
            # There is no container if the deployment failed before its start.
            self.duthost.command("docker rm hft", module_ignore_errors=True)
            for option in ("CLICKHOUSE_CA_FILE", "CLICKHOUSE_PASSWORD_FILE"):
                self.duthost.file(path=self.options[option], state="absent")
            self.settings.restore()


class KubernetesDeployment(Deployment):
    """Kubernetes starts the container, and a ConfigMap and a Secret configure it. The DUT is already a node."""

    def __init__(self, duthost, clickhouse, vmhost):
        self.node = get_k8s_node_name(duthost)
        self.namespace = f"hft-{self.node}"  # Several testbeds can share a master
        super().__init__(duthost, clickhouse, "--filter label=io.kubernetes.container.name=hft "
                         f"--filter label=io.kubernetes.pod.namespace={self.namespace}",
                         "/run/hft-clickhouse/ca.crt", "/run/hft-clickhouse/password.key")
        self.vmhost = vmhost
        self.redis_group = duthost.command("stat -c %g /var/run/redis/redis.sock")["stdout"]
        self.manifests = []
        self.version = 0

    def kubectl(self, arguments, **kwargs):
        return self.vmhost.shell(f"{NO_PROXY} minikube kubectl -- --namespace={self.namespace} {arguments}",
                                 **kwargs)["stdout"]

    def deploy(self, password, **options):
        if not self.manifests:
            self.kubectl(f"delete namespace {self.namespace} --ignore-not-found")
            # SONiC sets this field when it starts the hft container itself. Afterwards, it would block a container of
            # Kubernetes, because the feature hft does not belong to Kubernetes.
            self.duthost.command("sonic-db-cli STATE_DB HDEL FEATURE|hft system_state")
        # A ConfigMap or Secret that changes gets a new name, so that Kubernetes starts a new container.
        self.version += 1
        self.manifests.append(render(
            f"{HERE}/hft_clickhouse.yaml.j2", namespace=self.namespace, version=self.version, node=self.node,
            hwsku=self.duthost.facts["hwsku"], redis_group=self.redis_group, options={**self.options, **options},
            user=USER, password=password, ca=self.clickhouse.ca))
        self.start()

    def undo(self):
        self.manifests.pop()
        self.kubectl("rollout undo daemonset/hft")
        self._wait()

    def start(self):
        self.kubectl("apply -f -", stdin=self.manifests[-1], verbose=False)
        self._wait()

    def _wait(self):
        self.kubectl("rollout status daemonset/hft --timeout=240s")

    def _stop(self):
        self.kubectl("delete daemonset hft --timeout=60s")

    def remove(self):
        self.kubectl(f"delete namespace {self.namespace} --ignore-not-found --timeout=120s")

    def is_node_ready(self):
        node = self.kubectl(f"get node {self.node} --no-headers", module_ignore_errors=True).split()
        return len(node) > 1 and node[1] == "Ready"

    def other_places(self):
        return {"objects of Kubernetes": self.kubectl("get daemonset,configmap,pods,events -o yaml", verbose=False),
                "description of the pod": self.kubectl("describe pods", verbose=False)}


def base64_of(text):
    """Without the end, which depends on what follows the text."""
    return base64.b64encode(text.encode()).decode()[:len(text) // 3 * 4]


def last_report(log):
    """Return the numbers in the last message of countersyncd about its export."""
    reports = re.findall(r"ClickHouse (?:ACK|drained) (run=.*)", log)
    pytest_assert(reports, f"countersyncd did not log its export: {log[-1000:]}")
    return dict(re.findall(r"(\w+)=(\S+)", reports[-1]))


def find_words(duthost, commands, words):
    """Return the names of the commands on the DUT that have one of the words in their output."""
    # A command line with the words would itself be in the process list and in the system log.
    path = "/tmp/hft_clickhouse_words"
    duthost.copy(content="".join(f"{word}\n" for word in words), dest=path, mode="0600", verbose=False)
    found = [name for name, command in commands.items()
             if duthost.shell(f"({command}) 2>&1 | grep -qaF -f {path}", module_ignore_errors=True)["rc"] == 0]
    duthost.file(path=path, state="absent")
    return found
