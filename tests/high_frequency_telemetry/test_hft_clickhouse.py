"""Test the export of high frequency telemetry to ClickHouse.

Every case runs with both ways to deploy countersyncd: the hft container that SONiC starts itself, and a container that
Kubernetes starts. ClickHouse runs in the PTF container, and the master of Kubernetes on the test server. The samples
come from the ASIC, or from a generator on a DUT whose ASIC does not support HFT.
"""
import secrets
import time
from contextlib import contextmanager

import pytest

from tests.common.config_reload import config_reload
from tests.common.fixtures.duthost_utils import backup_and_restore_config_db_on_duts  # noqa: F401
from tests.common.helpers.assertions import pytest_assert
from tests.common.helpers.minikube_utils import minikube_for_dut, trigger_disjoin_and_check, trigger_join_and_check
from tests.common.reboot import reboot
from tests.common.utilities import wait_until
from tests.high_frequency_telemetry.clickhouse_utils import (
    Asic,
    ClickHouse,
    Generator,
    KubernetesDeployment,
    LocalDeployment,
    base64_of,
    find_words,
    last_report,
    name_in_tables,
)
from tests.high_frequency_telemetry.counter_profiles import CounterObjectType, get_support_counter_list

pytestmark = [
    pytest.mark.topology("any"),
    pytest.mark.disable_loganalyzer,  # The cases stop the server and kill countersyncd
    pytest.mark.usefixtures("backup_and_restore_config_db_on_duts"),
]


@pytest.fixture(scope="module")
def dut(duthosts, enum_rand_one_per_hwsku_hostname):
    """The DUT, with the feature hft disabled. Its settings are restored afterwards."""
    duthost = duthosts[enum_rand_one_per_hwsku_hostname]
    if duthost.is_multi_asic:
        pytest.skip("The hft feature is only tested with one ASIC")
    options = duthost.command("docker run --rm --entrypoint /usr/bin/countersyncd docker-hft:latest --help",
                              module_ignore_errors=True)
    if "--enable-clickhouse" not in options["stdout"]:
        pytest.skip("This image cannot export HFT to ClickHouse")

    state = duthost.get_feature_status()[0].get("hft")
    if state not in ("enabled", "disabled"):
        pytest.skip(f"The state of the hft feature is {state}")
    autorestart = duthost.get_container_autorestart_states()["hft"]
    try:
        if state == "enabled":
            duthost.command("config feature state hft disabled")
            pytest_assert(wait_until(90, 2, 0, lambda: not duthost.is_container_running("hft")), "hft did not stop")
        # test_pretest.py disables the automatic restart of the containers, which test_crash needs.
        duthost.command("config feature autorestart hft enabled")
        yield duthost
    finally:
        duthost.command(f"config feature autorestart hft {autorestart}")
        duthost.command(f"config feature state hft {state}")


@pytest.fixture(scope="module")
def clickhouse(dut, ptfhost, vmhost, tbinfo, creds):
    server = ClickHouse(ptfhost, vmhost, tbinfo, dut, creds, password=secrets.token_hex(16))
    try:
        server.install()
        yield server
    finally:
        server.remove()


@pytest.fixture(scope="module")
def samples(dut, tbinfo):
    """The samples come from the ASIC if it supports HFT, otherwise from a generator."""
    supported = get_support_counter_list(dut, CounterObjectType.PORT)
    origin = Asic(dut, tbinfo) if supported else Generator(dut)
    try:
        origin.start()
        yield origin
    finally:
        origin.stop()


@contextmanager
def deployed(deployment, clickhouse):
    """Export with this deployment. The saved configuration includes it, so that it survives a reboot."""
    _, old_run = clickhouse.newest_sample()
    try:
        deployment.deploy(clickhouse.password)
        clickhouse.wait_for_new_run(old_run)
        deployment.duthost.command("config save -y")
        yield deployment
    finally:
        deployment.remove()


@pytest.fixture(scope="module", params=["local", "kubernetes"])
def export(request, dut, vmhost, clickhouse, samples, creds):
    """The container in which countersyncd exports the samples to ClickHouse."""
    if request.param == "local":
        with deployed(LocalDeployment(dut, clickhouse), clickhouse) as deployment:
            yield deployment
        return

    if dut.command("which kubeadm", module_ignore_errors=True)["rc"] != 0:
        pytest.skip("This image does not include Kubernetes")
    with minikube_for_dut(dut, vmhost, creds):
        trigger_join_and_check(dut, vmhost)
        with deployed(KubernetesDeployment(dut, clickhouse, vmhost), clickhouse) as deployment:
            yield deployment
        trigger_disjoin_and_check(dut, vmhost)


def check_new_samples(clickhouse, samples, seconds=2):
    """Every sample of the next seconds arrives."""
    first, _ = clickhouse.newest_sample()
    samples.check(clickhouse, first, clickhouse.wait_for_samples(first, seconds))


def test_values(clickhouse, samples, export):
    """Every sample is stored once and with its values. The view with a row per second matches."""
    first, run = clickhouse.newest_sample()
    last = clickhouse.wait_for_samples(first, seconds=10)
    samples.check(clickhouse, first, last)
    samples.check_overview(clickhouse, first, last)
    pytest_assert(clickhouse.newest_sample()[1] == run, "countersyncd has restarted")


def test_change_options(dut, clickhouse, samples, export):
    """New options take effect, and can be taken back. The default host name gets a suffix, because it is not unique."""
    other_name = name_in_tables(dut, "sonic")
    _, run = clickhouse.newest_sample(other_name)  # From the other deployment
    export.deploy(clickhouse.password, CLICKHOUSE_SOURCE="sonic")
    clickhouse.wait_for_new_run(run, source=other_name)
    _, run = clickhouse.newest_sample()
    export.undo()
    clickhouse.wait_for_new_run(run)
    check_new_samples(clickhouse, samples)
    names = {row["source"] for row in clickhouse.query("SELECT source FROM hft.switches")}
    pytest_assert(names == {clickhouse.source, other_name}, f"The tables have samples of {names}")


def test_change_password(clickhouse, samples, export):
    """The server accepts both passwords until countersyncd has the new one."""
    old, new = clickhouse.password, secrets.token_hex(16)
    _, run = clickhouse.newest_sample()
    clickhouse.query(f"ALTER USER countersyncd ADD IDENTIFIED BY '{new}'")
    export.deploy(new)
    clickhouse.wait_for_new_run(run)
    clickhouse.query("ALTER USER countersyncd RESET AUTHENTICATION METHODS TO NEW")
    clickhouse.password = new
    check_new_samples(clickhouse, samples)

    results = {
        "old password": clickhouse.query_from_dut("SELECT 1", old),
        "new password": clickhouse.query_from_dut("SELECT 1", new),
        "reading": clickhouse.query_from_dut("SELECT count() FROM hft.curves", new),
        "deleting": clickhouse.query_from_dut("DROP TABLE hft.curves", new),
    }
    pytest_assert(results == {"old password": "AUTHENTICATION_FAILED", "new password": "",
                              "reading": "ACCESS_DENIED", "deleting": "ACCESS_DENIED"}, results)


def test_password_is_hidden(dut, clickhouse, samples, export):
    """Only the file with the password has it."""
    commands = {
        "process list": "ps -ewwo args",
        "environment of the processes": "cat /proc/[0-9]*/environ",
        "containers": "docker inspect $(docker ps -aq)",
        "log of the container": f"docker logs {export.container()}",
        "system log": "cat /var/log/syslog",
    }
    # The address of the server is not secret. It shows that the search works.
    found = find_words(dut, commands, [clickhouse.url])
    pytest_assert({"process list", "log of the container"} <= set(found), f"countersyncd is only visible in {found}")
    words = [clickhouse.password, base64_of(clickhouse.password)]
    found = find_words(dut, commands, words)
    found += [place for place, text in export.other_places().items() if any(word in text for word in words)]
    pytest_assert(not found, f"The password is visible in: {found}")


def test_crash(clickhouse, samples, export):
    """countersyncd ends unexpectedly, and starts again."""
    export.crash()
    clickhouse.wait_for_samples()
    check_new_samples(clickhouse, samples)


def test_stop(clickhouse, samples, export):
    """countersyncd first sends what it has received, and exports again after the next start."""
    _, run = clickhouse.newest_sample()
    log = export.stop()
    stored = clickhouse.query(f"SELECT sum(length(values)) AS n FROM hft.curves WHERE run_id = '{run}'")[0]["n"]
    export.start()
    clickhouse.wait_for_new_run(run)
    check_new_samples(clickhouse, samples)
    report = last_report(log)
    pytest_assert(report["run"] == run and int(report["points"]) == stored and report["unacked_points"] == "0"
                  and report["discarded_points"] == "0", f"{stored} values are stored, but countersyncd had {report}")


def test_slow_server(clickhouse, samples, export):
    """The samples wait in countersyncd while the server does not reply."""
    first, run = clickhouse.newest_sample()
    clickhouse.pause(seconds=5)
    samples.check(clickhouse, first, clickhouse.wait_for_samples(first, seconds=8))
    pytest_assert(clickhouse.newest_sample()[1] == run, "countersyncd has restarted")


def test_server_restart(clickhouse, samples, export):
    """countersyncd keeps running without the server, and connects again."""
    _, run = clickhouse.newest_sample()
    clickhouse.stop()
    time.sleep(15)
    clickhouse.start()
    clickhouse.wait_for_samples()
    check_new_samples(clickhouse, samples)
    pytest_assert(clickhouse.newest_sample()[1] == run, "countersyncd has restarted")


def test_untrusted_server(clickhouse, samples, export):
    """A server whose certificate comes from another CA gets nothing."""
    last, run = clickhouse.newest_sample()
    try:
        clickhouse.stop()
        clickhouse.use_certificate("untrusted")
        clickhouse.start()
        before = clickhouse.newest_sample()
        time.sleep(20)
        pytest_assert(clickhouse.newest_sample() == before, "countersyncd accepted the certificate")
    finally:
        clickhouse.stop()
        clickhouse.use_certificate("trusted")
        clickhouse.start()
    clickhouse.wait_for_samples()
    check_new_samples(clickhouse, samples)
    pytest_assert(clickhouse.newest_sample()[1] == run, "countersyncd has restarted")


@pytest.mark.parametrize("export", ["kubernetes"], indirect=True)
def test_unreachable_master(dut, clickhouse, samples, export, vmhost):
    """The export needs the master of Kubernetes neither to run nor to start again."""
    rule = f"OUTPUT -d {vmhost.mgmt_ip} -p tcp --dport 6443 -j DROP"
    _, run = clickhouse.newest_sample()
    dut.command(f"iptables -I {rule}")
    try:
        pytest_assert(wait_until(180, 5, 0, lambda: not export.is_node_ready()), "The master still reaches the DUT")
        check_new_samples(clickhouse, samples)
        pytest_assert(clickhouse.newest_sample()[1] == run, "countersyncd has restarted")
        export.crash()
        clickhouse.wait_for_samples()
    finally:
        dut.command(f"iptables -D {rule}")
    pytest_assert(wait_until(180, 5, 0, export.is_node_ready), "The DUT did not connect to the master again")
    check_new_samples(clickhouse, samples)


def test_config_reload(dut, clickhouse, samples, export):
    """The export goes on after the configuration has been loaded again."""
    config_reload(dut, safe_reload=True)
    clickhouse.wait_for_samples(timeout=300)
    check_new_samples(clickhouse, samples)


def test_reboot(dut, localhost, clickhouse, samples, export):
    """The export comes back by itself. In a cluster, SONiC first waits for 5 minutes before it joins again."""
    _, run = clickhouse.newest_sample()
    reboot(dut, localhost, safe_reboot=True)
    samples.start_after_reboot()
    clickhouse.wait_for_new_run(run, timeout=900)
    check_new_samples(clickhouse, samples)
