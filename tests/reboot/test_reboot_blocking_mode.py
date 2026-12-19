import pytest
import re
from tests.common.errors import RunAnsibleModuleFail
from tests.common.platform.processes_utils import wait_critical_processes
from tests.common.reboot import reboot
from tests.common.utilities import wait_until
from tests.common.helpers.assertions import pytest_assert

pytestmark = [
    pytest.mark.disable_loganalyzer,
    pytest.mark.topology('any'),
]

# Matches EXIT_TIMEOUT returned by sonic-utilities/scripts/reboot
# when blocking mode reaches its configured timeout.
REBOOT_EXIT_TIMEOUT_RC = 2
COMMAND_TIMEOUT = 180  # seconds

# Must be well within COMMAND_TIMEOUT so the script exits on its own deadline rather than being
# killed. The blocking loop checks every 10s, so a correct script exits at roughly 31s.
BLOCKING_TIMEOUT = 30  # seconds


def is_smartswitch(duthost) -> bool:
    return bool(
        duthost.dut_basic_facts()["ansible_facts"]["dut_basic_facts"].get("is_smartswitch"))


def check_if_platform_reboot_enabled(duthost) -> bool:
    platform = get_command_result(duthost, "sonic-cfggen -H -v DEVICE_METADATA.localhost.platform")
    return check_if_dut_file_exist(duthost, "/usr/share/sonic/device/{}/platform_reboot".format(platform))


def get_online_dpus(duthost):
    return {
        row["name"] for row in duthost.show_and_parse("show chassis module status")
        if row.get("name", "").startswith("DPU") and row.get("oper-status", "").lower() == "online"
    }


def mock_systemctl_reboot(duthost):
    smartswitch = is_smartswitch(duthost)
    initially_online_dpus = get_online_dpus(duthost) if smartswitch else set()
    if not check_if_dut_file_exist(duthost, "/sbin/reboot.bak"):
        if smartswitch:
            dhcp_state = get_command_result(
                duthost,
                'sonic-db-cli CONFIG_DB hget "DHCP_SERVER_IPV4|bridge-midplane" state').strip()
            if dhcp_state:
                execute_command(duthost, f"echo {dhcp_state} | sudo tee /tmp/bridge_midplane_dhcp_state.bak")
        # Check exist to avoid override original reboot file.
        execute_command(duthost, "sudo mv /sbin/reboot /sbin/reboot.bak")
    execute_command(duthost, "sudo echo \"\" > /sbin/reboot")
    execute_command(duthost, "sudo chmod +x /sbin/reboot")
    execute_command_ignore_error(duthost, "sudo /usr/local/bin/watchdogutil disarm")

    # Disable watch dog to avoid reboot too early.
    execute_command(
        duthost,
        "sudo sed -i 's#/usr/local/bin/watchdogutil#/usr/local/bin/disabled_watchdogutil#g' /usr/local/bin/reboot")
    return initially_online_dpus


def restore_systemctl_reboot_and_reboot(duthost, localhost, initially_online_dpus):
    if not check_if_dut_file_exist(duthost, "/sbin/reboot.bak"):
        return
    execute_command(duthost, "sudo rm /sbin/reboot")
    execute_command(duthost, "sudo mv /sbin/reboot.bak /sbin/reboot")
    execute_command(
        duthost,
        "sudo sed -i 's#/usr/local/bin/disabled_watchdogutil#/usr/local/bin/watchdogutil#g' /usr/local/bin/reboot")
    if is_smartswitch(duthost):
        recovery_failures = []
        if check_if_dut_file_exist(duthost, "/tmp/bridge_midplane_dhcp_state.bak"):
            dhcp_state = get_command_result(duthost, "cat /tmp/bridge_midplane_dhcp_state.bak").strip()
            if dhcp_state:
                hset_res = duthost.shell(
                    f'sudo sonic-db-cli CONFIG_DB hset "DHCP_SERVER_IPV4|bridge-midplane" state {dhcp_state}',
                    module_ignore_errors=True,
                )
                if hset_res["rc"] != 0:
                    recovery_failures.append(
                        f"Failed to restore bridge-midplane DHCP state ({dhcp_state}): rc={hset_res['rc']}"
                    )
            execute_command_ignore_error(duthost, "sudo rm -f /tmp/bridge_midplane_dhcp_state.bak")
            if dhcp_state == "enabled":
                try:
                    duthost.restart_service("dhcp_server")
                except RunAnsibleModuleFail as exc:
                    recovery_failures.append(f"Failed to restart dhcp_server before the recovery reboot: {exc}")
        pmon_started = True
        for svc in ("swss", "pmon"):
            try:
                duthost.start_service(svc)
            except RunAnsibleModuleFail as exc:
                recovery_failures.append(f"Failed to start {svc} before the recovery reboot: {exc}")
                if svc == "pmon":
                    pmon_started = False
        # The SONiC reboot queries DPU status even when all DPUs started offline.
        if pmon_started:
            if not wait_until(300, 20, 0, lambda: duthost.get_pmon_daemon_status("chassisd")[0] == "RUNNING"):
                recovery_failures.append("chassisd in pmon did not start before the recovery reboot")
            elif initially_online_dpus and not wait_until(
                360, 10, 0, lambda: initially_online_dpus.issubset(get_online_dpus(duthost))
            ):
                recovery_failures.append(
                    "Initially online DPUs did not return to Online before the recovery reboot: "
                    f"{sorted(initially_online_dpus)}"
                )
        if recovery_failures:
            try:
                # The SONiC wrapper depends on DPU readiness. The restored OS reboot does not.
                duthost.reboot(reboot_command="/sbin/reboot", reboot_timeout=300)
                wait_critical_processes(duthost)
            finally:
                pytest_assert(False, "; ".join(recovery_failures))
    reboot(duthost, localhost, safe_reboot=True)


def mock_reboot_config_file(duthost):
    if (
        check_if_dut_file_exist(duthost, "/etc/sonic/reboot.conf")
        and not check_if_dut_file_exist(duthost, "/etc/sonic/reboot.conf.bak")
    ):
        execute_command(duthost, "sudo mv /etc/sonic/reboot.conf /etc/sonic/reboot.conf.bak")
    execute_command(
        duthost,
        "echo -e \"blocking_mode=true\\nshow_timer=true\" > /etc/sonic/reboot.conf")


def mock_reboot_config_file_with_timeout(duthost, timeout_in_seconds=0):
    if (
        check_if_dut_file_exist(duthost, "/etc/sonic/reboot.conf")
        and not check_if_dut_file_exist(duthost, "/etc/sonic/reboot.conf.bak")
    ):
        execute_command(duthost, "sudo mv /etc/sonic/reboot.conf /etc/sonic/reboot.conf.bak")
    execute_command(
        duthost,
        "echo -e \"blocking_mode=true\\nblocking_mode_timeout={}\\nshow_timer=true\" > /etc/sonic/reboot.conf".format(
            timeout_in_seconds))


def restore_reboot_config_file(duthost):
    execute_command(duthost, "sudo rm /etc/sonic/reboot.conf")
    if check_if_dut_file_exist(duthost, "/etc/sonic/reboot.conf.bak"):
        execute_command(duthost, "sudo mv /etc/sonic/reboot.conf.bak /etc/sonic/reboot.conf")


def execute_command(duthost, cmd):
    result = duthost.shell(cmd)
    pytest_assert(result["rc"] == 0, "Unexpected rc: {}".format(result["rc"]))


def execute_command_ignore_error(duthost, cmd):
    duthost.shell(cmd, module_ignore_errors=True)


def get_command_result(duthost, cmd):
    result = duthost.shell(cmd, module_ignore_errors=True)
    return result["stdout"]


def check_if_dut_file_exist(duthost, filepath) -> bool:
    result = duthost.shell(f"test -f {filepath} && echo true || echo false", module_ignore_errors=True)
    return "true" in result["stdout"]


class TestRebootBlockingModeCLI:
    @pytest.fixture(autouse=True, scope="function")
    def setup_teardown(
        self,
        duthosts,
        enum_rand_one_per_hwsku_hostname,
        localhost
    ):
        duthost = duthosts[enum_rand_one_per_hwsku_hostname]
        if check_if_platform_reboot_enabled(duthost):
            pytest.skip("Skip test because platform reboot is enabled.")

        initially_online_dpus = mock_systemctl_reboot(duthost)
        yield
        restore_systemctl_reboot_and_reboot(duthost, localhost, initially_online_dpus)

    def test_non_blocking_mode(
        self,
        duthosts,
        enum_rand_one_per_hwsku_hostname
    ):
        duthost = duthosts[enum_rand_one_per_hwsku_hostname]
        result = get_command_result(
            duthost,
            f"sudo timeout {COMMAND_TIMEOUT}s bash -c 'sudo reboot; echo \"ExpectedFinished\"'")
        pytest_assert("ExpectedFinished" in result, "Reboot didn't exited as expected.")

    def test_blocking_mode(
        self,
        duthosts,
        enum_rand_one_per_hwsku_hostname
    ):
        duthost = duthosts[enum_rand_one_per_hwsku_hostname]
        result = get_command_result(
            duthost,
            f"sudo timeout {COMMAND_TIMEOUT}s bash -c 'sudo reboot -b -v; echo \"UnexpectedFinished\"'")
        pytest_assert("UnexpectedFinished" not in result, "Reboot script didn't blocked as expected.")
        pattern = r".*\n[.]+$"
        pytest_assert(re.search(pattern, result), "Cannot find dots as expected in output: {}".format(result))


class TestRebootBlockingModeConfigFile:
    @pytest.fixture(autouse=True, scope="function")
    def setup_teardown(
        self,
        duthosts,
        enum_rand_one_per_hwsku_hostname,
        localhost
    ):
        duthost = duthosts[enum_rand_one_per_hwsku_hostname]
        if check_if_platform_reboot_enabled(duthost):
            pytest.skip("Skip test because platform reboot is enabled.")

        initially_online_dpus = mock_systemctl_reboot(duthost)
        yield

        restore_reboot_config_file(duthost)
        restore_systemctl_reboot_and_reboot(duthost, localhost, initially_online_dpus)

    def test_timeout_for_blocking_mode(
        self,
        duthosts,
        enum_rand_one_per_hwsku_hostname
    ):
        duthost = duthosts[enum_rand_one_per_hwsku_hostname]
        mock_reboot_config_file_with_timeout(duthost)
        result = get_command_result(
            duthost,
            f"sudo timeout {COMMAND_TIMEOUT}s bash -c 'sudo reboot; echo \"ExpectedFinished\"'")
        pytest_assert("ExpectedFinished" in result, "Reboot didn't exited as expected.")

    def test_reboot_blocks_until_configured_timeout(
        self,
        duthosts,
        enum_rand_one_per_hwsku_hostname
    ):
        duthost = duthosts[enum_rand_one_per_hwsku_hostname]
        mock_reboot_config_file_with_timeout(duthost, BLOCKING_TIMEOUT)
        result = get_command_result(
            duthost,
            f"sudo timeout {COMMAND_TIMEOUT}s bash -c "
            f"'SECONDS=0; sudo reboot; echo \"$?\"; echo \"$SECONDS\"'")
        result_lines = result.splitlines()
        reboot_rc, blocked_for = int(result_lines[-2]), int(result_lines[-1])
        pytest_assert(
            reboot_rc == REBOOT_EXIT_TIMEOUT_RC,
            "Reboot exited with an unexpected rc. Output: {}".format(result))
        pytest_assert(
            blocked_for >= BLOCKING_TIMEOUT,
            "Reboot blocked for {}s, expected at least the configured {}s. Output: {}".format(
                blocked_for, BLOCKING_TIMEOUT, result))
