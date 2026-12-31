import pytest

from tests.common.helpers.assertions import pytest_assert
from tests.common.vs_data import is_vs_device


pytestmark = [
    pytest.mark.topology('t0'),
    pytest.mark.use_running_config_baseline,
    pytest.mark.skipif("config.getoption('minigraph_reload_policy') != 'golden_native'",
                       reason="Requires a separately provisioned native first boot"),
]


def test_native_first_boot(duthosts):
    """Check post-boot evidence on a pre-staged single-ASIC VS without changing its configuration."""
    pytest_assert(len(duthosts) == 1, "Expected exactly one DUT")
    dut = next(iter(duthosts))
    pytest_assert(is_vs_device(dut) and not dut.is_multi_asic, "Expected a single-ASIC virtual switch")
    boot_id = dut.command("cat /proc/sys/kernel/random/boot_id")["stdout"].strip()
    pytest_assert(boot_id, "Cannot identify the running boot")
    version = dut.command("sonic-cfggen -y /etc/sonic/sonic_version.yml -v build_version")["stdout"].strip()
    pytest_assert(version and "/" not in version and not any(c.isspace() for c in version), "Invalid build version")

    def file_state(path):
        return dut.stat(path=path, follow=False, get_checksum=False, get_mime=False)["stat"]

    request = "/host/image-{}/sonic-config/native/config_db.json".format(version)
    pytest_assert(not file_state(request)["exists"], "Native request was not consumed")
    pytest_assert(not file_state("/etc/sonic/minigraph.xml")["exists"], "DUT minigraph is present")
    startup = file_state("/etc/sonic/config_db.json")
    pytest_assert(startup.get("isreg") and startup["size"] > 0, "Missing regular, nonempty startup configuration")
    ready = dut.command("sonic-db-cli -s --authenticate CONFIG_DB GET CONFIG_DB_INITIALIZED")["stdout"].strip()
    pytest_assert(ready == "1", "CONFIG_DB is not ready")
    message = "Native provisioning: startup verified"
    journal = dut.command(argv=["journalctl", "-b", "-u", "config-setup.service", "--no-pager", "-o", "cat",
                                "--grep", "^{}$".format(message)])
    pytest_assert(message in journal["stdout_lines"], "No verified native commit from config-setup in this boot")
    pytest_assert(dut.command("cat /proc/sys/kernel/random/boot_id")["stdout"].strip() == boot_id,
                  "DUT rebooted during first-boot checks")
