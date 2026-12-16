import os
import re
import uuid

import pytest

from fwutil_common import (
    CPLD_ACTIVATION_NOTICE_RE, DEVICES_PATH, count_fwutil_log_entries, find_pattern, generate_config,
    get_reachable_switch_host, install_bmc_fw, upload_platform
)
from tests.common.helpers.assertions import pytest_assert
from tests.common.helpers.firmware_helper import parse_firmware_status, show_firmware
from tests.common.platform.bmc_utils import get_host_boot_id
from tests.common.utilities import wait_until

pytestmark = [
    pytest.mark.topology("bmc"),
    pytest.mark.disable_memory_utilization,
    # /var/log is a tmpfs on the BMC, so the power cycle that activates a CPLD image wipes the
    # syslog marker LogAnalyzer writes at test start, and its extract_log step then fails the test.
    pytest.mark.disable_loganalyzer,
]

# The CPLD whose revision differs between the images in firmware.json. A VME file programs every CPLD
# on the JTAG chain, whichever of the CPLD components fwutil is given.
CPLD_COMPONENT = "CPLD1"

# The BMC drives this JTAG burn enable low only while it programs the switch CPLD.
BURN_EN_L_PATH = "/var/run/hw-management/system/GP_JTAG_BMC_CPLD_BURN_EN_L"

# Error printed by fwutil when a firmware image is rejected.
FW_INSTALL_FAILED_RE = re.compile(r".*Error: Firmware install failed\.")


def get_chassis(duthost):
    return list(show_firmware(duthost)["chassis"].keys())[0]


def get_cpld_versions(host):
    """
    Return the version of every CPLD that ``fwutil show status`` reports on *host*.
    """
    components = list(show_firmware(host)["chassis"].values())[0]["component"]
    return {name: version for name, version in components.items() if name.startswith("CPLD")}


def get_cpld_version(duthost):
    """
    Return the version of CPLD_COMPONENT reported on the BMC, or None when there is none.
    """
    return get_cpld_versions(duthost).get(CPLD_COMPONENT)


def get_cpld_state(duthost, switch_host):
    """
    Return what a CPLD install must not change unless it succeeds and is activated.
    """
    return {
        "cpld_version": get_cpld_version(duthost),
        "burn_en_l": duthost.command(f"cat {BURN_EN_L_PATH}")["stdout"].strip(),
        "switch_boot_id": get_host_boot_id(switch_host) if switch_host else None,
    }


def count_logged(duthost, action, firmware, status):
    """
    Return how many times fwutil logged that a CPLD *action* of *firmware* ended with *status*.
    """
    return count_fwutil_log_entries(duthost, action, firmware, status, CPLD_COMPONENT)


def set_cpld_version(request, duthost, localhost, pdu_controller, entry, from_file=True):
    """
    Bring the CPLD to the image in *entry* and activate it, doing nothing if it already runs that version.
    """
    if get_cpld_version(duthost) == entry["version"]:
        return
    install_bmc_fw(request, duthost, localhost, pdu_controller, get_chassis(duthost), entry,
                   from_file=from_file, component=CPLD_COMPONENT)


def check_switch_host_cpld(duthost):
    """
    Fail unless the Switch-Host reports the same CPLD versions as the BMC.
    """
    if not duthost.duthosts.tbinfo.get("bmc_host"):
        return
    switch_host = duthost.get_bmc_host()
    bmc_cplds = get_cpld_versions(duthost)
    switch_cplds = get_cpld_versions(switch_host)
    pytest_assert(bmc_cplds == switch_cplds,
                  f"The BMC reports CPLDs {bmc_cplds}, but the Switch-Host reports {switch_cplds}")


@pytest.fixture(scope="module", autouse=True)
def cpld_entries(duthost, fw_pkg):
    """Return the CPLD firmware entries defined for the BMC chassis, newest first.

    Being autouse, it skips every test of the module when fwutil on the BMC image has no CPLD component.
    """
    fw = show_firmware(duthost)
    chassis = list(fw["chassis"].keys())[0]
    if CPLD_COMPONENT not in fw["chassis"][chassis]["component"]:
        pytest.skip(f"fwutil on this BMC image has no {CPLD_COMPONENT} component")
    return fw_pkg["chassis"].get(chassis, {}).get("component", {}).get(CPLD_COMPONENT, [])


@pytest.fixture
def newest_cpld(request, duthost, localhost, pdu_controller, cpld_entries):
    """Return the newest CPLD entry, and leave that image active after the test whether it passed or failed.

    A deployed system runs the newest CPLD, and the upgrade tests downgrade it first.
    """
    if not cpld_entries:
        pytest.skip("No CPLD firmware defined in firmware.json for the BMC chassis")
    newest = cpld_entries[0]

    yield newest

    set_cpld_version(request, duthost, localhost, pdu_controller, newest)


def upgrade_from_oldest(request, duthost, localhost, pdu_controller, cpld_entries, newest, from_file):
    """
    Downgrade the CPLD to the oldest image, then upgrade it to the newest one and check both sides.
    """
    oldest = cpld_entries[-1]
    if oldest["version"] == newest["version"]:
        pytest.skip("Need two distinct CPLD versions in firmware.json")

    # The downgrade is only the precondition, so it always installs from file.
    set_cpld_version(request, duthost, localhost, pdu_controller, oldest)

    # install_bmc_fw() checks the version on the BMC and that the Switch-Host came back up.
    set_cpld_version(request, duthost, localhost, pdu_controller, newest, from_file=from_file)
    check_switch_host_cpld(duthost)


def test_fwutil_bmc_cpld_install_upgrade(request, duthost, localhost, pdu_controller, cpld_entries, newest_cpld):
    """
    Verify that ``fwutil install`` upgrades the switch CPLD from an image named on the command line.
    """
    upgrade_from_oldest(request, duthost, localhost, pdu_controller, cpld_entries, newest_cpld, from_file=True)


def test_fwutil_bmc_cpld_update_upgrade(request, duthost, localhost, pdu_controller, cpld_entries, newest_cpld):
    """
    Verify that ``fwutil update`` upgrades the switch CPLD to the image set in platform_components.json.
    """
    upgrade_from_oldest(request, duthost, localhost, pdu_controller, cpld_entries, newest_cpld, from_file=False)


def test_fwutil_bmc_cpld_update_same_version(request, duthost, localhost, pdu_controller, newest_cpld):
    """Verify that ``fwutil update`` skips the CPLD image that is already active, and that ``-f``
    programs it anyway, warns that a power cycle activates it, and leaves the running Switch-Host alone.

    Programming the same image changes nothing once activated, so no power cycle is needed.
    """
    set_cpld_version(request, duthost, localhost, pdu_controller, newest_cpld)
    switch_host = get_reachable_switch_host(duthost)
    state_before = get_cpld_state(duthost, switch_host)

    paths = {CPLD_COMPONENT: newest_cpld}
    generate_config(duthost, paths, show_firmware(duthost))
    upload_platform(duthost, paths)
    platform_dir = os.path.join("/", DEVICES_PATH, duthost.facts["platform"])
    image = os.path.join(platform_dir, os.path.basename(newest_cpld["firmware"]))
    command = f"fwutil update chassis component {CPLD_COMPONENT} fw -y"
    try:
        out = duthost.command(command, module_ignore_errors=True)
        pytest_assert(out["rc"] == 0 and "up-to-date" in out["stdout"],
                      f"fwutil update should report the active CPLD image as up-to-date: {out}")

        updates_before = count_logged(duthost, "update", image, "success")
        out = duthost.command(f"{command} -f", module_ignore_errors=True)
        pytest_assert(out["rc"] == 0, f"fwutil update -f failed to program the CPLD: {out}")
        pytest_assert(CPLD_ACTIVATION_NOTICE_RE.search(out["stdout"]),
                      f"fwutil did not warn that a power cycle activates the CPLD image: {out['stdout']}")
        pytest_assert(wait_until(30, 2, 0, lambda: count_logged(duthost, "update", image, "success") > updates_before),
                      f"fwutil did not log the successful update with {image} in the BMC syslog")
    finally:
        duthost.copy(src=os.path.join("firmware", "platform_components_backup.json"),
                     dest=os.path.join(platform_dir, "platform_components.json"))

    state_after = get_cpld_state(duthost, switch_host)
    pytest_assert(state_after == state_before,
                  f"Programming the active CPLD image changed the system: before {state_before}, after {state_after}")


@pytest.mark.parametrize("invalid_fw_type", ["wrong_extension", "not_a_vme"])
def test_fwutil_bmc_cpld_reject_invalid_input(duthost, invalid_fw_type):
    """
    Verify that fwutil rejects an invalid CPLD image and leaves the CPLD and the Switch-Host untouched.
    """
    switch_host = get_reachable_switch_host(duthost)
    state_before = get_cpld_state(duthost, switch_host)

    # Random content either way: the wrong extension is caught before programming starts, and a
    # .vme that is not a VME file is caught by ispvme when it validates the file header.
    extension = ".bin" if invalid_fw_type == "wrong_extension" else ".vme"
    # A unique name ties the syslog entry checked below to this attempt.
    invalid_fw = f"/tmp/cpld_invalid_{uuid.uuid4().hex[:8]}{extension}"
    try:
        duthost.shell(f"head -c 4096 /dev/urandom > {invalid_fw}")
        out = duthost.command(f"fwutil install chassis component {CPLD_COMPONENT} fw {invalid_fw} -y",
                              module_ignore_errors=True)
    finally:
        duthost.command(f"rm -f {invalid_fw}", module_ignore_errors=True)

    pytest_assert(out["rc"] != 0, "fwutil should fail installing an invalid CPLD image, but returned rc=0")
    pytest_assert(find_pattern(out["stdout_lines"] + out["stderr_lines"], FW_INSTALL_FAILED_RE),
                  "Expected 'Error: Firmware install failed.' in the fwutil output")
    pytest_assert(wait_until(30, 2, 0, lambda: count_logged(duthost, "install", invalid_fw, "failure") > 0),
                  f"fwutil did not log the failed install of {invalid_fw} in the BMC syslog")

    state_after = get_cpld_state(duthost, switch_host)
    pytest_assert(state_after == state_before,
                  f"A rejected CPLD install changed the system: before {state_before}, after {state_after}")
    pytest_assert(state_after["burn_en_l"] == "1",
                  f"The JTAG burn enable is still asserted after a rejected install: {state_after}")


def test_fwutil_bmc_cpld_version_in_techsupport(duthost):
    """
    Verify that techsupport captures the CPLD version reported by ``fwutil show status``.
    """
    version = get_cpld_version(duthost)

    out = duthost.command("show techsupport")["stdout_lines"]
    dump = next((line.strip() for line in reversed(out) if line.strip().endswith(".tar.gz")), None)
    pytest_assert(dump, "Could not find the dump path in the `show techsupport` output")
    # techsupport stores the `fwutil show status` output in dump/fwutil.status
    status_file = os.path.join(os.path.basename(dump)[:-len(".tar.gz")], "dump", "fwutil.status")
    try:
        res = duthost.shell(f"tar -xzOf {dump} {status_file}", module_ignore_errors=True)
    finally:
        duthost.command(f"rm -f {dump}", module_ignore_errors=True)
    pytest_assert(res["rc"] == 0, f"techsupport dump {dump} does not contain {status_file}")

    captured = parse_firmware_status(res["stdout"])
    captured_version = list(captured["chassis"].values())[0]["component"].get(CPLD_COMPONENT)
    pytest_assert(captured_version == version,
                  f"techsupport captured CPLD version {captured_version!r}, fwutil reports {version!r}")
