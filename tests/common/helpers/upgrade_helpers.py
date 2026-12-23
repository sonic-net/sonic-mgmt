import pytest
import logging
import ipaddress
import json
import re
import shlex
from contextlib import contextmanager
from dataclasses import dataclass
from six.moves.urllib.parse import urlparse
import tests.common.fixtures.grpc_fixtures  # noqa: F401
from tests.common.helpers.assertions import pytest_assert
from tests.common import reboot
from tests.common.helpers.multi_thread_utils import SafeThreadPoolExecutor
from tests.common.reboot import get_reboot_cause, reboot_ctrl_dict
from tests.common.reboot import REBOOT_TYPE_WARM, REBOOT_TYPE_COLD
from tests.common.platform.reboot_utils import reboot_and_check
from tests.common.utilities import wait_until, setup_ferret
from tests.common.platform.device_utils import check_neighbors
from typing import Optional, Sequence, Tuple, Union, Dict
SYSTEM_STABILIZE_MAX_TIME = 300
logger = logging.getLogger(__name__)


@pytest.fixture(scope="module")
def xcvr_skip_list(duthosts):
    """Return empty transceiver skip list per DUT. Shared across upgrade-related test suites."""
    # Required by reboot_and_check() empty list = no transceivers skipped during post-reboot health check.
    return {dut.hostname: [] for dut in duthosts}


TMP_VLAN_PORTCHANNEL_FILE = '/tmp/portchannel_interfaces.json'
TMP_VLAN_FILE = '/tmp/vlan_interfaces.json'
TMP_PORTS_FILE = '/tmp/ports.json'
TMP_PEER_INFO_FILE = "/tmp/peer_dev_info.json"
TMP_PEER_PORT_INFO_FILE = "/tmp/neigh_port_info.json"
SS_TARGET_TYPE_HDR = "x-sonic-ss-target-type"
SS_TARGET_INDEX_HDR = "x-sonic-ss-target-index"

GrpcMetadata = Union[Dict[str, str], Sequence[Tuple[str, str]]]


@dataclass(frozen=True)
class GnoiUpgradeConfig:
    to_image: str
    dut_image_path: str
    upgrade_type: str
    protocol: str = "HTTP"
    allow_fail: bool = False
    to_version: Optional[str] = None  # Expected version to validate; empty/None => derive from image
    ss_target_type: Optional[str] = None   # e.g. "dpu"
    ss_target_index: Optional[int] = None  # e.g. 3
    metadata: Optional[GrpcMetadata] = None
    ss_reboot_ready_timeout: int = 1200
    ss_reboot_message: str = "Rebooting DPU for maintenance"
    skip_reboot: bool = False  # If True, only stage the image, do NOT reboot (reboot happens later via NPU)


def pytest_runtest_setup(item):
    from_list = item.config.getoption('base_image_list')
    to_list = item.config.getoption('target_image_list')
    if not from_list or not to_list:
        pytest.skip("base_image_list or target_image_list is empty")


@pytest.fixture(scope="module")
def restore_image(localhost, duthosts, rand_one_dut_hostname, upgrade_path_lists, tbinfo):
    _, _, _, restore_to_image, _ = upgrade_path_lists
    yield
    duthost = duthosts[rand_one_dut_hostname]
    if restore_to_image:
        logger.info("Preparing to cleanup and restore to {}".format(restore_to_image))
        # restore orignial image
        install_sonic(duthost, restore_to_image, tbinfo)
        # Perform a cold reboot
        reboot(duthost, localhost)


def get_reboot_command(duthost, upgrade_type):
    reboot_command = reboot_ctrl_dict.get(upgrade_type).get("command")
    if upgrade_type == REBOOT_TYPE_WARM:
        next_os_version = duthost.shell('sonic_installer list | grep Next | cut -f2 -d " "')['stdout']
        current_os_version = duthost.shell('sonic_installer list | grep Current | cut -f2 -d " "')['stdout']
        # warm-reboot has to be forced for an upgrade from 201811 to 201811+ to bypass ASIC config changed error
        if 'SONiC-OS-201811' in current_os_version and 'SONiC-OS-201811' not in next_os_version:
            reboot_command = "warm-reboot -f"
    return reboot_command


def check_sonic_version(duthost, target_version):
    current_version = duthost.image_facts()['ansible_facts']['ansible_image_facts']['current']
    assert current_version == target_version, \
        "Upgrade sonic failed: target={} current={}".format(target_version, current_version)


def get_inactive_images(duthost):
    """Return installed SONiC images other than the running image."""
    image_info = duthost.get_image_info()
    return [
        image
        for image in image_info["installed_list"]
        if image != image_info["current"]
    ]


def set_default_and_next_image(duthost, image):
    """Select an image for both the next reboot and subsequent boots."""
    duthost.command(
        argv=["sudo", "sonic-installer", "set-default", image],
        module_ignore_errors=True,
    )
    duthost.command(argv=["sudo", "sonic-installer", "set-next-boot", image])


@contextmanager
def _management_route_for_image_download(duthost, tbinfo):
    mgmt_gateway = duthost.get_extended_minigraph_facts(tbinfo).get(
        "minigraph_mgmt_interface", {}
    ).get("gwaddr")
    pytest_assert(mgmt_gateway, "The DUT does not have a management gateway")

    mgmt_gateway = ipaddress.IPv4Address(mgmt_gateway)
    route_info = duthost.get_ip_route_info(ipaddress.ip_network("0.0.0.0/0"))
    route_added = not any(mgmt_gateway == nexthop[0] for nexthop in route_info["nexthops"])

    if not route_added:
        yield
        return

    route_backup_path = duthost.command(
        argv=["sudo", "mktemp", "/tmp/sonic-mgmt-default-route.XXXXXX"]
    )["stdout"].strip()
    pytest_assert(route_backup_path, "Failed to create a default-route backup file")
    route_snapshot_saved = False
    route_update_attempted = False
    try:
        duthost.command(
            argv=[
                "sudo",
                "sh",
                "-c",
                "ip -4 route save default > {}".format(shlex.quote(route_backup_path)),
            ]
        )
        route_snapshot_saved = True
        logger.info("Add default mgmt-gateway-route to the device via {}".format(mgmt_gateway))
        route_update_attempted = True
        duthost.command(
            argv=["sudo", "ip", "route", "replace", "default", "via", str(mgmt_gateway)]
        )
        yield
    finally:
        try:
            if route_update_attempted:
                logger.info("Restore default route after image download")
                duthost.command(
                    argv=["sudo", "ip", "route", "del", "default", "via", str(mgmt_gateway)],
                    module_ignore_errors=True,
                )
            if route_snapshot_saved:
                duthost.command(
                    argv=[
                        "sudo",
                        "sh",
                        "-c",
                        "ip -4 route restore < {}".format(shlex.quote(route_backup_path)),
                    ]
                )
        finally:
            duthost.command(
                argv=["sudo", "rm", "-f", route_backup_path],
                module_ignore_errors=True,
            )


def download_sonic_image(duthost, image_url, tbinfo, save_as):
    """Download a remote SONiC image to the DUT without installing it."""
    pytest_assert(
        urlparse(image_url).scheme in ("http", "https"),
        "The SONiC image URL must use HTTP or HTTPS",
    )
    with _management_route_for_image_download(duthost, tbinfo):
        duthost.command(
            argv=["sudo", "curl", "--fail", "--location", "--output", save_as, image_url]
        )


def install_sonic(duthost, image_url, tbinfo, skip_platform_check=False):
    if urlparse(image_url).scheme in ('http', 'https',):
        with _management_route_for_image_download(duthost, tbinfo):
            res = duthost.reduce_and_add_sonic_images(
                new_image_url=image_url, skip_platform_check=skip_platform_check)
    else:
        out = duthost.command("df -BM --output=avail /host", module_ignore_errors=True)["stdout"]
        avail = int(out.split('\n')[1][:-1])
        if avail >= 2000:
            # There is enough space to install directly
            save_as = "/host/downloaded-sonic-image"
        else:
            save_as = "/tmp/tmpfs/downloaded-sonic-image"
            # Create a tmpfs partition to download image to install
            duthost.shell("mkdir -p /tmp/tmpfs", module_ignore_errors=True)
            duthost.shell("umount /tmp/tmpfs", module_ignore_errors=True)
            duthost.shell("mount -t tmpfs -o size=1300M tmpfs /tmp/tmpfs", module_ignore_errors=True)
        logger.info("Image exists locally. Copying the image {} into the device path {}".format(image_url, save_as))
        duthost.copy(src=image_url, dest=save_as)
        res = duthost.reduce_and_add_sonic_images(
            save_as=save_as, skip_platform_check=skip_platform_check)

    return res['ansible_facts']['downloaded_image_version']


def check_services(duthost, tbinfo):
    """
    Perform a health check of services
    """
    dut_min_uptime = 900 if 't2' in tbinfo['topo']['name'] else 300
    logging.info("Wait until all critical services are fully started")
    pytest_assert(wait_until(dut_min_uptime, 30, 30, duthost.critical_services_fully_started),
                  "Not all critical services are fully started")

    critical_services = [re.sub(r'(\d+)$', r'@\1', service) for service in duthost.critical_services]
    for service in critical_services:
        status = duthost.get_service_props(service)
        pytest_assert(status["ActiveState"] == "active", "ActiveState of {} is {}, expected: active"
                      .format(service, status["ActiveState"]))
        pytest_assert(status["SubState"] == "running", "SubState of {} is {}, expected: running"
                      .format(service, status["SubState"]))


def check_reboot_cause(duthost, expected_cause):
    reboot_cause = get_reboot_cause(duthost)
    logging.info("Checking cause from dut {} to expected {}".format(reboot_cause, expected_cause))
    return reboot_cause == expected_cause


def check_copp_config(duthost):
    logging.info("Comparing CoPP configuration from copp_cfg.json to COPP_TABLE")

    if duthost.is_supervisor_node() and duthost.facts['switch_type'] == "fabric":
        logging.info("Skipping CoPP config check for fabric (VoQ) supervisor card as it "
                     "doesn't program CoPP tables into APPL_DB")
        return

    for asichost in duthost.asics:
        copp_tables = json.loads(asichost.command("sonic-db-dump -n APPL_DB -k COPP_TABLE* -y")["stdout"])
        copp_cfg = json.loads(duthost.shell("cat /etc/sonic/copp_cfg.json")["stdout"])
        feature_status = duthost.shell("show feature status")["stdout"]
        copp_tables_formatted = get_copp_table_formatted_dict(copp_tables)
        copp_cfg_formatted = get_copp_cfg_formatted_dict(copp_cfg, feature_status)
        pytest_assert(copp_tables_formatted == copp_cfg_formatted,
                      "There is a difference between CoPP config and CoPP tables. CoPP config: {}\nCoPP tables: {}"
                      .format(copp_tables_formatted, copp_cfg_formatted))


def get_copp_table_formatted_dict(copp_tables):
    """
    Format the copp tables output to "copp_group":{"values"} only
    """
    formatted_dict = {}
    for queue_group, queue_group_value in copp_tables.items():
        new_queue_group = queue_group.replace("COPP_TABLE:", "")
        formatted_dict.update({new_queue_group: queue_group_value["value"]})
    logging.debug("Formatted copp tables dictionary: {}".format(formatted_dict))
    return formatted_dict


def get_copp_cfg_formatted_dict(copp_cfg, feature_status):
    """
    Format the copp_cfg.json output to compare with copp tables
    """
    formatted_dict = {}
    for trap_name, trap_value in copp_cfg["COPP_TRAP"].items():
        pattern = r"{}\s+enabled".format(trap_name)
        trap_enabled = re.search(pattern, feature_status)
        if trap_value.get("always_enabled", "") or trap_enabled:
            trap_group = trap_value["trap_group"]
            if trap_group in formatted_dict:
                exist_trap_ids = formatted_dict[trap_group]["trap_ids"].split(",")
                additional_trap_ids = trap_value["trap_ids"].split(",")
                trap_ids = exist_trap_ids + additional_trap_ids
                trap_ids.sort()
                formatted_dict[trap_group].update({"trap_ids": ",".join(trap_ids)})
            else:
                formatted_dict.update({trap_group: copp_cfg["COPP_GROUP"][trap_group]})
                formatted_dict[trap_group].update({"trap_ids": trap_value["trap_ids"]})
    formatted_dict.update({"default": copp_cfg["COPP_GROUP"]["default"]})
    logging.debug("Formatted copp_cfg.json dictionary: {}".format(formatted_dict))
    return formatted_dict


def upgrade_test_helper(duthost, localhost, ptfhost, from_image, to_image,
                        tbinfo, upgrade_type, get_advanced_reboot,
                        advanceboot_loganalyzer, modify_reboot_script=None, allow_fail=False,
                        sad_preboot_list=None, sad_inboot_list=None, reboot_count=1,
                        enable_cpa=False, preboot_setup=None, postboot_setup=None,
                        consistency_checker_provider=None):

    reboot_type = get_reboot_command(duthost, upgrade_type)
    if enable_cpa and "warm-reboot" in reboot_type:
        # always do warm-reboot with CPA enabled
        setup_ferret(duthost, ptfhost, tbinfo)
        ptf_ip = ptfhost.host.options['inventory_manager'].get_host(ptfhost.hostname).vars['ansible_host']
        reboot_type = reboot_type + " -c {}".format(ptf_ip)

    advancedReboot = None

    if upgrade_type == REBOOT_TYPE_COLD:
        # advance-reboot test (on ptf) does not support cold reboot yet
        if preboot_setup:
            preboot_setup()
    else:
        advancedReboot = get_advanced_reboot(rebootType=reboot_type,
                                             advanceboot_loganalyzer=advanceboot_loganalyzer,
                                             consistency_checker_provider=consistency_checker_provider,
                                             allow_fail=allow_fail)

    for i in range(reboot_count):
        if upgrade_type == REBOOT_TYPE_COLD:
            reboot(duthost, localhost, safe_reboot=True)
            if postboot_setup:
                postboot_setup()
        else:
            advancedReboot.runRebootTestcase(prebootList=sad_preboot_list, inbootList=sad_inboot_list,
                                             preboot_setup=preboot_setup if i == 0 else None,
                                             postboot_setup=postboot_setup)

        if not allow_fail:
            logger.info("Check reboot cause. Expected cause {}".format(upgrade_type))
            networking_uptime = duthost.get_networking_uptime().seconds
            timeout = max((SYSTEM_STABILIZE_MAX_TIME - networking_uptime), 1)
            pytest_assert(wait_until(timeout, 5, 0, check_reboot_cause, duthost, upgrade_type),
                          "Reboot cause {} did not match the trigger - {}".format(get_reboot_cause(duthost),
                                                                                  upgrade_type))
            check_services(duthost, tbinfo)
            check_neighbors(duthost, tbinfo)
            check_copp_config(duthost)

    if enable_cpa and "warm-reboot" in reboot_type:
        ptfhost.shell('supervisorctl stop ferret')


def multi_hop_warm_upgrade_test_helper(duthost, localhost, ptfhost, tbinfo, get_advanced_reboot, upgrade_type,
                                       upgrade_path_urls, base_image_setup=None, pre_hop_setup=None,
                                       post_hop_teardown=None, consistency_checker_provider=None,
                                       multihop_advanceboot_loganalyzer_factory=None, sad_preboot_list=None,
                                       sad_inboot_list=None, enable_cpa=False):

    reboot_type = get_reboot_command(duthost, upgrade_type)
    if enable_cpa and "warm-reboot" in reboot_type:
        # always do warm-reboot with CPA enabled
        setup_ferret(duthost, ptfhost, tbinfo)
        ptf_ip = ptfhost.host.options['inventory_manager'].get_host(ptfhost.hostname).vars['ansible_host']
        reboot_type = reboot_type + " -c {}".format(ptf_ip)

    advancedReboot = get_advanced_reboot(rebootType=reboot_type,
                                         consistency_checker_provider=consistency_checker_provider)
    advancedReboot.runMultiHopRebootTestcase(
        upgrade_path_urls, base_image_setup=base_image_setup, pre_hop_setup=pre_hop_setup,
        post_hop_teardown=post_hop_teardown,
        multihop_advanceboot_loganalyzer_factory=multihop_advanceboot_loganalyzer_factory,
        prebootList=sad_preboot_list, inbootList=sad_inboot_list)

    if enable_cpa and "warm-reboot" in reboot_type:
        ptfhost.shell('supervisorctl stop ferret')


def _get_images_from_sonic_installer_list(duthost) -> Dict[str, Optional[str]]:
    """
    Run `sonic-installer list` and parse 'Current:' and 'Next:'.

    Returns:
        {"current": <str or None>, "next": <str or None>}
    """
    res = duthost.shell("sonic-installer list", module_ignore_errors=True)
    out = (res.get("stdout") or "").strip()
    if res.get("rc", 1) != 0 or not out:
        return {"current": None, "next": None}

    current = None
    next = None

    for line in out.splitlines():
        line = line.strip()
        m = re.match(r"^Current:\s*(.+?)\s*$", line)
        if m:
            current = m.group(1).strip()
            continue
        m = re.match(r"^Next:\s*(.+?)\s*$", line)
        if m:
            next = m.group(1).strip()
            continue

    return {"current": current, "next": next}


def perform_gnoi_upgrade(
    ptf_gnoi,
    duthost,
    tbinfo,
    cfg: GnoiUpgradeConfig,
    cold_reboot_setup=None,
    localhost=None,
    conn_graph_facts=None,
    xcvr_skip_list=None,
    duthosts=None,
):
    """
    gNOI-based upgrade helper using PtfGnoi high-level APIs (no raw call_unary in tests).

    Flow:
      1) preboot_setup (if provided)
      2) File.TransferToRemote: download cfg.to_image -> cfg.dut_image_path on DUT
      3) System.SetPackage: set package to cfg.dut_image_path
      4) System.Reboot: trigger reboot (non-blocking; disconnect may occur)
      5) Mimic upgrade_test_helper reboot verification:
           networking_uptime -> timeout -> wait_until(check_reboot_cause)
      6) Standard post-reboot checks:
           check_services / check_neighbors / check_copp_config
      7) Version validation:
           assert expected_to_version appears in 'show version'
    """
    logger.info(
        "gNOI upgrade: to_image=%s dut_image_path=%s upgrade_type=%s protocol=%s",
        cfg.to_image, cfg.dut_image_path, cfg.upgrade_type, cfg.protocol
    )

    # ---- Input sanity ----
    pytest_assert(ptf_gnoi is not None, "ptf_gnoi must be provided")
    pytest_assert(duthost is not None, "duthost must be provided")
    pytest_assert(tbinfo is not None, "tbinfo must be provided")
    pytest_assert(cfg.to_image, "to_image must be provided")
    pytest_assert(cfg.dut_image_path, "dut_image_path must be provided")
    pytest_assert(cfg.upgrade_type, "upgrade_type must be provided")
    gNOI_REBOOT_CAUSE_TIMEOUT = 5 * 60
    # Map upgrade_type ("warm"/"cold") to gNOI enum token ("WARM"/"COLD")
    # reboot_method = "WARM" if str(cfg.upgrade_type).lower() == "warm" else "COLD"
    # ---- 1) pre-reboot setup ----
    if cfg.upgrade_type == REBOOT_TYPE_COLD:
        # advance-reboot test (on ptf) does not support cold reboot yet
        if cold_reboot_setup:
            cold_reboot_setup()
    # ---- 2) TransferToRemote (via wrapper) ----
    transfer_resp = ptf_gnoi.file_transfer_to_remote(
        url=cfg.to_image,
        local_path=cfg.dut_image_path,
        protocol=cfg.protocol,
    )
    logger.info("TransferToRemote response: %s", transfer_resp)
    pytest_assert(isinstance(transfer_resp, dict), "TransferToRemote did not return a JSON object")

    # DUT-side validation: file exists and non-empty
    res = duthost.shell(f"test -s {cfg.dut_image_path}", module_ignore_errors=True)
    pytest_assert(res.get("rc", 1) == 0, f"Downloaded file not found or empty on DUT: {cfg.dut_image_path}")

    # ---- 2b) Extract target version from the image binary if not provided ----
    # Empty/None to_version means "always use the version extracted from the image".
    target_version = cfg.to_version
    if not target_version:
        ver_result = duthost.shell(
            "sonic_installer binary_version {} 2>&1".format(cfg.dut_image_path)
            + " | grep 'SONiC-OS-' | awk -F'SONiC-OS-' '{print $2}'",
            module_ignore_errors=True,
        )
        extracted_version = ver_result.get("stdout", "").strip()
        pytest_assert(
            extracted_version,
            "Failed to extract version from {}: {}".format(
                cfg.dut_image_path, ver_result.get("stderr", "")
            ),
        )
        target_version = "SONiC-OS-{}".format(extracted_version)
        logger.info("Extracted target version from image: %s", target_version)

    # ---- 3) SetPackage (via wrapper) ----
    setpkg_resp = ptf_gnoi.system_set_package(
        local_path=cfg.dut_image_path,
        version=target_version,
        activate=True,
    )
    logger.info("SetPackage response: %s", setpkg_resp)
    pytest_assert(isinstance(setpkg_resp, dict), "SetPackage did not return a JSON object")

    # ---- 4) Reboot (via reboot_and_check) ----
    pytest_assert(localhost is not None, "localhost must be provided for reboot_and_check")
    pytest_assert(conn_graph_facts is not None, "conn_graph_facts must be provided for reboot_and_check")
    pytest_assert(xcvr_skip_list is not None, "xcvr_skip_list must be provided for reboot_and_check")

    interfaces = conn_graph_facts.get("device_conn", {}).get(duthost.hostname, {})
    reboot_and_check(
        localhost,
        duthost,
        interfaces,
        xcvr_skip_list,
        reboot_type=cfg.upgrade_type,
        duthosts=duthosts,
        invocation_type="gnoi_based",
        ptf_gnoi=ptf_gnoi,
    )

    if cfg.allow_fail:
        logger.warning("allow_fail=True: skipping reboot-cause/health/version validations")
        return {"transfer_resp": transfer_resp, "setpkg_resp": setpkg_resp}

    # ---- 5) Reuse EXACT reboot-cause waiting pattern from upgrade_test_helper ----
    logger.info("Check reboot cause. Expected cause %s", cfg.upgrade_type)

    pytest_assert(
        wait_until(gNOI_REBOOT_CAUSE_TIMEOUT, 10, 0, check_reboot_cause, duthost, cfg.upgrade_type),
        "Reboot cause {} did not match the trigger - {}".format(get_reboot_cause(duthost), cfg.upgrade_type)
    )

    # ---- 6) Standard post-reboot validations ----
    check_services(duthost, tbinfo)
    check_neighbors(duthost, tbinfo)
    check_copp_config(duthost)

    # ---- 7) Version validation ----
    images = _get_images_from_sonic_installer_list(duthost)
    logger.info("sonic-installer list parsed: %s", images)
    pytest_assert(
        images.get("current") == target_version,
        f"Current image mismatch after reboot. current={images.get('current')} expected={target_version}. full={images}"
    )

    return {"transfer_resp": transfer_resp, "setpkg_resp": setpkg_resp}


def _wait_gnoi_time_ready(ptf_gnoi, metadata, cfg: GnoiUpgradeConfig, timeout=None, interval: int = 10) -> bool:
    timeout = timeout or cfg.ss_reboot_ready_timeout
    return wait_until(timeout, interval, 0, ptf_gnoi.system_time, metadata=metadata)


def _upgrade_one_dpu_via_gnoi(
    duthost, tbinfo, ptf_gnoi, cfg: GnoiUpgradeConfig,
    localhost=None, duthosts=None,
) -> Dict:
    """
    Upgrade a single DPU via gNOI.

    Steps:
      1. Verify the DPU is reachable (gNOI System.Time)
      2. Transfer the image to the DPU (File.TransferToRemote)
      3. Stage the image as the next boot image (System.SetPackage)
      4. Reboot the DPU (System.Reboot)  -- skipped if cfg.skip_reboot=True
      5. Wait for DPU to come back up (gNOI System.Time)  -- skipped if cfg.skip_reboot=True

    When cfg.skip_reboot=True, only steps 1-3 are performed.
    This is used when you want to stage the image on the DPU but trigger the
    actual reboot later (e.g. via an NPU reboot that also reboots all DPUs).
    """
    if cfg.metadata is None:
        raise ValueError("cfg.metadata must be provided for SmartSwitch DPU upgrade")

    md = cfg.metadata

    # Step 1: Verify DPU is reachable before we start
    ptf_gnoi.system_time(metadata=md)

    # Step 2: Download the image onto the DPU
    transfer_resp = ptf_gnoi.file_transfer_to_remote(
        url=cfg.to_image,
        local_path=cfg.dut_image_path,
        protocol=cfg.protocol,
        metadata=md,
    )

    # Step 3: Mark the downloaded image as the next boot image
    setpkg_resp = ptf_gnoi.system_set_package(
        local_path=cfg.dut_image_path,
        version=cfg.to_version,
        activate=True,
        metadata=md,
    )

    if cfg.skip_reboot:
        logger.info("skip_reboot=True: image staged on DPU, skipping reboot")
        return {"transfer_resp": transfer_resp, "setpkg_resp": setpkg_resp, "reboot_resp": None}

    from tests.common.ptf_gnoi import PtfGnoi
    dpu_grpc = ptf_gnoi.grpc_client.with_ss_target("dpu", cfg.ss_target_index)
    dpu_ptf_gnoi = PtfGnoi(dpu_grpc)

    reboot_and_check(
        localhost,
        duthost,
        {},
        {},
        reboot_type=cfg.upgrade_type,
        duthosts=duthosts,
        invocation_type="gnoi_based",
        ptf_gnoi=dpu_ptf_gnoi,
    )

    if cfg.allow_fail:
        return {"transfer_resp": transfer_resp, "setpkg_resp": setpkg_resp}

    return {"transfer_resp": transfer_resp, "setpkg_resp": setpkg_resp}


def perform_gnoi_upgrade_smartswitch_dpu(
    duthost, tbinfo, ptf_gnoi, cfg: GnoiUpgradeConfig,
    localhost=None, duthosts=None,
) -> Dict:
    return _upgrade_one_dpu_via_gnoi(
        duthost, tbinfo, ptf_gnoi, cfg,
        localhost=localhost, duthosts=duthosts,
    )


def perform_gnoi_upgrade_smartswitch_dpus_parallel(
    duthost, tbinfo,
    ptf_gnoi,
    cfgs: Sequence[GnoiUpgradeConfig],
    max_workers: Optional[int] = None,
    localhost=None, duthosts=None,
) -> Dict[int, Dict]:
    if not cfgs:
        raise ValueError("cfgs is empty")

    workers = max_workers or len(cfgs)
    results: Dict[int, Dict] = {}

    with SafeThreadPoolExecutor(max_workers=workers) as executor:
        futs = {}
        for i, cfg in enumerate(cfgs):
            futs[i] = executor.submit(
                _upgrade_one_dpu_via_gnoi, duthost, tbinfo, ptf_gnoi, cfg,
                localhost, duthosts,
            )

        for i, fut in futs.items():
            results[i] = fut.get()

    return results
