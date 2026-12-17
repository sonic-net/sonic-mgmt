import allure
import logging
import random
import pytest
import json

from tests.common.config_reload import config_reload
from tests.common.constants import CounterpollConstants
from tests.common.helpers.assertions import pytest_assert
from tests.common.helpers.counterpoll_helper import ConterpollHelper
from tests.common.helpers.sonic_db import SonicDbCli, SonicDbKeyNotFound
from tests.common.reboot import reboot
from tests.common.utilities import wait_until

pytestmark = [
    pytest.mark.disable_loganalyzer,
    pytest.mark.topology('any')
]

ENABLE = CounterpollConstants.COUNTERPOLL_ENABLE.split(' ')[-1]
DISABLE = CounterpollConstants.COUNTERPOLL_DISABLE.split(' ')[-1]

# PORT_PHY_ATTR specific constants
PORT_PHY_ATTR = CounterpollConstants.PORT_PHY_ATTR
FLEX_COUNTER_GROUP_TABLE = 'FLEX_COUNTER_GROUP_TABLE:PORT_PHY_SERDES_ATTR'

# PORT SERDES attributes to validate
PORT_PHY_SERDES_ATTRIBUTES = [
   'SAI_PORT_SERDES_ATTR_RX_VGA',
   'SAI_PORT_SERDES_ATTR_TX_FIR_TAPS_LIST'
]

# COUNTERS_DB fields to clear and wait for after enabling PHY polling.
port_phy_serdes_attrs_list = ['rx_vga', 'tx_fir_taps_list']


def get_effective_counterpoll_interval(interval):
    """Return the numeric value from either '10000' or 'default (10000)'."""
    if interval.startswith('default'):
        return interval[interval.find('(') + 1:interval.find(')')]
    return interval


def configure_phy_counterpoll(asic, status=None, interval=None):
    """Configure PHY counterpoll status, interval, or both on one ASIC."""
    pytest_assert(status in (None, ENABLE, DISABLE),
                  "Invalid PHY counterpoll status: {}".format(status))
    pytest_assert(interval is None or (str(interval).isdigit() and int(interval) > 0),
                  "Invalid PHY counterpoll interval: {}".format(interval))

    if interval is not None:
        ConterpollHelper.set_counterpoll_interval(asic, PORT_PHY_ATTR, interval)

    if status is not None:
        asic.command(CounterpollConstants.COUNTERPOLL_RESTORE.format(PORT_PHY_ATTR, status))


@pytest.fixture(scope="module", autouse=True)
def backup_and_restore_config_db_and_live_phy_state(
        duthosts, enum_rand_one_per_hwsku_frontend_hostname):
    """Restore all persistent config DB files and original live PHY counterpoll state."""
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    config_db_paths = ['/etc/sonic/config_db.json']
    if duthost.is_multi_asic:
        # config save also writes the persistent configuration of each ASIC.
        config_db_paths.extend(
            '/etc/sonic/config_db{}.json'.format(asic.asic_index) for asic in duthost.asics)

    original_phy_states = [
        (asic, ConterpollHelper.get_phy_counterpoll_state(asic)) for asic in duthost.asics]
    config_db_backups = []
    for config_db in config_db_paths:
        backup_path = duthost.shell(
            'mktemp /host/{}.before_counterpoll_phy_serdes_attr.XXXXXX'.format(
                config_db.rsplit('/', 1)[-1]))['stdout'].strip()
        duthost.shell('cp -p {} {}'.format(config_db, backup_path))
        config_db_backups.append((config_db, backup_path))

    try:
        yield
    finally:
        for config_db, backup_path in config_db_backups:
            duthost.shell('mv {} {}'.format(backup_path, config_db))
        try:
            config_reload(duthost, config_source='config_db', safe_reload=True, yang_validate=False)
        finally:
            # A saved file and live CONFIG_DB can legitimately differ. Restore
            # the original live PHY state after reloading the persistent file.
            for asic, original_state in original_phy_states:
                current_state = ConterpollHelper.get_phy_counterpoll_state(asic)
                original_interval = get_effective_counterpoll_interval(
                    original_state[CounterpollConstants.INTERVAL])
                current_interval = get_effective_counterpoll_interval(
                    current_state[CounterpollConstants.INTERVAL])

                original_status = original_state[CounterpollConstants.STATUS]
                interval_to_restore = (
                    original_interval if current_interval != original_interval else None)
                status_to_restore = (
                    original_status
                    if current_state[CounterpollConstants.STATUS] != original_status else None)
                if interval_to_restore is not None or status_to_restore is not None:
                    configure_phy_counterpoll(
                        asic, status=status_to_restore, interval=interval_to_restore)


def verify_phy_serdes_attr_in_flex_counter_db(duthost, expected_interval=None, expected_status=ENABLE):
    """
    Wait for the expected serdes group status and interval in FLEX_COUNTER_DB.

    Args:
        duthost: DUT host object
        expected_interval: Expected poll interval in ms (optional)
        expected_status: Expected status ('ENABLE' (default) or 'DISABLE')

    """

    expected_fields = {'FLEX_COUNTER_STATUS': expected_status}
    if expected_interval is not None:
        expected_fields['POLL_INTERVAL'] = str(expected_interval)

    def group_matches(asic):
        try:
            group_data = SonicDbCli(asic, 'FLEX_COUNTER_DB').hget_all(FLEX_COUNTER_GROUP_TABLE)
        except SonicDbKeyNotFound:
            return False
        return all(group_data.get(field) == value for field, value in expected_fields.items())

    with allure.step("Verifying FLEX_COUNTER_DB PORT_PHY_SERDES_ATTR tables"):
        for asic in duthost.asics:
            pytest_assert(
                wait_until(60, 2, 0, group_matches, asic),
                "PHY serdes group did not reach {} in FLEX_COUNTER_DB on asic{} within 60 seconds".format(
                    expected_fields, asic.asic_index))
            logging.info("FLEX_COUNTER_DB group table verified on asic{}".format(asic.asic_index))


def get_sample_port_serdes_with_asic_and_port_id(duthost, sample_size=3):
    """
    Get random sample of PORT_SERDES_IDs with their associated ASIC and PORT_ID

    This function reads COUNTERS_PORT_SERDES_ID_TO_PORT_ID_MAP from COUNTERS_DB
    and returns a random sample of serdes IDs along with their ASIC object and
    corresponding port ID.

    Args:
        duthost: DUT host object
        sample_size: Number of random serdes entries to sample (default: 3)

    Returns:
        dict: {port_serdes_id: [asic, port_id]}
              e.g., {'oid:0x5700000000015b': [asic_obj, 'oid:0x1000000000001']}
    """
    all_serdes_to_port_map = {}

    for asic in duthost.asics:
        try:
            # Get the full COUNTERS_PORT_SERDES_ID_TO_PORT_ID_MAP from COUNTERS_DB
            serdes_map = SonicDbCli(asic, 'COUNTERS_DB').hget_all('COUNTERS_PORT_SERDES_ID_TO_PORT_ID_MAP')

            # Store with asic information
            for serdes_id, port_id in serdes_map.items():
                all_serdes_to_port_map[serdes_id] = [asic, port_id]

            logging.info("Found {} PORT_SERDES_ID mappings on asic{}".format(
                len(serdes_map), asic.asic_index))

        except SonicDbKeyNotFound:
            logging.warning("COUNTERS_PORT_SERDES_ID_TO_PORT_ID_MAP not found on asic{}".format(
                asic.asic_index))

    pytest_assert(len(all_serdes_to_port_map) > 0,
                  "No PORT_SERDES_ID to PORT_ID mappings found in COUNTERS_DB")

    # Randomly sample entries
    all_serdes_ids = list(all_serdes_to_port_map.keys())
    sample_serdes_ids = random.sample(all_serdes_ids, min(sample_size, len(all_serdes_ids)))

    sampled_serdes_to_port_map = {
        serdes_id: all_serdes_to_port_map[serdes_id]
        for serdes_id in sample_serdes_ids
    }

    logging.info("Sampled {} PORT_SERDES_ID mappings from {} total".format(
        len(sampled_serdes_to_port_map), len(all_serdes_to_port_map)))

    for serdes_id, (asic, port_id) in sampled_serdes_to_port_map.items():
        logging.info("Sampled SERDES mapping: {} -> [asic{}, {}]".format(
            serdes_id, asic.asic_index, port_id))

    return sampled_serdes_to_port_map


def verify_port_serdes_attribute_list_in_flex_counter_db(duthost, port_serdes_info_map):
    """
    Verify PORT_PHY_SERDES_ATTR_ID_LIST contains valid attributes for sampled serdes OIDs

    Args:
        duthost: DUT host object
        port_serdes_info_map: Dictionary mapping {port_serdes_id: [asic, port_id]}
    """
    with allure.step("Verifying PORT_PHY_SERDES_ATTR_ID_LIST in FLEX_COUNTER_DB"):
        for port_serdes_oid, (asic, port_id) in port_serdes_info_map.items():
            flex_counter_key = 'FLEX_COUNTER_TABLE:PORT_PHY_SERDES_ATTR:{}'.format(port_serdes_oid)

            try:
                serdes_data = SonicDbCli(asic, 'FLEX_COUNTER_DB').hget_all(flex_counter_key)

                pytest_assert('PORT_PHY_SERDES_ATTR_ID_LIST' in serdes_data,
                              "PORT_PHY_SERDES_ATTR_ID_LIST not found for {}".format(port_serdes_oid))

                attr_list = serdes_data['PORT_PHY_SERDES_ATTR_ID_LIST']
                for expected_attr in PORT_PHY_SERDES_ATTRIBUTES:
                    pytest_assert(expected_attr in attr_list,
                                  "{} not found in attribute list for {}".format(expected_attr, port_serdes_oid))

                logging.info("Verified PORT PHY SERDES attribute list for {} (port: {}): {}".format(
                    port_serdes_oid, port_id, attr_list))

            except SonicDbKeyNotFound:
                pytest.fail("Port SERDES OID {} not found in FLEX_COUNTER_DB".format(port_serdes_oid))


def phy_serdes_fields_present(port_serdes_info_map):
    """Return whether all required PHY serdes fields exist for every sampled port."""
    for asic, port_id in port_serdes_info_map.values():
        try:
            counters_data = SonicDbCli(asic, 'COUNTERS_DB').hget_all('PORT_PHY_ATTR:{}'.format(port_id))
        except SonicDbKeyNotFound:
            return False
        if any(field not in counters_data for field in port_phy_serdes_attrs_list):
            return False
    return True


def verify_counters_db_port_serdes_data(duthost, port_serdes_info_map):
    """
    Verify COUNTERS_DB PORT_PHY_ATTR table has port serdes attributes

    Validates that for each port_id in the map, the COUNTERS_DB contains:
    - tx_fir_taps_list: Format '{"0":[{"tap0":v},...], "1":[...]}' where:
    - rx_vga: Format '{"0": v0, "1": v1, ...}' where:

    Args:
        duthost: DUT host object
        port_serdes_info_map: Dict mapping {port_serdes_id: [asic, port_id]}
    """

    with allure.step(
            "Verifying port serdes attributes in COUNTERS_DB "
            "PORT_PHY_ATTR table."):
        for port_serdes_oid, (asic, port_id) in port_serdes_info_map.items():
            try:
                counters_data = SonicDbCli(asic, 'COUNTERS_DB').hget_all(
                    'PORT_PHY_ATTR:{}'.format(port_id))

                # Verify tx_fir_taps_list format
                pytest_assert(
                    'tx_fir_taps_list' in counters_data,
                    "tx_fir_taps_list not found for port {}".format(port_id))

                tx_fir_taps = counters_data['tx_fir_taps_list']

                # Parse JSON, tx_fir_taps_list should be in json format
                try:
                    tx_fir_json = json.loads(tx_fir_taps)
                except json.JSONDecodeError as e:
                    pytest.fail(
                        "tx_fir_taps_list invalid JSON for port {}: "
                        "{}".format(port_id, str(e)))

                # Verify it's a JSON object
                pytest_assert(
                    isinstance(tx_fir_json, dict),
                    "tx_fir_taps_list should be JSON object for "
                    "port {}".format(port_id))

                # Verify lane count is non-zero
                lane_count = len(tx_fir_json)
                pytest_assert(
                    lane_count > 0,
                    "tx_fir_taps_list should have at least one lane "
                    "for port {}".format(port_id))

                # Verify lane keys are sequential: "0", "1", "2", ...
                expected_lane_keys = [str(i) for i in range(lane_count)]
                actual_lane_keys = sorted(tx_fir_json.keys(), key=int)
                pytest_assert(
                    actual_lane_keys == expected_lane_keys,
                    "tx_fir_taps_list lane keys not sequential for "
                    "port {}: expected {}, got {}".format(
                        port_id, expected_lane_keys, actual_lane_keys))

                # Verify each lane's structure
                for lane_key in expected_lane_keys:
                    lane_taps = tx_fir_json[lane_key]

                    # Verify lane value is an array
                    pytest_assert(
                        isinstance(lane_taps, list),
                        "Lane {} should be array for port {}".format(
                            lane_key, port_id))

                    # Verify each tap in this lane
                    for tap_idx, tap_obj in enumerate(lane_taps):
                        # Verify tap is an object
                        pytest_assert(
                            isinstance(tap_obj, dict),
                            "Lane {} tap at index {} should be object "
                            "for port {}".format(
                                lane_key, tap_idx, port_id))

                        # Verify tap has sequential naming
                        expected_tap_key = "tap{}".format(tap_idx)
                        pytest_assert(
                            expected_tap_key in tap_obj,
                            "Lane {} tap at index {} should have key "
                            "'{}' for port {}".format(
                                lane_key, tap_idx, expected_tap_key,
                                port_id))

                        # Verify tap value is an integer
                        tap_value = tap_obj[expected_tap_key]
                        pytest_assert(
                            isinstance(tap_value, int),
                            "Lane {} {} value should be integer for "
                            "port {}".format(
                                lane_key, expected_tap_key, port_id))

                # Verify rx_vga format: {"0":val, "1":val, ...}
                pytest_assert(
                    'rx_vga' in counters_data,
                    "rx_vga not found for port {}".format(port_id))

                rx_vga = counters_data['rx_vga']

                # Parse JSON
                try:
                    rx_vga_json = json.loads(rx_vga)
                except json.JSONDecodeError as e:
                    pytest.fail(
                        "rx_vga invalid JSON for port {}: {}".format(
                            port_id, str(e)))

                # Verify it's a JSON object
                pytest_assert(
                    isinstance(rx_vga_json, dict),
                    "rx_vga should be JSON object for port {}".format(
                        port_id))

                # Verify lane count is non-zero
                rx_lane_count = len(rx_vga_json)
                pytest_assert(
                    rx_lane_count > 0,
                    "rx_vga should have at least one lane for port "
                    "{}".format(port_id))

                # Verify lane keys are sequential: "0", "1", "2", ...
                expected_rx_lane_keys = [str(i) for i in range(rx_lane_count)]
                actual_rx_lane_keys = sorted(rx_vga_json.keys(), key=int)
                pytest_assert(
                    actual_rx_lane_keys == expected_rx_lane_keys,
                    "rx_vga lane keys not sequential for port {}: "
                    "expected {}, got {}".format(
                        port_id, expected_rx_lane_keys,
                        actual_rx_lane_keys))

                # Verify each lane value is a non-negative integer
                for lane_key in expected_rx_lane_keys:
                    vga_value = rx_vga_json[lane_key]
                    pytest_assert(
                        isinstance(vga_value, int) and vga_value >= 0,
                        "rx_vga lane {} value should be non-negative "
                        "integer for port {}, got {}".format(
                            lane_key, port_id, vga_value))

                logging.info(
                    "Port serdes attributes in COUNTERS_DB PORT_PHY_ATTR "
                    "table verified for port {}: tx_fir_taps={}, "
                    "rx_vga={}".format(port_id, tx_fir_taps, rx_vga))

            except SonicDbKeyNotFound:
                pytest.fail(
                    "Port serdes attributes not found in COUNTERS_DB "
                    "PORT_PHY_ATTR table for port {}".format(port_id))


# ============================================================================
# Test Functions
# ============================================================================

def test_phy_enable_and_validate(duthosts, enum_rand_one_per_hwsku_frontend_hostname):
    """
    Test 1: Configure PHY counters and validate show output + all DBs

    Steps:
    1. Disable PHY counters and clear the required serdes fields for sampled ports
    2. Enable PHY counters with a 10000ms interval
    3. Wait for all required fields to be collected again
    4. Validate CLI, CONFIG_DB, FLEX_COUNTER_DB, and COUNTERS_DB
    """
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]

    with allure.step("Disabling PHY counters before clearing sampled data"):
        for asic in duthost.asics:
            configure_phy_counterpoll(asic, status=DISABLE)
        verify_phy_serdes_attr_in_flex_counter_db(duthost, expected_status=DISABLE)

    sample_serdes_info_map = get_sample_port_serdes_with_asic_and_port_id(duthost, 3)

    with allure.step("Clearing old PHY serdes fields for sampled ports"):
        for asic, port_id in sample_serdes_info_map.values():
            asic.run_sonic_db_cli_cmd(
                'COUNTERS_DB HDEL PORT_PHY_ATTR:{} {}'.format(port_id, ' '.join(port_phy_serdes_attrs_list)))

    with allure.step("Enabling PHY counters with a 10000ms interval"):
        for asic in duthost.asics:
            configure_phy_counterpoll(asic, status=ENABLE, interval=10000)

    for asic in duthost.asics:
        ConterpollHelper.verify_phy_attr_in_cli(asic, ENABLE)

    ConterpollHelper.verify_phy_attr_in_config_db(duthost, ENABLE, expected_interval=10000)

    verify_phy_serdes_attr_in_flex_counter_db(duthost, expected_interval=10000)

    with allure.step("Waiting for all required PHY serdes fields to be collected again"):
        timeout = 180 if duthost.is_multi_asic else 120
        pytest_assert(wait_until(timeout, 5, 0, phy_serdes_fields_present, sample_serdes_info_map),
                      "PHY serdes fields were not collected again for all sampled ports within {} seconds".format(
                          timeout))

    verify_port_serdes_attribute_list_in_flex_counter_db(duthost, sample_serdes_info_map)
    verify_counters_db_port_serdes_data(duthost, sample_serdes_info_map)

    logging.info("Test 1 completed: PHY Port Serdes counter enable and validate - PASSED")


def test_phy_interval_change(duthosts, enum_rand_one_per_hwsku_frontend_hostname):
    """
    Test 2: Validate interval modification propagates to all DBs

    Steps:
    1. Enable PHY counters
    2. Change interval to 5000ms
    3. Verify CLI, CONFIG_DB, FLEX_COUNTER_DB
    4. Change interval to 10000ms
    5. Verify new interval in all locations
    """
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]

    with allure.step("Ensuring PHY counters are enabled"):
        for asic in duthost.asics:
            configure_phy_counterpoll(asic, status=ENABLE)

    with allure.step("Changing interval to 5000ms"):
        for asic in duthost.asics:
            configure_phy_counterpoll(asic, interval=5000)

    for asic in duthost.asics:
        ConterpollHelper.verify_phy_attr_in_cli(asic, ENABLE)
    ConterpollHelper.verify_phy_attr_in_config_db(duthost, ENABLE, expected_interval=5000)
    verify_phy_serdes_attr_in_flex_counter_db(duthost, expected_interval=5000)

    with allure.step("Changing interval to 10000ms"):
        for asic in duthost.asics:
            configure_phy_counterpoll(asic, interval=10000)

    for asic in duthost.asics:
        ConterpollHelper.verify_phy_attr_in_cli(asic, ENABLE)
    ConterpollHelper.verify_phy_attr_in_config_db(duthost, ENABLE, expected_interval=10000)
    verify_phy_serdes_attr_in_flex_counter_db(duthost, expected_interval=10000)

    logging.info("Test 2 completed: interval change validation - PASSED")


def test_phy_config_reload_persistence(duthosts, enum_rand_one_per_hwsku_frontend_hostname):
    """
    Test 3: Verify PHY counters persist after config save + disable + reload

    Steps:
    1. Enable PHY counters with a non-default 5000ms interval
    2. Save config
    3. Disable PHY counters
    4. Config reload
    5. Verify PHY counters restored to enabled with a 5000ms interval
    6. Verify COUNTERS_DB has fresh data
    """
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]

    with allure.step("Preparing enabled PHY counterpoll configuration with a 5000ms interval"):
        for asic in duthost.asics:
            configure_phy_counterpoll(asic, status=ENABLE, interval=5000)

    with allure.step("Saving config"):
        duthost.command('config save -y')

    with allure.step("Disabling PHY counters"):
        for asic in duthost.asics:
            configure_phy_counterpoll(asic, status=DISABLE)

    for asic in duthost.asics:
        ConterpollHelper.verify_phy_attr_in_cli(asic, DISABLE)
    ConterpollHelper.verify_phy_attr_in_config_db(duthost, DISABLE, expected_interval=5000)
    verify_phy_serdes_attr_in_flex_counter_db(duthost, expected_interval=5000, expected_status=DISABLE)

    with allure.step("Performing config reload"):
        config_reload(duthost, config_source='config_db', safe_reload=True, yang_validate=False)

    for asic in duthost.asics:
        ConterpollHelper.verify_phy_attr_in_cli(asic, ENABLE)

    ConterpollHelper.verify_phy_attr_in_config_db(duthost, ENABLE, expected_interval=5000)

    verify_phy_serdes_attr_in_flex_counter_db(duthost, expected_interval=5000)

    sample_serdes_info_map = get_sample_port_serdes_with_asic_and_port_id(duthost, 3)

    with allure.step("Waiting for data collection cycle"):
        timeout = 180 if duthost.is_multi_asic else 120
        pytest_assert(wait_until(timeout, 5, 0, phy_serdes_fields_present, sample_serdes_info_map),
                      "PHY serdes fields did not populate within {} seconds after config reload".format(
                          timeout))

    verify_counters_db_port_serdes_data(duthost, sample_serdes_info_map)

    logging.info("Test 3 completed: config reload persistence - PASSED")


def test_phy_reboot_persistence(duthosts, enum_rand_one_per_hwsku_frontend_hostname, localhost):
    """
    Test 4: Verify disabled PHY counters persist after a reboot

    Steps:
    1. Disable PHY counters with a 5000ms interval and save config
    2. Enable PHY counters with a 10000ms interval without saving
    3. Reboot
    4. Verify PHY counters restored to disabled with a 5000ms interval
    """
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]

    with allure.step("Preparing disabled PHY counterpoll configuration with a 5000ms interval"):
        for asic in duthost.asics:
            configure_phy_counterpoll(asic, status=DISABLE, interval=5000)

    for asic in duthost.asics:
        ConterpollHelper.verify_phy_attr_in_cli(asic, DISABLE)
    ConterpollHelper.verify_phy_attr_in_config_db(duthost, DISABLE, expected_interval=5000)
    verify_phy_serdes_attr_in_flex_counter_db(duthost, expected_interval=5000, expected_status=DISABLE)

    with allure.step("Saving config"):
        duthost.command('config save -y')

    with allure.step("Enabling PHY counters with a different interval without saving"):
        for asic in duthost.asics:
            configure_phy_counterpoll(asic, status=ENABLE, interval=10000)

    for asic in duthost.asics:
        ConterpollHelper.verify_phy_attr_in_cli(asic, ENABLE)
    ConterpollHelper.verify_phy_attr_in_config_db(duthost, ENABLE, expected_interval=10000)
    verify_phy_serdes_attr_in_flex_counter_db(duthost, expected_interval=10000)

    with allure.step("Performing reboot"):
        reboot(duthost, localhost, safe_reboot=True, check_intf_up_ports=True)

    for asic in duthost.asics:
        ConterpollHelper.verify_phy_attr_in_cli(asic, DISABLE)

    ConterpollHelper.verify_phy_attr_in_config_db(duthost, DISABLE, expected_interval=5000)
    verify_phy_serdes_attr_in_flex_counter_db(duthost, expected_interval=5000, expected_status=DISABLE)

    logging.info("Test 4 completed: reboot persistence - PASSED")
