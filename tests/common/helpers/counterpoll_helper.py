import logging
import allure
import pytest

from tests.common.constants import CounterpollConstants
from tests.common.helpers.assertions import pytest_assert
from tests.common.helpers.sonic_db import SonicDbCli, SonicDbKeyNotFound


CONFIG_DB_TABLE = 'FLEX_COUNTER_TABLE|PORT_PHY_ATTR'


class ConterpollHelper:
    @staticmethod
    def get_counterpoll_show_output(duthost):
        return duthost.show_and_parse(CounterpollConstants.COUNTERPOLL_SHOW)

    @staticmethod
    def get_available_counterpoll_types(duthost):
        available_option_list = []
        COMMANDS = 'Commands:'
        counterpoll_show = duthost.command(CounterpollConstants.COUNTERPOLL_QUEST)[CounterpollConstants.STDOUT]
        index = counterpoll_show.find(COMMANDS) + len(COMMANDS) + 1
        for line in counterpoll_show[index:].splitlines():
            available_option_list.append(line.split()[0])
        return [option for option in available_option_list
                if option not in CounterpollConstants.EXCLUDE_COUNTER_SUB_COMMAND]

    @staticmethod
    def get_parsed_counterpoll_show(counterpoll_show):
        parsed_counterpoll = {}
        for counterpoll in counterpoll_show:
            parsed_counterpoll[counterpoll[CounterpollConstants.TYPE]] = {
                CounterpollConstants.INTERVAL: counterpoll[CounterpollConstants.INTERVAL],
                CounterpollConstants.STATUS: counterpoll[CounterpollConstants.STATUS]}
        return parsed_counterpoll

    @staticmethod
    def restore_counterpoll_status(duthost, counterpoll_before, counterpoll_after):
        for counterpoll, value in list(counterpoll_after.items()):
            if counterpoll not in counterpoll_before:
                continue
            else:
                if counterpoll_after[counterpoll][CounterpollConstants.STATUS] \
                        != counterpoll_before[counterpoll][CounterpollConstants.STATUS]:
                    duthost.command(CounterpollConstants.COUNTERPOLL_RESTORE.format(
                        CounterpollConstants.COUNTERPOLL_MAPPING[counterpoll],
                        counterpoll_before[counterpoll][CounterpollConstants.STATUS]))

    @staticmethod
    def _run_command_ignore_errors(duthost, cmd):
        """Run command handling both SonicHost and SonicAsic interfaces.

        SonicAsic.command() does not support module_ignore_errors, so
        we try that kwarg first and fall back to catching the exception.
        """
        try:
            return duthost.command(cmd, module_ignore_errors=True)
        except TypeError:
            # SonicAsic.command() doesn't accept module_ignore_errors
            try:
                return duthost.command(cmd)
            except Exception as e:
                # Return a synthetic failed result
                return {'rc': 1, 'stdout': str(e), 'stderr': str(e)}

    @staticmethod
    def disable_counterpoll(duthost, counter_type_list):
        for counterpoll_type in counter_type_list:
            result = ConterpollHelper._run_command_ignore_errors(
                duthost,
                CounterpollConstants.COUNTERPOLL_DISABLE.format(
                    counterpoll_type))
            if result.get('rc', 0) != 0:
                stdout = result.get('stdout', '').lower()
                stderr = result.get('stderr', '').lower()
                if 'not supported' in stdout or \
                        'not supported' in stderr:
                    logging.warning(
                        "Counterpoll type '%s' not supported "
                        "on this platform, skipping",
                        counterpoll_type)
                else:
                    raise Exception(
                        "Failed to disable counterpoll "
                        "'{}': rc={}".format(
                            counterpoll_type,
                            result.get('rc', -1)))

    @staticmethod
    def enable_counterpoll(duthost, counter_type_list):
        for counterpoll_type in counter_type_list:
            result = ConterpollHelper._run_command_ignore_errors(
                duthost,
                CounterpollConstants.COUNTERPOLL_ENABLE.format(
                    counterpoll_type))
            if result.get('rc', 0) != 0:
                stdout = result.get('stdout', '').lower()
                stderr = result.get('stderr', '').lower()
                if 'not supported' in stdout or \
                        'not supported' in stderr:
                    logging.warning(
                        "Counterpoll type '%s' not supported "
                        "on this platform, skipping",
                        counterpoll_type)
                else:
                    raise Exception(
                        "Failed to enable counterpoll "
                        "'{}': rc={}".format(
                            counterpoll_type,
                            result.get('rc', -1)))

    @staticmethod
    def set_counterpoll_interval(duthost, counterpoll_type, interval):
        duthost.command(CounterpollConstants.COUNTERPOLL_INTERVAL_STR.format(counterpoll_type, interval))

    @staticmethod
    def get_phy_counterpoll_state(asic):
        """Return the current PHY counterpoll status and interval."""
        counterpoll_output = ConterpollHelper.get_counterpoll_show_output(asic)
        parsed_counterpoll = ConterpollHelper.get_parsed_counterpoll_show(counterpoll_output)
        port_phy_attr_type = CounterpollConstants.PORT_PHY_ATTR_TYPE
        pytest_assert(port_phy_attr_type in parsed_counterpoll,
                      "PHY counters not found in counterpoll show output")
        return parsed_counterpoll[port_phy_attr_type]

    @staticmethod
    def verify_phy_attr_in_cli(asic, expected_status):
        """
        Verify counterpoll show output for PHY counters on one ASIC.

        Args:
            asic: ASIC object whose namespace should be checked
            expected_status: Expected status ('enable' or 'disable')
        """
        with allure.step("Verifying 'counterpoll show' output for PHY counters"):
            phy_state = ConterpollHelper.get_phy_counterpoll_state(asic)
            actual_status = phy_state[CounterpollConstants.STATUS]
            pytest_assert(expected_status == actual_status,
                          "PHY counter status on asic{} is '{}', expected '{}'".format(
                              asic.asic_index, actual_status, expected_status))
            logging.info("PHY counter status verified on asic{}: {}".format(asic.asic_index, actual_status))

    @staticmethod
    def verify_phy_attr_in_config_db(duthost, expected_status, expected_interval=None):
        """
        Verify CONFIG_DB FLEX_COUNTER_TABLE|PORT_PHY_ATTR entry

        Args:
            duthost: DUT host object
            expected_status: Expected status ('enable' or 'disable')
            expected_interval: Expected poll interval in ms (optional)
        """
        with allure.step("Verifying CONFIG_DB FLEX_COUNTER_TABLE|PORT_PHY_ATTR"):
            for asic in duthost.asics:
                try:
                    config_data = SonicDbCli(asic, 'CONFIG_DB').hget_all(CONFIG_DB_TABLE)

                    pytest_assert('FLEX_COUNTER_STATUS' in config_data,
                                  "FLEX_COUNTER_STATUS not found in CONFIG_DB")

                    actual_status = config_data['FLEX_COUNTER_STATUS']
                    pytest_assert(expected_status == actual_status,
                                  "CONFIG_DB status is '{}', expected '{}'".format(actual_status, expected_status))

                    if expected_interval is not None:
                        pytest_assert('POLL_INTERVAL' in config_data,
                                      "POLL_INTERVAL not found in CONFIG_DB")
                        actual_interval = config_data['POLL_INTERVAL']
                        pytest_assert(
                            str(expected_interval) == actual_interval,
                            "CONFIG_DB interval is '{}', expected '{}'".format(
                                actual_interval, expected_interval))

                    logging.info("CONFIG_DB verified: status={}, interval={}".format(
                        actual_status, config_data.get('POLL_INTERVAL', 'N/A')))

                except SonicDbKeyNotFound:
                    pytest.fail("FLEX_COUNTER_TABLE|PORT_PHY_ATTR not found in CONFIG_DB")
