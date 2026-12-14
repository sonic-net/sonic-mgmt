import logging

from ..device_mocker import DeviceMocker
from pkg_resources import parse_version
from tests.common.mellanox_data import SWITCH_MODELS, get_hw_management_version
from tests.common.helpers.pdb_mocker import PdbData
from tests.common.helpers.mellanox_thermal_control_test_helper import MockerHelper, FanDrawerData, FanData, \
    FAN_NAMING_RULE

HW_MANAGE_VER = '7.0030.2003'
logger = logging.getLogger(__name__)


class AsicData(object):
    TEMPERATURE_FILE = '/run/hw-management/thermal/asic'

    def __init__(self, mock_helper):
        self.helper = mock_helper

    def mock_asic_temperature(self, value):
        self.helper.mock_value(AsicData.TEMPERATURE_FILE, str(value))

    def get_asic_temperature_threshold(self):
        threshold_file = '/run/hw-management/thermal/asic_temp_emergency'
        hw_mgmt_version = get_hw_management_version(self.helper.dut)
        if parse_version(hw_mgmt_version) < parse_version(HW_MANAGE_VER):
            threshold_file = '/run/hw-management/thermal/mlxsw/temp_trip_hot'
        value = self.helper.read_value(threshold_file)
        return int(value)


class PsuData(object):
    PSU_STATUS_FILE = '/run/hw-management/thermal/psu{}_status'
    PSU_POWER_STATUS_FILE = '/run/hw-management/thermal/psu{}_pwr_status'
    PSU_TEMPERATURE_FILE = '/run/hw-management/thermal/psu{}_temp'
    PSU_TEMP_THRESHOLD_FILE = '/run/hw-management/thermal/psu{}_temp_max'
    PSU_TEMPERATURE_FILE_NEW = '/run/hw-management/thermal/psu{}_temp1'
    PSU_TEMP_THRESHOLD_FILE_NEW = '/run/hw-management/thermal/psu{}_temp1_max'

    def __init__(self, mock_helper, index):
        self.helper = mock_helper
        self.index = index
        self.name = f'PSU {self.index}'
        power_status_file = PsuData.PSU_POWER_STATUS_FILE.format(index)
        out = self.helper.dut.stat(path=power_status_file)
        if out['stat']['exists']:
            self.power_on = self.helper.read_value(power_status_file) == '1'
        else:
            self.power_on = False

    def get_temperature_file(self):
        hw_mgmt_version = get_hw_management_version(self.helper.dut)
        if parse_version(hw_mgmt_version) < parse_version(HW_MANAGE_VER):
            return PsuData.PSU_TEMPERATURE_FILE.format(self.index)
        return PsuData.PSU_TEMPERATURE_FILE_NEW.format(self.index)

    def get_temperature_threshold_file(self):
        hw_mgmt_version = get_hw_management_version(self.helper.dut)
        if parse_version(hw_mgmt_version) < parse_version(HW_MANAGE_VER):
            return PsuData.PSU_TEMP_THRESHOLD_FILE.format(self.index)
        return PsuData.PSU_TEMP_THRESHOLD_FILE_NEW.format(self.index)

    def is_temperature_supported(self):
        temperature_file = self.get_temperature_file()
        threshold_file = self.get_temperature_threshold_file()
        temperature_stat = self.helper.dut.stat(path=temperature_file)
        threshold_stat = self.helper.dut.stat(path=threshold_file)
        return temperature_stat['stat']['exists'] and \
            threshold_stat['stat']['exists']

    def mock_presence(self, status):
        value = 1 if status else 0
        presence_file = PsuData.PSU_STATUS_FILE.format(self.index)
        self.helper.mock_value(presence_file, str(value))

    def mock_status(self, status):
        value = 1 if status else 0
        power_status_file = PsuData.PSU_POWER_STATUS_FILE.format(self.index)
        self.helper.mock_value(power_status_file, str(value))

    def mock_temperature(self, value):
        self.helper.mock_value(self.get_temperature_file(), str(value))

    def get_psu_temperature_threshold(self):
        value = self.helper.read_value(self.get_temperature_threshold_file())
        return int(value)


class MellanoxDeviceMocker(DeviceMocker):
    TARGET_SPEED_VALUE = 60
    SPEED_TOLERANCE = 50

    def __init__(self, dut):
        self.mock_helper = MockerHelper(dut)
        self.asic_data = AsicData(self.mock_helper)
        naming_rule = FAN_NAMING_RULE['fan']
        self.fan_drawer_data = FanDrawerData(self.mock_helper, naming_rule, 1)
        self.fan_drawer_data.platform_data = self._get_platform_data()
        self.fan_data = FanData(self.mock_helper, naming_rule, 1)
        self._psu_data = None
        self._psu_initialized = False
        self.pdb_data = self._init_pdb_data()

    def _get_platform_data(self):
        return SWITCH_MODELS[self.mock_helper.dut.facts['platform']]

    def _get_psu_data(self):
        if not self._psu_initialized:
            platform_data = self._get_platform_data()
            psu_num = platform_data['psus']['number']
            selected_psu = None
            for i in range(psu_num):
                psu_data = PsuData(self.mock_helper, i + 1)
                if psu_data.power_on and selected_psu is None:
                    selected_psu = psu_data
                if psu_data.power_on and psu_data.is_temperature_supported():
                    selected_psu = psu_data
                    break
            if psu_num > 0 and selected_psu is None:
                raise RuntimeError('No powered PSU found for system health mocking')
            self._psu_data = selected_psu
            self._psu_initialized = True
        return self._psu_data

    def _has_fans(self):
        return self._get_platform_data()['fans']['number'] > 0

    def _init_pdb_data(self):
        for i in range(1, 5):
            pdb_file = f'/run/hw-management/system/pdb{i}_pwr_status'
            out = self.mock_helper.dut.stat(path=pdb_file)
            if out['stat']['exists']:
                return PdbData(self.mock_helper, i)
        return None

    def deinit(self):
        self.mock_helper.deinit()

    def mock_fan_presence(self, status):
        platform_data = self._get_platform_data()
        if platform_data['fans']['number'] <= 0 or not platform_data['fans']['hot_swappable']:
            return False, None

        value = 1 if status else 0
        self.fan_drawer_data.mock_presence(value)
        return True, self.fan_data.name

    def mock_fan_status(self, status):
        if not self._has_fans():
            return False, None

        value = 0 if status else 1
        self.fan_data.mock_status(value)
        return True, self.fan_data.name

    def mock_fan_speed(self, good):
        if not self._has_fans():
            return False, None

        if good:
            actual_speed = MellanoxDeviceMocker.TARGET_SPEED_VALUE
        else:
            actual_speed = \
                MellanoxDeviceMocker.TARGET_SPEED_VALUE * (100 - MellanoxDeviceMocker.SPEED_TOLERANCE) / 100 - 10
        self.fan_data.mock_target_speed(MellanoxDeviceMocker.TARGET_SPEED_VALUE)
        self.fan_data.mock_speed(actual_speed)
        return True, self.fan_data.name

    def mock_asic_temperature(self, good):
        threshold = self.asic_data.get_asic_temperature_threshold()
        if good:
            value = threshold - 1000
        else:
            value = threshold + 1000
        self.asic_data.mock_asic_temperature(value)
        return True

    def mock_psu_presence(self, status):
        platform_data = self._get_platform_data()
        if platform_data['psus']['number'] <= 0 or not platform_data['psus']['hot_swappable']:
            return False, None

        psu_data = self._get_psu_data()
        if psu_data is None:
            return False, None

        psu_data.mock_presence(1 if status else 0)
        return True, psu_data.name

    def mock_psu_status(self, status):
        psu_data = self._get_psu_data()
        if psu_data is None:
            return False, None

        psu_data.mock_status(1 if status else 0)
        return True, psu_data.name

    def mock_psu_temperature(self, good):
        platform_data = self._get_platform_data()
        if platform_data['psus']['number'] <= 0 or not platform_data['psus']['hot_swappable']:
            return False, None

        psu_data = self._get_psu_data()
        if psu_data is None:
            return False, None

        threshold = psu_data.get_psu_temperature_threshold()
        if good:
            value = threshold - 1000
        else:
            value = threshold + 1000
        psu_data.mock_temperature(value)
        return True, psu_data.name

    def mock_psu_voltage(self, good):
        # Not Supported for now
        return False, None

    def mock_pdb_status(self, status):
        if self.pdb_data is None:
            logger.warning("Unable to mock PDB power status: no PDB data discovered on '%s'",
                           self.mock_helper.dut.hostname)
            return False, None
        self.pdb_data.mock_status(status)
        logger.info("Mocked PDB power status for %s to '%s'", self.pdb_data.name, status)
        return True, self.pdb_data.name

    def mock_pdb_presence(self, status):
        if self.pdb_data is None:
            logger.warning("Unable to mock PDB presence: no PDB data discovered on '%s'",
                           self.mock_helper.dut.hostname)
            return False, None

        mock_result = self.pdb_data.mock_presence(status)
        if not mock_result:
            logger.warning("PDB presence mock is not supported for %s on '%s'",
                           self.pdb_data.name, self.mock_helper.dut.hostname)
            return False, self.pdb_data.name

        logger.info("Mocked PDB presence for %s to '%s'", self.pdb_data.name, status)
        return True, self.pdb_data.name

    def mock_fan_direction(self, good):
        platform_data = self._get_platform_data()
        drawer_num = platform_data['fans']['number']
        if drawer_num < 2:
            return False, None

        fan_name = self.fan_drawer_data.mock_fan_direction_status(good, drawer_num)
        if not fan_name:
            return False, None
        return True, fan_name
