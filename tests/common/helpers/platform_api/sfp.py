"""
This module provides an interface to remotely interact with SFP
transceivers connected to the DUT via platform API
"""

import json
import logging

from tests.common.helpers.platform_api import chassis

logger = logging.getLogger(__name__)

# (host, index) -> 'sfp' or 'cpo': the chassis component that holds the port
_port_components = {}


def sfp_api(conn, index, name, args=None):
    if args is None:
        args = []
    key = (conn.host, index)
    if key not in _port_components:
        _port_components[key] = 'sfp'
        # A CPO port is not an SFP object; reach it through chassis.get_cpo() when the chassis has it
        if chassis.get_sfp(conn, index) is None and 'get_cpo' in chassis.chassis_api(conn, '__dir__') and \
                chassis.chassis_api(conn, 'get_cpo', [index]) is not None:
            _port_components[key] = 'cpo'
    conn.request('POST', '/platform/chassis/{}/{}/{}'.format(_port_components[key], index, name),
                 json.dumps({'args': args}))
    resp = conn.getresponse()
    res = json.loads(resp.read())['res']
    logger.info('Executing sfp API: "{}", index: {}, arguments: "{}", result: "{}"'.format(name, index, args, res))
    return res


#
# Methods inherited from DeviceBase class
#

def get_name(conn, index):
    return sfp_api(conn, index, 'get_name')


def get_presence(conn, index):
    return sfp_api(conn, index, 'get_presence')


def get_error_description(conn, index):
    return sfp_api(conn, index, 'get_error_description')


def get_model(conn, index):
    return sfp_api(conn, index, 'get_model')


def get_serial(conn, index):
    return sfp_api(conn, index, 'get_serial')


def get_status(conn, index):
    return sfp_api(conn, index, 'get_status')


def get_position_in_parent(conn, index):
    return sfp_api(conn, index, 'get_position_in_parent')


def is_replaceable(conn, index):
    return sfp_api(conn, index, 'is_replaceable')

#
# Methods defined in SfpBase class
#

# NOTE: The get_change_event() method is not represented here because there is no reliable way
# to test this method in an automated fashion.


def get_transceiver_info(conn, index):
    return sfp_api(conn, index, 'get_transceiver_info')


def get_transceiver_info_firmware_versions(conn, index):
    return sfp_api(conn, index, 'get_transceiver_info_firmware_versions')


def get_transceiver_dom_real_value(conn, index):
    return sfp_api(conn, index, 'get_transceiver_dom_real_value')


def get_transceiver_threshold_info(conn, index):
    return sfp_api(conn, index, 'get_transceiver_threshold_info')


def get_reset_status(conn, index):
    return sfp_api(conn, index, 'get_reset_status')


def get_rx_los(conn, index):
    return sfp_api(conn, index, 'get_rx_los')


def get_tx_fault(conn, index):
    return sfp_api(conn, index, 'get_tx_fault')


def get_tx_disable(conn, index):
    return sfp_api(conn, index, 'get_tx_disable')


def get_tx_disable_channel(conn, index):
    return sfp_api(conn, index, 'get_tx_disable_channel')


def get_lpmode(conn, index):
    return sfp_api(conn, index, 'get_lpmode')


def get_power_override(conn, index):
    return sfp_api(conn, index, 'get_power_override')


def get_power_override_support(conn, index):
    return sfp_api(conn, index, 'get_power_override_support')


def get_temperature(conn, index):
    return sfp_api(conn, index, 'get_temperature')


def get_voltage(conn, index):
    return sfp_api(conn, index, 'get_voltage')


def get_tx_bias(conn, index):
    return sfp_api(conn, index, 'get_tx_bias')


def get_rx_power(conn, index):
    return sfp_api(conn, index, 'get_rx_power')


def get_tx_power(conn, index):
    return sfp_api(conn, index, 'get_tx_power')


def reset(conn, index):
    return sfp_api(conn, index, 'reset')


def tx_disable(conn, index, disable):
    return sfp_api(conn, index, 'tx_disable', [disable])


def tx_disable_channel(conn, index, channel_mask, disable):
    return sfp_api(conn, index, 'tx_disable_channel', [channel_mask, disable])


def set_lpmode(conn, index, lpmode):
    return sfp_api(conn, index, 'set_lpmode', [lpmode])


def set_power_override(conn, index, power_override, power_set):
    return sfp_api(conn, index, 'set_power_override', [power_override, power_set])


def get_num_thermals(conn, index):
    return sfp_api(conn, index, 'get_num_thermals')


def get_all_thermals(conn, index):
    return sfp_api(conn, index, 'get_all_thermals')


def get_thermal(conn, index, thermal_index):
    return sfp_api(conn, index, 'get_thermal', [thermal_index])


def is_coherent_module(conn, index):
    return sfp_api(conn, index, 'is_coherent_module')
