#!/usr/bin/python
# This ansible module is for gathering basic facts from DUT of specified testbed.
#
# Example output:
try:
    from ansible.module_utils.multi_asic_utils import redis_uses_unix_socket
    from ansible.module_utils.parse_utils import parse_tabular_output
    from ansible.module_utils.sonic_release_utils import guess_release_from_build_version
except ImportError:
    # Add parent dir for using outside Ansible
    import sys
    sys.path.append('..')
    from module_utils.multi_asic_utils import redis_uses_unix_socket
    from module_utils.parse_utils import parse_tabular_output
    from module_utils.sonic_release_utils import guess_release_from_build_version

import os

from ansible.module_utils.basic import AnsibleModule
from sonic_py_common import device_info, multi_asic

DOCUMENTATION = '''
---
module: dut_basic_facts
author: Xin Wang (xiwang5@microsoft.com)
short_description: Retrive basic facts from DUT.
description:
    - Retrive basic facts from DUT. This module should only be applied to a SONiC device.
options:
    N/A
'''

EXAMPLES = '''
# Gather DUT basic facts
- name: Gathering DUT basic facts
  dut_basic_facts:
'''


def main():

    module = AnsibleModule(argument_spec=dict(), supports_check_mode=False)

    results = {}

    try:
        if redis_uses_unix_socket('CONFIG_DB'):
            platform_info = device_info.get_platform_info(use_tcp=False)
            results['platform'] = platform_info['platform']
            results['hwsku'] = platform_info['hwsku']
        else:
            results['platform'], results['hwsku'] = device_info.get_platform_and_hwsku()
        results['is_multi_asic'] = device_info.is_multi_npu()
        results['num_asic'] = device_info.get_num_npus()
        results.update(device_info.get_sonic_version_info())
        results['kernel_version'] = results['kernel_version'].split('-')[0]
        results['is_supervisor'] = False
        if hasattr(device_info, 'is_supervisor'):
            results['is_supervisor'] = device_info.is_supervisor()

        results['is_chassis'] = False
        if hasattr(device_info, 'is_chassis'):
            results['is_chassis'] = device_info.is_chassis()

        results['is_chassis_config_absent'] = False
        if hasattr(device_info, 'is_chassis_config_absent'):
            results['is_chassis_config_absent'] = device_info.is_chassis_config_absent()

        if results['is_multi_asic']:
            results['asic_index_list'] = []
            if results['is_chassis']:
                results['asic_index_list'] = multi_asic.get_asic_presence_list()
            else:
                results['asic_index_list'] = [ns.replace('asic', '') for ns in multi_asic.get_namespace_list()]

        results['is_smartswitch'] = False
        if hasattr(device_info, 'is_smartswitch'):
            results['is_smartswitch'] = device_info.is_smartswitch()
        results['is_dpu'] = False
        if hasattr(device_info, 'is_dpu'):
            results['is_dpu'] = device_info.is_dpu()

        results['eth_mgmt_ctrl_available'] = False
        if os.path.exists('/usr/bin/eth_mgmt_ctrl'):
            results['eth_mgmt_ctrl_available'] = True

        # In case a image does not have /etc/sonic/sonic_release, guess release from 'build_version'
        results['release'] = guess_release_from_build_version(
            results.get('release'), results.get('build_version', ''))

        # get dut feature status
        command_list = ['show feature status', 'show features']
        try:
            for cmd in command_list:
                rc, out, err = module.run_command(
                    cmd, executable='/bin/bash', use_unsafe_shell=True)
                if rc == 0:
                    break
        except Exception as e:
            module.fail_json(msg=str(e))

        result = parse_tabular_output(out.split('\n'))

        results["feature_status"] = {}

        for state in result:
            results["feature_status"][state["feature"]] = state["state"]

        # Get management IP
        is_mgmt_ipv6_only = False
        rc, out, _ = module.run_command("ip -4 addr show eth0")
        if rc == 0 and not out.strip():
            rc, out, _ = module.run_command("ip -6 addr show eth0")
            if rc == 0 and out.strip():
                is_mgmt_ipv6_only = True
        results["is_mgmt_ipv6_only"] = is_mgmt_ipv6_only

        module.exit_json(ansible_facts={'dut_basic_facts': results})
    except Exception as e:
        module.fail_json(
            msg='Gather DUT facts failed, exception: {}'.format(repr(e)))


if __name__ == '__main__':
    main()
