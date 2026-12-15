#!/usr/bin/python

from ansible.module_utils.basic import AnsibleModule
from sonic_py_common import multi_asic
from ansible.module_utils.multi_asic_utils import load_db_config, redis_uses_unix_socket
DOCUMENTATION = '''
module:         switch_capability_facts
version_added:  "1.0"
author:         Stepan Blyschak (stepanb@mellanox.com)
short_description: Retrieve switch capability information
'''

# swsssdk will be deprecate after 202205
try:
    from swsssdk import SonicV2Connector
except ImportError:
    from swsscommon.swsscommon import SonicV2Connector

EXAMPLES = '''
- name: Get switch capability facts
  switch_capability_facts:
'''


class SwitchCapabilityModule(object):
    def __init__(self):
        self.module = AnsibleModule(
            argument_spec=dict(
            ),
            supports_check_mode=True)

        self.out = None
        self.facts = {}

        return

    def run(self):
        """
            Main method of the class
        """
        self.facts['switch_capabilities'] = {}
        namespace = multi_asic.get_namespace_list()[0]
        load_db_config()
        if redis_uses_unix_socket('STATE_DB', namespace):
            from swsscommon.swsscommon import SonicV2Connector as NativeSonicV2Connector

            conn = NativeSonicV2Connector(use_unix_socket_path=True, namespace=namespace)
        else:
            conn = SonicV2Connector(namespace=namespace)
        conn.connect(conn.STATE_DB)
        keys = conn.keys(conn.STATE_DB, 'SWITCH_CAPABILITY|*')

        for key in keys:
            capab = conn.get_all(conn.STATE_DB, key)
            self.facts['switch_capabilities'][key.split('|')[-1]] = capab

        self.module.exit_json(ansible_facts=self.facts)


def main():
    SwitchCapabilityModule().run()


if __name__ == "__main__":
    main()
