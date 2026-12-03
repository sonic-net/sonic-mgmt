#!/usr/bin/python
from ansible.module_utils.basic import AnsibleModule
import re
import time

DOCUMENTATION = '''
module:         bgp_facts
version_added:  "2.0"
author:         John Arnold (johnar@microsoft.com)
short_description: Retrieve BGP neighbor information from Quagga or FRR
description:
    - Retrieve BGP neighbor information from Quagga or FRR, using the VTYSH command line
    - Retrieved facts will be inserted into the 'bgp_neighbors' key
    - FRR interface peers are keyed by interface name and counted as IPv6 transport neighbors
'''

EXAMPLES = '''
- name: Get BGP neighbor information
  bgp_facts:
'''

# Example of the source data
'''
BGP neighbor is 10.0.0.61, remote AS 64015, local AS 65100, external link
 Description: ARISTA15T0
  BGP version 4, remote router ID 0.0.0.0
  BGP state = Active
  Last read 6d13h16m, hold time is 180, keepalive interval is 60 seconds
  Message statistics:
    Inq depth is 0
    Outq depth is 0
                         Sent       Rcvd
    Opens:                  1          1
    Notifications:          0          0
    Updates:             6595          3
    Keepalives:           949        948
    Route Refresh:          0          0
    Capability:             0          0
    Total:               7545        952
  Minimum time between advertisement runs is 30 seconds

 For address family: IPv4 Unicast
  Community attribute sent to this neighbor(both)
  0 accepted prefixes

  Connections established 1; dropped 1
  Last reset 6d13h15m, due to
Next connect timer due in 31 seconds
Read thread: off  Write thread: off
'''


class BgpModule(object):
    def __init__(self):
        self.instances = []
        self.module = AnsibleModule(
            argument_spec=dict(
                num_npus=dict(type='int', default=1),
                instance_id=dict(type='int'),
            ),
            supports_check_mode=True)

        m_args = self.module.params
        if 'instance_id' in m_args and m_args['instance_id'] is not None:
            self.instances.append("bgp{}".format(m_args['instance_id']))
        else:
            npus = m_args['num_npus']
            if npus > 1:
                for npu in range(0, npus):
                    self.instances.append("bgp{}".format(npu))
            else:
                self.instances.append("bgp")

        self.out = None
        self.facts = {}
        self.facts['bgp_neighbors'] = {}
        return

    def run(self):
        """
            Main method of the class
        """

        # Check if bgp is enabled as a feature, and if not return facts with empty bgp_neighbors.
        rc, self.out, err = self.module.run_command("show feature status bgp", executable='/bin/bash',
                                                    use_unsafe_shell=True)
        regex_bgp = re.compile(r'bgp\s+disabled')
        if regex_bgp.search(self.out):
            self.module.exit_json(ansible_facts=self.facts)

        for instance in self.instances:
            self.collect_data('summary', instance)
            self.parse_summary()
            self.collect_data('neighbor', instance)
            self.parse_neighbors()
            self.get_statistics()
        self.module.exit_json(ansible_facts=self.facts)

    def collect_data(self, command_str, instance):
        """
            Collect bgp information by reading output of 'vtysh' command line tool
        """
        deadline = time.time() + 120
        interval = 2
        last_rc, last_err = None, ''
        while True:
            remaining = deadline - time.time()
            if remaining <= 0:
                break
            per_call = min(20, max(5, int(remaining)))
            docker_cmd = 'timeout -k 5 {t} docker exec {inst} vtysh -c "show ip bgp {cmd}" </dev/null'.format(
                t=per_call, inst=instance, cmd=command_str)
            try:
                rc, self.out, err = self.module.run_command(
                    docker_cmd, executable='/bin/bash', use_unsafe_shell=True)
            except Exception as e:
                self.module.fail_json(msg=str(e))

            if rc == 0:
                return
            last_rc, last_err = rc, err

            sleep_for = min(interval, max(0, deadline - time.time()))
            if sleep_for <= 0:
                break
            time.sleep(sleep_for)
            interval = min(interval * 2, 10)

        self.module.fail_json(
            msg="bgp_facts: 'show ip bgp %s' in container '%s' did not succeed within 120s "
                "(last rc=%s, err=%r); caller should retry" % (
                    command_str, instance, last_rc, last_err))

    def parse_summary(self):
        regex_asn = re.compile(r'.*local AS number (\d+).*')
        if regex_asn.match(self.out):
            self.facts['bgp_localasn'] = regex_asn.match(self.out).group(1)

    def parse_neighbors(self):
        regex_ipv4 = re.compile(
            r'^BGP neighbor is \*?(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})')
        regex_confed_link = re.compile(r'^BGP neighbor (?:is|on) .*(confed-(?:internal|external) link)')
        regex_ipv6 = re.compile(r'^BGP neighbor is \*?([0-9a-fA-F:]+)')
        regex_interface = re.compile(r'^BGP neighbor on (\S+):')
        regex_remote_as = re.compile(r'.*remote AS (\d+)')
        regex_local_as = re.compile(r'.*local AS (\d+)')
        regex_desc = re.compile(r'.*Description: (.*)')
        regex_admin_down = re.compile(r'.*Administratively shut down')
        regex_routerid = re.compile(
            r'.*remote router ID (\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})')
        regex_state = re.compile(r'.*BGP state = (\w+)')
        regex_stats = re.compile(
            r'.*(Opens|Notifications|Updates|Keepalives|Route Refresh|Capability|Total):.*')
        regex_mrai = re.compile(
            r'.*Minimum time between advertisement runs is (\d{1,4})')
        regex_accepted = re.compile(r'.*(\d+) accepted')
        regex_conn_est = re.compile(r'.*Connections established (\d+)')
        regex_conn_dropped = re.compile(
            r'.*Connections established \d+; dropped (\d+)')
        regex_peer_group = re.compile(
            r'.*Member of peer-group (.*) for session parameters')
        regex_subnet = re.compile(
            r'.*subnet range group: (\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\/\d{1,2})')
        regex_cap_gr = re.compile(r'.*Graceful Restart Capabilty: (\w+)')
        regex_cap_gr_peer_restart_time = re.compile(
            r'.*Remote Restart timer is (\d+)')
        regex_cap_gr_peer_af_ip4 = re.compile(r'.*IPv4 Unicast\((.*)\)')
        regex_cap_gr_peer_af_ip6 = re.compile(r'.*IPv6 Unicast\((.*)\)')

        neighbors = {}

        try:
            split_output = re.split(r'(?=^BGP neighbor (?:is|on) )', self.out, flags=re.MULTILINE)

            for n in split_output:

                if n.startswith(("BGP neighbor is ", "BGP neighbor on ")):
                    neighbor = {}
                    capabilities = {}
                    message_stats = {}
                    lines = n.splitlines()
                    neighbor['admin'] = 'up'
                    neighbor['accepted prefixes'] = 0
                    neighbor_ip = None

                    for line in lines:
                        if regex_confed_link.match(line):
                            neighbor['confed_peer'] = True
                            confed_peer_type = regex_confed_link.match(line).group(1)
                            neighbor['confed_peer_type'] = 'external' if confed_peer_type == 'confed-external link' else 'internal'  # noqa: E501
                        if regex_ipv4.match(line):
                            neighbor_ip = regex_ipv4.match(line).group(1)
                            neighbor['ip_version'] = 4
                        elif regex_ipv6.match(line):
                            neighbor_ip = regex_ipv6.match(
                                line).group(1).lower()
                            neighbor['ip_version'] = 6
                        elif regex_interface.match(line):
                            neighbor_ip = regex_interface.match(line).group(1)
                            # Interface peers use IPv6 transport for both address families.
                            neighbor['ip_version'] = 6
                        if regex_remote_as.match(line):
                            neighbor['remote AS'] = int(
                                regex_remote_as.match(line).group(1))
                        if regex_local_as.match(line):
                            neighbor['local AS'] = int(
                                regex_local_as.match(line).group(1))
                        if regex_desc.match(line):
                            neighbor['description'] = regex_desc.match(
                                line).group(1)
                        if regex_admin_down.match(line):
                            neighbor['admin'] = 'down'
                        if regex_routerid.match(line):
                            neighbor['remote routerid'] = regex_routerid.match(
                                line).group(1)
                        if regex_state.match(line):
                            neighbor['state'] = regex_state.match(
                                line).group(1).lower()
                        if regex_mrai.match(line):
                            neighbor['mrai'] = int(
                                regex_mrai.match(line).group(1))
                        if regex_accepted.match(line):
                            neighbor['accepted prefixes'] += int(
                                regex_accepted.match(line).group(1))
                        if regex_conn_est.match(line):
                            neighbor['connections established'] = int(
                                regex_conn_est.match(line).group(1))
                        if regex_conn_dropped.match(line):
                            neighbor['connections dropped'] = int(
                                regex_conn_dropped.match(line).group(1))
                        if regex_peer_group.match(line):
                            neighbor['peer group'] = regex_peer_group.match(
                                line).group(1)
                        if regex_subnet.match(line):
                            neighbor['subnet'] = regex_subnet.match(
                                line).group(1)

                        if regex_cap_gr.match(line):
                            capabilities['graceful restart'] = regex_cap_gr.match(
                                line).group(1).lower()
                        if regex_cap_gr_peer_restart_time.match(line):
                            capabilities['peer restart timer'] = int(
                                regex_cap_gr_peer_restart_time.match(line).group(1))
                        if regex_cap_gr_peer_af_ip4.match(line):
                            capabilities['peer af ipv4 unicast'] = regex_cap_gr_peer_af_ip4.match(
                                line).group(1).lower()
                        if regex_cap_gr_peer_af_ip6.match(line):
                            capabilities['peer af ipv6 unicast'] = regex_cap_gr_peer_af_ip6.match(
                                line).group(1).lower()

                        if regex_stats.match(line):
                            try:
                                key, values = line.split(':')
                                key = key.lstrip()
                                sent, rcvd = values.split()
                                value_dict = {}
                                value_dict['sent'] = int(sent)
                                value_dict['rcvd'] = int(rcvd)
                                message_stats[key] = value_dict
                            except Exception:
                                print(
                                    "NonFatal: line:'{}' should not have matched for sent/rcvd count".format(line))

                        if capabilities:
                            neighbor['capabilities'] = capabilities

                        if message_stats:
                            neighbor['message statistics'] = message_stats

                    if neighbor_ip:
                        neighbor.setdefault('peer group', '')
                        neighbors[neighbor_ip] = neighbor

        except Exception as e:
            self.module.fail_json(msg=str(e))

        self.facts['bgp_neighbors'].update(neighbors)
        return

    def get_statistics(self):
        statistics = {}
        statistics['ipv4'] = 0
        statistics['ipv4_admin_down'] = 0
        statistics['ipv4_idle'] = 0
        statistics['ipv6'] = 0
        statistics['ipv6_admin_down'] = 0
        statistics['ipv6_idle'] = 0

        for neighbor in self.facts['bgp_neighbors'].values():
            if neighbor['ip_version'] == 4:
                statistics['ipv4'] += 1
                if neighbor['admin'] == 'down':
                    statistics['ipv4_admin_down'] += 1
                elif neighbor['state'] != 'established':
                    statistics['ipv4_idle'] += 1
            elif neighbor['ip_version'] == 6:
                statistics['ipv6'] += 1
                if neighbor['admin'] == 'down':
                    statistics['ipv6_admin_down'] += 1
                elif neighbor['state'] != 'established':
                    statistics['ipv6_idle'] += 1

        self.facts['bgp_statistics'] = statistics

        return


def main():
    bgp = BgpModule()
    bgp.run()

    return


if __name__ == "__main__":
    main()
