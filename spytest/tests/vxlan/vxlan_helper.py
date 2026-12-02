"""VXLAN helper utilities used by test_vxlan.py."""

import sys
import importlib
import re
import math
import ipaddress
import natsort
import yaml
from spytest import st, tgapi
import apis.routing.vrf as vrf_obj
from spytest.tgen.tg import get_ixnet
import os

config_dict = {}

def get_cfg_file():
    pattern = r'/([^/.]+)\.py'
    result = None
    for item in sys.argv:
        match = re.search(pattern, item)
        if match:
            result = match.group(1)
            break
    if result is None:
        st.error("Could not determine the test module from {}".format(sys.argv))
        st.report_fail('no_data_found')
    my_lib = importlib.import_module(result)
    return my_lib.CONFIGS_FILE

def get_cfg_dict():

    global config_dict
    if not config_dict:
        CONFIGS_FILE = get_cfg_file()
        dir_path = os.path.dirname(os.path.realpath(__file__))
        with open(dir_path + '/' + CONFIGS_FILE) as f:
            config_dict = yaml.load(f, Loader=yaml.FullLoader)

    config_dict['nodes'] = {'leaf': [], 'spine': [], 'all': [], 'l2l3vni': []}
    for node , node_cfg in config_dict.items():
        if node.startswith('leaf'):
            config_dict['nodes']['leaf'].append(node)
            config_dict['nodes']['all'].append(node)
        elif node.startswith('spine'):
            config_dict['nodes']['spine'].append(node)
            config_dict['nodes']['all'].append(node)
        else:
            continue

        if node_cfg and \
           'l2vni' in node_cfg.keys() and \
           'l3vni' in node_cfg.keys():

            config_dict['nodes']['l2l3vni'].append(node)
    return config_dict

def set_tunnel_counterpoll(action='enable'):
    if action == 'enable':
        cmd = "sudo counterpoll tunnel enable"
    else:
        cmd = "sudo counterpoll tunnel disable"
    return cmd

def generate_l2vni_config(data,l2vni_int_list, ints_dict={}, mode='add'):
    '''
    Generates vlan , vlan memebers and vxlan mapping for l2vni configs

    'data' format (in input yaml file):
    l2vni:
        vlan_start_range: 2
        count: 4
    or
    l2vni:
        - vlan_id: 2
          members: [T1P1, PortChannel1]
        - vlan_id: 3
          members: [T1P1]
        - vlan_id: 4
    '''
    output = ''
    # L2VNI configuration
    if not data.get('l2vni'):
        return output

    vxlan_list = list()
    vlan_data = dict()
    vxlan_start_id = 5000
    if type(data['l2vni']) == list:
        for l2vni_item in data['l2vni']:
            if l2vni_item.get('vxlan_id'):
                vxlan_id = l2vni_item['vxlan_id']
            else:
                vxlan_id = vxlan_start_id + l2vni_item['vxlan_id']
            vxlan_list.append(vxlan_id)
            vlan_data[vxlan_id] = dict()
            vlan_data[vxlan_id]['vlan_id'] = l2vni_item['vlan_id']
            vlan_data[vxlan_id]['members'] = list()
            for member_port_id in l2vni_item['members']:
                for port_id, int_name in ints_dict.get('all_port_dict', {}).items():
                    if member_port_id in port_id:
                        break
                else:
                    int_name = member_port_id
                vlan_data[vxlan_id]['members'].append(int_name)

    else:
        #auto gen
        for vlan_id in range(data['l2vni']['vlan_start_range'],
                          data['l2vni']['vlan_start_range']+data['l2vni']['count']):
            vxlan_id = vlan_id + vxlan_start_id
            vxlan_list.append(vxlan_id)
            vlan_data[vxlan_id] = dict()
            vlan_data[vxlan_id]['members'] = l2vni_int_list
            vlan_data[vxlan_id]['vlan_id'] = vlan_id

    for vxlan_id in vxlan_list:
        cmd = list()
        vlan_id = vlan_data[vxlan_id]['vlan_id']
        cmd.append('sudo config vlan {} {}\n'.format(mode, vlan_id))

        for int_name in vlan_data[vxlan_id]['members']:
            cmd.append('sudo config vlan member {} {} {}\n'.format(mode, vlan_id, int_name))
        cmd.append('sudo config vxlan map {} VXLAN {} {}\n'.format(mode, vlan_id, vxlan_id))

        if mode == 'add':
            output += ''.join(cmd)
        else:
            cmd.reverse()
            output += ''.join(cmd)

    return output

def get_vxlan_mapping(data, mode="add"):
    '''
    Author:Ramsiddarth Ragurajan (rraguraj@cisco.com)
    '''
    output = ''
    if not data.get('l2vni'):
        return output

    vlan_list = list()
    vxlan_list = list()
    vxlan_start_id = 5000
    if type(data['l2vni']) == list:
        for l2vni_item in data['l2vni']:
            vlan_list.append(l2vni_item['vlan_id'])
            if l2vni_item.get('vxlan_id'):
                vxlan_id = l2vni_item['vxlan_id']
            else:
                vxlan_id = vxlan_start_id + l2vni_item['vxlan_id']
            vxlan_list.append(vxlan_id)
    else:
        for vlan_id in range(data['l2vni']['vlan_start_range'],
                          data['l2vni']['vlan_start_range']+data['l2vni']['count']):
            vlan_list.append(vlan_id)
            vxlan_list.append(vlan_id + vxlan_start_id)

    for vlan_id, vxlan_id in zip(vlan_list, vxlan_list):
        if mode == "add":
            cmd = 'sudo config vxlan map add VXLAN {} {}\n'.format(vlan_id, vxlan_id)
            output += cmd
        elif mode == "del":
            cmd = 'sudo config vxlan map del VXLAN {} {}\n'.format(vlan_id, vxlan_id)
            output += cmd
        else:
            st.banner("unknown action supported add/del")
            st.report_fail('test_case_failed')
    return output

def loopback_ip_with_prefix(ip_addr):
    '''
    The interface-ip CLI needs CIDR notation, while VXLAN source and BGP
    neighbor commands take the bare address.
    '''
    if '/' in str(ip_addr):
        return ip_addr
    prefix_len = 128 if ipaddress.ip_address(str(ip_addr)).version == 6 else 32
    return '{}/{}'.format(ip_addr, prefix_len)

def generate_loopback_config(ip_addr, loopback_int='Loopback0'):
    output = 'sudo config interface ip add {} {}\n'.format(loopback_int, loopback_ip_with_prefix(ip_addr))
    return output

def delete_loopback_config(ip_addr, loopback_int='Loopback0'):
    output = 'sudo config interface ip remove {} {}\n'.format(loopback_int, loopback_ip_with_prefix(ip_addr))
    return output

def generate_vxlan_config(ip_addr):
    output = ''
    output += 'sudo config vxlan add VXLAN {}\n'.format(ip_addr)
    output += 'sudo config vxlan evpn_nvo add NVO VXLAN\n'
    return output

def delete_vxlan_config():
    output = ''
    output += 'sudo config vxlan evpn_nvo del NVO \n'
    output += 'sudo config vxlan del VXLAN \n'
    return output

def generate_bgp_underlay_config(leaf_data, int_list):
    output = ''
    router_id = leaf_data['router_id']
    as_num = leaf_data['as_num']

    output += 'router bgp {}\n'.format(as_num)
    output += 'bgp router-id {}\n'.format(router_id)
    output += 'no bgp ebgp-requires-policy\n'
    output += 'no bgp default ipv4-unicast\n'
    output += 'bgp disable-ebgp-connected-route-check\n'
    output += 'bgp bestpath as-path multipath-relax\n'
    output += 'neighbor TRANSIT peer-group\n'
    output += 'neighbor TRANSIT remote-as external\n'
    for intf in int_list:
        output += 'neighbor {} interface peer-group TRANSIT\n'.format(intf)
    output += 'address-family ipv4 unicast\n'
    output += 'redistribute connected\n'
    output += 'neighbor TRANSIT activate\n'
    output += 'exit-address-family\n'
    output += 'address-family ipv6 unicast\n'
    output += 'redistribute connected\n'
    output += 'neighbor TRANSIT activate\n'
    output += 'exit-address-family\n'
    output += 'end\n'
    output += 'exit\n'

    return output

def generate_bgp_overlay_config(leaf_data):
    output = ''
    router_id = leaf_data['router_id']
    as_num = leaf_data['as_num']
    neighbor_overlays = leaf_data['neigbor_overlay']

    output += 'router bgp {}\n'.format(as_num)
    output += 'bgp router-id {}\n'.format(router_id)
    output += 'neighbor OVERLAY peer-group\n'
    output += 'neighbor OVERLAY remote-as external\n'
    output += 'neighbor OVERLAY disable-connected-check\n'
    output += 'neighbor OVERLAY ebgp-multihop 255\n'
    output += 'neighbor OVERLAY update-source Loopback0\n'
    for neighbor in neighbor_overlays:
        output += 'neighbor {} peer-group OVERLAY\n'.format(neighbor)
    output += 'address-family l2vpn evpn\n'
    output += 'neighbor OVERLAY activate\n'
    output += 'advertise-all-vni\n'
    output += 'advertise ipv4 unicast\n'
    output += 'advertise ipv6 unicast\n'
    output += 'exit-address-family\n'
    output += 'end\n'
    output += 'exit\n'

    return output

def generate_bgp_unnumbered_config(int_list):
    output = ''
    for interface in int_list:
        output += 'sudo config interface ipv6 enable use-link-local-only {}\n'.format(interface)
    return output

def delete_bgp_unnumbered_config(int_list):
    output = ''
    for interface in int_list:
        output += 'sudo config interface ipv6 disable use-link-local-only {}\n'.format(interface)
    return output

def generate_l3vni_config(leaf_data, mode='add'):
    '''
    Author: Jigar Sanghrajka (jsanghra@cisco.com)

    '''
    output = ''
    if not leaf_data.get('l3vni') or not leaf_data.get('l2vni'):
        return output

    vxlan_list = list()
    vrf_data = dict()
    vxlan_start_id = 5000
    if type(leaf_data['l3vni']) == list:
        for l3vni_item in leaf_data['l3vni']:
            if l3vni_item.get('vxlan_id'):
                vxlan_id = l3vni_item['vxlan_id']
            else:
                vxlan_id = vxlan_start_id + l3vni_item['vxlan_id']
            vxlan_list.append(vxlan_id)
            vrf_data[vxlan_id] = dict()
            vrf_data[vxlan_id]['vrf_id'] = l3vni_item['vrf_id']
            vrf_data[vxlan_id]['bindings'] = l3vni_item['vlan_bindings']
            vrf_data[vxlan_id]['bindings'].append(l3vni_item['vrf_id'])
    else:
        #auto gen
        l2_vlan_id = l2_vlan_id_start = leaf_data['l2vni']['vlan_start_range']
        l2_vlan_count = leaf_data['l2vni']['count']
        vlans_per_vrf = math.ceil(l2_vlan_count / leaf_data['l3vni']['l3_dummy']['count'])
        for vlan_id in range(leaf_data['l3vni']['l3_dummy']['start_vlan'],
                          leaf_data['l3vni']['l3_dummy']['start_vlan']+leaf_data['l3vni']['l3_dummy']['count']):
            vxlan_id = vlan_id + vxlan_start_id
            vxlan_list.append(vxlan_id)
            vrf_data[vxlan_id] = dict()
            vrf_data[vxlan_id]['vrf_id'] = vlan_id
            vrf_data[vxlan_id]['bindings'] = [vlan_id]
            for cntr in range(vlans_per_vrf):
                if l2_vlan_id >= l2_vlan_id_start + l2_vlan_count:
                    break
                vrf_data[vxlan_id]['bindings'].append(l2_vlan_id)
                l2_vlan_id += 1



    # L3VNI configuration

    for vxlan_id in vxlan_list:
        cmd = list()
        vrf_id = vrf_data[vxlan_id]['vrf_id']
        cmd.append('sudo config vlan {} {}\n'.format(mode, vrf_id))
        cmd.append('sudo config vrf {} Vrf{}\n'.format(mode, vrf_id))
        for vlan_binding in vrf_data[vxlan_id]['bindings']:
            if mode == 'add':
                cmd.append('sudo config interface vrf bind Vlan{} Vrf{}\n'.format(vlan_binding, vrf_id))
            else:
                cmd.append('sudo config interface vrf unbind Vlan{}\n'.format(vlan_binding))
        cmd.append('sudo config vxlan map {} VXLAN {} {}\n'.format(mode, vrf_id , vxlan_id))
        if mode == 'add':
            cmd.append('sudo config vrf add_vrf_vni_map Vrf{} {}\n'.format(vrf_id, vxlan_id))
        else:
            cmd.append('sudo config vrf del_vrf_vni_map Vrf{} \n'.format(vrf_id))


        if mode == 'add':
            output += ''.join(cmd)
        else:
            cmd.reverse()
            output += ''.join(cmd)

    return output

def delete_l2vni_config(leaf_data):
    '''
    Author: Jigar Sanghrajka (jsanghra@cisco.com)

    '''
    output = ''
    # L2VNI remove configuration
    if leaf_data.get('l2vni'):
        vlan_start = leaf_data['l2vni']['vlan_start_range']
        count = leaf_data['l2vni']['count']

        for i in range(vlan_start, vlan_start + count):
            output += 'sudo config vxlan map del VXLAN {} {}\n'.format(i, 5000 + i)
    return output

def delete_l3vni_config(leaf_data):
    '''
    Author: Jigar Sanghrajka (jsanghra@cisco.com)

    '''
    output = ''
    # L3VNI remove configuration
    if leaf_data.get('l3vni'):
        l3_start = leaf_data['l3vni']['l3_dummy']['start_vlan']
        count = leaf_data['l3vni']['l3_dummy']['count']

        for i in range(count):
            output += 'sudo config vrf del_vrf_vni_map Vrf{}\n'.format(l3_start + i)
            output += 'sudo config vxlan map del VXLAN {} {}\n'.format(l3_start + i, 5000 + l3_start + i)
            output += 'sudo config vrf del Vrf{}\n'.format(l3_start + i)
    return output

def generate_bgp_l3vni_config(leaf_data,bgp_info):
    '''
    Author: Jigar Sanghrajka (jsanghra@cisco.com)

    '''
    output = ''
    # BGP l3vni configuration
    as_num = bgp_info['as_num']
    vxlan_list = list()
    vrf_list = list()
    if leaf_data.get('l3vni'):

        vxlan_start_id = 5000
        if type(leaf_data['l3vni']) == list:
            for l3vni_item in leaf_data['l3vni']:
                if l3vni_item.get('vxlan_id'):
                    vxlan_id = l3vni_item['vxlan_id']
                else:
                    vxlan_id = vxlan_start_id + l3vni_item['vxlan_id']
                vxlan_list.append(vxlan_id)
                vrf_list.append(l3vni_item['vrf_id'])
        else:
            #auto gen
            for vlan_id in range(leaf_data['l3vni']['l3_dummy']['start_vlan'],
                              leaf_data['l3vni']['l3_dummy']['start_vlan']+leaf_data['l3vni']['l3_dummy']['count']):
                vxlan_id = vlan_id + vxlan_start_id
                vxlan_list.append(vxlan_id)
                vrf_list.append(vlan_id)
    elif leaf_data.get('vni'):
        start_vlan = leaf_data['vni']['vlan_start_range']
        count = leaf_data['vni']['count']
        for i in range(count):
            vrf = start_vlan + i
            vrf_list.append(vrf)
            vxlan_list.append(5000 + vrf)
    else:
        st.report_fail("vni information not found in input file")

    # output += 'router bgp {}\n'.format(as_num)
    # output += 'bgp router-id {}\n'.format(router_id)
    for vrf,vni in zip(vrf_list, vxlan_list):
        output += 'router bgp {} vrf Vrf{}\n'.format(as_num, vrf)
        output += 'bgp bestpath as-path multipath-relax\n'
        output += 'address-family ipv4 unicast\n'
        output += 'redistribute connected\n'
        output += 'exit-address-family\n'
        output += 'address-family ipv6 unicast\n'
        output += 'redistribute connected\n'
        output += 'exit-address-family\n'
        output += 'address-family l2vpn evpn\n'
        output += 'advertise ipv4 unicast\n'
        output += 'advertise ipv6 unicast\n'
        output += 'no use-es-l3nhg\n'
        output += 'exit-address-family\n'
        output += 'exit\n'
        output += 'vrf Vrf{}\n'.format(vrf)
        output += 'vni {}\n'.format(vni)
    output += 'end\n'
    output += 'exit\n'

    return output

def get_dut_interfaces(var_dict):
    '''

    Author:Ramsiddarth Ragurajan (rraguraj@cisco.com)

    returns all the dut interfaces based on input testbed yaml file

    input_param: testbed vars
    ex:
    spine1 {'tgen_port_dict': {},
             'underlay_dict': {'D2D4P1': 'Ethernet8', 'D2D3P1': 'Ethernet0'},
             'dut_port_dict': {}}
    spine0 {'tgen_port_dict': {},
            'underlay_dict': {'D1D4P1': 'Ethernet8', 'D1D3P1': 'Ethernet0'},
            'dut_port_dict': {}}
    leaf1 {'tgen_port_dict': {'T1D4P3': '1/7', 'T1D4P2': '1/4', 'T1D4P1': '1/3'},
        'underlay_dict': {'D4D2P1': 'Ethernet8', 'D4D1P1': 'Ethernet0'},
        'dut_port_dict': {'D4T1P3': 'Ethernet224', 'D4T1P2': 'Ethernet248', 'D4T1P1': 'Ethernet240'}}
    leaf0 {'tgen_port_dict': {'T1D3P4': '1/6', 'T1D3P1': '1/1', 'T1D3P2': '1/2', 'T1D3P3': '1/5'},
            'underlay_dict': {'D3D1P1': 'Ethernet0', 'D3D2P1': 'Ethernet8'},
            'dut_port_dict': {'D3T1P4': 'Ethernet232', 'D3T1P1': 'Ethernet240', 'D3T1P2': 'Ethernet248', 'D3T1P3': 'Ethernet224'}

    '''
    final_dict={}
    for node,dut_id in var_dict.dut_ids.items():
        final_dict[node]={}
        dut_port_dict={}
        underlay_dict={}
        tgen_port_dict={}
        all_port_dict={}
        # dut_id = var_dict.dut_ids[node]
        for key,value in var_dict.items():
            if dut_id+'T1' in key:
                dut_port_dict[key]= value
                all_port_dict[key] = value
            if "T1"+dut_id in key:
                tgen_port_dict[key]= value
                all_port_dict[key] = value
            if dut_id in key and "T1" not in key:
                if key != dut_id and dut_id in key[:2]:
                    underlay_dict[key] = value
                    all_port_dict[key] = value
        final_dict[node]['all_port_dict'] = all_port_dict
        final_dict[node]['dut_port_dict'] = dut_port_dict
        final_dict[node]['underlay_dict'] = underlay_dict
        final_dict[node]['tgen_port_dict'] = tgen_port_dict
    return final_dict

def get_config_interfaces_list(var_dict):
    '''
    Author:Ramsiddarth Ragurajan (rraguraj@cisco.com)

    Returns the l2vni, l3vni and underlay interface information for configuration

    Generated based on no of l2vni/l3vni count provided in dut config file and info from testbed yaml file

    Example:
    input from dut_configs_file
    leaf0:
        l2vni:
            vlan_start_range: 501
            count: 1 <--
        l3vni:
            l3_dummy:
                start_vlan: 102
                count: 2 <--
    final_config_dict output:
    {'spine0': {'underlay': ['Ethernet0', 'Ethernet8']},
    'spine1': {'underlay': ['Ethernet0', 'Ethernet8']},
     'leaf0': {'underlay': ['Ethernet0', 'Ethernet8'], 'l2vni_int': ['Ethernet240'], 'l3vni_int': ['Ethernet248', 'Ethernet224']},
     'leaf1': {'underlay': ['Ethernet8', 'Ethernet0'], 'l2vni_int': ['Ethernet240'], 'l3vni_int': ['Ethernet248', 'Ethernet224']}}

    '''
    temp_list =[]
    config_dict={}
    temp_dict = {}
    final_config_dict ={}
    dut_int_data = get_dut_interfaces(var_dict)
    config = get_cfg_dict()
    for key,value in var_dict.dut_ids.items():
        if key in config['nodes']['l2l3vni']:
            temp_dict[key] ={}
            if type(config[key]['l2vni']) == list:
                temp_dict[key]['l2vni_int_count'] = len(config[key]['l2vni'])
            else:
                temp_dict[key]['l2vni_int_count'] = config[key]['l2vni']['count']
    for node in var_dict.dut_ids.keys():
        if node in config['nodes']['spine'] or \
            node in config['nodes']['leaf']:
            temp_list=[]
            final_config_dict[node]={}
            final_config_dict[node]['underlay']={}
            for item,value in dut_int_data[node]['underlay_dict'].items():
                temp_list.append(value)
            final_config_dict[node]['underlay'] = sorted(temp_list)
        if node in config['nodes']['l2l3vni']:
            my_list =[]
            temp_list=[]
            for key in dut_int_data[node]['dut_port_dict'].keys():
                my_list.append(key)
            sorted_list =sorted(my_list)

            for port in sorted_list:
                 temp_list.append(dut_int_data[node]['dut_port_dict'][port])
            config_dict[node] = temp_list

    for node,value in temp_dict.items():
        final_config_dict[node]['l2vni_int']= config_dict[node][:value['l2vni_int_count']]

    return final_config_dict

def get_interfaces(var_dict,nodes,vni):
    '''
    Gets tgen spytest port alias and gateway

    Author:Ramsiddarth Ragurajan (rraguraj@cisco.com)

    input params: list of leaf nodes
    get interaces from dutconfig
    get endpoints and gateway
    ('T1D3P2', 'T1D4P2', '80.80.80.1/24', '90.90.90.1/24'), ('T1D3P4', 'T1D4P4', '80.80.81.1/24', '90.90.91.1/24')]

    T1D3P2  --> tgen_src leaf0, T1D4P2 -->tgen_dst leaf1 80.80.80.1/24,90.90.90.1/24' -->  gateway

    '''
    int_config_dict = get_config_interfaces_list(var_dict)
    intf_dict = {}
    sort_intf_dict = {}
    for node in nodes:
        if vni == 'l3vni':
            intf_list = find_port_alias(var_dict,node,int_config_dict[node]['l3vni_int'])
        else:
            intf_list = find_port_alias(var_dict,node,int_config_dict[node]['l2vni_int'])
        intf_dict[node]= intf_list
    keys = list(sorted(intf_dict.keys()))
    for item in keys:
        sort_intf_dict[item] = intf_dict[item]
    return sort_intf_dict

def find_port_alias(var_dict,node,int_list):
    '''
    Author:Ramsiddarth Ragurajan (rraguraj@cisco.com)
    Example:
    input --> ['D1T1P1, 'D3T1P2'] output --> ['T1D1P1','T1D3P2']
    '''
    for key,value in var_dict.items():
        if value == node:
            mykey = key
    mylist=[]
    for i in int_list:
        for key,value in var_dict.items():
            if mykey+"T1" in key and value == i:
                key_list= list(key)
                p1= key_list.pop(2)
                p2= key_list.pop(2)
                key_list.insert(0,p2)
                key_list.insert(0,p1)
                mylist.append("".join(key_list))

    return mylist

def verify_vtep (nodes):
    '''
    Author:Ramsiddarth Ragurajan (rraguraj@cisco.com)
    remote_vtep_dict ={'leaf1': {'2000:1::2': ['2000:1::1', '2000:1::4']},
    'leaf0': {'2000:1::1': ['2000:1::2', '2000:1::3', '2000:1::4']},
    'leaf3': {'2000:1::4': ['2000:1::2', '2000:1::3', '2000:1::4']},
    'leaf2': {'2000:1::3': ['2000:1::1', '2000:1::4']}}
    get_vtep_info(nodes)[1] = {'leaf1': ['2000:1::2'], 'leaf0': ['2000:1::1'], 'leaf3': ['2000:1::4'], 'leaf2': ['2000:1::3']}
    '''
    flag = True
    remote_vtep_dict = get_expected_remote_vteps()
    for i in range (len(nodes)):
        cli_output = st.show(nodes[i], "show vxlan remotevtep", skip_tmpl=True)
        '''
        [{u'tun_src': u'EVPN', u'total_count': u'', u'vlan': u'', u'tun_status': u'oper_up', u'vni': u'', u'remote_mac': u'', u'dst_vtep': u'2000:1::2', u'src_vtep': u'2000:1::1', u'remote_vtep': u''},
        {u'tun_src': u'EVPN', u'total_count': u'', u'vlan': u'', u'tun_status': u'oper_up', u'vni': u'', u'remote_mac': u'', u'dst_vtep': u'2000:1::3', u'src_vtep': u'2000:1::1', u'remote_vtep': u''},
        {u'tun_src': u'EVPN', u'total_count': u'', u'vlan': u'', u'tun_status': u'oper_up', u'vni': u'', u'remote_mac': u'', u'dst_vtep': u'2000:1::4', u'src_vtep': u'2000:1::1', u'remote_vtep': u''}]
        '''
        parsed_out = st.parse_show(nodes[i], "show vxlan remotevtep",cli_output, "show_vxlan_remotevtep.tmpl")
        if len(parsed_out) == 0:
            flag = False
            st.log('No remote VTEP found in {}'.format(nodes[i]))
            continue
        for src_vtep, values in remote_vtep_dict[nodes[i]].items():
            local_rows = [item for item in parsed_out if item['src_vtep'] == src_vtep]
            if len(local_rows) == 0:
                st.log('No local vtep {} found in {}'.format(src_vtep,nodes[i]))
                flag = False
                continue
            actual_vteps = set()
            for item in local_rows:
                actual_vteps.add(item['dst_vtep'])
                if item['dst_vtep'] not in values:
                    st.log('Unexpected remote vtep {} in {}'.format(item['dst_vtep'],nodes[i]))
                    flag = False
                if item['tun_src'] != 'EVPN':
                    flag = False
                    st.log('Unexpected tunnel type {} in {}'.format(item['tun_src'],nodes[i]))
                if item['tun_status'] != 'oper_up':
                    st.log('Tunnel to {} is not in up status in {}'.format(item['dst_vtep'],nodes[i]))
                    flag = False
            missing_vteps = set(values) - actual_vteps
            if len(missing_vteps) != 0:
                st.log('Missing remote vtep(s) {} in {}'.format(sorted(missing_vteps),nodes[i]))
                flag = False
    return flag

def delete_bgp_l3vni_config(data,bgp_info):
    '''
    Author: Jigar Sanghrajka (jsanghra@cisco.com)

    '''
    output = ''
    # BGP configuration
    as_num = bgp_info['as_num']

    vxlan_list = list()
    vrf_list = list()
    if data.get('l3vni'):

        vxlan_start_id = 5000
        if type(data['l3vni']) == list:
            for l3vni_item in data['l3vni']:
                if l3vni_item.get('vxlan_id'):
                    vxlan_id = l3vni_item['vxlan_id']
                else:
                    vxlan_id = vxlan_start_id + l3vni_item['vxlan_id']
                vxlan_list.append(vxlan_id)
                vrf_list.append(l3vni_item['vrf_id'])
        else:
            #auto gen
            for vlan_id in range(data['l3vni']['l3_dummy']['start_vlan'],
                              data['l3vni']['l3_dummy']['start_vlan']+data['l3vni']['l3_dummy']['count']):
                vxlan_id = vlan_id + vxlan_start_id
                vxlan_list.append(vxlan_id)
                vrf_list.append(vlan_id)
    elif data.get('vni'):
        start_vlan = data['vni']['vlan_start_range']
        count = data['vni']['count']
        for i in range(count):
            vrf = start_vlan + i
            vrf_list.append(vrf)
            vxlan_list.append(5000 + vrf)
    else:
        st.report_fail("vni information not found in input file")

    for vrf,vni in zip(vrf_list, vxlan_list):

        output += 'vrf Vrf{}\n'.format(vrf)
        output += 'no vni {}\n'.format(vni)
        output += 'no router bgp {} vrf Vrf{}\n'.format(as_num, vrf)
    output += 'end\n'
    output += 'exit\n'

    return output

def delete_bgp_config(data):
    output = ''
    as_num = data['as_num']
    output += 'no router bgp {}\n'.format(as_num)
    output += 'end\n'
    output += 'exit\n'
    return output

def verify_vlanvnimap(nodes):
    '''
    Author: Jigar Sanghrajka (jsanghra@cisco.com)

    '''
    expected_vlanvnimap = get_expected_vlanvnimap(nodes)
    # Convert parsed data to dictionary format
    for i in range (len(nodes)):
        cli_output = st.show(nodes[i], "show vxlan vlanvnimap", skip_tmpl=True)
        vlan_vni_mappings = st.parse_show(nodes[i], "show vxlan vlanvnimap",cli_output, "show_vxlan_vlanvnimap.tmpl")
        parsed_out = [[entry['vlan'], entry['vni']] for entry in vlan_vni_mappings]
        if len(parsed_out) == 0:
            st.report_fail('No mapping found', nodes[i])
        parsed_dict = {nodes[i]: [(item[0], item[1]) for item in parsed_out]}

        # Check that the leaf exists in the expected data
        if nodes[i] not in expected_vlanvnimap:
            print("Leaf {} not found in expected data.".format(nodes[i]))
            st.report_fail('Leaf name {} not in expected data'.format(nodes[i]))

        if len(expected_vlanvnimap[nodes[i]]) != len(parsed_dict[nodes[i]]):
            print("Mismatch in the length of expected data - length {} and parsed data - length {}".format(len(expected_vlanvnimap[nodes[i]]),len(parsed_dict[nodes[i]])))
            st.report_fail("Mismatch in the length of expected data - length {} and parsed data - length {}".format(len(expected_vlanvnimap[nodes[i]]),len(parsed_dict[nodes[i]])))

        # Check that each key-value pair in the parsed data is in the expected data
        for pair in parsed_dict[nodes[i]]:
            if pair not in expected_vlanvnimap[nodes[i]]:
                st.report_fail("Pair {} not found in expected data for {}.".format(pair,nodes[i]))
                return False

    print("Data verification succeeded.")
    return True

def verify_vrfvnimap(nodes):
    '''
    Author: Jigar Sanghrajka (jsanghra@cisco.com)

    '''
    expected_vrfvnimap = get_expected_vrfvnimap(nodes)
    # Convert parsed data to dictionary format
    for i in range (len(nodes)):
        cli_output = st.show(nodes[i], "show vxlan vrfvnimap", skip_tmpl=True)
        vrf_vni_mappings = st.parse_show(nodes[i], "show vxlan vrfvnimap",cli_output, "show_vxlan_vrfvnimap.tmpl")
        parsed_out = [[entry['vrf'], entry['vni']] for entry in vrf_vni_mappings]
        if len(parsed_out) == 0:
            st.report_fail('No mapping found', nodes[i])

        parsed_dict = {nodes[i]: [(item[0], item[1]) for item in parsed_out]}
        # Check that the leaf exists in the expected data
        if nodes[i] not in expected_vrfvnimap:
            print("Leaf {} not found in expected data.".format(nodes[i]))
            return False
        if len(expected_vrfvnimap[nodes[i]]) != len(parsed_dict[nodes[i]]):
            print("Mismatch in the length of expected data - length {} and parsed data - length {}".format(len(expected_vrfvnimap[nodes[i]]),len(parsed_dict[nodes[i]])))
            return False
        # Check that each key-value pair in the parsed data is in the expected data
        for pair in parsed_dict[nodes[i]]:
            if pair not in expected_vrfvnimap[nodes[i]]:
                st.report_fail("Pair {} not found in expected data for {}.".format(pair,nodes[i]))
                return False

    print("Data verification succeeded.")
    return True

def generate_vrf_vni(start_vrf, count, offset=5000):
    '''
    Author: Jigar Sanghrajka (jsanghra@cisco.com)

    Function to generate VRF-VNI tuples given a start L3 dummy VLAN and a count

    '''
    return [('Vrf' + str(vrf), str(vrf + offset)) for vrf in range(start_vrf, start_vrf + count)]

def generate_vlan_vni(start_vlan, count, offset=0):
    '''
    Author: Jigar Sanghrajka (jsanghra@cisco.com)

    Function to generate VLAN-VNI tuples given a start VLAN and a count
    '''
    return [('Vlan' + str(vlan), str(vlan + offset)) for vlan in range(start_vlan, start_vlan + count)]

def get_expected_vlanvnimap(nodes):
    '''
    Author: Jigar Sanghrajka (jsanghra@cisco.com)

    '''
    vlan_vni_map = {}
    config_dict = get_cfg_dict()
    for node, leaf_data in config_dict.items():
        if node in nodes:
            # Initialize the list for the current leaf
            vlan_vni_map[node] = []
            # Handle l2vni
            vlan_start_range = leaf_data['l2vni']['vlan_start_range']
            count = leaf_data['l2vni']['count']
            vlan_vni_map[node].extend(generate_vlan_vni(vlan_start_range, count, 5000))
            # Handle l3vni
            l3_dummy_vlan = leaf_data['l3vni']['l3_dummy']['start_vlan']
            l3_dummy_count = leaf_data['l3vni']['l3_dummy']['count']
            vlan_vni_map[node].extend(generate_vlan_vni(l3_dummy_vlan, l3_dummy_count, 5000))

    return vlan_vni_map

def get_expected_vrfvnimap(nodes):
    '''
    Author: Jigar Sanghrajka (jsanghra@cisco.com)

    '''
    vrf_vni_map = {}
    config_dict = get_cfg_dict()
    for node, leaf_data in config_dict.items():
        if node in nodes:
            # Initialize the list for the current leaf
            vrf_vni_map[node] = []

            # Handle l3vni
            l3_dummy_vrf = leaf_data['l3vni']['l3_dummy']['start_vlan']
            l3_dummy_count = leaf_data['l3vni']['l3_dummy']['count']
            vrf_vni_map[node].extend(generate_vrf_vni(l3_dummy_vrf, l3_dummy_count))

    return vrf_vni_map

def generate_sag_config(sag_dict,version,enable_on_vlan = True):

    output = ''

    for vlan,ip_add in sag_dict.items():
        if version == "ipv6":
            cmd = "sudo config interface ip add Vlan{} {}/64\n".format(vlan, ip_add)
        else:
            cmd = "sudo config interface ip add Vlan{} {}/24\n".format(vlan, ip_add)
        output += cmd
        if enable_on_vlan:
            cmd = "sudo config vlan static-anycast-gateway enable {}\n".format(vlan)
            output += cmd
    return output

def remove_sag_config(sag_dict,version, disable_on_vlan = True):
    output = ''
    for vlan,ip_add in sag_dict.items():
        if disable_on_vlan != True:
            cmd = "sudo config vlan static-anycast-gateway disable {}\n".format(vlan)
            output += cmd
        if version == "ipv6":
            cmd = "sudo config interface ip remove Vlan{} {}/64\n".format(vlan, ip_add)
            output += cmd
        else:
            cmd = "sudo config interface ip remove Vlan{} {}/24\n".format(vlan, ip_add)
            output += cmd
    return output

def config_sag_mac(add = True):
    if add:
        output = "sudo config static-anycast-gateway mac_address add 00:11:22:33:44:55"
    else:
        output = "sudo config static-anycast-gateway mac_address del"
    return output

def svi_config(sag_dict,version, mode = 'add'):
    output = ''

    for vlan,ip_add in sag_dict.items():
        if mode == 'del':
            if version == "ipv6":
                cmd = "sudo config interface ip remove Vlan{} {}/64\n".format(vlan, ip_add)
            else:
                cmd = "sudo config interface ip remove Vlan{} {}/24\n".format(vlan, ip_add)
        else:
            if version == "ipv6":
                cmd = "sudo config interface ip add Vlan{} {}/64\n".format(vlan, ip_add)
            else:
                cmd = "sudo config interface ip add Vlan{} {}/24\n".format(vlan, ip_add)
        output += cmd

    return output

def generate_new_v6_ip(ip_add,vlan):
    temp_list = ip_add.split(':')
    temp_list[1] = str(vlan)
    return ':'.join(temp_list)

def generate_new_v4_ip(ip_add,vlan):
    temp_list = ip_add.split('.')
    temp_list[1] = str(vlan)
    return '.'.join(temp_list)

def generate_svi_ip_sag(config,version,**kwargs):
    '''
    {'leaf0': {2: '8000:2::1', 3: '8000:3::1', 4: '8000:4::1', 5: '8000:5::1'}}
    {'leaf1': {2: '8000:2::1', 3: '8000:3::1'}}
    {'leaf2': {4: '8000:4::1', 5: '8000:5::1'}}
    {'leaf3': {2: '8000:2::1', 3: '8000:3::1', 4: '8000:4::1', 5: '8000:5::1'}}
    '''
    svi_dict ={}
    if config.get('l2vni'):
        if version == 'ipv4':
            if kwargs.get('ip_start'):
                ip_start = kwargs['ip_start']
            else:
                ip_start = "80.2.0.1"
        elif version == 'ipv6':
            if kwargs.get('ip_start'):
                ip_start = kwargs['ip_start']
            else:
                ip_start = "8000:2::1"
        else:
            st.log("unknown version")
        vlan_list = list()
        if type(config['l2vni']) == list:
            for l2vni_item in config['l2vni']:
                vlan_list.append(l2vni_item['vlan_id'])
        else:
            vlan_list = range(config['l2vni']['vlan_start_range'],
                              config['l2vni']['vlan_start_range']+config['l2vni']['count'])

        for vlan_id in vlan_list:
            if version == 'ipv4':
                new_ip = generate_new_v4_ip(ip_start,vlan_id)
            else:
                new_ip = generate_new_v6_ip(ip_start,vlan_id)
            svi_dict[vlan_id] = new_ip

    return svi_dict

def generate_sag_hosts(l2vni_intf_dict,svi_dict,version = "ipv4", custom_mac_enable = False,
                       custom_start_mac = "00:00:00:00:99:10", skip_nodes = [],
                       port_vlan_dict = {}):
    host_dict = {}
    if custom_mac_enable:
        start_mac = custom_start_mac
        temp_mac = custom_start_mac
    else:
        if version == "ipv4":
            start_mac = "00:00:00:00:04:10"
            temp_mac = "00:00:00:00:04:10"
        else:
            start_mac = "00:00:00:00:06:10"
            temp_mac = "00:00:00:00:06:10"

    '''
    svi_dict = {'leaf0': {2: '80.2.0.1', 3: '80.3.0.1', 4: '80.4.0.1', 5: '80.5.0.1'},
    'leaf1': {2: '80.2.0.1', 3: '80.3.0.1'}, 'leaf2': {4: '80.4.0.1', 5: '80.5.0.1'}}
    l2vni_intf_dict = {'leaf1': ['T1D6P1', 'T1D6P2'], 'leaf0': ['T1D5P1', 'T1D5P2'],
    'leaf3': ['T1D8P1', 'T1D8P2'], 'leaf2': ['T1D7P1', 'T1D7P2']}

    output:
    {'leaf0': {'T1D5P1': {2: {'vlan': 2, 'gateway': '80.2.0.1', 'host_ip': '80.2.0.10', 'src_mac': '00:02:00:00:00:10'},
      3: {'vlan': 3, 'gateway': '80.3.0.1', 'host_ip': '80.3.0.10', 'src_mac': '00:03:00:00:00:10'},
      4: {'vlan': 4, 'gateway': '80.4.0.1', 'host_ip': '80.4.0.10', 'src_mac': '00:04:00:00:00:10'},
        5: {'vlan': 5, 'gateway': '80.5.0.1', 'host_ip': '80.5.0.10', 'src_mac': '00:05:00:00:00:10'}},
        'T1D5P2': {2: {'vlan': 2, 'gateway': '80.2.0.1', 'host_ip': '80.2.0.20', 'src_mac': '00:02:00:00:00:11'},
        3: {'vlan': 3, 'gateway': '80.3.0.1', 'host_ip': '80.3.0.20', 'src_mac': '00:03:00:00:00:11'},
        4: {'vlan': 4, 'gateway': '80.4.0.1', 'host_ip': '80.4.0.20', 'src_mac': '00:04:00:00:00:11'},
          5: {'vlan': 5, 'gateway': '80.5.0.1', 'host_ip': '80.5.0.20', 'src_mac': '00:05:00:00:00:11'}}},
          'leaf1': {'T1D6P1': {2: {'vlan': 2, 'gateway': '80.2.0.1', 'host_ip': '80.2.0.40', 'src_mac': '00:02:00:00:00:20'},
          3: {'vlan': 3, 'gateway': '80.3.0.1', 'host_ip': '80.3.0.40', 'src_mac': '00:03:00:00:00:20'}},
          'T1D6P2': {2: {'vlan': 2, 'gateway': '80.2.0.1', 'host_ip': '80.2.0.50', 'src_mac': '00:02:00:00:00:21'},
          3: {'vlan': 3, 'gateway': '80.3.0.1', 'host_ip': '80.3.0.50', 'src_mac': '00:03:00:00:00:21'}}},
          'leaf2': {'T1D7P1': {4: {'vlan': 4, 'gateway': '80.4.0.1', 'host_ip': '80.4.0.70', 'src_mac': '00:04:00:00:00:30'},
          5: {'vlan': 5, 'gateway': '80.5.0.1', 'host_ip': '80.5.0.70', 'src_mac': '00:05:00:00:00:30'}}, 'T1D7P2':
          {4: {'vlan': 4, 'gateway': '80.4.0.1', 'host_ip': '80.4.0.80', 'src_mac': '00:04:00:00:00:31'},
            5: {'vlan': 5, 'gateway': '80.5.0.1', 'host_ip': '80.5.0.80', 'src_mac': '00:05:00:00:00:31'}}}}
    '''
    temp_inc = 9
    for node in sorted(svi_dict.keys()):
        values = svi_dict[node]
        if not node in skip_nodes:
            host_dict[node] = {}
            for item in l2vni_intf_dict[node]:
                if type(item) == dict:
                    # port channel type
                    item = item['name']
                host_dict[node][item] = {}
                for vlan, svi_ip in values.items():
                    if port_vlan_dict and vlan not in port_vlan_dict[item]:
                        continue
                    host_dict[node][item][vlan] = {}
                    host_dict[node][item][vlan]['vlan']=vlan
                    host_dict[node][item][vlan]['gateway'] = svi_ip
                    host_dict[node][item][vlan]['host_ip'] = str(ipaddress.ip_address(str(svi_ip)) + temp_inc)
                    new_mac = generate_new_mac(start_mac,vlan)
                    host_dict[node][item][vlan]['src_mac'] = new_mac
                start_mac = generate_new_mac(start_mac,inc=1)

                temp_inc+=10
            start_mac = generate_new_mac(temp_mac,inc=10)
            temp_mac = start_mac
            temp_inc+=10

    return host_dict

def generate_new_mac(start_mac,vlan = 0,inc = 0):
    desired_width = 2
    temp_list = start_mac.split(":")
    if len(str(vlan)) > 2:
        out_list = [str(vlan)[i:i+2] for i in range(0, len(str(vlan)), 2)]
        temp_list[1] = str(out_list[0]).zfill(desired_width)
        temp_list[2] = str(out_list[1]).zfill(desired_width)
        temp_list[3] = str(len(str(vlan))).zfill(desired_width)
    else:
        temp_list[1] = str(vlan).zfill(desired_width)
        temp_list[-1]= str(int(temp_list[-1])+inc).zfill(desired_width)
    return ':'.join(temp_list)

def create_topology_handles(l2vni_intf_dict):

    topo_handles_dict = {}
    for node in sorted(l2vni_intf_dict.keys()):
        port_ids = l2vni_intf_dict[node]

        topo_handles_dict[node]={}
        for port_id in port_ids:
            #create handles
            if type(port_id) == dict:
                #create lag interface
                topo_handles_dict[node][port_id['name']]={}
                topo_handles_dict[node][port_id['name']]['vport_port_ids'] = port_id['ports']
                tg_handle, handles = create_lag_handle(lag_name=port_id['name'],
                                                           ports=port_id['ports'])
                port_id = port_id['name']
                topo_handles_dict[node][port_id]['tg_handle'] = tg_handle
                topo_handles_dict[node][port_id]['port_handle'] = handles['lag_handle']
                topo_handles_dict[node][port_id]['vport_handles'] = handles['vport_handles']
                #create topology
                device_port = tg_handle.tg_topology_config(
                                            topology_name = """{} {} topology""".format(node,port_id),
                                            lag_handle = handles['lag_handle'])
            else:
                tg_handle, port_handle = tgapi.get_handle_byname(port_id)
                topo_handles_dict[node][port_id]={}
                topo_handles_dict[node][port_id]['tg_handle'] = tg_handle
                topo_handles_dict[node][port_id]['port_handle'] = port_handle
                #create topology
                device_port = tg_handle.tg_topology_config(
                                            topology_name = """{} {} topology""".format(node,port_id),
                                            port_handle = port_handle)
            topology_handle = device_port['topology_handle']
            topo_handles_dict[node][port_id]['topology_handle'] = topology_handle

    return topo_handles_dict

def create_device_groups(topo_handles_dict,host_dict,version = "ipv4"):
    '''
    device_handles = {'T1D6P1': {2: '/topology:1/deviceGroup:1', 3: '/topology:1/deviceGroup:2', 4: '/topology:1/deviceGroup:3', 5: '/topology:1/deviceGroup:4'},
    'T1D6P2': {2: '/topology:2/deviceGroup:1', 3: '/topology:2/deviceGroup:2', 4: '/topology:2/deviceGroup:3', 5: '/topology:2/deviceGroup:4'},
    'T1D5P2': {2: '/topology:4/deviceGroup:1', 3: '/topology:4/deviceGroup:2', 4: '/topology:4/deviceGroup:3', 5: '/topology:4/deviceGroup:4',
    6: '/topology:4/deviceGroup:5', 7: '/topology:4/deviceGroup:6', 8: '/topology:4/deviceGroup:7', 9: '/topology:4/deviceGroup:8'},
     'T1D5P1': {2: '/topology:3/deviceGroup:1', 3: '/topology:3/deviceGroup:2', 4: '/topology:3/deviceGroup:3', 5: '/topology:3/deviceGroup:4',
      6: '/topology:3/deviceGroup:5', 7: '/topology:3/deviceGroup:6', 8: '/topology:3/deviceGroup:7', 9: '/topology:3/deviceGroup:8'},
      'T1D8P2': {2: '/topology:6/deviceGroup:1', 3: '/topology:6/deviceGroup:2', 4: '/topology:6/deviceGroup:3', 5: '/topology:6/deviceGroup:4',
      6: '/topology:6/deviceGroup:5', 7: '/topology:6/deviceGroup:6', 8: '/topology:6/deviceGroup:7', 9: '/topology:6/deviceGroup:8'},
      'T1D8P1': {2: '/topology:5/deviceGroup:1', 3: '/topology:5/deviceGroup:2', 4: '/topology:5/deviceGroup:3', 5: '/topology:5/deviceGroup:4',
       6: '/topology:5/deviceGroup:5', 7: '/topology:5/deviceGroup:6', 8: '/topology:5/deviceGroup:7', 9: '/topology:5/deviceGroup:8'},
       'T1D7P1': {8: '/topology:7/deviceGroup:1', 9: '/topology:7/deviceGroup:2', 6: '/topology:7/deviceGroup:3', 7: '/topology:7/deviceGroup:4'},
        'T1D7P2': {8: '/topology:8/deviceGroup:1', 9: '/topology:8/deviceGroup:2', 6: '/topology:8/deviceGroup:3', 7: '/topology:8/deviceGroup:4'}}

    '''
    device_handles = {}
    ethernet_handles ={}
    idx = 0
    for node in host_dict:
        ethernet_handles[node]={}
        device_handles[node]={}
        for interface in topo_handles_dict[node]:
            if not interface in host_dict[node].keys():
                continue
            device_handles[node][interface]={}
            ethernet_handles[node][interface] = {}
            for vlan, values in host_dict[node][interface].items():
                idx += 1
                device_group = topo_handles_dict[node][interface]['tg_handle'].tg_topology_config(
                    topology_handle= topo_handles_dict[node][interface]['topology_handle'],
                    device_group_name= """{} {} vlan {} Device group #{}""".format(node, version, vlan, idx ),
                    device_group_multiplier = "1",
                    device_group_enabled= "1"
                    )
                deviceGroup_handle = device_group['device_group_handle']
                device_handles[node][interface][vlan]=deviceGroup_handle
                ###Creating ethernet stack for the Device Group###
                l2_protocol = topo_handles_dict[node][interface]['tg_handle'].tg_interface_config(
                    protocol_name= """Ethernet stack #{}""".format(idx),
                    protocol_handle= deviceGroup_handle,mtu= "1500",
                    src_mac_addr= host_dict[node][interface][vlan]['src_mac'],
                    src_mac_addr_step= "00.00.00.00.00.01",
                    vlan=1,
                    vlan_id=host_dict[node][interface][vlan]['vlan'],
                    vlan_id_step=1,
                    vlan_id_count=1
                    )
                ethernet_handle = l2_protocol['ethernet_handle']
                ethernet_handles[node][interface][vlan] = ethernet_handle
                st.log("ethernet_handle-->{}".format(ethernet_handle))
                if version == 'ipv4':
                ### Creating IPv4 Stack for the Device Group###
                    l3_protocol = topo_handles_dict[node][interface]['tg_handle'].tg_interface_config(
                        protocol_name= """{} Stack #{}""".format(version, idx),
                        protocol_handle=ethernet_handle,
                        ipv4_resolve_gateway= "1",
                        gateway= host_dict[node][interface][vlan]['gateway'],
                        gateway_step= "0.0.0.0",
                        intf_ip_addr = host_dict[node][interface][vlan]['host_ip'],
                        intf_ip_addr_step= "0.0.0.1"
                        )
                    ipv4_handle = l3_protocol['ipv4_handle']
                    st.log("ipv4_handle-->{}".format(ipv4_handle))
                else:
                    l3_protocol = topo_handles_dict[node][interface]['tg_handle'].tg_interface_config(
                        protocol_name= """{} Stack #{}""".format(version, idx),
                        protocol_handle=ethernet_handle,
                        ipv6_resolve_gateway= "1",
                        ipv6_gateway= host_dict[node][interface][vlan]['gateway'],
                        ipv6_intf_addr = host_dict[node][interface][vlan]['host_ip'],
                        )
                    ipv6_handle = l3_protocol['ipv6_handle']
                    st.log("ipv6_handle-->{}".format(ipv6_handle))
    st.wait(10)
    return device_handles,ethernet_handles

def delete_device_groups(tg_handle, device_handle):
    tg_handle.tg_topology_config(device_group_handle =device_handle, mode = 'destroy')

def start_stop_protocols(tg_handle,action, start_wait = 40, check_protocol = True):
    """
    starts or stops all protocols on tgen and checks for session status after start,
    if any sessions are down it flaps those sessions individually and checks again

    :param tg_handle: Description
    :param action: Description

    returns 0 if start/stop failed, 1 if start/stop succeeded and all sessions are up,
    2 if start/stop succeeded but some sessions were down and had to be flapped
    """
    status = 0
    action_dict = {"start":"start_all_protocols", "stop":"stop_all_protocols"}
    start_stop_protocol = tg_handle.tg_test_control(action=action_dict[action])
    if start_stop_protocol['status'] == '1':
        status = 1
    # Check to see if all sessions are up after start, if down then flap individual ones
    if check_protocol and action == "start":
        st.wait(start_wait)
        st.log('Checking protocol sessions for DOWN handles after start/stop...')
        proto_status = check_protocol_status(tg_handle)
        if not proto_status:
            status = 2
    return status

def check_protocol_status(tg_handle):
    """
    checks protocol status on tgen and if any sessions are down, it flaps those sessions and checks again

    :param tg_handle: Description
    """
    status = 1
    res = tg_handle.tg_protocol_info(handle='', mode='aggregate')
    # collect handles that report any sessions_down != '0'
    down_handles = [h for h, v in res.items() if isinstance(v, dict) and v.get('aggregate', {}).get('sessions_down', '0') != '0']

    if down_handles:
        st.log('Flapping protocol sessions for DOWN handles.')
        for hand in down_handles:
            st.log("Stopping handle ")
            tg_handle.tg_test_control(action='stop_protocol', handle=hand)
            st.wait(3)

            st.log("Starting handle")
            tg_handle.tg_test_control(action='start_protocol', handle=hand)
        st.wait(15)

        # Re-check after flaps
        res2 = tg_handle.tg_protocol_info(handle='', mode='aggregate')
        still_down = [h for h, v in res2.items()
                    if isinstance(v, dict) and v.get('aggregate', {}).get('sessions_down', '0') != '0']
        if still_down:
            st.error("After flap, some sessions are still DOWN")
            status = 0
        else:
            st.log('All protocol sessions UP after flap.')
    else:
        st.log('No DOWN protocol sessions detected.')
    return status

def find_l2_traffic_endpoints(host_info_dict):
    end_point_dict ={}
    #T1D5P1
    leaf0_interface_list = list(host_info_dict['leaf0'].keys())
    for item in leaf0_interface_list:
        if "P1" in item:
            leaf0_ref_interface = item
    leaf0_ref_vlan_list = host_info_dict['leaf0'][leaf0_ref_interface].keys()
    i = 1
    for node, interfaces in host_info_dict.items():
        for interface,values in interfaces.items():
            if interface != leaf0_ref_interface:
                for vlan in leaf0_ref_vlan_list:
                    if vlan in list(values.keys()):
                        traffic_item = "traffic_item_"+str(i)
                        end_point_dict[traffic_item] = {}
                        end_point_dict[traffic_item]["dir"] = str(vlan)+"-->"+str(values[vlan]['vlan'])
                        end_point_dict[traffic_item]['src_vlan'] = vlan
                        end_point_dict[traffic_item]["src_int"] = leaf0_ref_interface
                        end_point_dict[traffic_item]["src_node"] = 'leaf0'
                        end_point_dict[traffic_item]['dst_vlan'] = vlan
                        end_point_dict[traffic_item]["dst_int"] = interface
                        end_point_dict[traffic_item]["dst_node"] = node
                        i+=1
    return end_point_dict

def find_l3_traffic_endpoints(host_info_dict, vrf_vlan_dict = {"1":[2,3],"2":[4,5],"3":[6,7],"4":[8,9]}):
    '''
    output:
    {'traffic_item_1': {'dir': '2-->3', 'src_vlan': 2, 'src_int': 'T1D5P1', 'dst_vlan': 3, 'dst_int': 'T1D6P1'},
    'traffic_item_2': {'dir': '3-->2', 'src_vlan': 3, 'src_int': 'T1D5P1', 'dst_vlan': 2, 'dst_int': 'T1D6P1'},
    'traffic_item_3': {'dir': '4-->5', 'src_vlan': 4, 'src_int': 'T1D5P1', 'dst_vlan': 5, 'dst_int': 'T1D6P1'},
    'traffic_item_4': {'dir': '5-->4', 'src_vlan': 5, 'src_int': 'T1D5P1', 'dst_vlan': 4, 'dst_int': 'T1D6P1'},
    'traffic_item_5': {'dir': '2-->3', 'src_vlan': 2, 'src_int': 'T1D5P1', 'dst_vlan': 3, 'dst_int': 'T1D6P2'},
    'traffic_item_6': {'dir': '3-->2', 'src_vlan': 3, 'src_int': 'T1D5P1', 'dst_vlan': 2, 'dst_int': 'T1D6P2'},
    'traffic_item_7': {'dir': '4-->5', 'src_vlan': 4, 'src_int': 'T1D5P1', 'dst_vlan': 5, 'dst_int': 'T1D6P2'},
    'traffic_item_8': {'dir': '5-->4', 'src_vlan': 5, 'src_int': 'T1D5P1', 'dst_vlan': 4, 'dst_int': 'T1D6P2'},
    'traffic_item_9': {'dir': '2-->3', 'src_vlan': 2, 'src_int': 'T1D5P1', 'dst_vlan': 3, 'dst_int': 'T1D5P2'},
    'traffic_item_10': {'dir': '3-->2', 'src_vlan': 3, 'src_int': 'T1D5P1', 'dst_vlan': 2, 'dst_int': 'T1D5P2'},
    'traffic_item_11': {'dir': '4-->5', 'src_vlan': 4, 'src_int': 'T1D5P1', 'dst_vlan': 5, 'dst_int': 'T1D5P2'},
    'traffic_item_12': {'dir': '5-->4', 'src_vlan': 5, 'src_int': 'T1D5P1', 'dst_vlan': 4, 'dst_int': 'T1D5P2'},
    'traffic_item_13': {'dir': '6-->7', 'src_vlan': 6, 'src_int': 'T1D5P1', 'dst_vlan': 7, 'dst_int': 'T1D5P2'},
    'traffic_item_14': {'dir': '7-->6', 'src_vlan': 7, 'src_int': 'T1D5P1', 'dst_vlan': 6, 'dst_int': 'T1D5P2'},
    'traffic_item_15': {'dir': '8-->9', 'src_vlan': 8, 'src_int': 'T1D5P1', 'dst_vlan': 9, 'dst_int': 'T1D5P2'},
    'traffic_item_16': {'dir': '9-->8', 'src_vlan': 9, 'src_int': 'T1D5P1', 'dst_vlan': 8, 'dst_int': 'T1D5P2'},
    'traffic_item_17': {'dir': '6-->7', 'src_vlan': 6, 'src_int': 'T1D5P1', 'dst_vlan': 7, 'dst_int': 'T1D8P2'},
    'traffic_item_18': {'dir': '7-->6', 'src_vlan': 7, 'src_int': 'T1D5P1', 'dst_vlan': 6, 'dst_int': 'T1D8P2'},
    'traffic_item_19': {'dir': '8-->9', 'src_vlan': 8, 'src_int': 'T1D5P1', 'dst_vlan': 9, 'dst_int': 'T1D8P2'},
    'traffic_item_20': {'dir': '9-->8', 'src_vlan': 9, 'src_int': 'T1D5P1', 'dst_vlan': 8, 'dst_int': 'T1D8P2'},
    'traffic_item_21': {'dir': '6-->7', 'src_vlan': 6, 'src_int': 'T1D5P1', 'dst_vlan': 7, 'dst_int': 'T1D8P1'},
    'traffic_item_22': {'dir': '7-->6', 'src_vlan': 7, 'src_int': 'T1D5P1', 'dst_vlan': 6, 'dst_int': 'T1D8P1'},
    'traffic_item_23': {'dir': '8-->9', 'src_vlan': 8, 'src_int': 'T1D5P1', 'dst_vlan': 9, 'dst_int': 'T1D8P1'},
    'traffic_item_24': {'dir': '9-->8', 'src_vlan': 9, 'src_int': 'T1D5P1', 'dst_vlan': 8, 'dst_int': 'T1D8P1'},
    'traffic_item_25': {'dir': '6-->7', 'src_vlan': 6, 'src_int': 'T1D5P1', 'dst_vlan': 7, 'dst_int': 'T1D7P1'},
    'traffic_item_26': {'dir': '7-->6', 'src_vlan': 7, 'src_int': 'T1D5P1', 'dst_vlan': 6, 'dst_int': 'T1D7P1'},
    'traffic_item_27': {'dir': '8-->9', 'src_vlan': 8, 'src_int': 'T1D5P1', 'dst_vlan': 9, 'dst_int': 'T1D7P1'},
    'traffic_item_28': {'dir': '9-->8', 'src_vlan': 9, 'src_int': 'T1D5P1', 'dst_vlan': 8, 'dst_int': 'T1D7P1'},
    'traffic_item_29': {'dir': '6-->7', 'src_vlan': 6, 'src_int': 'T1D5P1', 'dst_vlan': 7, 'dst_int': 'T1D7P2'},
    'traffic_item_30': {'dir': '7-->6', 'src_vlan': 7, 'src_int': 'T1D5P1', 'dst_vlan': 6, 'dst_int': 'T1D7P2'},
    'traffic_item_31': {'dir': '8-->9', 'src_vlan': 8, 'src_int': 'T1D5P1', 'dst_vlan': 9, 'dst_int': 'T1D7P2'},
    'traffic_item_32': {'dir': '9-->8', 'src_vlan': 9, 'src_int': 'T1D5P1', 'dst_vlan': 8, 'dst_int': 'T1D7P2'}}

    '''
    temp_dict = {}
    leaf0_interface_list = list(host_info_dict['leaf0'].keys())
    for item in leaf0_interface_list:
        if "P1" in item:
            leaf0_ref_interface = item
    for node, interfaces in host_info_dict.items():
        for interface,int_vlan_attr in interfaces.items():
            temp_dict[interface]={'node': node, 'vrf': {}}
            for vrf, vlan_list in vrf_vlan_dict.items():
                temp_dict[interface]['vrf'][vrf] = []
                for vlan in vlan_list:
                    if int_vlan_attr.get(vlan):
                        temp_dict[interface]['vrf'][vrf].append(vlan)
                if len(temp_dict[interface]['vrf'][vrf]) == 0:
                    temp_dict[interface]['vrf'].pop(vrf)
    l3_endpoint_dict = {}
    def find_pair(src_vlans,dst_vlans):
        pair_dict = {}
        i=1
        for src_vlan in src_vlans:
            for dst_vlan in dst_vlans:
                if src_vlan != dst_vlan:
                    pair_dict[i] = (src_vlan,dst_vlan)
                    i+=1
        return pair_dict
    i=1
    for interface, val in temp_dict.items():
        dst_node = val['node']
        vrf_dict = val['vrf']
        if interface != leaf0_ref_interface:
            for vrf,vlans in vrf_dict.items():
                pair_dict = find_pair(temp_dict[leaf0_ref_interface]['vrf'][vrf],vlans)
                for cntr, vlan_pair in pair_dict.items():
                    traffic_item = "traffic_item_"+str(i)
                    l3_endpoint_dict[traffic_item] = {}
                    l3_endpoint_dict[traffic_item]["dir"] = str(vlan_pair[0])+"-->"+str(vlan_pair[1])
                    l3_endpoint_dict[traffic_item]['src_vlan'] = vlan_pair[0]
                    l3_endpoint_dict[traffic_item]["src_int"] = leaf0_ref_interface
                    l3_endpoint_dict[traffic_item]["src_node"] = 'leaf0'
                    l3_endpoint_dict[traffic_item]["src_vrf"] = vrf
                    l3_endpoint_dict[traffic_item]['dst_vlan'] = vlan_pair[1]
                    l3_endpoint_dict[traffic_item]["dst_int"] = interface
                    l3_endpoint_dict[traffic_item]["dst_node"] = dst_node
                    l3_endpoint_dict[traffic_item]["dst_vrf"] = vrf
                    i+=1
    return l3_endpoint_dict

def create_traffic_item(device_handles, endpoints, topo_handles, transmit_mode="single_burst",
                        version = "ipv4", udp_header = False, multi_dst = None, name_prfx='TI',
                        circuit_type='default', rx_all_ports=False,
                        rate_percent=0, rate_bps=0,  pkts_per_burst=0, frame_size=0, bidirectional=1,
                        priority_val=None, pfc_queue_val=None):
    '''

    Example: endpoints for bum traffic
    {'traffic_item_T1D5P1_4':
    {'dst_int': 'PortChannel3_D8D7', 'dst_node': 'leaf2', 'dst_mac': '00:99:00:00:00:99',
    'dst_vlan': 2, 'dst_vrf': 101,
    'src_vlan': 2, 'src_node': 'leaf0', 'src_int': 'T1D5P1', 'src_mac': '00:02:00:00:04:10',
    'src_vrf': 101},
    'traffic_item_T1D5P1_3':
    {'dst_int': 'T1D7P1', 'dst_node': 'leaf2', 'dst_mac': '00:99:00:00:00:99',
    'dst_vlan': 2, 'dst_vrf': 101,
    'src_vlan': 2, 'src_node': 'leaf0', 'src_int': 'T1D5P1', 'src_mac': '00:02:00:00:04:10',
    'src_vrf': 101},
    }
    '''
    dut_type = check_hw_or_sim(st.get_dut_names()[0])
    if dut_type == 'sim':
        rate = 0.01
        ppb = 100
    else:
        rate = 10
        ppb = 1000
        if rate_percent:
            rate = rate_percent
        if pkts_per_burst:
            ppb = pkts_per_burst
    frame = 500
    if frame_size:
        frame = frame_size

    port_handles = {}
    all_handles = []
    for node, interfaces in topo_handles.items():
        for interface,values in interfaces.items():
            port_handles[interface] =values
            all_handles.append(values['port_handle'])

    stream_handles = {}
    traffic_item_list = natsort.natsorted(set(list(endpoints.keys())))
    i=1
    multi_pointed_traffic_items = list()
    for traffic_item in traffic_item_list:
        if traffic_item in multi_pointed_traffic_items:
            # this traffic item has been combined with another traffic
            # item with multiple end points
            continue

        name = '{}-{}:'.format(name_prfx,version)
        #name += '{}_'.format(endpoints[traffic_item]['src_node'])
        name += '{}'.format(endpoints[traffic_item]['src_int'])
        if endpoints[traffic_item].get('src_vrf'):
            name += '_vrf{}'.format(endpoints[traffic_item]['src_vrf'])
        name += '_vlan{}--'.format(endpoints[traffic_item]['src_vlan'])

        if circuit_type == 'raw':
            emulation_src_handle = topo_handles[endpoints[traffic_item]['src_node']][endpoints[traffic_item]['src_int']]['port_handle']
        else:
            emulation_src_handle = device_handles[endpoints[traffic_item]['src_int']][endpoints[traffic_item]['src_vlan']]
        tg_handle = port_handles[endpoints[traffic_item]['src_int']]['tg_handle']
        port_handle = port_handles[endpoints[traffic_item]['src_int']]['port_handle']
        if multi_dst:
            dst_vlan = list()
            dst_vrf = list()
            dst_node = list()
            dst_int = list()
            emulation_dst_handle = list()
            emulation_dst_port = list()
            for sim_traffic_item in traffic_item_list:
                flag = False
                if multi_dst == 'vlan' and endpoints[sim_traffic_item]['dst_vlan'] == endpoints[traffic_item]['dst_vlan']:
                    dst_vlan = [str(endpoints[sim_traffic_item]['dst_vlan'])]
                    flag = True
                elif multi_dst == 'vrf' and endpoints[sim_traffic_item]['dst_vrf'] == endpoints[traffic_item]['dst_vrf'] and \
                                             endpoints[sim_traffic_item]['src_vlan'] == endpoints[traffic_item]['src_vlan']:
                    dst_vrf = [str(endpoints[sim_traffic_item]['dst_vrf'])]
                    dst_vlan.append(str(endpoints[sim_traffic_item]['dst_vlan']))
                    flag = True

                if flag:
                    multi_pointed_traffic_items.append(sim_traffic_item)
                    if circuit_type == 'raw':
                        dst_hdl = topo_handles[endpoints[sim_traffic_item]['dst_node']][endpoints[sim_traffic_item]['dst_int']]['port_handle']
                    else:
                        dst_hdl = device_handles[endpoints[sim_traffic_item]['dst_int']][endpoints[sim_traffic_item]['dst_vlan']]
                    emulation_dst_handle.append(dst_hdl)
                    emulation_dst_port.append((endpoints[sim_traffic_item]['dst_int'], dst_hdl))
                    dst_int.append(str(endpoints[sim_traffic_item]['dst_int']))
                    dst_node.append(str(endpoints[sim_traffic_item]['dst_node']))

            dst_int = '_'.join(dst_int)
            name += '{}'.format(dst_int)
            if dst_vrf:
                dst_vrf = '_'.join(dst_vrf)
                name += '_vrf{}'.format(dst_vrf)
        else:
            if circuit_type == 'raw':
                emulation_dst_handle = topo_handles[endpoints[traffic_item]['dst_node']][endpoints[traffic_item]['dst_int']]['port_handle']
            else:
                emulation_dst_handle = device_handles[endpoints[traffic_item]['dst_int']][endpoints[traffic_item]['dst_vlan']]
            emulation_dst_port = [(endpoints[traffic_item]['dst_int'], emulation_dst_handle)]
            #name += '{}_'.format(endpoints[traffic_item]['dst_node'])
            name += '{}'.format(endpoints[traffic_item]['dst_int'])
            if endpoints[traffic_item].get('dst_vrf'):
                name += '_vrf{}'.format(endpoints[traffic_item]['dst_vrf'])
            name += '_vlan{}'.format(endpoints[traffic_item]['dst_vlan'])

        kwargs = {
            'name' : name,
            'mode': 'create',
            'bidirectional': bidirectional,
            'transmit_mode': transmit_mode,
            'pkts_per_burst': ppb,
            'rate_percent': rate,
            'circuit_endpoint_type': version,
            'frame_size': frame,
            'emulation_src_handle': emulation_src_handle,
            'emulation_dst_handle': emulation_dst_handle,
            'track_by':  'traffic_item',
        }

        if rate_bps:
            kwargs.pop('rate_percent')
            kwargs['rate_bps'] = rate_bps

        if rx_all_ports:
            kwargs['emulation_dst_handle'] = list()
            for dst_handle in all_handles:
                if not dst_handle == kwargs['emulation_src_handle']:
                    kwargs['emulation_dst_handle'].append(dst_handle)

        if circuit_type == 'raw':
            kwargs['circuit_type'] = 'raw'
            kwargs['mac_src'] = endpoints[traffic_item]['src_mac']
            kwargs['mac_dst'] = endpoints[traffic_item]['dst_mac']
            kwargs['vlan_id'] = endpoints[traffic_item]['dst_vlan']
            kwargs['src_dest_mesh'] ='one_to_one'
            kwargs['track_by'] = 'endpoint_pair'

        if udp_header:
            kwargs['l4_protocol'] ='udp'
        if transmit_mode == "single_burst" or transmit_mode == "continuous":
            kwargs['transmit_mode'] = transmit_mode
        else:
            #add continous mode support
            st.log("Unknown transmit type")
            return stream_handles

        stream = tg_handle.tg_traffic_config(**kwargs)

        if priority_val:
            ixNet = get_ixnet()
            streamname = stream['stream_id']
            trafficitem = ixNet.getFilteredList('/traffic', 'trafficItem', '-name', streamname)[0]
            confElement = ixNet.getList(trafficitem, 'configElement')[0]
            if version == 'ipv4':
                stackIP = ixNet.getFilteredList(confElement, 'stack', '-stackTypeId', 'ipv4')[0]
                priority_field = 'ipv4.header.priority.raw'
            else:
                stackIP = ixNet.getFilteredList(confElement, 'stack', '-stackTypeId', 'ipv6')[0]
                priority_field = 'ipv6.header.versionTrafficClassFlowLabel.trafficClass'

            priority = ixNet.getFilteredList(stackIP, 'field', '-fieldTypeId', priority_field)[0]
            ixNet.setMultiAttribute(priority, '-singleValue', '{}'.format(priority_val), '-optionalEnabled', 'true', '-activeFieldChoice', 'true')
            ixNet.commit()
            st.log("Set priority to {} for stream {}".format(priority, name))

        if pfc_queue_val:
            ixNet = get_ixnet()
            streamname = stream['stream_id']
            trafficitem = ixNet.getFilteredList('/traffic', 'trafficItem', '-name', streamname)[0]
            confElement = ixNet.getList(trafficitem, 'configElement')[0]
            eth_stack = ixNet.getFilteredList(confElement, 'stack', '-stackTypeId', 'ethernet')[0]
            pfc_field = ixNet.getFilteredList(eth_stack, 'field', '-displayName', 'PFC Queue')[0]
            ixNet.setMultiAttribute(pfc_field, '-singleValue', '{}'.format(pfc_queue_val), '-optionalEnabled', 'true', '-activeFieldChoice', 'true')

            ixNet.commit()
            st.log("Set pfc queue value to {} for stream {}".format(pfc_queue_val, name))

        stream_id = stream["stream_id"]
        stream_handles[i] = {}
        stream_handles[i]['stream_id'] = stream_id
        stream_handles[i]['tg_handle'] = tg_handle
        stream_handles[i]['port_handle'] = port_handle
        stream_handles[i]['dst_ports'] = emulation_dst_port
        i+=1
        st.wait(1)
    return stream_handles

def delete_traffic_item(tg_handle, stream_handle):
    if type(stream_handle) == dict:
        for cntr, streamh in stream_handle.items():
            tg_handle.tg_traffic_config(mode = 'remove', stream_id = streamh['stream_id'])

    else:
        tg_handle.tg_traffic_config(mode = 'remove', stream_id = stream_handle)

def check_traffic(streams_info, regenerate_traffic_items=False, mode='traffic_item', action='default',
                  stop_start_protocols=True, check_protocol=True, stop_proto_wait=15, start_proto_wait=15, min_perc=99.8, max_perc=100.2 ):
    '''
    Author:Ramsiddarth Ragurajan (rraguraj@cisco.com)
    acions : start/stop/check/default(does start->stop->check)/start_check(start and check without stopping)

    '''
    flag = True
    stream_list = []
    line = '-'*80
    for item , values in streams_info.items():
        if values.get('verify_enabled', True) and values.get('stream_id'):
            stream_list.append(values['stream_id'])
    tg_handle = streams_info[item]['tg_handle']
    ###Enable streams
    if not ('check' in action or action == 'stop'):
        tg_handle.tg_traffic_config(mode = 'enable', stream_id = stream_list)

    ###stop/start all protocols###
    if 'start' in action  or action == 'default':
        start_proto = stop_proto = False
        if type(stop_start_protocols) == bool:
            start_proto = stop_proto = stop_start_protocols
        elif type(stop_start_protocols) == str and stop_start_protocols.lower() == 'start_only':
            stop_proto = False
            start_proto = True

        if stop_proto:
            start_stop_protocols(tg_handle,'stop')
            st.wait(stop_proto_wait)
        if start_proto:
            res = start_stop_protocols(tg_handle,'start', start_wait=start_proto_wait,
                                 check_protocol=check_protocol)
            if res == 0:
                st.log('Could not start protocol sessions')
            elif res == 2:
                st.error("Some sessions are DOWN")
            else:
                st.log('All protocol sessions UP')
            check_protocol = False
            st.wait(start_proto_wait)
        if check_protocol:
            if check_protocol_status(tg_handle):
                st.log('All protocol sessions UP')
            else:
                st.error("Some sessions are DOWN")

        ###start traffic###
        if regenerate_traffic_items and action != 'check':
            tg_handle.tg_traffic_control(action='regenerate', stream_handle=stream_list)
            tg_handle.tg_traffic_control(action='apply', stream_handle=stream_list)
            st.wait(10)

        tg_handle.tg_traffic_control(action='run', stream_handle=stream_list)
        st.wait(15)

    if action == 'start':
        return flag

    ###Stop Traffic###
    if not 'check' in action :
        tg_handle.tg_traffic_control(action='stop', stream_handle=stream_list, max_wait_timer = '30')
        st.wait(10)

    if action == 'stop':
        return flag

    traffic_stat = tg_handle.tg_traffic_stats(mode= mode, streams=stream_list)
    ###Disable streams .
    if not 'check' in action :
        tg_handle.tg_traffic_config(mode = 'disable', stream_id = stream_list)

    if mode == 'traffic_item':
        row_format = '|{:20}|{:20}|{:20}|{:15}|'
        for stream_id in traffic_stat['traffic_item'].keys():
            if not stream_id.startswith('TI'): continue

            st.banner("TRAFFIC ITEM {}".format(stream_id))
            st.log(line)
            st.log(row_format.format('Expected Rx', 'Actual Rx', '%', 'Result'))
            st.log(row_format.format('', '',
                                     '({}%-{}%)'.format(str(min_perc),str(max_perc)), ''))
            st.log(line)
            exp_rx = int(traffic_stat['traffic_item'][stream_id]['tx']['total_pkts'])
            rx = int(traffic_stat['traffic_item'][stream_id]['rx']['total_pkts'])
            if exp_rx == 0:
                st.log(row_format.format(str(exp_rx), str(rx), '~', 'FAIL'))
                st.log(line)
                st.log("TRAFFIC ITEM {} FAILED, no traffic was sent".format(stream_id))
                flag = False
                continue
            perc = rx / float(exp_rx) * 100
            if perc > min_perc and perc < max_perc:
                st.log(row_format.format(str(exp_rx), str(rx),
                                         '{:.2f}'.format(perc), 'PASS'))
                st.log(line)
                st.log("TRAFFIC ITEM {} PASSED".format(stream_id))
            else:
                st.log(row_format.format(str(exp_rx), str(rx),
                                         '{:.2f}'.format(perc), 'FAIL'))
                st.log(line)
                st.log("TRAFFIC ITEM {} FAILED".format(stream_id))
                flag = False

    elif mode == 'flow':
        row_format = '|{:19}|{:15}|{:15}|{:15}|{:10}|'
        for item , stream_info in streams_info.items():
            if not stream_info.get('stream_id'): continue
            stream_id = stream_info['stream_id']
            if not stream_id.startswith('TI'): continue

            stream_result=True
            st.banner("TRAFFIC ITEM {}".format(stream_id))
            st.log(line)
            st.log(row_format.format('Port', 'Expected Rx' , 'Actual Rx', '%', 'Result'))
            st.log(row_format.format('', '', '',
                                     '({}%-{}%)'.format(str(min_perc),str(max_perc)), ''))
            st.log(line)
            for flow_id, flow_info in traffic_stat['flow'].items():
                port,flow_name = flow_info['flow_name'].split(' ')
                if stream_id == flow_name:
                    rx = int(flow_info['rx']['total_pkts'])
                    for dst_int,dst_handle in stream_info['dst_ports']:
                        if port == dst_int or port == dst_handle:
                            exp_rx = int(flow_info['tx']['total_pkts'])
                            if exp_rx == 0:
                                perc = '~'
                                result = False
                            else:
                                perc = rx / float(exp_rx) * 100
                                result = perc > min_perc and perc < max_perc
                                perc = '{:.2f}'.format(perc)
                            break
                    else:
                        exp_rx = 0
                        if rx == exp_rx:
                            perc = '100.00'
                            result = True
                        else:
                            perc = '~'
                            result = False

                    if result:
                        st.log(row_format.format(port, str(exp_rx), str(rx), perc , 'PASS'))
                    else:
                        st.log(row_format.format(port, str(exp_rx), str(rx), perc, 'FAIL'))
                        stream_result = False
            if stream_result:
                st.log(line)
                st.log("TRAFFIC ITEM {} PASSED".format(stream_id))
            else:
                st.log(line)
                st.log("TRAFFIC ITEM {} FAILED".format(stream_id))
                flag = False

    #streams_info['traffic_check_result'] = flag
    #streams_info['traffic_check_stats'] = traffic_stat
    return flag

def create_lag_handle(lag_name, ports):
    lag_vport_list = list()
    port_list = list()
    for port in ports:
        tg, port_handle = tgapi.get_handle_byname(port)
        port_list.append(port_handle)
        vporthandle_status = tg.tg_convert_porthandle_to_vport(port_handle=port_handle)
        vport_handle = vporthandle_status['handle'].split('-')[-1]
        lag_vport_list.append(vport_handle)

    st.log("Creating Lag with ports {}".format(port_list))
    random_bytes = os.urandom(3)
    random_string = ':'.join(['{:02x}'.format(b) for b in random_bytes])
    system_id = "00:00:00:" + random_string
    _result_ = tg.tg_emulation_lag_config( mode= "create", port_handle=lag_vport_list, active= "1",
                                          lag_name= """{}""".format(lag_name),
                                          lacp_actor_system_id= system_id,
                                          lacp_send_marker_req_on_lag_change= "0",
                                          protocol_type= "lag_port_lacp"
                                          )
    _result_['vport_handles'] = lag_vport_list
    return (tg , _result_)

def check_hw_or_sim(node):
    dut_type = ""
    cmd_output = st.config(node,"cat /proc/cpuinfo | grep '^model name.: VXR$'")
    try:
        if 'VXR' in str(cmd_output.encode('ascii','ignore')):
            dut_type = "sim"
        else:
            dut_type = "hw"
    except Exception:
        dut_type = "hw"
    return dut_type

def clear_counters(nodes):
    for node in nodes:
        st.config(node, "sonic-clear counters")
        st.config(node, "sonic-clear tunnelcounters")

def show_counters(nodes):
    for node in nodes:
        st.log(st.config(node, " show int counters"))
        st.log(st.config(node, " show vxlan counters"))

def get_cli_out(nodes):
    #sonic
    cmd_list_1 = ["show interfaces status",
                  "show bfd summary",
                  "show mac",
                  "show arp",
                  "show nd",
                  "show vlan brief",
                  "show ip int",
                  "show int portchannel",
                  "show vxlan tunnel",
                  "show vxlan remotemac all",
                  "show vxlan remotevtep",
                  "show vrf",
                  "show ipv6 route vrf all",
                  "show ip route vrf all"]
    #vtysh
    cmd_list_2 = ["do show bgp summary",
                  "do show bgp l2vpn evpn route type 1",
                  "do show bgp l2vpn evpn route type 2",
                  "do show bgp l2vpn evpn route type 3",
                  "do show bgp l2vpn evpn route type 4",
                  "do show bgp l2vpn evpn route type 5"]

    for node in nodes:
        for item in cmd_list_1:
            st.config(node, item)
        for item in cmd_list_2:
            st.config(node, item, type='vtysh', skip_error_check=True)

def delete_vrf(node, vrf_id, only_vtysh=False):
    ##vtysh
    #find vni mapping
    cli_output = st.show(node, "show vxlan vrfvnimap", skip_tmpl=True)
    parsed_output = st.parse_show(node, "show vxlan vrfvnimap",cli_output, "show_vxlan_vrfvnimap.tmpl")
    ref_vni = ""
    as_num = generate_bgp_underlay_info()[node]['as_num']
    for item in parsed_output:
        if item['vrf'] == vrf_id:
            ref_vni = item['vni']
    cmd = "vrf {}\n".format(vrf_id)
    cmd += "no vni {}\n".format(ref_vni)
    cmd += 'no router bgp {} vrf {}\n'.format(as_num, vrf_id)
    cmd += 'exit\n'
    st.config(node, cmd, type='vtysh', skip_error_check=True)

    if only_vtysh:
        st.log("Only done in vtysh config")
        return None

    ##sonic
    #find interface mapping for vrf and unbind
    cli_output = st.show(node, "show vrf", skip_tmpl=True)
    parsed_output = st.parse_show(node, "show vrf",cli_output, "show_vrf.tmpl")
    for item in parsed_output:
        if item['vrfname'] == vrf_id:
            interface_list = item['interfaces']
    for interface in interface_list:
        vrf_obj.bind_vrf_interface(dut = node, vrf_name = vrf_id, intf_name =interface, config = 'no')
    out = vrf_obj.config_vrf(dut = node, vrf_name = vrf_id, config = 'no')
    return out

def bgp_vrf_config(node, vrf):
    output = ""
    as_num = generate_bgp_underlay_info()[node]['as_num']
    vni = 5000 + int(vrf.split("Vrf")[1])
    output += 'router bgp {} vrf {}\n'.format(as_num, vrf)
    output += 'address-family ipv4 unicast\n'
    output += 'redistribute connected\n'
    output += 'exit-address-family\n'
    output += 'address-family ipv6 unicast\n'
    output += 'redistribute connected\n'
    output += 'exit-address-family\n'
    output += 'address-family l2vpn evpn\n'
    output += 'advertise ipv4 unicast\n'
    output += 'advertise ipv6 unicast\n'
    output += 'exit-address-family\n'
    output += 'exit\n'
    output += 'vrf {}\n'.format(vrf)
    output += 'vni {}\n'.format(vni)
    output += 'end\n'
    output += 'exit\n'
    return output

def get_expected_bum_endpoints(vlan_list, vars=None):
    '''
    Author:Ramsiddarth Ragurajan (rraguraj@cisco.com)

    Number of tgen ports expected to receive the BUM traffic flooded from the
    reference port, per vlan. A port only receives the flood when its leaf has
    that vlan configured, and the source port itself is not a receiver.
    4s4l: {2: 5, 4: 5, 6: 5, 8: 5}, 2s2l and 2l: {2: 3, 4: 3, 6: 3, 8: 3}
    '''
    if not vars:
        vars = st.get_testbed_vars()
    vlan_range = get_l2vlan_ranges()
    leaf_nodes = sorted(vlan_range.keys())
    ref_leaf = leaf_nodes[0]
    l2vni_intf_dict = get_interfaces(vars, leaf_nodes, 'l2vni')
    endpoints = {}
    for vlan in vlan_list:
        no_of_ports = 0
        for node in leaf_nodes:
            if vlan in vlan_range[node]:
                no_of_ports += len(l2vni_intf_dict[node])
        if vlan in vlan_range[ref_leaf]:
            no_of_ports -= 1
        endpoints[vlan] = no_of_ports
        st.log('Vlan {} BUM traffic is expected on {} tgen port(s)'.format(vlan, no_of_ports))
    return endpoints

def generate_bum_handles(bum_info, svi_info, transmit_mode="single_burst", ip_version="ipv4", vars=None):
    bum_handles = {}
    bum_handles['tg_handle'] = bum_info['tg_handle']
    bum_handles['port_handle'] = bum_info['port_handle']
    dut_type = check_hw_or_sim(st.get_dut_names()[0])
    if dut_type == 'sim':
        rate_percent = 0.01
        pkts_per_burst = 100
        transmit_mode = 'single_burst'
    else:
        rate_percent = 1
        pkts_per_burst = 1000
    config_dict = get_cfg_dict()
    vlan_start_range = config_dict['leaf0']['l2vni']['vlan_start_range']
    count = config_dict['leaf0']['l2vni']['count']
    bum_dict = {
        "unknown": "00:99:00:00:00:99",
        "broadcast": "ff:ff:ff:ff:ff:ff",
        "multicast": "01:00:5e:44:44:44",
    }
    vlan_list = list(range(vlan_start_range, (count + vlan_start_range), 2))
    expected_endpoints = get_expected_bum_endpoints(vlan_list, vars=vars)
    if transmit_mode == "single_burst" and ip_version == "ipv4":
        for vlan in vlan_list:
            bum_handles[vlan] = {}
            for bum_type, value in bum_dict.items():
                bum_handles[vlan][bum_type] = {}
                stream = bum_info['tg_handle'].tg_traffic_config(
                    port_handle=bum_info['port_handle'],
                    port_handle2=bum_info['dst_port_handles'],
                    mode='create',
                    transmit_mode=transmit_mode,
                    pkts_per_burst=pkts_per_burst,
                    rate_percent=rate_percent,
                    circuit_endpoint_type='ethernet_vlan',
                    frame_size=1000,
                    mac_src=svi_info[vlan]['src_mac'],
                    mac_dst=value,
                    vlan_id=vlan,
                )
                bum_handles[vlan][bum_type]['stream_id'] = stream["stream_id"]
                bum_handles[vlan][bum_type]['expected_endpoints'] = expected_endpoints[vlan]
    return bum_handles

def check_bum_traffic(streams, regenerate_traffic_items = False):
    '''
    Author:Ramsiddarth Ragurajan (rraguraj@cisco.com)
    {2: {'broadcast': {'stream_id': 'TI48-HLTAPI_TRAFFICITEM_540'}, 'unknown': {'stream_id': 'TI49-HLTAPI_TRAFFICITEM_540'},
    'multicast': {'stream_id': 'TI50-HLTAPI_TRAFFICITEM_540'}}, 4: {'broadcast': {'stream_id': 'TI51-HLTAPI_TRAFFICITEM_540'},
    'unknown': {'stream_id': 'TI52-HLTAPI_TRAFFICITEM_540'}, 'multicast': {'stream_id': 'TI53-HLTAPI_TRAFFICITEM_540'}},
    6: {'broadcast': {'stream_id': 'TI54-HLTAPI_TRAFFICITEM_540'}, 'unknown': {'stream_id': 'TI55-HLTAPI_TRAFFICITEM_540'},
    'multicast': {'stream_id': 'TI56-HLTAPI_TRAFFICITEM_540'}}, 8: {'broadcast': {'stream_id': 'TI57-HLTAPI_TRAFFICITEM_540'},
    'unknown': {'stream_id': 'TI58-HLTAPI_TRAFFICITEM_540'}, 'multicast': {'stream_id': 'TI59-HLTAPI_TRAFFICITEM_540'}}, 'port_handle': '1/1/1', 'tg_handle': <spytest.tgen.tg.TGIxia object at 0x7ff4c3077d10>}
    '''
    flag = True
    stream_list = []
    #no of endpoints expected to receive the flood, keyed by stream
    expected_endpoints = {}
    streams_info = streams
    tg_handle = streams_info['tg_handle']
    port_handle = streams_info['port_handle']
    for vlan , values in streams_info.items():
        if vlan  != 'port_handle' and vlan != 'tg_handle':
            for traffic_type, handles in values.items():
                stream_list.append(handles['stream_id'])
                expected_endpoints[handles['stream_id']] = handles['expected_endpoints']
    ###stop/start all protocols###
    start_stop_protocols(tg_handle,'stop')
    st.wait(15)
    start_stop_protocols(tg_handle,'start')
    st.wait(15)
    ###start traffic###
    if regenerate_traffic_items:
        tg_handle.tg_traffic_control(action='regenerate', stream_handle=stream_list)
        tg_handle.tg_traffic_control(action='apply', stream_handle=stream_list)
        st.wait(10)
    tg_handle.tg_traffic_control(action='run', stream_handle=stream_list)
    st.wait(30)
    ###Stop Traffic###
    tg_handle.tg_traffic_control(action='stop', stream_handle=stream_list)
    st.wait(30)
    for traffic_item in stream_list:

        traffic_stat = tgapi.get_traffic_stats(tg_handle, mode='streams', port_handle=port_handle, direction='tx', stream_handle=traffic_item)
        expected_no_of_endpoints = expected_endpoints[traffic_item]
        st.banner("BUM TRAFFIC ITEM {}".format(traffic_item))
        st.log("Received traffic: {}".format(traffic_stat['rx']['total_packets']))
        st.log("Sent traffic: {}".format(traffic_stat['tx']['total_packets']))
        st.log("Expected no of endpoints: {}".format(expected_no_of_endpoints))
        if traffic_stat['tx']['total_packets'] == 0:
            st.log("BUM TRAFFIC ITEM {} FAILED, no traffic was sent".format(traffic_item))
            flag = False
            continue
        st.log(traffic_stat['rx']['total_packets']/traffic_stat['tx']['total_packets'])
        if traffic_stat['rx']['total_packets'] == expected_no_of_endpoints*traffic_stat['tx']['total_packets']:
            st.log("BUM TRAFFIC ITEM {} PASSED".format(traffic_item))
        else:
            st.log("BUM TRAFFIC ITEM {} FAILED".format(traffic_item))
            flag = False

    return flag

def generate_loopback_ip(version = 'v4'):
    '''
    {'spine0': '1000:1::1', 'spine1': '1000:1::2', 'spine2': '1000:1::3', 'spine3': '1000:1::4',
    'leaf0': '2000:1::1', 'leaf1': '2000:1::2', 'leaf2': '2000:1::3', 'leaf3': '2000:1::4'}
    '''
    loopback_ip_dict = {}
    if version == 'v4':
        spine_start_ip = "100.0.0.1"
        leaf_start_ip = "200.0.0.1"
    else:
        spine_start_ip = "1000:1::1"
        leaf_start_ip = "2000:1::1"
    config_dict = get_cfg_dict()
    node_list = sorted(list(config_dict['nodes']['all']))
    for node in node_list:
        if "spine" in node:
            loopback_ip_dict[node] = spine_start_ip
            spine_start_ip = str(ipaddress.ip_address(str(spine_start_ip)) + 1)
        if "leaf" in node:
            loopback_ip_dict[node] = leaf_start_ip
            leaf_start_ip = str(ipaddress.ip_address(str(leaf_start_ip)) + 1)
    return loopback_ip_dict

def generate_bgp_underlay_info():
    '''
    {'spine0': {'router_id': '10.200.200.100', 'as_num': 65100},
    'spine1': {'router_id': '10.200.200.101', 'as_num': 65101},
    'spine2': {'router_id': '10.200.200.102', 'as_num': 65102},
    'spine3': {'router_id': '10.200.200.103', 'as_num': 65103},
    'leaf0': {'router_id': '10.200.200.200', 'as_num': 65200},
    'leaf1': {'router_id': '10.200.200.200', 'as_num': 65201},
    'leaf2': {'router_id': '10.200.200.200', 'as_num': 65202},
    'leaf3': {'router_id': '10.200.200.200', 'as_num': 65203}}

    '''
    spine_router_id_start = "10.200.200.100"
    leaf_router_id_start = "10.200.200.200"
    spine_as_no_start = 65100
    leaf_as_no_start = 65200
    bgp_info = {}
    config_dict = get_cfg_dict()
    node_list = sorted(list(config_dict.keys()))
    for node in node_list:
        bgp_info[node] = {}
        if "spine" in node:
            bgp_info[node]["router_id"] = spine_router_id_start
            bgp_info[node]["as_num"] = spine_as_no_start
            spine_as_no_start+=1
            spine_router_id_start = str(ipaddress.ip_address(str(spine_router_id_start)) + 1)
        if "leaf" in node:
            bgp_info[node]["router_id"] = leaf_router_id_start
            bgp_info[node]["as_num"] = leaf_as_no_start
            leaf_as_no_start+=1
            leaf_router_id_start = str(ipaddress.ip_address(str(leaf_router_id_start)) + 1)
    return bgp_info

def generate_bgp_overlay_info(version='v4'):
    loopback_dict = generate_loopback_ip(version=version)
    overlay_dict = generate_bgp_underlay_info()
    ip_list = []
    config_dict = get_cfg_dict()
    for node, ip_addr in loopback_dict.items():
        if node in config_dict['nodes']['l2l3vni']:
            ip_list.append(ip_addr)
    for node, ip_addr in loopback_dict.items():
        if node in config_dict['nodes']['l2l3vni']:
            temp_list = []
            for item in ip_list:
                if item != ip_addr:
                    temp_list.append(item)
            overlay_dict[node]['neigbor_overlay'] = temp_list
    return overlay_dict

def get_l2vlan_ranges():
    '''
    Author:Ramsiddarth Ragurajan (rraguraj@cisco.com)

    L2 VLAN IDs configured on each leaf as per the input yaml
    {'leaf0': [2, 3, 4, 5, 6, 7, 8, 9], 'leaf1': [2, 3, 4, 5],
    'leaf2': [6, 7, 8, 9], 'leaf3': [2, 3, 4, 5, 6, 7, 8, 9]}
    '''
    vlan_range = {}
    config_dict = get_cfg_dict()
    for node in config_dict['nodes']['l2l3vni']:
        config =  config_dict[node]
        if type(config['l2vni']) == list:
            vlan_range[node] = list()
            for l2vni_item in config['l2vni']:
                vlan_range[node].append(l2vni_item['vlan_id'])
        else:
            vlan_start = config['l2vni']['vlan_start_range']
            count = config['l2vni']['count']
            vlan_range[node] = list(range(vlan_start,vlan_start+count))
    return vlan_range

def get_expected_remote_vteps():
    '''
    Author:Ramsiddarth Ragurajan (rraguraj@cisco.com)

    Generate remote vtep list based on the vlan configured
    {'leaf0': ['2000:1::2', '2000:1::3', '2000:1::4'],
    'leaf1': ['2000:1::1', '2000:1::4'],
    'leaf2': ['2000:1::1', '2000:1::4'],
    'leaf3': ['2000:1::1', '2000:1::2', '2000:1::3']}

    '''
    expected_vteps = {}
    loopback_ip = generate_loopback_ip(st.getenv("vtep"))
    vlan_range = get_l2vlan_ranges()
    for node1 , vlan_list1 in vlan_range.items():
        temp_list =[]
        expected_vteps[node1]={}
        for node2 , vlan_list2 in vlan_range.items():
            if node2 != node1:
                out_list = find_matching_elements(vlan_list1,vlan_list2)
                if len(out_list) !=0:
                    temp_list.append(loopback_ip[node2])
        expected_vteps[node1][loopback_ip[node1]] = temp_list
    return expected_vteps

def find_matching_elements(list1, list2):
    set1 = set(list1)
    set2 = set(list2)
    matching_elements = set1.intersection(set2)
    return list(matching_elements)

def stats_check(traffic_stat):
    flag = True
    st.log("Received traffic: {}".format(traffic_stat['rx']['total_packets']))
    st.log("Sent traffic: {}".format(traffic_stat['tx']['total_packets']))
    st.log(traffic_stat['rx']['total_packets']/traffic_stat['tx']['total_packets'])
    if traffic_stat['rx']['total_packets'] > 0.998*traffic_stat['tx']['total_packets'] and traffic_stat['rx']['total_packets'] < 1.002*traffic_stat['tx']['total_packets']:
        st.log(" TRAFFIC PASSED")
    else:
        st.log("TRAFFIC ITEM FAILED")
        flag = False
    return flag

def config_node(node, config, type=''):
    if type:
        st.config(node, config, type=type, skip_error_check=True, conf=True)
    else:
        st.config(node, config, skip_error_check=True, conf=True)

def config_dut(node, config_domain, config, add=True):
    domain = ''
    if config_domain == 'bgp':
        domain = 'vtysh'
    if add:
        config_node(node, config, domain)

def config_feature(nodes, feature, vars=None):
    if not vars:
        vars = st.get_testbed_vars()
    loopback_ip = bgp_info = overlay_info = None
    if feature in ['loopback', 'nvo', 'delete_loopback']:
        loopback_ip = generate_loopback_ip(version=st.getenv("vtep"))
    if feature in ['bgp_underlay', 'delete_bgp_config', 'bgp_l3vni_config', 'delete_bgp_l3vni_config']:
        bgp_info = generate_bgp_underlay_info()
    if feature == "bgp_overlay":
        overlay_info = generate_bgp_overlay_info(version=st.getenv("vtep"))
    config_dict = get_cfg_dict()
    for node, config in config_dict.items():
        if node in nodes:
            config_out = ''
            if feature == 'l3vni':
                config_out = generate_l3vni_config(config)
            elif feature == 'l2vni':
                int_config_dict = get_config_interfaces_list(vars)
                dut_int_data = get_dut_interfaces(vars)
                config_out = generate_l2vni_config(config, int_config_dict[node]['l2vni_int'],
                                                   dut_int_data[node])
            elif feature == "sag_v4":
                sag_dict = generate_svi_ip_sag(config, 'ipv4')
                if sag_dict is not None:
                    config_out = generate_sag_config(sag_dict, 'ipv4')
            elif feature == "new_sag_v4":
                sag_dict = generate_svi_ip_sag(config, 'ipv4', ip_start="10.2.0.1")
                if sag_dict is not None:
                    config_out = generate_sag_config(sag_dict, 'ipv4')
            elif feature == "sag_v6":
                sag_dict = generate_svi_ip_sag(config, 'ipv6')
                if sag_dict is not None:
                    config_out = generate_sag_config(sag_dict, 'ipv6', enable_on_vlan=False)
            elif feature == "new_sag_v6":
                sag_dict = generate_svi_ip_sag(config, 'ipv6', ip_start="1000:2::1")
                if sag_dict is not None:
                    config_out = generate_sag_config(sag_dict, 'ipv6', enable_on_vlan=False)
            elif feature == 'loopback':
                config_out = generate_loopback_config(loopback_ip[node])
            elif feature == 'nvo':
                config_out = generate_vxlan_config(loopback_ip[node])
            elif feature == 'bgp_l3vni_config':
                config_out = generate_bgp_l3vni_config(config, bgp_info[node])
            elif feature == 'bgp_underlay':
                int_config_dict = get_config_interfaces_list(vars)
                config_out = generate_bgp_underlay_config(bgp_info[node], int_config_dict[node]['underlay'])
            elif feature == 'bgp_overlay':
                config_out = generate_bgp_overlay_config(overlay_info[node])
            elif feature == 'unnumbered':
                int_config_dict = get_config_interfaces_list(vars)
                config_out = generate_bgp_unnumbered_config(int_config_dict[node]['underlay'])
            elif feature == 'delete_unnumbered':
                int_config_dict = get_config_interfaces_list(vars)
                config_out = delete_bgp_unnumbered_config(int_config_dict[node]['underlay'])
            elif feature == 'enable_tunnel_counters':
                config_out = set_tunnel_counterpoll()
            elif feature == 'disable_tunnel_counters':
                config_out = set_tunnel_counterpoll(action='disable')
            elif feature == 'delete_l2vni':
                int_config_dict = get_config_interfaces_list(vars)
                dut_int_data = get_dut_interfaces(vars)
                config_out = generate_l2vni_config(config, int_config_dict[node]['l2vni_int'],
                                                   dut_int_data[node], mode='del')
            elif feature == 'delete_l3vni':
                config_out = generate_l3vni_config(config, mode='del')
            elif feature == 'delete_bgp_l3vni_config':
                config_out = delete_bgp_l3vni_config(config, bgp_info[node])
            elif feature == 'delete_bgp_config':
                config_out = delete_bgp_config(bgp_info[node])
            elif feature == 'delete_vxlan':
                config_out = delete_vxlan_config()
            elif feature == 'delete_loopback':
                config_out = delete_loopback_config(loopback_ip[node])
            elif feature == "delete_sag_v6":
                sag_dict = generate_svi_ip_sag(config, 'ipv6')
                config_out = remove_sag_config(sag_dict, 'ipv6', disable_on_vlan=False)
            elif feature == "delete_new_sag_v6":
                sag_dict = generate_svi_ip_sag(config, 'ipv6', ip_start="1000:2::1")
                config_out = remove_sag_config(sag_dict, 'ipv6', disable_on_vlan=False)
            elif feature == "delete_sag_v4":
                sag_dict = generate_svi_ip_sag(config, 'ipv4')
                config_out = remove_sag_config(sag_dict, 'ipv4')
            elif feature == "delete_new_sag_v4":
                sag_dict = generate_svi_ip_sag(config, 'ipv4', ip_start="10.2.0.1")
                config_out = remove_sag_config(sag_dict, 'ipv4')
            elif feature == "add_sag_mac":
                config_out = config_sag_mac(add=True)
            elif feature == "del_sag_mac":
                config_out = config_sag_mac(add=False)
            else:
                st.report_fail('test_case_failed', 'Unsupported config_feature: {}'.format(feature))
            if feature in ['bgp_l3vni_config', 'bgp_underlay', 'bgp_overlay', 'delete_bgp_config',
                           'delete_bgp_l3vni_config']:
                config_dut(node, 'bgp', config_out)
            else:
                config_dut(node, 'sonic', config_out, add=True)
