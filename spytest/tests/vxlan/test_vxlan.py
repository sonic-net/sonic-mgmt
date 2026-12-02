import os
import yaml
import pytest
from spytest import st
import apis.routing.ip as ip_obj
import apis.routing.vrf as vrf_obj
import apis.switching.vlan as vlan_obj
import apis.switching.mac as mac_obj
import vxlan_helper as vxlan_obj
import profile
import apis.system.interface as interface_obj
import apis.system.basic as basic_obj
import apis.system.reboot as reboot_obj
from spytest.utils import poll_wait


@pytest.fixture(scope="module", autouse=True)
def initialize_variables():
    global vars, nodes, pf
    global CONFIGS_FILE
    if st.getenv("topo", "4s4l") == "4s4l":
        CONFIGS_FILE = 'vxlan_input_4S4L.yaml'
    elif st.getenv("topo") == "2l":
        CONFIGS_FILE = "vxlan_input_2L.yaml"
    elif st.getenv("topo") == "2s2l":
        CONFIGS_FILE = "vxlan_input_2S2L.yaml"
    else:
        st.report_fail('no_data_found')

    vars = st.get_testbed_vars()
    nodes = st.get_dut_names()
    leaf_nodes = [dut for dut in st.get_dut_names() if "leaf" in dut]
    spine_nodes = [dut for dut in st.get_dut_names() if "spine" in dut]
    pf = profile.VxlanProfile(input_file=CONFIGS_FILE, vars=vars, topo_type=st.getenv("topo", "4s4l"),
                                          leaf_nodes=leaf_nodes, spine_nodes=spine_nodes)

@pytest.fixture(scope="module", autouse=True)
def copy_spytest_helper():
    for dut in st.get_dut_names():
        st.config(dut, "cp /etc/spytest/remote/spytest-helper.py /etc/sonic/spytest-helper.py ")
        st.config(dut, " ls -lrt  /etc/spytest/remote/")
        st.config(dut, " ls -lrt /etc/sonic/")
    yield
    for dut in st.get_dut_names():
        st.config(dut,"rm /etc/sonic/spytest-helper.py")


@pytest.fixture(scope="module", autouse=True)
def vxlan_config():

    st.log("Configuring VXLAN profile")
    pf.config()
    st.wait(60)
    yield
    st.log("Un-Configuring VXLAN profile")
    pf.unconfig()

def router_preconfig_cleanup():
    vrf_obj.clear_vrf_configuration(st.get_dut_names())
    ip_obj.clear_ip_configuration(st.get_dut_names(), family='all', thread=True, skip_error_check = True)
    vlan_obj.clear_vlan_configuration(st.get_dut_names())

def report_fail(dut, msg=''):
    st.log(msg, dut)
    st.error(msg, dut)
    st.report_fail('test_case_failed', dut)

@pytest.fixture(scope = "function", autouse=True)
def pretest(request):
    global vtep_state
    st.log("Starting pretest for {}".format(request.cls.__name__))
    leaf_nodes=[]
    for dut in st.get_dut_names():
        if "leaf" in dut:
            leaf_nodes.append(dut)
    vtep_state = vxlan_obj.verify_vtep(leaf_nodes)
    if not vtep_state:
        #vxlan_obj.get_cli_out(leaf_nodes)
        cmds = ["do show bgp summary", "do show run"]
        for dut in st.get_dut_names():
            for cmd in cmds:
                st.config(dut, cmd, type='vtysh', skip_error_check=True)
        pytest.skip("Skipping tests due to vtep state not up")
    st.log("Completed pretest for {}".format(request.cls.__name__))

class TestVxlanBasic():
    """Basic VXLAN overlay state and traffic verification tests."""

    def test_vtep_state(self):
        """Verify expected remote VTEPs are oper_up on all leaf switches via EVPN."""
        st.banner("TEST 1: Verify the expected remote vtep in all leafs  ")
        leaf_nodes=[]
        for dut in st.get_dut_names():
            if "leaf" in dut:
                leaf_nodes.append(dut)
        #check bgp on all nodes
        cmds = ["do show bgp summary", "do show run"]
        for dut in st.get_dut_names():
            for cmd in cmds:
                st.config(dut, cmd, type='vtysh', skip_error_check=True)
        #vxlan_obj.get_cli_out(leaf_nodes)
        vtep_state = vxlan_obj.verify_vtep(leaf_nodes)
        if vtep_state:
            st.banner("vtep_state test passed")
            st.report_pass('test_case_passed')
        else:
            st.banner("vtep_state test failed")
            st.report_fail("test_case_failed")

    def test_vlanvnimap_state(self):
        """Verify VLAN-to-VNI mappings on all leaves match the topology configuration."""
        st.banner("TEST 2: Verify the expected vlan vni mappings in all leafs")
        leaf_nodes=[]
        for dut in st.get_dut_names():
            if "leaf" in dut:
                leaf_nodes.append(dut)
        vlan_vnimap_state = vxlan_obj.verify_vlanvnimap(leaf_nodes)
        if vlan_vnimap_state:
            st.banner("vlan_vnimap_state test passed")
            st.report_pass('test_case_passed')
        else:
            st.report_fail("test_case_failed")

    def test_vrfvnimap_state(self):
        """Verify VRF-to-VNI mappings on all leaves match the topology configuration."""
        st.banner("TEST 3: Verify the expected vrf vni mappings in all leafs")
        leaf_nodes=[]
        for dut in st.get_dut_names():
            if "leaf" in dut:
                leaf_nodes.append(dut)
        vrf_vnimap_state = vxlan_obj.verify_vrfvnimap(leaf_nodes)
        if vrf_vnimap_state:
            st.banner("vrf_vnimap_state test passed")
            st.report_pass('test_case_passed')
        else:
            st.report_fail("test_case_failed")

    def test_all_traffic(self):
        """Verify L2 and L3 IPv4/IPv6 traffic forwarding between hosts on different leaves."""
        st.banner("TEST 4: Verify Basic Traffic L2/L3 v4/v6")
        leaf_nodes=[]
        for dut in st.get_dut_names():
            if "leaf" in dut:
                leaf_nodes.append(dut)
        vxlan_obj.get_cli_out(leaf_nodes)
        traffic_result = pf.verify_traffic()
        return_result(traffic_result)

    def test_bum_traffic(self):
        """Verify broadcast, unknown unicast, and multicast traffic is replicated to all expected ports."""
        st.banner("TEST 5: Verify BUM Traffic")
        leaf_nodes=[]
        for dut in st.get_dut_names():
            if "leaf" in dut:
                leaf_nodes.append(dut)
        bum_test = vxlan_obj.check_bum_traffic(pf.handles['bum'])
        if bum_test:
            st.banner("BUM test passed")
            st.report_pass('test_case_passed')
        else:
            st.banner("BUM test failed")
            st.report_fail("test_case_failed")

###TRIGGERS####
class TestVxlanBasicTriggers():
    """Resilience tests for VXLAN traffic after underlay and host interface events."""

    def test_upstream_int_flap(self):
        """Verify L2/L3 traffic recovers after shutting and unshutting all underlay uplinks on every leaf."""
        st.banner("TEST 6:Trigger 1: Verify L2/L3 Traffic after upstream int flap on all leafs")
        dut_int = vxlan_obj.get_dut_interfaces(vars)
        flap_port_dict = {}
        for node, value in dut_int.items():
            flap_port_list = []
            if "leaf" in node:
                for port in value['underlay_dict']:
                    flap_port_list.append(vars.get(port))
                flap_port_dict[node] = flap_port_list
        #Flap all upstream ports on all vteps#
        interface_obj.interface_operation_parallel(flap_port_dict, operation='shutdown')
        st.wait(5)
        interface_obj.interface_operation_parallel(flap_port_dict)
        st.wait(5)
        traffic_result = pf.verify_traffic()
        return_result(traffic_result)

    def test_host_int_flap(self):
        """Verify L2/L3 traffic recovers after shutting and unshutting all host-facing ports on every leaf."""
        st.banner("TEST 7:Trigger 2: Verify L2/L3 Traffic after host int flap on all leafs")
        dut_int = vxlan_obj.get_config_interfaces_list(vars)
        flap_port_dict = {}
        for node, value in dut_int.items():
            flap_port_list = []
            if "leaf" in node:
                for port in value['l2vni_int']:
                    flap_port_list.append(port)
                flap_port_dict[node] = flap_port_list

        #Flap all upstream ports on all vteps#
        interface_obj.interface_operation_parallel(flap_port_dict, operation='shutdown')
        st.wait(5)
        interface_obj.interface_operation_parallel(flap_port_dict)
        st.wait(5)
        traffic_result = pf.verify_traffic()
        return_result(traffic_result)

    def test_bgp_clear(self):
        """Verify L2/L3 traffic recovers after clearing BGP sessions on all leaf switches."""
        st.banner("TEST 8:Trigger 3: Verify L2/L3 Traffic after clear bgp on all leafs")
        leaf_nodes=[]
        for dut in st.get_dut_names():
            if "leaf" in dut:
                leaf_nodes.append(dut)
        #vxlan_obj.get_cli_out(leaf_nodes)
        for node in leaf_nodes:
            cmd = "do clear bgp *"
            vxlan_obj.config_dut(node, 'bgp', cmd, add=True)
        st.wait(30)
        vxlan_obj.clear_counters(leaf_nodes)
        traffic_result = pf.verify_traffic()
        vxlan_obj.show_counters(leaf_nodes)
        return_result(traffic_result)

    def test_clear_fdb(self):
        """Verify L2/L3 traffic recovers after clearing the MAC/FDB table on all leaf switches."""
        st.banner("TEST 9:Trigger 4: Verify L2/L3 Traffic after clear fdb on all leafs")
        leaf_nodes=[]
        for dut in st.get_dut_names():
            if "leaf" in dut:
                leaf_nodes.append(dut)
        #vxlan_obj.get_cli_out(leaf_nodes)
        for node in leaf_nodes:
            st.banner("Clearing fdb in {}".format(node))
            #check for remote mac count on all leafs
            action = mac_obj.clear_mac(node)
            if action:
                st.log("fdb clear successful")
            else:
                st.log("fdb clear failed")
                st.report_fail("test_case_failed")
        #check for remote mac count on all leafs
        traffic_result = pf.verify_traffic()
        #vxlan_obj.get_cli_out(leaf_nodes)
        #check for remote mac count on all leafs
        return_result(traffic_result)

class TestVxlanSagTriggers():
    """Resilience tests for VXLAN traffic after static-anycast-gateway (SAG) configuration changes."""

    def test_del_add_new_sag_mac(self):
        """Verify L2/L3 traffic after deleting and adding a new static-anycast-gateway MAC on all leaves."""
        st.banner("TEST 10:Trigger 5: Verify L2/L3 Traffic after del and add new sag mac on all leafs")
        leaf_nodes=[]
        for dut in st.get_dut_names():
            if "leaf" in dut:
                leaf_nodes.append(dut)
        #vxlan_obj.get_cli_out(leaf_nodes)
        #del sag mac and add new sag mac
        for node in leaf_nodes:
            cmd = "sudo config static-anycast-gateway mac_address del\n"
            cmd += "sudo config static-anycast-gateway mac_address add 00:55:44:33:22:11\n"
            vxlan_obj.config_dut(node, 'sonic', cmd, add=True)
        st.wait(10)
        #vxlan_obj.get_cli_out(leaf_nodes)
        traffic_result = pf.verify_traffic()
        return_result(traffic_result)

    def test_del_add_sag_configs(self):
        """Verify L2/L3 traffic after removing and re-applying SAG IPv4/IPv6 and MAC configuration on all leaves."""
        st.banner("TEST 11:Trigger 6: Verify L2/L3 Traffic after del and add sag configs on all leafs")
        leaf_nodes=[]
        for dut in st.get_dut_names():
            if "leaf" in dut:
                leaf_nodes.append(dut)
        #clear sag config
        vxlan_obj.config_feature(leaf_nodes,'delete_sag_v4')
        vxlan_obj.config_feature(leaf_nodes,'delete_sag_v6')
        vxlan_obj.config_feature(leaf_nodes,'del_sag_mac')
        st.wait(5)
        #vxlan_obj.get_cli_out(leaf_nodes)
        #add sag config
        vxlan_obj.config_feature(leaf_nodes,'add_sag_mac')
        vxlan_obj.config_feature(leaf_nodes,'sag_v4')
        vxlan_obj.config_feature(leaf_nodes,'sag_v6')
        st.wait(10)
        #vxlan_obj.get_cli_out(leaf_nodes)
        traffic_result = pf.verify_traffic()
        return_result(traffic_result)

    def test_del_add_sag_svi_ip(self):
        """Verify L2/L3 traffic after removing and re-adding SVI IPv4/IPv6 addresses on all leaves."""
        st.banner("TEST 12:Trigger 7: Verify L2/L3 Traffic after del and add svi_ip on all leafs")
        leaf_nodes=[]
        for dut in st.get_dut_names():
            if "leaf" in dut:
                leaf_nodes.append(dut)
        #del sag mac and add new sag mac
        dir_path = os.path.dirname(os.path.realpath(__file__))
        with open(dir_path + '/' + CONFIGS_FILE) as f:
            config_dict = yaml.load(f, Loader=yaml.FullLoader)
            for node, config in config_dict.items():
                if node in leaf_nodes:
                    v4_sag_dict = vxlan_obj.generate_svi_ip_sag(config,'ipv4')
                    output = vxlan_obj.svi_config(v4_sag_dict,'ipv4',mode ='del')
                    vxlan_obj.config_dut(node, 'sonic', output, add=True)
                    v6_sag_dict = vxlan_obj.generate_svi_ip_sag(config,'ipv6')
                    output = vxlan_obj.svi_config(v6_sag_dict,'ipv6',mode ='del')
                    vxlan_obj.config_dut(node, 'sonic', output, add=True)
            #vxlan_obj.get_cli_out(leaf_nodes)
            st.wait(5)
            for node, config in config_dict.items():
                if node in leaf_nodes:
                    v4_sag_dict = vxlan_obj.generate_svi_ip_sag(config,'ipv4')
                    output = vxlan_obj.svi_config(v4_sag_dict,'ipv4',mode ='add')
                    vxlan_obj.config_dut(node, 'sonic', output, add=True)
                    v6_sag_dict = vxlan_obj.generate_svi_ip_sag(config,'ipv6')
                    output = vxlan_obj.svi_config(v6_sag_dict,'ipv6',mode ='add')
                    vxlan_obj.config_dut(node, 'sonic', output, add=True)
        st.wait(5)
        #vxlan_obj.get_cli_out(leaf_nodes)
        traffic_result = pf.verify_traffic()
        return_result(traffic_result)

    def test_del_local_mac(self):
        """Verify remote VTEPs remove MAC entries when locally learned MACs are cleared on leaf0."""
        st.banner("TEST 13:Trigger 8: Verify on deleting locally learnt MAC on leaf0, MAC entry is deleted in remote VTEP")
        leaf_nodes=[]
        for dut in st.get_dut_names():
            if "leaf" in dut:
                leaf_nodes.append(dut)
        #vxlan_obj.get_cli_out(leaf_nodes)
        ref_mac_list = mac_obj.get_mac_address_list('leaf0', type='Dynamic')
        out = st.show('leaf0', "show mac", skip_tmpl=False)
        st.log(out)
        ##Clear fdb on leaf0
        mac_obj.clear_mac('leaf0')
        out = st.show('leaf0', "show mac", skip_tmpl=False)
        st.log(out)
        flag = True
        verified_nodes = 0

        for dut in st.get_dut_names():
            if "leaf" in dut and "leaf0" not in dut:
                verified_nodes += 1
                cli_output = st.show(dut, "show vxlan remotemac all", skip_tmpl=True)
                parsed_output = st.parse_show(dut, "show vxlan remotemac all",cli_output, "show_vxlan_remotemac_all.tmpl")
                remote_mac_list = []
                for item in parsed_output:
                    remote_mac_list.append(item['remote_mac'])
                st.log("{} : {}".format(dut, remote_mac_list))
                out_list = []
                for mac in ref_mac_list:
                    if mac in remote_mac_list:
                        st.log("Found mac {} which is not expected in {}".format(mac, dut))
                        out_list.append(mac)
                if len(out_list) == 0:
                    st.log('mac successfully removed on {}'.format(dut))
                else:
                    flag = False
                    st.banner('mac not removed on {} : {}'.format(dut, out_list))
        if len(ref_mac_list) == 0:
            flag = False
            st.banner('No dynamic mac was learnt on leaf0, nothing was verified')
        if verified_nodes == 0:
            flag = False
            st.banner('No remote leaf was available to verify')
        if flag:
            st.report_pass("test_case_passed")
        else:
            st.report_fail("test_case_failed")

    def test_remove_add_vlan_member(self):
        """Verify L2/L3 and BUM traffic after removing and re-adding VLAN members on all host ports."""
        st.banner("TEST 14:Trigger 9: Verify. Remove and add back VLAN member with SAG ")
        leaf_nodes=[]
        for dut in st.get_dut_names():
            if "leaf" in dut:
                leaf_nodes.append(dut)
        int_config_dict = vxlan_obj.get_config_interfaces_list(vars)
        #pick the leaf0 startvlan to be used across leafs for removing the members
        dir_path = os.path.dirname(os.path.realpath(__file__))
        with open(dir_path + '/' + CONFIGS_FILE) as f:
            config_dict = yaml.load(f, Loader=yaml.FullLoader)
            ref_vlan = config_dict["leaf0"]['l2vni']['vlan_start_range']
        selected_leaf_list = []
        for node in leaf_nodes:
            vlan_list = vlan_obj.get_vlan_list(node)
            if str(ref_vlan) in vlan_list:
                selected_leaf_list.append(node)
        st.banner(selected_leaf_list)
        for node in selected_leaf_list:
            port_list = int_config_dict[node]['l2vni_int']
            vlan_obj.delete_vlan_member(node, ref_vlan, port_list, tagging_mode=True, skip_error_check=True, participation_mode="trunk")
        st.wait(10)
        for node in selected_leaf_list:
            port_list = int_config_dict[node]['l2vni_int']
            vlan_obj.add_vlan_member(node, ref_vlan, port_list, tagging_mode=True, skip_error=True)

        traffic_result = pf.verify_traffic(bum = True)
        return_result(traffic_result)

    def test_remove_add_vlan(self):
        """Verify L2/L3 and BUM traffic after fully removing and re-creating a VLAN with SAG on all leaves."""
        st.banner("TEST 15:Trigger 10: Verify. Remove and add back VLAN with SAG ")
        leaf_nodes=[]
        for dut in st.get_dut_names():
            if "leaf" in dut:
                leaf_nodes.append(dut)

        int_config_dict = vxlan_obj.get_config_interfaces_list(vars)
        #pick ref vlan
        dir_path = os.path.dirname(os.path.realpath(__file__))
        with open(dir_path + '/' + CONFIGS_FILE) as f:
            config_dict = yaml.load(f, Loader=yaml.FullLoader)
            ref_vlan = config_dict["leaf0"]['l2vni']['vlan_start_range']
            v4_sag_dict = vxlan_obj.generate_svi_ip_sag(config_dict['leaf0'],'ipv4')
            v6_sag_dict = vxlan_obj.generate_svi_ip_sag(config_dict['leaf0'],'ipv6')
        v4_sag_ip = v4_sag_dict[ref_vlan]
        v6_sag_ip = v6_sag_dict[ref_vlan]
        #Svi interface
        ref_int = "Vlan"+str(ref_vlan)
        #select the leafs which has that vlan
        selected_leaf_list = []
        for node in leaf_nodes:
            vlan_list = vlan_obj.get_vlan_list(node)
            if str(ref_vlan) in vlan_list:
                selected_leaf_list.append(node)
        st.banner(selected_leaf_list)
        data = {'l2vni':{'vlan_start_range':ref_vlan,'count':1}}
        #vxlan_obj.get_cli_out(leaf_nodes)
        ###DELETE VLAN ###
        for node in selected_leaf_list:
            port_list = int_config_dict[node]['l2vni_int']
            #Delete vlan member
            vlan_obj.delete_vlan_member(node, ref_vlan, port_list, tagging_mode=True, skip_error_check=True, participation_mode="trunk")
            #Delete vxlan mapping
            cmd_out = vxlan_obj.delete_l2vni_config(data)
            vxlan_obj.config_dut(node, 'sonic', cmd_out, add=True)
            #Find the vlan interface's vrf
            cli_output = st.show(node, "show vrf", skip_tmpl=True)
            parsed_output = st.parse_show(node, "show vrf",cli_output, "show_vrf.tmpl")
            ref_vrf = ""
            for item in parsed_output:
                for value in item['interfaces']:
                    if value == ref_int:
                        ref_vrf=(item['vrfname'])
            #Remove the vlan interface binding to vrf
            vrf_obj.bind_vrf_interface(dut = node, vrf_name = ref_vrf, intf_name =ref_int, config = 'no')
            #Finally delete vlan
            vlan_obj.delete_vlan(node,[str(ref_vlan)])
        st.wait(10)
        #vxlan_obj.get_cli_out(leaf_nodes)
        ###ADD BACK VLAN###
        st.log("Adding back vlan {}".format(ref_vlan))
        for node in selected_leaf_list:
            port_list = int_config_dict[node]['l2vni_int']
            #add vlan, vlan member and vxlan mapping
            cmd_out = vxlan_obj.generate_l2vni_config(data,port_list)
            vxlan_obj.config_dut(node, 'sonic', cmd_out, add=True)
            #bind vrf
            vrf_obj.bind_vrf_interface(dut = node, vrf_name = ref_vrf, intf_name =ref_int)
            #add sag configs
            ip_obj.config_ip_addr_interface(node, interface_name=ref_int, ip_address=v4_sag_ip, subnet='24', family="ipv4", config='add', skip_error=True)
            ip_obj.config_ip_addr_interface(node, interface_name=ref_int, ip_address=v6_sag_ip, subnet='64', family="ipv6", config='add', skip_error=True)
            cmd = "sudo config vlan static-anycast-gateway enable {}".format(ref_vlan)
            vxlan_obj.config_dut(node, 'sonic', cmd, add=True)
        #vxlan_obj.get_cli_out(leaf_nodes)
        traffic_result = pf.verify_traffic(bum = True)
        return_result(traffic_result)

    def test_del_add_vlan_vni(self):
        """Verify L2/L3 traffic recovers after deleting and re-adding VLAN-to-VNI VXLAN mappings on all leaves."""
        st.banner("TEST 16:Trigger 11: Verify traffic after del/add vxlan mapping ")
        leaf_nodes=[]
        for dut in st.get_dut_names():
            if "leaf" in dut:
                leaf_nodes.append(dut)
        dir_path = os.path.dirname(os.path.realpath(__file__))
        with open(dir_path + '/' + CONFIGS_FILE) as f:
            config_dict = yaml.load(f, Loader=yaml.FullLoader)
            for node, config in config_dict.items():
                if node in leaf_nodes:
                    config_out = vxlan_obj.get_vxlan_mapping(config,mode="del")
                    vxlan_obj.config_dut(node, 'sonic', config_out)
            st.wait(5)
            for node, config in config_dict.items():
                if node in leaf_nodes:
                    config_out = vxlan_obj.get_vxlan_mapping(config,mode="add")
                    vxlan_obj.config_dut(node, 'sonic', config_out)
            st.wait(5)
        traffic_result = pf.verify_traffic()
        return_result(traffic_result)


class TestVxlanReloadTriggers():
    """Resilience tests for VXLAN overlay after configuration reload and system reboot."""

    def test_config_reload(self):
        """Verify remote VTEPs and L2/L3 traffic after config reload on a leaf switch."""
        st.banner("TEST 28:Trigger 23: Verify traffic after config reload ")
        leaf_nodes=[]
        for dut in st.get_dut_names():
            if "leaf" in dut:
                leaf_nodes.append(dut)
        selected_dut = leaf_nodes[0]
        #config save sonic and frr
        reboot_obj.config_save(selected_dut)
        vxlan_obj.config_dut(selected_dut,"bgp", "do write")
        count = basic_obj.get_and_match_docker_count(selected_dut)
        status = reboot_obj.config_reload(selected_dut)
        if status:
            st.banner("config reload cmd success!")
        else:
            st.banner("config reload cmd failed!")
            st.report_fail("test_case_failed")
        #change hostname to sonic
        vxlan_obj.config_dut(selected_dut,"sonic", "sudo hostname sonic")

        #check docker status
        if not poll_wait(basic_obj.verify_docker_status, 180, selected_dut, 'Exited'):
            st.error("Post 'config reload', dockers are not auto recovered.")
            st.report_fail("test_case_failed")
        if not poll_wait(basic_obj.get_and_match_docker_count, 180, selected_dut, count):
            st.error("Post 'config reload', ALL dockers are not UP.")
            st.report_fail("test_case_failed")
        st.wait(180)
        #check vtep status
        vtep_state = vxlan_obj.verify_vtep(leaf_nodes)
        if vtep_state:
            st.banner("All remote vteps are found")
        else:
            st.banner("Not all or no remote vteps are found")
            st.report_fail("test_case_failed")

        vxlan_obj.get_cli_out(leaf_nodes)
        traffic_result = pf.verify_traffic()
        return_result(traffic_result)

    def test_reboot(self):
        """Verify remote VTEPs and L2/L3 traffic after save and reboot of a leaf switch."""
        st.banner("TEST 29:Trigger 24: Verify traffic after reboot ")
        leaf_nodes=[]
        for dut in st.get_dut_names():
            if "leaf" in dut:
                leaf_nodes.append(dut)
        selected_dut = leaf_nodes[0]
        # reboot_obj.config_save(selected_dut)
        vxlan_obj.config_dut(selected_dut,"bgp", "do write")
        count = basic_obj.get_and_match_docker_count(selected_dut)
        reboot_obj.config_save_reboot(selected_dut)
        #change hostname to sonic
        vxlan_obj.config_dut(selected_dut,"sonic", "sudo hostname sonic")
        #check docker status
        if not poll_wait(basic_obj.verify_docker_status, 180, selected_dut, 'Exited'):
            st.error("Post reboot, dockers are not auto recovered.")
            st.report_fail("test_case_failed")
        if not poll_wait(basic_obj.get_and_match_docker_count, 180, selected_dut, count):
            st.error("Post reboot, ALL dockers are not UP.")
            st.report_fail("test_case_failed")
        st.wait(300)
        #check vtep status
        vtep_state = vxlan_obj.verify_vtep(leaf_nodes)
        if vtep_state:
            st.banner("All remote vteps are found")
        else:
            st.banner("Not all or no remote vteps are found")
            st.report_fail("test_case_failed")
        #vxlan_obj.get_cli_out(leaf_nodes)
        traffic_result = pf.verify_traffic()
        return_result(traffic_result)

#######TGEN CLeanup#######
def cleanup_tgen(tg_han):
    port_handles = []
    topology_handles = []
    stream_handles = tg_han.get('topo_handles',{})
    for node, values in stream_handles.items():
        for port, value in values.items():
            port_handles.append(value['port_handle'])
            topology_handles.append(value['topology_handle'])
            tg_handle = value['tg_handle']
    tg_handle.tg_traffic_control(action='reset', port_handle=port_handles)
    for topology in topology_handles:
        tg_handle.tg_topology_config(topology_handle =topology, mode = 'destroy')

#######DUT config#######
def return_result(traffic_result):
    if traffic_result:
        st.banner("traffic verification passed")
        st.report_pass("test_case_passed")
    else:
        st.banner("traffic verification failed")
        #check bgp on all nodes
        cmds = ["do show bgp summary", "do show run"]
        for dut in st.get_dut_names():
            for cmd in cmds:
                st.config(dut, cmd, type='vtysh', skip_error_check=True)
        st.report_fail("test_case_failed")
