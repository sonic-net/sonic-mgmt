import pytest
import logging

from tests.common.fixtures.ptfhost_utils import copy_ptftests_directory     # noqa: F401
from tests.common.fixtures.ptfhost_utils import set_ptf_port_mapping_mode   # noqa: F401
from tests.common.helpers.assertions import pytest_assert
from tests.ptf_runner import ptf_runner
from datetime import datetime

pytestmark = [
    pytest.mark.topology('t1', 't2', 'lrh', 'urh', 'm1', 'lt2', 'ft2'),
    pytest.mark.device_type('vs')
]


ETH_HDR_LEN = 14  # Ethernet header without FCS
MACSEC_MIN_MTU = 9100 - 32  # jumbo L3 MTU less the MACsec SecTAG/ICV headroom


@pytest.mark.parametrize("mtu", [1514, 9114])
def test_mtu(tbinfo, ptfhost, mtu, gather_facts):

    testbed_type = tbinfo['topo']['name']
    # On MACsec links (reduced MTU for SecTAG/ICV headroom) cap the frame at the src/dst L3 MTU.
    for key in ('src', 'dst'):
        intf_mtu = gather_facts.get(key + '_router_intf_mtu')
        if not intf_mtu:
            continue
        pytest_assert(int(intf_mtu) >= MACSEC_MIN_MTU, "MACsec {} has L3 MTU {}, expected at least {}".format(
            gather_facts[key + '_router_intf_name'], intf_mtu, MACSEC_MIN_MTU))
        if int(intf_mtu) + ETH_HDR_LEN < mtu:
            logging.info("Capping frame size %d -> %d by %s L3 MTU %s", mtu, int(intf_mtu) + ETH_HDR_LEN,
                         gather_facts[key + '_router_intf_name'], intf_mtu)
            mtu = int(intf_mtu) + ETH_HDR_LEN

    log_file = "/tmp/mtu_test.{}-{}.log".format(mtu, datetime.now().strftime('%Y-%m-%d-%H:%M:%S'))

    logging.info("Starting MTU test. PTF log file: %s" % log_file)

    ptf_runner(ptfhost,
               "ptftests",
               "mtu_test.MtuTest",
               platform_dir="ptftests",
               params={"testbed_type": testbed_type,
                       "router_mac": gather_facts['src_router_mac'],
                       "testbed_mtu": mtu,
                       "src_host_ip": gather_facts.get('src_host_ipv4'),
                       "src_router_ip": gather_facts.get('src_router_ipv4'),
                       "dst_host_ip": gather_facts.get('dst_host_ipv4'),
                       "src_host_ipv6": gather_facts.get('src_host_ipv6'),
                       "src_router_ipv6": gather_facts.get('src_router_ipv6'),
                       "dst_host_ipv6": gather_facts.get('dst_host_ipv6'),
                       "src_ptf_port_list": gather_facts.get('src_port_ids'),
                       "dst_ptf_port_list": gather_facts.get('dst_port_ids'),
                       "kvm_support": True
                       },
               log_file=log_file,
               socket_recv_size=16384,
               is_python3=True)
