import pytest
import os
import six
import yaml
import copy
import pathlib


@pytest.fixture(scope="module")
def conn_graph_facts(duthosts, localhost):
    return get_graph_facts(duthosts[0], localhost,
                           [dh.hostname for dh in duthosts])


@pytest.fixture(scope="module")
def fanout_graph_facts(localhost, duthosts, rand_one_tgen_dut_hostname, conn_graph_facts):
    duthost = duthosts[rand_one_tgen_dut_hostname]
    facts = dict()
    dev_conn = conn_graph_facts.get('device_conn', {})
    if not dev_conn:
        return facts

    selected_dut_hostnames = [dh.hostname for dh in duthosts]
    for _, val in list(dev_conn[duthost.hostname].items()):
        fanout = val["peerdevice"]
        if fanout not in facts:
            # Query graph using selected DUT + fanout so linked ports are scoped to selected DUTs.
            scoped_graph_facts = get_graph_facts(duthost, localhost, selected_dut_hostnames + [fanout])
            facts[fanout] = {k: v[fanout] for k, v in list(scoped_graph_facts.items()) if fanout in v}
    return facts


@pytest.fixture(scope="module")
def fanout_graph_facts_multidut(localhost, duthosts, conn_graph_facts):
    facts = dict()
    dev_conn = conn_graph_facts.get('device_conn', {})
    if not dev_conn:
        return facts

    selected_dut_hostnames = [dh.hostname for dh in duthosts]
    anchor_duthost = duthosts[0]

    fanout_set = set()
    for duthost in duthosts:
        for _, val in list(dev_conn[duthost.hostname].items()):
            fanout_set.add(val["peerdevice"])

    # Only take IXIA/SNAPPI testers into fanout_facts
    for fanout in fanout_set:
        # Query graph using selected DUTs + fanout so linked ports are scoped to selected DUTs.
        scoped_graph_facts = get_graph_facts(anchor_duthost, localhost, selected_dut_hostnames + [fanout])
        fanout_data = {k: v[fanout] for k, v in list(scoped_graph_facts.items()) if fanout in v}
        if fanout_data['device_info']['HwSku'] in ('SNAPPI-tester', 'IXIA-tester'):
            facts[fanout] = fanout_data

    return facts


@pytest.fixture(scope="module")
def enum_fanout_graph_facts(localhost, duthosts, enum_rand_one_per_hwsku_frontend_hostname, conn_graph_facts):
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    facts = dict()
    dev_conn = conn_graph_facts.get('device_conn', {})
    if not dev_conn:
        return facts
    for _, val in list(dev_conn[duthost.hostname].items()):
        fanout = val["peerdevice"]
        if fanout not in facts:
            facts[fanout] = {k: v[fanout] for k, v in list(get_graph_facts(duthost, localhost, fanout).items())}
    return facts


def get_graph_facts(duthost, localhost, hostnames, skip_vlan_mapping=False):
    """
    duthost - pytest fixture
    hostnames - can be either a single DUT or a list of multiple DUTs
    skip_vlan_mapping - omit SONiC VLAN-to-port-index maps for management-only lookups
    """
    ansible_config_path = pathlib.Path(os.getenv("ANSIBLE_CONFIG",
                                                 pathlib.Path(__file__).resolve().parent.joinpath("../../ansible")))
    lab_conn_graph_path = os.path.join(ansible_config_path, "files/")

    inv_files = duthost.host.options["inventory_manager"]._sources
    graph_groups_file = os.path.join(lab_conn_graph_path, "graph_groups.yml")
    group = None
    if os.path.isfile(graph_groups_file):
        graph_groups = yaml.safe_load(open(graph_groups_file))
        for inv_file in inv_files:
            inv_name = os.path.basename(inv_file)
            # Try exact match first, then prefix match for trimmed inventory names
            for graph_group in graph_groups:
                if (inv_name == graph_group or
                        (inv_name.startswith("{}_".format(graph_group)) and
                         inv_name.endswith("_trim_tmp"))):
                    group = graph_group
                    break

    kargs = {"filepath": lab_conn_graph_path}
    if skip_vlan_mapping:
        kargs["skip_vlan_mapping"] = True
    if group:
        kargs["group"] = group
    if isinstance(hostnames, six.string_types):
        kargs["host"] = hostnames
    elif isinstance(hostnames, (list, tuple)):
        kargs["hosts"] = hostnames
    conn_graph_facts = localhost.conn_graph_facts(
        **kargs)["ansible_facts"]
    return key_convert2str(conn_graph_facts)


def key_convert2str(conn_graph_facts):
    """
        In Python2, some key type are unicode, but In Python3, are AnsibleUnsafeText. Convert them to str.
        Currently, convert the key in conn_graph_facts['device_conn'].
    """
    # If Python2, do not change
    if six.PY2:
        return conn_graph_facts

    # Else, convert
    result = copy.deepcopy(conn_graph_facts)
    result['device_conn'] = {}
    for key, value in list(conn_graph_facts['device_conn'].items()):
        result['device_conn'][str(key)] = value

    return result
