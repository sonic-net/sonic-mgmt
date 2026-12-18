import inspect
import logging
import pytest
import time
import json
import uuid
import warnings

import requests
from requests.packages.urllib3.util import Retry
from requests.adapters import HTTPAdapter
from requests import Session

from tests.common import utilities
from tests.common.dualtor.dual_tor_common import cable_type                             # noqa: F401
from tests.common.dualtor.dual_tor_common import mux_config                             # noqa: F401
from tests.common.dualtor.dual_tor_common import CableType
from tests.common.helpers.assertions import pytest_assert
from tests.common.dualtor.constants import UPPER_TOR, LOWER_TOR, TOGGLE, RANDOM, NIC, DROP, \
                                           OUTPUT, FLAP_COUNTER, CLEAR_FLAP_COUNTER, RESET

__all__ = [
    'mux_server_info',
    'restart_mux_simulator',
    'restart_mux_simulator_session',
    'mux_server_url',
    'url',
    'get_mux_status',
    'check_simulator_read_side',
    'set_output',
    'set_output_all',
    'set_drop',
    'set_drop_all',
    'recover_directions',
    'recover_directions_all',
    'reset_simulator_port',
    'toggle_all_simulator_ports_to_upper_tor',
    'toggle_all_simulator_ports_to_lower_tor',
    'toggle_all_simulator_ports_to_another_side',
    'toggle_all_simulator_ports_to_random_side',
    'toggle_simulator_port_to_upper_tor',
    'toggle_simulator_port_to_lower_tor',
    'toggle_all_simulator_ports',
    'check_mux_status',
    'validate_check_result',
    'simulator_flap_counter',
    ]

logger = logging.getLogger(__name__)

TOGGLE_SIDES = [UPPER_TOR, LOWER_TOR, TOGGLE, RANDOM]

# (section, commands) to check the vmhost when the mux toggle fails, as the toggle failure is usually caused by
# CPU hogging or stuck OVS on the vmhost.
# NOTE: don't use single quotes in the commands, the shell_cmds module can't apply the timeout to them.
VMHOST_STATUS_CMDS = [
    ("system-wide CPU/memory", [
        "nproc",
        "free -h",
    ]),
    ("current CPU/memory usage", [
        # load average, CPU usage and memory usage sampled in 1 second
        'top -b -n 2 -d 1 | awk "/^top - /{n++} n==2" | head -n 5',
        # the percentage of time that tasks waited for CPU/memory in the last 10s, 60s and 300s
        'grep some /proc/pressure/cpu /proc/pressure/memory 2>/dev/null || echo "PSI is not supported"',
    ]),
    ("top consumers", [
        'top -b -n 2 -d 1 -o %CPU -c -w 200 | awk "/^top - /{n++} n==2" | sed -n 7,22p',
        "ps -eo pid,user,rss,%mem,etime,args --sort=-rss -ww | head -n 11 | cut -c 1-200",
    ]),
    ("OVS status", [
        'ps -o pid,stat,etime,rss,wchan:20,comm -C ovsdb-server,ovs-vswitchd || echo "OVS is not running"',
        # ovs-vswitchd doesn't respond if it is stuck
        "timeout 10 ovs-appctl upcall/show",
        # the mux simulator runs the OVS commands without timeout, so they hang if OVS is stuck
        'ps -eo pid,stat,etime,args -ww | grep -E "[o]vs-(ofctl|vsctl|appctl)" || echo none',
        # the recent OVS warnings/errors and high CPU usage, excluding the noise of the missing ports
        ('tail -n 5000 /var/log/openvswitch/ovs-vswitchd.log | grep -E "\\|(WARN|ERR|EMER)\\||CPU usage" '
         '| grep -v "No such device" | tail -n 10 | cut -c 1-200'),
    ]),
]


def _log_http_metric(method, server_url, request_id, start_time, status_code=None, error=None):
    metric = {
        "metric": "mux_client_request",
        "method": method,
        "url": server_url,
        "request_id": request_id,
        "status_code": status_code,
        "success": error is None and status_code == 200,
        "duration_ms": round((time.time() - start_time) * 1000, 3)
    }
    if error is not None:
        metric["error"] = repr(error)
    logger.info("METRIC %s", json.dumps(metric, sort_keys=True))


@pytest.fixture(scope='session')
def mux_server_info(request, tbinfo):
    """Fixture for getting ip, port  and vmset_name of mux simulator server

    Args:
        request (obj): Pytest request object
        tbinfo (dict): Testbed info

    Returns:
        tuple: Tuple with items: ip, port, vmset_name. For non-dualtor testbed, returns None, None, None
    """
    if 'dualtor' in tbinfo['topo']['name']:
        server = tbinfo['server']
        vmset_name = tbinfo['group-name']

        inv_files = utilities.get_inventory_files(request)
        ip = utilities.get_test_server_vars(inv_files, server).get('ansible_host')
        _port_map = utilities.get_group_visible_vars(inv_files, server).get('mux_simulator_http_port')
        port = _port_map[tbinfo['conf-name']]
        return ip, port, vmset_name
    return None, None, None


def _restart_mux_simulator(vmhost, vmset_name, ip, port):
    if ip is not None and port is not None and vmset_name is not None:
        vmhost.command('systemctl restart mux-simulator-{}'.format(port))
        time.sleep(5)


@pytest.fixture(scope='session', autouse=True)
def restart_mux_simulator_session(mux_server_info, vmhost):
    """Session level fixture restart mux simulator server

    For dualtor testbed, it would be better to restart the mux simulator server to ensure that it is running in a
    healthy state before testing.

    This is a session level and auto used fixture.

    Args:
        mux_server_info (tuple): ip, port and vmset_name of mux simulator server
        vmhost (obj): The test server object.
    """
    ip, port, vmset_name = mux_server_info
    _restart_mux_simulator(vmhost, vmset_name, ip, port)


@pytest.fixture(scope="module")
def restart_mux_simulator(mux_server_info, vmhost):
    ip, port, vmset_name = mux_server_info
    return lambda: _restart_mux_simulator(vmhost, vmset_name, ip, port)


def _log_vmhost_status(vmhost):
    """Log the CPU/memory usage and the OVS status of the vmhost to help debug mux toggle failures.

    Mux toggle failures are usually caused by CPU hogging or stuck OVS on the vmhost. This helper never raises,
    so the diagnostics won't hide the original toggle failure.

    Args:
        vmhost (obj): The test server object.
    """
    if not vmhost:
        logger.warning("No vmhost is available, skip checking the vmhost status")
        return

    try:
        cmds = [cmd for _, section_cmds in VMHOST_STATUS_CMDS for cmd in section_cmds]
        res = vmhost.shell_cmds(cmds=cmds, continue_on_fail=True, timeout=30,
                                module_ignore_errors=True, verbose=False)
        results = {result.get("cmd"): result for result in res.get("results", [])}
        if not results:
            logger.warning("Failed to check the status of vmhost %s: %s", vmhost.hostname, res.get("msg"))
            return

        outputs = []
        for section, section_cmds in VMHOST_STATUS_CMDS:
            outputs.append("===== {} =====".format(section))
            for cmd in section_cmds:
                result = results.get(cmd, {})
                outputs.append("$ {}".format(cmd))
                outputs.append(result.get("stdout", "").rstrip() or "(no output)")
                stderr = result.get("stderr", "").rstrip()
                if result.get("rc") != 0 or stderr:
                    outputs.append("rc={}, stderr: {}".format(result.get("rc"), stderr))
        logger.warning("CPU/memory usage and OVS status on vmhost %s:\n%s", vmhost.hostname, "\n".join(outputs))
    except Exception as e:
        logger.warning("Failed to check the status of vmhost %s: %s", getattr(vmhost, "hostname", vmhost), repr(e))


@pytest.fixture(scope='session')
def mux_server_url(mux_server_info):
    """
    A session level fixture to retrieve the address of mux simulator address

    Args:
        mux_server_info: A session scope fixture returns ip, port and vmset_name of mux simulator server
    Returns:
        str: The address of mux simulator server + vmset_name, like http://10.0.0.64:8080/mux/vms17-8
    """
    ip, port, vmset_name = mux_server_info
    if ip is not None and port is not None and vmset_name is not None:
        return "http://{}:{}/mux/{}".format(ip, port, vmset_name)
    return ""


@pytest.fixture(scope='module')
def url(mux_server_url, duthost, tbinfo):
    """
    A helper function is returned to make fixture accept arguments
    """
    def _url(interface_name=None, action=None):
        """
        Helper function to build an url for given port and target

        Args:
            interface_name: a str, the name of interface
                            If interface_name is none, the returned url contains
                            no '/port/action' (For polling/toggling all ports)
                            or /mux/vms/flap_counter for retrieving flap counter for all ports
                            or /mux/vms/clear_flap_counter for clearing flap counter for given ports
            action: a str, output|drop|None. If action is None, the returned url contains no '/action'
        Returns:
            The url for posting flow update request, like http://10.0.0.64:8080/mux/vms17-8[/1/drop|output]
        """
        if not interface_name:
            if action:
                # For flap_counter, clear_flap_counter, drop(for all), output(for all) or reset
                return mux_server_url + "/{}".format(action)
            return mux_server_url
        mg_facts = duthost.get_extended_minigraph_facts(tbinfo)
        mbr_index = mg_facts['minigraph_ptf_indices'][interface_name]
        if not action:
            return mux_server_url + "/{}".format(mbr_index)
        return mux_server_url + "/{}/{}".format(mbr_index, action)

    return _url


def _get(server_url):
    """
    Helper function for polling status from y_cable server.

    Args:
        server_url: a str, the full address of mux server, like http://10.0.0.64:8080/mux/vms17-8[/1]
    Returns:
        dict: A dict decoded from server's response.
        None: Returns None if request failed.
    """
    request_id = str(uuid.uuid4())
    request_url = '{}{}reqId={}'.format(
        server_url,
        '&' if '?' in server_url else '?',
        request_id
    )
    start_time = time.time()
    status_code = None
    error = None
    try:
        logger.debug('GET {}'.format(request_url))
        headers = {'Accept': 'application/json'}
        resp = requests.get(request_url, headers=headers)
        status_code = resp.status_code
        if resp.status_code == 200:
            return resp.json()
        else:
            logger.warning("GET {} failed with {}".format(request_url, resp.text))
    except Exception as e:
        error = e
        logger.warning("GET {} failed with {}".format(request_url, repr(e)))
    finally:
        _log_http_metric(
            "GET", server_url, request_id, start_time,
            status_code=status_code, error=error
        )

    return None


def _post(server_url, data):
    """
    Helper function for posting data to y_cable server.

    Args:
        server_url: a str, the full address of mux server, like http://10.0.0.64:8080/mux/vms17-8[/1/drop|output]
        data: data to post {"out_sides": ["nic", "upper_tor", "lower_tor"]}
    Returns:
        True if succeed. False otherwise
    """
    request_id = str(uuid.uuid4())
    request_url = '{}{}reqId={}'.format(
        server_url,
        '&' if '?' in server_url else '?',
        request_id
    )
    start_time = time.time()
    status_code = None
    error = None
    try:
        session = Session()
        if "allowed_methods" in inspect.signature(Retry).parameters:
            retry = Retry(total=3, connect=3, backoff_factor=1,
                          allowed_methods=frozenset(['GET', 'POST']),
                          status_forcelist=[x for x in requests.status_codes._codes if x != 200])
        else:
            retry = Retry(total=3, connect=3, backoff_factor=1,
                          method_whitelist=frozenset(['GET', 'POST']),
                          status_forcelist=[x for x in requests.status_codes._codes if x != 200])

        session.mount('http://', HTTPAdapter(max_retries=retry))
        logger.debug('POST {} with {}'.format(request_url, data))
        headers = {'Accept': 'application/json', 'Content-Type': 'application/json'}
        resp = session.post(request_url, json=data, headers=headers, timeout=(3.5, 30))
        status_code = resp.status_code
        logger.debug('Received response {}/{} with content {}'.format(resp.status_code, resp.reason, resp.text))
        return resp.status_code == 200
    except Exception as e:
        error = e
        logger.warning("POST {} with data {} failed, err: {}".format(request_url, data, repr(e)))
    finally:
        _log_http_metric(
            "POST", server_url, request_id, start_time,
            status_code=status_code, error=error
        )

    return False


@pytest.fixture(scope='function')
def set_drop(url, recover_directions):
    """
    A helper function is returned to make fixture accept arguments
    """
    drop_intfs = set()

    def _set_drop(interface_name, directions):
        """
        A fixture to set drop for a certain direction on a port
        Args:
            interface_name: a str, the name of interface
            directions: a list, may contain "upper_tor", "lower_tor", "nic"
        Returns:
            None.
        """
        drop_intfs.add(interface_name)
        server_url = url(interface_name, DROP)
        data = {"out_sides": directions}
        logger.info("Dropping packets to {} on {}".format(directions, interface_name))
        pytest_assert(_post(server_url, data), "Failed to set drop on {}".format(directions))

    yield _set_drop

    for intf in drop_intfs:
        recover_directions(intf)


@pytest.fixture(scope='function')
def set_drop_all(url, recover_directions_all):
    """
    A helper function is returned to make fixture accept arguments
    """
    def _set_drop_all(directions):
        nonlocal is_dropped
        server_url = url(action=DROP)
        data = {"out_sides": directions}
        logger.info("Dropping all packets to {}".format(directions))
        pytest_assert(_post(server_url, data), "Failed to set drop all on {}".format(directions))
        is_dropped = True

    is_dropped = False

    yield _set_drop_all

    if is_dropped:
        recover_directions_all()


@pytest.fixture(scope='function')
def set_output(url):
    """
    A helper function is returned to make fixture accept arguments
    """
    def _set_output(interface_name, directions):
        """
        Function to set output for a certain direction on a port
        Args:
            interface_name: a str, the name of interface
            directions: a list, may contain "upper_tor", "lower_tor", "nic"
        Returns:
            None.
        """
        server_url = url(interface_name, OUTPUT)
        data = {"out_sides": directions}
        pytest_assert(_post(server_url, data), "Failed to set output on {}".format(directions))

    return _set_output


@pytest.fixture(scope='function')
def set_output_all(url):
    """
    A helper function is returned to make fixture accept arguments
    """
    def _set_output_all(directions):
        server_url = url(action=OUTPUT)
        data = {"out_sides": directions}
        logger.info("Output all packets to {}".format(directions))
        pytest_assert(_post(server_url, data), "Failed to set output all on {}".format(directions))

    return _set_output_all


@pytest.fixture(scope='module')
def toggle_simulator_port_to_upper_tor(url, tbinfo, active_standby_ports):
    """
    Returns _toggle_simulator_port_to_upper_tor to make fixture accept arguments
    """

    def _toggle_simulator_port_to_upper_tor(interface_name):
        """
        A helper function to toggle y_cable simulator ports
        Args:
            interface_name: a str, the name of interface
            target: "upper_tor" or "lower_tor"
        """
        # Skip on non dualtor testbed
        if 'dualtor' not in tbinfo['topo']['name'] or not active_standby_ports:
            return
        server_url = url(interface_name)
        data = {"active_side": UPPER_TOR}
        pytest_assert(_post(server_url, data), "Failed to toggle to upper_tor on interface {}".format(interface_name))

    return _toggle_simulator_port_to_upper_tor


@pytest.fixture(scope='module')
def toggle_simulator_port_to_lower_tor(url, tbinfo):
    """
    Returns _toggle_simulator_port_to_lower_tor to make fixture accept arguments
    """

    def _toggle_simulator_port_to_lower_tor(interface_name):
        """
        Function to toggle a given y_cable ports to lower_tor
        Args:
            interface_name: a str, the name of interface to control
        """
        # Skip on non dualtor testbed
        if 'dualtor' not in tbinfo['topo']['name']:
            return
        server_url = url(interface_name)
        data = {"active_side": LOWER_TOR}
        pytest_assert(_post(server_url, data), "Failed to toggle to lower_tor on interface {}".format(interface_name))

    return _toggle_simulator_port_to_lower_tor


@pytest.fixture(scope='module')
def recover_directions(url):
    """
    A function level fixture, will return _recover_directions to make fixture accept arguments
    """

    def _recover_directions(interface_name):
        """
        Function to recover all traffic on all directions on a certain port
        Args:
            interface_name: a str, the name of interface to control
        Returns:
            None.
        """
        server_url = url(interface_name, OUTPUT)
        data = {"out_sides": [UPPER_TOR, LOWER_TOR, NIC]}
        pytest_assert(_post(server_url, data),
                      "Failed to set output on all directions for interface {}".format(interface_name))

    return _recover_directions


@pytest.fixture(scope='module')
def recover_directions_all(url):
    """
    A function level fixture, will return recover_directions_all to make fixture accept arguments
    """

    def _recover_directions_all():
        """
        Function to recover all traffic on all directions on a certain port
        Args:
            interface_name: a str, the name of interface to control
        Returns:
            None.
        """
        server_url = url(action=OUTPUT)
        data = {"out_sides": [UPPER_TOR, LOWER_TOR, NIC]}
        pytest_assert(_post(server_url, data),
                      "Failed to set output on all directions for all interfaces")

    return _recover_directions_all


@pytest.fixture(scope='module')
def check_simulator_read_side(url):
    """
    A function level fixture, will return _check_simulator_read_side
    """

    def _check_simulator_read_side(interface_name):
        """
        Retrieve the current active tor from y_cable simulator server.
        Args:
            interface_name: a str, the name of interface to control
        Returns:
            1 if upper_tor is active
            2 if lower_tor is active
            -1 for exception or inconsistent status
        """
        server_url = url(interface_name)
        res = _get(server_url)
        if not res:
            return -1
        active_side = res["active_side"]
        if active_side == UPPER_TOR:
            return 1
        elif active_side == LOWER_TOR:
            return 2
        else:
            return -1

    return _check_simulator_read_side


@pytest.fixture(scope='module')
def get_active_torhost(upper_tor_host, lower_tor_host, check_simulator_read_side):
    """
    A function level fixture which returns a helper function
    """

    def _get_active_torhost(interface_name):
        active_tor_host = None
        active_side = check_simulator_read_side(interface_name)
        pytest_assert(active_side != -1, "Failed to retrieve the current active tor from y_cable simulator server")
        if active_side == 1:
            active_tor_host = upper_tor_host
        elif active_side == 2:
            active_tor_host = lower_tor_host
        return active_tor_host

    return _get_active_torhost


def _toggle_all_simulator_ports(mux_server_url, side, tbinfo, retries=1):
    # Skip on non dualtor testbed
    if 'dualtor' not in tbinfo['topo']['name']:
        return
    pytest_assert(side in TOGGLE_SIDES, "Unsupported side '{}'".format(side))
    data = {"active_side": side}
    logger.info('Toggle all ports to "{}"'.format(side))
    toggle_success = False
    for retry in range(retries):
        logger.info("Retry=%d, toggle all mux cables to %s side", retry + 1, side)
        toggle_success = _post(mux_server_url, data)
        if toggle_success:
            break
    pytest_assert(toggle_success, "Failed to toggle all ports to '{}'".format(side))


@pytest.fixture(scope='module')
def toggle_all_simulator_ports(mux_server_url, tbinfo, duthosts, vmhost):
    """
    A module level fixture to toggle all ports to specified side.
    """

    def _check_toggle_and_probe(duthosts, active_side):
        """Check if toggle success and probe those inconsistent mux ports if any."""
        if active_side == UPPER_TOR:
            active_duthost, standby_duthost = duthosts[0], duthosts[1]
        elif active_side == LOWER_TOR:
            standby_duthost, active_duthost = duthosts[0], duthosts[1]
        else:
            raise ValueError("Unsupported side %s" % active_side)

        standby_ports_on_active_side = _get_mux_ports(active_duthost, exclude_status="active")
        active_ports_on_standby_side = _get_mux_ports(standby_duthost, exclude_status="standby")
        logging.debug("standby mux ports on the active side %s:\n%s",
                      active_duthost, json.dumps(list(standby_ports_on_active_side.keys())))
        logging.debug("active mux ports on the standby side %s:\n%s",
                      standby_duthost, json.dumps(list(active_ports_on_standby_side.keys())))
        if (not standby_ports_on_active_side) and (not active_ports_on_standby_side):
            return True

        # probe those inconsistent mux ports
        _probe_mux_ports([active_duthost], list(standby_ports_on_active_side.keys()))
        _probe_mux_ports([standby_duthost], list(active_ports_on_standby_side.keys()))
        return False

    def _toggle(active_side, retries=0):
        _toggle_all_simulator_ports(mux_server_url, active_side, tbinfo)

        if retries <= 0:
            return

        time.sleep(10)
        if _check_toggle_and_probe(duthosts, active_side):
            return

        for retry in range(retries):
            logging.info("Retry=%d, toggle all mux cables to %s", retry + 1, active_side)
            _toggle_all_simulator_ports(mux_server_url, active_side, tbinfo)

            time.sleep(10)
            if _check_toggle_and_probe(duthosts, active_side):
                return

        if not utilities.wait_until(120, 10, 0, _check_toggle_and_probe, duthosts, active_side):
            _log_vmhost_status(vmhost)
            pytest_assert(False, "Failed to toggle all mux cables to %s" % active_side)

    return _toggle


def restart_linkmgrd(duthosts):
    """Restart linkmgrd on all DUTs."""
    duthosts.shell("docker exec mux supervisorctl restart linkmgrd")


@pytest.fixture
def toggle_all_simulator_ports_to_upper_tor(active_standby_ports, duthosts,
                                            mux_server_url, tbinfo, cable_type, vmhost):    # noqa: F811
    """
    A function level fixture to toggle all active-standby ports to upper_tor

    For this fixture to work properly, ICMP responder must be running. Please ensure that fixture run_icmp_responder
    is imported in test script. The run_icmp_responder fixture is defined in tests.common.fixtures.ptfhost_utils

    NOTE: deprecated toggle utility, please use setup_dualtor_mux_ports.
    """
    # Skip on non dualtor testbed
    if 'dualtor' not in tbinfo['topo']['name'] or not active_standby_ports:
        logger.info('Skipping toggle on non-dualtor testbed or active-active dualtor topo.')
        return

    if cable_type == CableType.active_standby:
        warnings.warn("Deprecated toggle fixture, please use setup_dualtor_mux_ports "
                      "(docs/tests/setup.dualtor.mux.ports.md).", DeprecationWarning)
        restart_linkmgrd(duthosts)
        _toggle_all_simulator_ports_to_target_dut(duthosts[0].hostname, duthosts, mux_server_url, tbinfo, vmhost)


@pytest.fixture
def toggle_all_simulator_ports_to_lower_tor(active_standby_ports, duthosts,
                                            mux_server_url, tbinfo, cable_type, vmhost):    # noqa: F811
    """
    A function level fixture to toggle all active-standby ports to lower_tor

    For this fixture to work properly, ICMP responder must be running. Please ensure that fixture run_icmp_responder
    is imported in test script. The run_icmp_responder fixture is defined in tests.common.fixtures.ptfhost_utils

    NOTE: deprecated toggle utility, please use setup_dualtor_mux_ports.
    """
    # Skip on non dualtor testbed
    if 'dualtor' not in tbinfo['topo']['name'] or not active_standby_ports:
        logger.info('Skipping toggle on non-dualtor testbed or active-active dualtor topo.')
        return

    if cable_type == CableType.active_standby:
        warnings.warn("Deprecated toggle fixture, please use setup_dualtor_mux_ports "
                      "(docs/tests/setup.dualtor.mux.ports.md).", DeprecationWarning)
        restart_linkmgrd(duthosts)
        _toggle_all_simulator_ports_to_target_dut(duthosts[1].hostname, duthosts, mux_server_url, tbinfo, vmhost)


def _probe_mux_ports(duthosts, ports):
    """Probe the mux from the duthost."""
    probe_cmd = "sonic-db-cli -s --authenticate APPL_DB hset MUX_CABLE_COMMAND_TABLE:%s command probe"
    cmds = [probe_cmd % port for port in ports]
    for duthost in duthosts:
        duthost.shell_cmds(cmds=cmds)


def _get_mux_ports(duthost, target_status=None, exclude_status=None):
    """Get mux ports that has expected mux status."""
    def _check_status(mux_status):
        return ((target_status is None or target_status == mux_status) and
                (exclude_status is None or exclude_status != mux_status))

    muxcables = json.loads(duthost.shell("show muxcable status --json")['stdout'])
    return {
        port: mux_status for port, mux_status in list(muxcables['MUX_CABLE'].items())
        if _check_status(mux_status["STATUS"])
    }


def _toggle_all_simulator_ports_to_target_dut(target_dut_hostname, duthosts, mux_server_url, tbinfo, vmhost=None):
    """Helper function to toggle all ports to active on the target DUT."""

    def _check_toggle_done(duthosts, target_dut_hostname, probe=False):
        active_duthost = duthosts[target_dut_hostname]
        standby_duthost = [_ for _ in duthosts if _.hostname != target_dut_hostname][0]
        inactive_ports = _get_mux_ports(active_duthost, exclude_status="active")
        not_standby_ports = _get_mux_ports(standby_duthost, exclude_status="standby")

        if not inactive_ports and not not_standby_ports:
            return True

        # NOTE: if ICMP responder is not running, linkmgrd is stuck in waiting for heartbeats and
        # the mux probe interval is backed off. Adding a probe here to notify linkmgrd to shorten
        # the wait for linkmgrd's sync with the mux.
        if probe:
            probe_ports = set(inactive_ports.keys()) | set(not_standby_ports.keys())
            _probe_mux_ports(duthosts, probe_ports)

        logger.info('Found muxcables not active on {}: {}'.format(
            active_duthost.hostname, json.dumps(list(inactive_ports.keys()))))
        logger.info('Found muxcables not standby on {}: {}'.format(
            standby_duthost.hostname, json.dumps(list(not_standby_ports.keys()))))
        return False

    logging.info("Toggling mux cable to {}".format(target_dut_hostname))
    dut_index = tbinfo['duts'].index(target_dut_hostname)
    if dut_index == 0:
        data = {"active_side": UPPER_TOR}
    else:
        data = {"active_side": LOWER_TOR}

    # Allow retry for mux cable toggling
    is_toggle_done = False
    for attempt in range(1, 4):
        logger.info('attempt={}, toggle active side of all muxcables to {} from mux simulator'.format(
            attempt,
            data['active_side']
        ))
        _post(mux_server_url, data)
        if utilities.wait_until(30, 5, 0, _check_toggle_done, duthosts, target_dut_hostname, probe=True):
            is_toggle_done = True
            break

    if not is_toggle_done and \
            not utilities.wait_until(120, 10, 0, _check_toggle_done, duthosts, target_dut_hostname, probe=True):
        # check the cpu/memory usage and the ovs status on the vmhost before failing
        _log_vmhost_status(vmhost)
        pytest_assert(False, "Failed to toggle all ports to {} from mux simulator".format(target_dut_hostname))


@pytest.fixture
def toggle_all_simulator_ports_to_rand_selected_tor(duthosts, mux_server_url,
                                                    tbinfo, rand_one_dut_hostname,
                                                    active_standby_ports, vmhost):
    """
    A function level fixture to toggle all ports to randomly selected tor

    For this fixture to work properly, ICMP responder must be running. Please ensure that fixture run_icmp_responder
    is imported in test script. The run_icmp_responder fixture is defined in tests.common.fixtures.ptfhost_utils

    NOTE: deprecated toggle utility, please use setup_dualtor_mux_ports.
    """
    # Skip on non dualtor testbed
    if 'dualtor' not in tbinfo['topo']['name'] or not active_standby_ports:
        logger.info('Skipping toggle on non-dualtor testbed or active-active dualtor topo.')
        return

    warnings.warn("Deprecated toggle fixture, please use setup_dualtor_mux_ports "
                  "(docs/tests/setup.dualtor.mux.ports.md).", DeprecationWarning)
    _toggle_all_simulator_ports_to_target_dut(rand_one_dut_hostname, duthosts, mux_server_url, tbinfo, vmhost)


@pytest.fixture
def toggle_all_simulator_ports_to_rand_unselected_tor(duthosts, rand_unselected_dut,
                                                      mux_server_url, tbinfo,
                                                      active_standby_ports, vmhost):
    """
    A function level fixture to toggle all ports to randomly unselected tor

    For this fixture to work properly, ICMP responder must be running. Please ensure that fixture run_icmp_responder
    is imported in test script. The run_icmp_responder fixture is defined in tests.common.fixtures.ptfhost_utils

    NOTE: deprecated toggle utility, please use setup_dualtor_mux_ports.
    """
    # Skip on non dualtor testbed
    if 'dualtor' not in tbinfo['topo']['name'] or not active_standby_ports:
        return

    warnings.warn("Deprecated toggle fixture, please use setup_dualtor_mux_ports "
                  "(docs/tests/setup.dualtor.mux.ports.md).", DeprecationWarning)
    _toggle_all_simulator_ports_to_target_dut(rand_unselected_dut.hostname, duthosts, mux_server_url, tbinfo, vmhost)


@pytest.fixture
def toggle_all_simulator_ports_to_another_side(mux_server_url, tbinfo):
    """
    A function level fixture to toggle all ports to another side
    For example, if the current active side for a certain port is upper_tor,
    then it will be toggled to lower_tor.

    For this fixture to work properly, ICMP responder must be running. Please ensure that fixture run_icmp_responder
    is imported in test script. The run_icmp_responder fixture is defined in tests.common.fixtures.ptfhost_utils

    NOTE: deprecated toggle utility, please use setup_dualtor_mux_ports.
    """
    warnings.warn("Deprecated toggle fixture, please use setup_dualtor_mux_ports "
                  "(docs/tests/setup.dualtor.mux.ports.md).", DeprecationWarning)
    _toggle_all_simulator_ports(mux_server_url, TOGGLE, tbinfo)


@pytest.fixture
def toggle_all_simulator_ports_to_rand_selected_tor_m(duthosts, mux_server_url,
                                                      tbinfo, rand_one_dut_hostname,
                                                      active_standby_ports, vmhost):
    """
    A function level fixture to toggle all ports to randomly selected tor.

    Before toggling, this fixture firstly sets all muxcables to 'manual' mode on all ToRs.
    After test is done, restore all mux cables to 'auto' mode on all ToRs in teardown phase.

    NOTE: deprecated toggle utility, please use setup_dualtor_mux_ports.
    """
    # Skip on non dualtor testbed or dualtor testbed without active-standby ports
    if 'dualtor' not in tbinfo['topo']['name'] or not active_standby_ports:
        logger.debug('active_standby_ports: {}'.format(active_standby_ports))
        logger.info('Skipping toggle on non-dualtor testbed or active-active dualtor topo.')
        yield
        return

    warnings.warn("Deprecated toggle fixture, please use setup_dualtor_mux_ports "
                  "(docs/tests/setup.dualtor.mux.ports.md).", DeprecationWarning)

    logger.info('Set all muxcable to manual mode on all ToRs')
    duthosts.shell('config muxcable mode manual all')

    _toggle_all_simulator_ports_to_target_dut(rand_one_dut_hostname, duthosts, mux_server_url, tbinfo, vmhost)

    yield

    logger.info('Set all muxcable to auto mode on all ToRs')
    duthosts.shell('config muxcable mode auto all')
    # NOTE: If a fixture is executed after this one, and that fixture setup does a config
    # save, the mux manual config will be kept in the config_db.json.
    # So let's do a config save here.
    duthosts.shell('config save -y')


@pytest.fixture
def toggle_all_simulator_ports_to_enum_rand_one_per_hwsku_frontend_host_m(
    duthosts, enum_rand_one_per_hwsku_frontend_hostname, mux_server_url, tbinfo, active_standby_ports,  # noqa: F811
    vmhost
):
    """
    A function level fixture to toggle all ports to enum_rand_one_per_hwsku_frontend_hostname.

    Before toggling, this fixture firstly sets all muxcables to 'manual' mode on all ToRs.
    After test is done, restore all mux cables to 'auto' mode on all ToRs in teardown phase.

    NOTE: deprecated toggle utility, please use setup_dualtor_mux_ports.
    """
    # Skip on non dualtor testbed
    if 'dualtor' not in tbinfo['topo']['name'] or not active_standby_ports:
        yield
        return

    warnings.warn("Deprecated toggle fixture, please use setup_dualtor_mux_ports "
                  "(docs/tests/setup.dualtor.mux.ports.md).", DeprecationWarning)

    logger.info('Set all muxcable to manual mode on all ToRs')
    duthosts.shell('config muxcable mode manual all')

    _toggle_all_simulator_ports_to_target_dut(
        enum_rand_one_per_hwsku_frontend_hostname, duthosts, mux_server_url, tbinfo, vmhost
    )

    yield

    logger.info('Set all muxcable to auto mode on all ToRs')
    duthosts.shell('config muxcable mode auto all')
    # NOTE: If a fixture is executed after this one, and that fixture setup does a config
    # save, the mux manual config will be kept in the config_db.json.
    # So let's do a config save here.
    duthosts.shell('config save -y')


@pytest.fixture
def toggle_all_simulator_ports_to_enum_rand_one_per_hwsku_host_m(
    duthosts, enum_rand_one_per_hwsku_hostname, mux_server_url, tbinfo, active_standby_ports,              # noqa F811
    vmhost
):
    """
    A function level fixture to toggle all ports to enum_rand_one_per_hwsku_frontend_hostname.

    Before toggling, this fixture firstly sets all muxcables to 'manual' mode on all ToRs.
    After test is done, restore all mux cables to 'auto' mode on all ToRs in teardown phase.

    NOTE: deprecated toggle utility, please use setup_dualtor_mux_ports.
    """
    # Skip on non dualtor testbed
    if 'dualtor' not in tbinfo['topo']['name'] or not active_standby_ports:
        yield
        return

    warnings.warn("Deprecated toggle fixture, please use setup_dualtor_mux_ports "
                  "(docs/tests/setup.dualtor.mux.ports.md).", DeprecationWarning)

    logger.info('Set all muxcable to manual mode on all ToRs')
    duthosts.shell('config muxcable mode manual all')

    _toggle_all_simulator_ports_to_target_dut(
        enum_rand_one_per_hwsku_hostname, duthosts, mux_server_url, tbinfo, vmhost
    )

    yield

    logger.info('Set all muxcable to auto mode on all ToRs')
    duthosts.shell('config muxcable mode auto all')
    # NOTE: If a fixture is executed after this one, and that fixture setup does a config
    # save, the mux manual config will be kept in the config_db.json.
    # So let's do a config save here.
    duthosts.shell('config save -y')


@pytest.fixture
def toggle_all_simulator_ports_to_random_side(active_standby_ports, duthosts,
                                              mux_server_url, tbinfo, mux_config):    # noqa: F811
    """
    A function level fixture to toggle all ports to a random side.
    """
    def _get_mux_status(duthost):
        cmd = 'show mux status --json'
        return json.loads(duthost.shell(cmd)['stdout'])

    def _check_mux_status_consistency():
        """Ensure mux status is consistent between the ToRs and mux simulator."""
        upper_tor_mux_status = _get_mux_status(upper_tor_host)
        lower_tor_mux_status = _get_mux_status(lower_tor_host)
        simulator_mux_status = _get(mux_server_url)

        if not upper_tor_mux_status:
            logging.warning("Failed to retrieve mux status from the upper tor")
            return False
        if not lower_tor_mux_status:
            logging.warning("Failed to retrieve mux status from the lower tor")
            return False
        if not simulator_mux_status:
            logging.warning("Failed to retrieve mux status from the mux simulator")
            return False

        if not set(upper_tor_mux_status.keys()) == set(lower_tor_mux_status.keys()):
            logging.warning("Ports mismatch between the upper tor and lower tor")
            return False

        # get mapping from port indices to mux status
        simulator_port_mux_status = {int(k.split('-')[-1]): v for k, v in list(simulator_mux_status.items())}
        inconsistent_intfs = []
        for intf in upper_tor_mux_status['MUX_CABLE']:

            if mux_config[intf]["SERVER"].get("cable_type", CableType.default_type) == CableType.active_active:
                continue

            intf_index = port_indices[intf]
            if intf_index not in simulator_port_mux_status:
                logging.warning("No mux status for interface %s from mux simulator", intf)
                return False

            simulator_status = simulator_port_mux_status[intf_index]
            upper_tor_status = upper_tor_mux_status['MUX_CABLE'][intf]['STATUS']
            lower_tor_status = lower_tor_mux_status['MUX_CABLE'][intf]['STATUS']

            if upper_tor_status == 'active' and lower_tor_status == 'standby' \
                    and simulator_status['active_side'] == 'upper_tor':
                continue
            if upper_tor_status == 'standby' and lower_tor_status == 'active' \
                    and simulator_status['active_side'] == 'lower_tor':
                continue
            logging.warning(
                "For interface %s, upper tor mux status: %s, lower tor mux status: %s, simulator status: %s",
                intf, upper_tor_status, lower_tor_status, simulator_status
            )
            logging.warning("Inconsistent mux status for interface %s", intf)
            inconsistent_intfs.append(intf)

        # NOTE: if ICMP responder is not running, linkmgrd is stuck in waiting for heartbeats and
        # the mux probe interval is backed off. Adding a probe here to notify linkmgrd to shorten
        # the wait for linkmgrd's sync with the mux.
        if inconsistent_intfs:
            _probe_mux_ports(duthosts, inconsistent_intfs)
            return False
        return True

    if 'dualtor' not in tbinfo['topo']['name'] or not active_standby_ports:
        return

    _toggle_all_simulator_ports(mux_server_url, RANDOM, tbinfo, retries=3)
    upper_tor_host, lower_tor_host = duthosts[0], duthosts[1]
    mg_facts = upper_tor_host.get_extended_minigraph_facts(tbinfo)
    port_indices = mg_facts['minigraph_port_indices']
    pytest_assert(
        utilities.wait_until(120, 10, 10, _check_mux_status_consistency),
        "Mux status is inconsistent between the DUTs and mux simulator after toggle"
    )


@pytest.fixture
def simulator_server_down(set_drop, set_output):
    """
    A fixture to set drop on a given mux cable
    """
    tmp_list = []

    def _drop_helper(interface_name):
        tmp_list.append(interface_name)
        set_drop(interface_name, [UPPER_TOR, LOWER_TOR])

    yield _drop_helper

    for port in tmp_list:
        set_output(port, [UPPER_TOR, LOWER_TOR])


@pytest.fixture
def simulator_flap_counter(url):
    """
    A function level fixture to retrieve mux simulator flap counter for a given interface
    """
    def _simulator_flap_counter(interface_name):
        server_url = url(interface_name, FLAP_COUNTER)
        counter = _get(server_url)
        assert (counter and len(counter) == 1)
        return list(counter.values())[0]

    return _simulator_flap_counter


@pytest.fixture
def simulator_flap_counters(url):
    """
    A function level fixture to retrieve mux simulator flap counter for all ports of a testbed
    """
    server_url = url(action=FLAP_COUNTER)
    return _get(server_url)


@pytest.fixture
def simulator_clear_flap_counter(url, duthost, tbinfo):
    """
    A function level fixture to clear mux simulator flap counter for given port(s)
    """
    def _simulator_clear_flap_counter(interface_name):
        server_url = url(action=CLEAR_FLAP_COUNTER)
        mg_facts = duthost.get_extended_minigraph_facts(tbinfo)
        mbr_index = mg_facts['minigraph_ptf_indices'][interface_name]
        data = {"port_to_clear": str(mbr_index)}
        pytest_assert(_post(server_url, data), "Failed to clear flap counter for all ports")

    return _simulator_clear_flap_counter


@pytest.fixture
def simulator_clear_flap_counters(url):
    """
    A function level fixture to clear mux simulator flap counter for all ports of a testbed
    """
    server_url = url(action=CLEAR_FLAP_COUNTER)
    data = {"port_to_clear": "all"}
    pytest_assert(_post(server_url, data), "Failed to clear flap counter for all ports")


@pytest.fixture(scope='module')
def reset_simulator_port(url):

    def _reset_simulator_port(interface_name=None):
        logger.warning("Resetting simulator ports {}".format('all' if interface_name is None else interface_name))
        server_url = url(interface_name=interface_name, action=RESET)
        pytest_assert(_post(server_url, {}))

    return _reset_simulator_port


@pytest.fixture
def reset_all_simulator_ports(url):

    server_url = url(action=RESET)
    pytest_assert(_post(server_url, {}))


@pytest.fixture(scope='module')
def get_mux_status(url):

    def _get_mux_status(interface_name=None):
        return _get(url(interface_name=interface_name))

    return _get_mux_status


def check_mux_status(duthosts, active_side):
    """Verify that status of muxcables are expected
    This function runs "show muxcable status --json" on both ToRs. Before call this function, active side of all
    mux cables must be toggled to one side of the ToR. Active side ToR should be indicated in argument "active_side".
    This function will ensure that on one ToR, all the mux cables are active. On the other ToR, all the mux cable
    should be standby.
    Args:
        duthosts (list): List of duthost objects
        active_side (str): Active side of all mux cables, either UPPER_TOR or LOWER_TOR
    Returns:
        bool: True if check passed. Otherwise, return False.
    """
    if active_side == UPPER_TOR:
        mux_active_dut = duthosts[0]
        mux_standby_dut = duthosts[1]
    else:
        mux_active_dut = duthosts[1]
        mux_standby_dut = duthosts[0]

    dualtor_intf_config = json.loads(mux_active_dut.shell("show muxcable config --json")['stdout'])
    active_standby_ports = [intf for intf, muxcable_config in list(dualtor_intf_config['MUX_CABLE']['PORTS'].items())
                            if 'cable_type' not in muxcable_config['SERVER']
                            or muxcable_config['SERVER']['cable_type'] == 'active-standby']

    active_side_muxstatus = json.loads(mux_active_dut.shell("show muxcable status --json")['stdout'])
    standby_side_muxstatus = json.loads(mux_standby_dut.shell("show muxcable status --json")['stdout'])

    active_side_active_muxcables = [intf for intf, muxcable in list(active_side_muxstatus['MUX_CABLE'].items())
                                    if muxcable['STATUS'] == 'active' and intf in active_standby_ports]
    active_side_standby_muxcables = [intf for intf, muxcable in list(active_side_muxstatus['MUX_CABLE'].items())
                                     if muxcable['STATUS'] == 'standby' and intf in active_standby_ports]

    standby_side_active_muxcables = [intf for intf, muxcable in list(standby_side_muxstatus['MUX_CABLE'].items())
                                     if muxcable['STATUS'] == 'active' and intf in active_standby_ports]
    standby_side_standby_muxcables = [intf for intf, muxcable in list(standby_side_muxstatus['MUX_CABLE'].items())
                                      if muxcable['STATUS'] == 'standby' and intf in active_standby_ports]

    if len(active_side_active_muxcables) > 0 and \
            len(active_side_standby_muxcables) == 0 and \
            len(standby_side_active_muxcables) == 0 and \
            len(standby_side_standby_muxcables) > 0 and \
            set(active_side_active_muxcables) == set(standby_side_standby_muxcables):
        logger.info('Check mux status on DUTs passed')
        logger.info('Active side active muxcables: {}'.format(active_side_active_muxcables))
        logger.info('Active side standby muxcables: {}'.format(active_side_standby_muxcables))
        logger.info('Standby side active muxcables: {}'.format(standby_side_active_muxcables))
        logger.info('Standby side standby muxcables: {}'.format(standby_side_standby_muxcables))
        return True
    else:
        logger.info('Active-Standby cables: {}'.format(active_standby_ports))
        logger.info('Unexpected mux status. active_side={}'.format(active_side))
        logger.info('Active side active muxcables: {}'.format(active_side_active_muxcables))
        logger.info('Active side standby muxcables: {}'.format(active_side_standby_muxcables))
        logger.info('Standby side active muxcables: {}'.format(standby_side_active_muxcables))
        logger.info('Standby side standby muxcables: {}'.format(standby_side_standby_muxcables))
        logger.info('Check mux status on DUTs failed')
        return False


def validate_check_result(check_result, duthosts, get_mux_status):
    """If check_result is False, collect some log and fail the test.
    Args:
        check_result (bool): Check result
        duthosts (list): List of duthost objects.
    """
    if not check_result:
        duthosts.shell('show muxcable config')
        duthosts.shell('show muxcable status')
        simulator_muxstatus = get_mux_status()
        if simulator_muxstatus is not None:
            logger.info('Mux status from mux simulator: {}'.format(json.dumps(simulator_muxstatus)))
        else:
            logger.error('Failed to get mux status from mux simulator')
        pytest.fail('Toggle mux from simulator test failed')
