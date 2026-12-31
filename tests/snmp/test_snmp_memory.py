"""
Test SNMP memory MIB in SONiC.
Parameters:
    --percentage: Set optional percentege of difference for test
"""

import pytest
import logging
import shlex
from tests.common.helpers.assertions import pytest_assert  # pylint: disable=import-error
from tests.common.helpers.snmp_helpers import get_snmp_facts, resolve_snmp_host, format_snmp_cli_target
pytestmark = [
    pytest.mark.topology('any')
]

logger = logging.getLogger(__name__)


def CALC_DIFF(snmp, sys_data): return float(
    abs(snmp - int(sys_data)) * 100) / float(max(snmp, int(sys_data)))


@pytest.fixture(autouse=True, scope="module")
def get_parameter(request):
    """
    Get optional parameter percentage
    """
    global user_input_percentage
    user_input_percentage = request.config.getoption("--percentage")
    return user_input_percentage


def get_percentage_threshold(total_mem):
    """
    When total memory is small, the same difference will be more
    pronounced. So we should allow for more difference.
    """
    if user_input_percentage:
        return user_input_percentage
    if total_mem > 4 * 1024 * 1024:
        return 4
    elif total_mem > 3 * 1024 * 1024:
        return 8
    elif total_mem > 2 * 1024 * 1024:
        return 10
    else:
        return 12


@pytest.fixture()
def load_memory(duthosts, enum_rand_one_per_hwsku_hostname):
    """
    Execute script in background to load memory
    """
    duthost = duthosts[enum_rand_one_per_hwsku_hostname]
    duthost.copy(src='snmp/memory.py', dest='/tmp/memory.py')
    duthost.shell("nohup python /tmp/memory.py > /dev/null 2>&1 &")
    yield
    duthost.shell("pkill -SIGTERM -f 'python /tmp/memory.py'",
                  module_ignore_errors=True)


def collect_memory(duthost):
    """
    Collect memory data from DUT
    """
    facts = {}
    output = duthost.shell("cat /proc/meminfo")['stdout_lines']
    for line in output:
        split = line.split()
        facts.update({split[0].replace(":", ""): split[-2]})
    return facts


def test_snmp_memory(duthosts, enum_rand_one_per_hwsku_hostname, localhost, creds_all_duts):
    """
    Verify if memory MIB equals to data collected from DUT
    """
    duthost = duthosts[enum_rand_one_per_hwsku_hostname]
    host_ip = duthost.host.options['inventory_manager'].get_host(
        duthost.hostname).vars['ansible_host']
    compare = (('ansible_sysTotalFreeMemory', 'MemFree'), ('ansible_sysTotalBuffMemory', 'Buffers'),
               ('ansible_sysCachedMemory', 'Cached'), ('ansible_sysTotalSharedMemory', 'Shmem'))

    mem_total = collect_memory(duthost)['MemTotal']
    percentage_threshold = get_percentage_threshold(int(mem_total))

    # Checking memory attributes within a certain percentage is not guarantee to
    # work 100% of the time. There could always be a big memory change between the
    # test read from snmp and read from system.
    # Allow the test to retry a few times before claiming failure.
    for _ in range(3):
        # Read /proc/meminfo before and after the SNMP poll to bracket the snmpd
        # cache window. snmpd returns a cached (potentially stale) value; picking
        # whichever sys reading is closest to the SNMP value minimises timing-gap error.
        facts_before = collect_memory(duthost)
        snmp_facts = get_snmp_facts(
            duthost, localhost, host=host_ip, version="v2c",
            community=creds_all_duts[duthost.hostname]["snmp_rocommunity"], wait=True)['ansible_facts']
        facts_after = collect_memory(duthost)
        # net-snmp calculate cached memory as cached + sreclaimable
        facts_before['Cached'] = str(int(facts_before['Cached']) + int(facts_before['SReclaimable']))
        facts_after['Cached'] = str(int(facts_after['Cached']) + int(facts_after['SReclaimable']))
        # Verify correct behaviour of sysTotalMemory
        pytest_assert(not abs(snmp_facts['ansible_sysTotalMemory'] - int(facts_after['MemTotal'])),
                      "Unexpected res sysTotalMemory {} v.s. {}"
                      .format(snmp_facts['ansible_sysTotalMemory'], facts_after['MemTotal']))

        # Verify correct behaviour of sysTotalFreeMemory, sysTotalBuffMemory, sysCachedMemory, sysTotalSharedMemory
        new_comp = set()
        snmp_diff = {}
        for snmp, sys_data in compare:
            snmp_val = snmp_facts[snmp]
            before_val = int(facts_before[sys_data])
            after_val = int(facts_after[sys_data])
            # Use the sys reading closest to the SNMP value to minimise timing-gap error
            best_sys = before_val if abs(snmp_val - before_val) <= abs(snmp_val - after_val) else after_val
            percentage_diff = CALC_DIFF(snmp_val, best_sys)
            if percentage_diff > percentage_threshold:
                snmp_diff[snmp] = {
                    "snmp_value": snmp_val,
                    "sys_value": best_sys,
                    "diff": percentage_diff,
                }
                new_comp.add((snmp, sys_data))

        compare = new_comp
        if not snmp_diff:
            return

        logging.info("Snmp memory differs more than {}%, details: {}".format(percentage_threshold, snmp_diff))

    pytest.fail("Snmp memory differs more than {}%, details: {}".format(percentage_threshold, snmp_diff))


def test_snmp_memory_load(duthosts, enum_rand_one_per_hwsku_hostname, localhost, creds_all_duts, load_memory):
    """
    Verify SNMP total free memory matches DUT results in stress test
    """
    # Start memory stress generation
    duthost = duthosts[enum_rand_one_per_hwsku_hostname]
    host_ip = duthost.host.options['inventory_manager'].get_host(
        duthost.hostname).vars.get('ansible_host')
    host_ip = format_snmp_cli_target(resolve_snmp_host(duthost, host_ip))
    sysTotalFreeMemory_OID = "1.3.6.1.4.1.2021.4.11.0"
    cmds = [
        # Command to retrieve free memory from SNMP
        "docker exec snmp snmpget -v 2c -c {} {} {}".format(
                                           creds_all_duts[duthost.hostname]["snmp_rocommunity"],
                                           shlex.quote(host_ip),
                                           sysTotalFreeMemory_OID) + "| awk '{print $4}'",
        # Command to read free memory from meminfo
        "grep MemFree /proc/meminfo | awk '{print $2}'",
        # Command to read total memory from meminfo
        "grep MemTotal /proc/meminfo | awk '{print $2}'"
    ]
    outputs = duthost.shell_cmds(cmds=cmds)
    snmp_free_memory = int(outputs['results'][0]['stdout'])
    mem_free = int(outputs['results'][1]['stdout'])
    mem_total = int(outputs['results'][2]['stdout'])
    percentage_threshold = get_percentage_threshold(int(mem_total))
    # if total mem less than 2G
    if mem_total <= 2 * 1024 * 1024:
        pytest.skip("Total memory is too small for percentage.")
    percentage_diff = CALC_DIFF(int(snmp_free_memory), mem_free)
    logger.info("SNMP Free Memory: {}".format(snmp_free_memory))
    logger.info("DUT Free Memory: {}".format(mem_free))
    logger.info("Difference: {}% (threshold: {}%)".format(percentage_diff, percentage_threshold))
    pytest_assert(percentage_diff < percentage_threshold,
                  "sysTotalFreeMemory diff is {}%, threshold is {}%".format(percentage_diff, percentage_threshold))


def test_snmp_swap(duthosts, enum_rand_one_per_hwsku_hostname, localhost, creds_all_duts):
    """
    Verify swap info is correct
    """
    duthost = duthosts[enum_rand_one_per_hwsku_hostname]
    host_ip = duthost.host.options['inventory_manager'].get_host(
        duthost.hostname).vars['ansible_host']

    total_swap = duthost.shell(
        "grep SwapTotal /proc/meminfo | awk '{print $2}'")['stdout']
    free_swap = duthost.shell(
        "grep SwapFree /proc/meminfo | awk '{print $2}'")['stdout']

    mem_total = duthost.shell(
        "grep MemTotal /proc/meminfo | awk '{print $2}'")['stdout']
    percentage_threshold = get_percentage_threshold(int(mem_total))

    if total_swap == "0":
        pytest.skip(
            "Swap is not on for this device, snmp does not support swap related queries when swap isn't on")

    snmp_facts = get_snmp_facts(
        duthost, localhost, host=host_ip, version="v2c", include_swap=True,
        community=creds_all_duts[duthost.hostname]["snmp_rocommunity"], wait=True)['ansible_facts']
    snmp_total_swap = snmp_facts['ansible_sysTotalSwap']
    snmp_free_swap = snmp_facts['ansible_sysTotalFreeSwap']

    logging.info("total_swap {}, free_swap {}, snmp_total_swap {}, snmp_free_swap {}".format(
        total_swap, free_swap, snmp_total_swap, snmp_free_swap))

    percentage_diff = CALC_DIFF(snmp_total_swap, total_swap)
    pytest_assert(percentage_diff < percentage_threshold,
                  "sysTotalSwap differs by more than {}%: snmp_total_swap {}, sys_total_swap: {}, diff: {}%"
                  .format(percentage_threshold, snmp_total_swap, total_swap, percentage_diff))

    if snmp_free_swap == 0 or snmp_total_swap / snmp_free_swap >= 2:
        """
        Free swap is less than half of total swap, compare used swap instead
        The comparison could get inaccurate if the number to compare is close to 0,
        so we test only one of used/free swap space.
        """
        snmp_used_swap = snmp_total_swap - snmp_free_swap
        sys_used_swap = int(total_swap) - int(free_swap)
        percentage_diff = CALC_DIFF(snmp_used_swap, sys_used_swap)
        pytest_assert(percentage_diff < percentage_threshold,
                      "Used Swap (calculated using sysTotalFreeSwap) differs by more than {}%: "
                      "snmp_used_swap {}, sys_used_swap {}, diff: {}%"
                      .format(percentage_threshold, snmp_used_swap, sys_used_swap, percentage_diff))
    else:
        percentage_diff = CALC_DIFF(snmp_free_swap, free_swap)
        pytest_assert(percentage_diff < percentage_threshold,
                      "sysTotalFreeSwap differs by more than {}%: snmp_used_swap {}, sys_used_swap {}, diff {}%"
                      .format(percentage_diff, snmp_free_swap, free_swap, percentage_diff))
