"""Plugin for adding any mark to specified test cases based on conditions in a centralized file.

This plugin supports adding any mark to specified test cases based on conditions. All the information of test cases,
marks, and conditions can be specified in a centralized file.
"""
import json
import logging
import os
import pathlib
import re
import subprocess
import yaml
import glob
import pytest

from tests.common.cache import FactsCache
from tests.common.testbed import TestbedInfo
from .issue import check_issues
from tests.common.utilities import get_duts_from_host_pattern
from .failure_signature import has_any_stored_signatures, load_signatures_for_issues, evaluate_failure
from tests.common.cisco_data import (
    CISCO_8122_PREFIX,
    CISCO_8122_GR2_PREFIX,
    CISCO_8122_GR2X_PREFIX,
)

logger = logging.getLogger(__name__)

DEFAULT_CONDITIONS_FILE = 'common/plugins/conditional_mark/tests_mark_conditions*.yaml'
ANSIBLE_CONFIG_PATH = pathlib.Path(os.getenv("ANSIBLE_CONFIG",
                                             pathlib.Path(__file__).resolve().parent.joinpath("../../../ansible")))
ASIC_NAME_PATH = ANSIBLE_CONFIG_PATH.joinpath("group_vars/sonic/variables")
ANSIBLE_LIBRARY_PATH = ANSIBLE_CONFIG_PATH.joinpath("library")
MARK_CONDITIONS_CONSTANTS = {
    # Cisco platform prefixes for use in conditions like:
    #   platform.startswith(constants['CISCO_8122_PREFIX'])
    "CISCO_8122_PREFIX": CISCO_8122_PREFIX,
    "CISCO_8122_GR2_PREFIX": CISCO_8122_GR2_PREFIX,
    "CISCO_8122_GR2X_PREFIX": CISCO_8122_GR2X_PREFIX,
    "QOS_SAI_TOPO": ['t0', 't0-64', 't0-116', 't0-118', 't0-35', 't0-56', 't0-80',
                     't0-standalone-32', 't0-standalone-64', 't0-standalone-128', 't0-standalone-256',
                     'dualtor-56', 'dualtor-120', 'dualtor', 'dualtor-aa', 'dualtor-aa-56', 'dualtor-aa-64-breakout',
                     'dualtor-aa-72',
                     'dualtor-aa-o32v192',
                     't0-backend', 't0-d18u8s4', 't0-isolated-d96u32s2',
                     't1-lag', 't1-28-lag', 't1-48-lag', 't1-64-lag', 't1-56-lag',
                     't1-backend', 't1-isolated-d128', 't1-isolated-d32',
                     't2', 't2_2lc_36p-masic', 't2_2lc_min_ports-masic',
                     'lt2-p32o64', 'lt2-o128', 'ft2-64', 'ft2-cpo-64', 'ft2-cpo-16',
                     't2_one_hwsku_min', 't2_one_hwsku_max',
                     't2-single-node-min', 't2_single_node_min', 't2_single_node_max',
                     't2_single_node_min_first_6ports',
                     't2_single_node_max_64p', 't2-single-node-max-64p', 't2_single_node_max_64p_v2',
                     'urh_min', 'lrh_min', 'lt2-min', 'lt2-o224', 'lt2-o32', 'lt2-o256-u32d224',
                     'lt2-u32d128']
}


def pytest_addoption(parser):
    """Add options for the conditional mark plugin.
    """
    parser.addoption(
        '--mark-conditions-files',
        action='append',
        dest='mark_conditions_files',
        default=[],
        help="Location of your own mark conditions file. If it is not specified, the default file will be used.")

    parser.addoption(
        '--ignore-conditional-mark',
        action='store_true',
        dest='ignore_conditional_mark',
        default=False,
        help="Ignore the conditional mark plugin. No conditional mark will be added.")

    parser.addoption(
        '--customize_inventory_file',
        action='store',
        dest='customize_inventory_file',
        default=False,
        help="Location of your custom inventory file. "
             "If it is not specified, and inv_name not in testbed.csv, 'lab' will be used")

    parser.addoption(
        '--dynamic_update_skip_reason',
        action='store_true',
        dest='dynamic_update_skip_reason',
        default=False,
        help="Dynamically update the skip reason based on the conditions, "
             "by default it will not use the static reason specified in the mark conditions file")


def load_conditions(session):
    """Load the content from mark conditions file

    Args:
        session (obj): The pytest session object.

    Returns:
        dict or None: Return the mark conditions dict or None if there something went wrong.
    """
    conditions_list = list()

    conditions_files = session.config.option.mark_conditions_files
    for condition_file in list(conditions_files):
        if '*' in condition_file:
            conditions_files.remove(condition_file)
            files = glob.glob(condition_file)
            for file in files:
                if file not in conditions_files:
                    conditions_files.append(file)

    if not conditions_files:
        conditions_files = glob.glob(DEFAULT_CONDITIONS_FILE)

    conditions_files = [f for f in conditions_files if os.path.exists(f)]
    if not conditions_files:
        pytest.fail('There is no conditions files')

    try:
        logger.debug('Trying to load test mark conditions files: {}'.format(conditions_files))
        for conditions_file in conditions_files:
            with open(conditions_file) as f:
                logger.debug('Loaded test mark conditions file: {}'.format(conditions_file))
                conditions = yaml.safe_load(f)
                for key, value in list(conditions.items()):
                    conditions_list.append({key: value})
    except Exception as e:
        logger.error('Failed to load {}, exception: {}'.format(conditions_files, repr(e)), exc_info=True)
        pytest.fail('Loading conditions file "{}" failed. Possibly invalid yaml file.'.format(conditions_files))

    return conditions_list


def read_asic_name(hwsku):
    '''
    Get asic generation name from file 'ansible/group_vars/sonic/variables'

    Args:
        hwsku (str): Dut hwsku name

    Returns:
        str or None: Return the asic generation name or None if something went wrong or nothing found in the file.

    '''
    try:
        with open(ASIC_NAME_PATH) as f:
            asic_name = yaml.safe_load(f)

        for key, value in list(asic_name.copy().items()):
            asic_gen_identifiers = ['td', 'th', 'spc', 'q3d']
            if not any(identifier in key for identifier in asic_gen_identifiers):
                asic_name.pop(key)

        for name, hw in list(asic_name.items()):
            if hwsku in hw:
                return name.split('_')[1]

        return "unknown"

    except IOError:
        return None


def load_dut_basic_facts(inv_name, dut_name):
    """Run 'ansible -m dut_basic_facts' command to get some basic DUT facts.

    The facts will be a 1 level dictionary. The dict keys can be used as variables in condition statements evaluation.

    Args:
        inv_name (str): The name of inventory.
        dut_name (str): The name of dut.

    Returns:
        dict or None: Return the dut basic facts dict or None if something went wrong.
    """
    results = {}
    logger.info('Getting dut basic facts: {}'.format(dut_name))
    try:
        inv_full_path = ANSIBLE_CONFIG_PATH.joinpath(inv_name)
        ansible_cmd = (
            'ansible -M {} -m dut_basic_facts -i {} {} -o'
            .format(ANSIBLE_LIBRARY_PATH, inv_full_path, dut_name))

        raw_output = subprocess.check_output(ansible_cmd.split()).decode('utf-8')
        logger.debug('raw dut basic facts:\n{}'.format(raw_output))
        output_fields = raw_output.split('SUCCESS =>', 1)
        if len(output_fields) >= 2:
            results.update(json.loads(output_fields[1].strip())['ansible_facts']['dut_basic_facts'])
            results['asic_gen'] = read_asic_name(results['hwsku'])
    except Exception as e:
        logger.error('Failed to load dut basic facts, exception: {}'.format(repr(e)))

    return results


def get_testbed_info(session):
    """Reuse the same testbed cache as the tbinfo fixture."""
    testbed_name = session.config.option.testbed
    testbed_file = session.config.option.testbed_file
    cache = FactsCache()
    testbed_info = cache.read(testbed_name, 'tbinfo')
    if testbed_info is cache.NOTEXIST:
        testbed_info = TestbedInfo(testbed_file)
        cache.write(testbed_name, 'tbinfo', testbed_info)
    return testbed_info


def get_dut_name(session):
    host_pattern = session.config.option.ansible_host_pattern
    if host_pattern == 'all':
        testbed_name = session.config.option.testbed
        tbinfo = get_testbed_info(session).testbed_topo.get(testbed_name, None)
        dut_name = tbinfo['duts'][0]
    else:
        dut_name = get_duts_from_host_pattern(host_pattern)[0]
    return dut_name


def get_basic_facts(session):
    dut_name = get_dut_name(session)
    cached_facts_name = f'BASIC_FACTS_{dut_name}'
    basic_facts_cached = session.config.cache.get(cached_facts_name, None)
    if not basic_facts_cached:
        basic_facts = load_basic_facts(dut_name, session)
        session.config.cache.set(cached_facts_name, basic_facts)


def get_http_proxies(inv_name):
    INV_ENV_FILE = ANSIBLE_CONFIG_PATH.joinpath("group_vars/{}/env.yml".format(inv_name))
    PUBLIC_ENV_FILE = ANSIBLE_CONFIG_PATH.joinpath("group_vars/all/env.yml")
    proxies = {}

    if os.path.isfile(PUBLIC_ENV_FILE):
        try:
            with open(PUBLIC_ENV_FILE) as env_file:
                proxy_env = yaml.safe_load(env_file)
                if proxy_env is not None:
                    proxy = proxy_env.get("proxy_env", {})
                    http_proxy = proxy.get('http_proxy', '')
                    proxies = {'http': http_proxy, 'https': http_proxy}
                else:
                    proxies = {'http': '', 'https': ''}
        except Exception as e:
            logger.error('Load proxy env from {} failed with error: {}'.format(PUBLIC_ENV_FILE, repr(e)))

    if os.path.isfile(INV_ENV_FILE):
        try:
            with open(INV_ENV_FILE) as env_file:
                inventory_vars = yaml.safe_load(env_file)
                # Inventory files may contain unrelated settings.
                # Only an explicit proxy_env should override all/env.yml.
                if inventory_vars is not None and "proxy_env" in inventory_vars:
                    proxy = inventory_vars.get("proxy_env", {})
                    http_proxy = proxy.get('http_proxy', '')
                    proxies = {'http': http_proxy, 'https': http_proxy}
        except Exception as e:
            logger.error('Load proxy env from {} failed with error: {}'.format(INV_ENV_FILE, repr(e)))
    return proxies


def load_minigraph_facts(inv_name, dut_name):
    """Run 'ansible -m minigraph_facts -a host={{hostname}}' command to get some basic minigraph facts.

    The facts will be a 1 level dictionary. The dict keys can be used as variables in condition statements evaluation.

    Args:
        inv_name (str): The name of inventory.
        dut_name (str): The name of dut.

    Returns:
        dict or None: Return the minigraph basic facts dict or None if something went wrong.
    """
    results = {}
    logger.info('Getting minigraph basic facts: {}'.format(dut_name))
    try:
        # get minigraph basic faces
        ansible_cmd = (
            "ansible -M {} -m minigraph_facts"
            " -i ../ansible/{} {} -a host={}"
            .format(ANSIBLE_LIBRARY_PATH, inv_name, dut_name, dut_name))
        raw_output = subprocess.check_output(ansible_cmd.split()).decode('utf-8')
        logger.debug('raw minigraph basic facts:\n{}'.format(raw_output))
        output_fields = raw_output.split('SUCCESS =>', 1)
        if len(output_fields) >= 2:
            output_fields = json.loads(output_fields[1].strip())['ansible_facts']
            results['minigraph_interfaces'] = output_fields['minigraph_interfaces']
            results['minigraph_portchannels'] = output_fields['minigraph_portchannels']
            results['minigraph_portchannel_interfaces'] = output_fields['minigraph_portchannel_interfaces']
            results['minigraph_neighbors'] = output_fields['minigraph_neighbors']
    except Exception as e:
        logger.error('Failed to load minigraph basic facts, exception: {}'.format(repr(e)))

    return results


def load_config_facts(inv_name, dut_name):
    """Run 'ansible -m config_facts -a 'host={{hostname}} source='persistent' ' command to get some basic config facts.

    The facts will be a 1 level dictionary. The dict keys can be used as variables in condition statements evaluation.

    Args:
        inv_name (str): The name of inventory.
        dut_name (str): The name of dut.

    Returns:
        dict or None: Return the minigraph basic facts dict or None if something went wrong.
    """
    results = {}
    logger.info('Getting config basic facts: {}'.format(dut_name))
    try:
        # get config basic faces
        ansible_cmd = [
            'ansible', '-M', ANSIBLE_LIBRARY_PATH,
            '-m', 'config_facts',
            '-i', '../ansible/{}'.format(inv_name),
                       '{}'.format(dut_name), '-a', 'host={} source=\'persistent\''.format(dut_name)]
        raw_output = subprocess.check_output(ansible_cmd).decode('utf-8')
        logger.debug('raw config basic facts:\n{}'.format(raw_output))
        output_fields = raw_output.split('SUCCESS =>', 1)
        if len(output_fields) >= 2:
            output_fields = json.loads(output_fields[1].strip())['ansible_facts']
            results['VOQ_INBAND_INTERFACE'] = output_fields.get('VOQ_INBAND_INTERFACE', {})
            results['BGP_VOQ_CHASSIS_NEIGHBOR'] = output_fields.get('BGP_VOQ_CHASSIS_NEIGHBOR', {})
            results['INTERFACE'] = output_fields.get('INTERFACE', {})
            if 'switch_type' in output_fields['DEVICE_METADATA']['localhost']:
                results['switch_type'] = output_fields['DEVICE_METADATA']['localhost']['switch_type']
            else:
                results['switch_type'] = ""
            if 'type' in output_fields['DEVICE_METADATA']['localhost']:
                results['type'] = output_fields['DEVICE_METADATA']['localhost']['type']
            else:
                results['type'] = ""

    except Exception as e:
        logger.error('Failed to load config basic facts, exception: {}'.format(repr(e)))

    return results


def load_switch_capabilities_facts(inv_name, dut_name):
    """Run 'ansible -m switch_capabilities_facts' command to get some basic config facts.

    The facts will be a 1 level dictionary. The dict keys can be used as variables in condition statements evaluation.

    Args:
        inv_name (str): The name of inventory.
        dut_name (str): The name of dut.

    Returns:
        dict or None: Return the minigraph basic facts dict or None if something went wrong.
    """
    results = {}
    logger.info('Getting switch capabilities basic facts: {}'.format(dut_name))
    try:
        # get switch capabilities basic faces
        ansible_cmd = (
            "ansible -M {} -m switch_capabilities_facts"
            " -i ../ansible/{} {}"
            .format(ANSIBLE_LIBRARY_PATH, inv_name, dut_name))
        raw_output = subprocess.check_output(ansible_cmd.split()).decode('utf-8')
        logger.debug('raw switch capabilities basic facts:\n{}'.format(raw_output))
        output_fields = raw_output.split('SUCCESS =>', 1)
        if len(output_fields) >= 2:
            output_fields = json.loads(output_fields[1].strip())['ansible_facts']['switch_capabilities']
            results['switch'] = output_fields.get('switch', {})
    except Exception as e:
        logger.error('Failed to load switch capabilities basic facts, exception: {}'.format(repr(e)))

    return results


def load_console_facts(inv_name, dut_name):
    """Run 'ansible -m console_facts' command to get some basic console facts.

    The facts will be a 1 level dictionary. The dict keys can be used as variables in condition statements evaluation.

    Args:
        inv_name (str): The name of inventory.
        dut_name (str): The name of dut.

    Returns:
        dict or None: Return the minigraph basic facts dict or None if something went wrong.
    """
    results = {}
    logger.info('Getting console basic facts: {}'.format(dut_name))
    try:
        # get console basic faces
        ansible_cmd = (
            "ansible -M {} -m console_facts"
            " -i ../ansible/{} {}"
            .format(ANSIBLE_LIBRARY_PATH, inv_name, dut_name))
        raw_output = subprocess.check_output(ansible_cmd.split()).decode('utf-8')
        logger.debug('raw console basic facts:\n{}'.format(raw_output))
        output_fields = raw_output.split('SUCCESS =>', 1)
        if len(output_fields) >= 2:
            output_fields = json.loads(output_fields[1].strip())['ansible_facts']['console_facts']
            results = output_fields
    except Exception as e:
        logger.error('Failed to load console basic facts, exception: {}'.format(repr(e)))

    return results


def load_basic_facts(dut_name, session):
    """Load some basic facts that can be used in condition statement evaluation.

    The facts will be a 1 level dictionary. The dict keys can be used as variables in condition statements evaluation.

    Args:
        dut_name (str): The name of the dut
        session (obj): Pytest session object.

    Returns:
        dict: Dict of facts.
    """
    logger.info("Loading basic facts for DUT: {}".format(dut_name))
    results = {}

    testbed_name = session.config.option.testbed
    testbed_file = session.config.option.testbed_file

    testbed_info = get_testbed_info(session)
    tbinfo = testbed_info.testbed_topo.get(testbed_name, None)

    if tbinfo is None:
        logger.error("Testbed '{}' not found in testbed file '{}'. "
                     "Available testbeds: {}".format(
                         testbed_name, testbed_file,
                         list(testbed_info.testbed_topo.keys())))
        raise ValueError("Testbed '{}' not found in testbed file '{}'".format(
            testbed_name, testbed_file))

    results['topo_type'] = tbinfo['topo']['type']
    results['topo_name'] = tbinfo['topo']['name']
    results['testbed'] = testbed_name
    if session.config.option.customize_inventory_file:
        inv_name = session.config.option.customize_inventory_file
    elif 'inv_name' in list(tbinfo.keys()):
        inv_name = tbinfo['inv_name']
    else:
        inv_name = 'lab'
    proxies = get_http_proxies(inv_name)
    session.config.cache.set('PROXIES', proxies)

    # Since internal repo add vendor test support, add check to see if it's sonic-os, other wise skip load facts.
    vendor = session.config.getoption("--dut_vendor", "sonic")
    if vendor == "sonic":
        # Load DUT basic facts
        _facts = load_dut_basic_facts(inv_name, dut_name)
        if _facts:
            results.update(_facts)

        # Load minigraph basic facts
        _facts = load_minigraph_facts(inv_name, dut_name)
        if _facts:
            results.update(_facts)

        # Load config basic facts
        _facts = load_config_facts(inv_name, dut_name)
        if _facts:
            results.update(_facts)

        # Load switch capabilities basic facts
        _facts = load_switch_capabilities_facts(inv_name, dut_name)
        if _facts:
            results.update(_facts)

        # Load console basic facts
        _facts = load_config_facts(inv_name, dut_name)
        if _facts:
            results.update(_facts)

        # Load possible other facts here

    # Check if the testrun has enable_macsec parameter set
    results['macsec_en'] = session.config.getoption("--enable_macsec", False)

    return results


def find_all_matches(nodeid, conditions, session, dynamic_update_skip_reason, basic_facts):
    """Find all matches of the given test case name in the conditions list.

    Args:
        nodeid (str): Full test case name
        conditions (list): List of conditions

    Returns:
        list: All match test case name or None if not found
    """
    all_matches = []
    max_length = -1
    conditional_marks = {}
    matches = []

    for condition in conditions:
        # condition is a dict which has only one item, so we use condition.keys()[0] to get its key.
        condition_entry = list(condition.keys())[0]
        condition_items = condition[condition_entry]
        if "regex" in condition_items.keys():
            assert isinstance(condition_items["regex"], bool), \
                "The value of 'regex' in the mark conditions yaml should be bool type."
            if condition_items["regex"] is True:
                match = re.search(condition_entry, nodeid)
            else:
                match = None

        elif "use_longest" in condition_items.keys():
            assert isinstance(condition_items["use_longest"], bool), \
                "The value of 'use_longest' in the mark conditions yaml should be bool type."
            if nodeid.startswith(condition_entry) and condition_items["use_longest"] is True:
                all_matches = []

            match = nodeid.startswith(condition_entry)
        else:
            match = nodeid.startswith(condition_entry)

        if match:
            all_matches.append(condition)

    for match in all_matches:
        case_starting_substring = list(match.keys())[0]
        length = len(case_starting_substring)
        marks = match[case_starting_substring].keys()
        for mark in marks:
            if mark in ["regex", "use_longest"]:
                continue

            condition_value = evaluate_conditions(dynamic_update_skip_reason, match[case_starting_substring][mark],
                                                  match[case_starting_substring][mark].get('conditions'), basic_facts,
                                                  match[case_starting_substring][mark].get(
                                                      'conditions_logical_operator', 'AND').upper(), session)

            if condition_value:
                if mark in conditional_marks:
                    if length >= max_length:
                        conditional_marks.update({
                            mark: {
                                case_starting_substring: {
                                    mark: match[case_starting_substring][mark]}
                            }})
                        max_length = length
                else:
                    conditional_marks.update({
                        mark: {
                            case_starting_substring: {
                                mark: match[case_starting_substring][mark]}
                        }})
                    max_length = length

    # We may have the same matches of different marks
    # Need to remove duplicate here
    for condition in list(conditional_marks.values()):
        if condition not in matches:
            matches.append(condition)

    return matches


def update_issue_status(condition_str, session):
    """Replace issue URL with 'True' or 'False' based on its active state.

    If there is an issue URL is found, this function will try to query state of the issue and replace the URL
    in the condition string with 'True' or 'False' based on its active state.

    The issue URL may be Github, Jira, Redmine, etc.

    Args:
        condition_str (str): Condition string that may contain issue URLs.
        session (obj): Pytest session object, for getting cached data.

    Returns:
        str: New condition string with issue URLs already replaced with 'True' or 'False'.
    """
    issues = re.findall('https?://[^ )]+', condition_str)
    if not issues:
        logger.debug('No issue specified in condition')
        return condition_str

    issue_status_cache = session.config.cache.get('ISSUE_STATUS', {})
    proxies = session.config.cache.get('PROXIES', {})

    unknown_issues = [issue_url for issue_url in issues if issue_url not in issue_status_cache]
    if unknown_issues:
        results = check_issues(unknown_issues, proxies=proxies)
        issue_status_cache.update(results)
        session.config.cache.set('ISSUE_STATUS', issue_status_cache)

    for issue_url in issues:
        if issue_url in issue_status_cache:
            replace_str = str(issue_status_cache[issue_url])
        else:
            # Consider the issue as active anyway if unable to get issue state
            replace_str = 'True'

        condition_str = condition_str.replace(issue_url, replace_str)
    return condition_str


def evaluate_condition(dynamic_update_skip_reason, mark_details, condition, basic_facts, session):
    """Evaluate a condition string based on supplied basic facts.

    Args:
        dynamic_update_skip_reason(bool): Dynamically update the skip reason based on the conditions, if it is true,
            it will update the skip reason, else will not.
        mark_details (dict): The mark detail infos specified in the mark conditions file.
        condition (str): A raw condition string that can be evaluated using python "eval()" function. The raw condition
            #string may contain issue URLs that need further processing.
        basic_facts (dict): A one level dict with basic facts. Keys of the dict can be used as variables in the
            condition string evaluation.
        session (obj): Pytest session object, for getting cached data.

    Returns:
        bool: True or False based on condition string evaluation result.
    """
    if condition is None or condition.strip() == '':
        return True    # Empty condition item will be evaluated as True. Equivalent to be ignored.

    condition_str = update_issue_status(condition, session)
    try:
        safe_facts = {k: v for k, v in basic_facts.items()}
        safe_globals = {}
        safe_globals.update(safe_facts)

        for var in ["asic_type", "platform", "hwsku", "asic_gen"]:
            if var not in safe_globals:
                logger.warning("Variable %s not found in basic_facts, defaulting to None", var)
                safe_globals[var] = None

        condition_result = bool(eval(condition_str, safe_globals))

        if condition_result:
            # Always record the matched condition so the Failure-Validated xfail
            # logic can extract the exact issue URL that triggered the mark.
            mark_details['matched_conditions'].append(condition)
            if dynamic_update_skip_reason:
                mark_details['reason'].append(condition)
        return condition_result
    except Exception:
        raise RuntimeError('Failed to evaluate condition, raw_condition={}, condition_str={}'.format(
            condition,
            condition_str))


def evaluate_conditions(dynamic_update_skip_reason, mark_details, conditions, basic_facts,
                        conditions_logical_operator, session):
    """Evaluate all the condition strings.

    Evaluate a single condition or multiple conditions. If multiple conditions are supplied, apply AND or OR
    logical operation to all of them based on conditions_logical_operator(by default AND).

    Args:
        dynamic_update_skip_reason(bool): Dynamically update the skip reason based on the conditions, if it is true,
            it will update the skip reason, else will not.
        mark_details (dict): The mark detail infos specified in the mark conditions file.
        conditions (str or list): Condition string or list of condition strings.
        basic_facts (dict): A one level dict with basic facts. Keys of the dict can be used as variables in the
            condition string evaluation.
        conditions_logical_operator (str): logical operator which should be applied to conditions(by default 'AND')
        session (obj): Pytest session object, for getting cached data.

    Returns:
        bool: True or False based on condition strings evaluation result.
    """
    mark_details['matched_conditions'] = []
    if dynamic_update_skip_reason:
        mark_details['reason'] = []
    if isinstance(conditions, list):
        # Apply 'AND' or 'OR' operation to list of conditions based on conditions_logical_operator(by default 'AND')
        if conditions_logical_operator == 'OR':
            return any(evaluate_condition(dynamic_update_skip_reason, mark_details, c, basic_facts, session)
                       for c in conditions)
        else:
            return all(evaluate_condition(dynamic_update_skip_reason, mark_details, c, basic_facts, session)
                       for c in conditions)
    else:
        if conditions is None or conditions.strip() == '':
            return True
        return evaluate_condition(dynamic_update_skip_reason, mark_details, conditions, basic_facts, session)


def pytest_collection(session):
    """Hook for loading conditions.

    The pytest session.config.cache is used for caching loaded conditions for later use.
    DUT facts are loaded lazily in pytest_collection_modifyitems to avoid expensive SSH
    overhead when all tests are already going to be skipped (e.g. topology mismatch).

    Args:
        session (obj): Pytest session object.
    """

    # Always clear cached conditions of previous run.
    session.config.cache.set('TESTS_MARK_CONDITIONS', None)

    if session.config.option.ignore_conditional_mark:
        logger.info('Ignore conditional mark')
        return

    conditions = load_conditions(session)
    if conditions:
        session.config.cache.set('TESTS_MARK_CONDITIONS', conditions)


@pytest.hookimpl(trylast=True)
def pytest_collection_modifyitems(session, config, items):
    """Hook for adding marks to test cases based on conditions defined in a centralized file.

    Uses trylast=True so topology and other collection-modify hooks (e.g. custom_markers)
    run first.  This allows skipping the expensive DUT fact loading (TestbedInfo + ansible
    SSH, ~90 s on some testbeds) when every collected item has already been marked as skip.

    Args:
        session (obj): Pytest session object.
        config (obj): Pytest config object.
        items (obj): List of pytest Item objects.
    """
    conditions = config.cache.get('TESTS_MARK_CONDITIONS', None)
    if not conditions:
        logger.debug('No mark condition is defined')
        return

    # Skip the expensive DUT fact loading when there is nothing to process.
    # This saves ~90 s (TestbedInfo YAML parsing + ansible SSH) on testbeds where
    # every test is already marked as skip by an earlier hook such as the topology
    # check in custom_markers (e.g. running a t0/t1 test against an lt2 testbed).
    if not items:
        logger.debug('No collected items; skipping DUT fact loading')
        return
    if all(item.get_closest_marker('skip') for item in items):
        logger.debug('All collected items are already marked as skip; skipping DUT fact loading')
        return

    # Lazily load DUT facts now that we know they are actually needed.
    get_basic_facts(session)

    dut_name = get_dut_name(session)
    cached_facts_name = f'BASIC_FACTS_{dut_name}'
    basic_facts = config.cache.get(cached_facts_name, None)
    if not basic_facts:
        logger.debug('No basic facts')
        return
    logger.info('Available basic facts that can be used in conditional skip:\n{}'.format(
        json.dumps(basic_facts, indent=2)))
    dynamic_update_skip_reason = session.config.option.dynamic_update_skip_reason
    basic_facts['constants'] = MARK_CONDITIONS_CONSTANTS
    # Normalize nodeids to match the tests/-relative condition keys. rootdir may
    # float above tests/ (e.g. --inventory ../ansible/veos_vtb), so strip both
    # basename(rootpath) and a leading "tests/" or all conditional skips no-op.
    root_prefix = os.path.basename(str(session.config.rootpath)) + "/"
    for item in items:
        nodeid = item.nodeid
        if nodeid.startswith(root_prefix):
            nodeid = nodeid[len(root_prefix):]
        if nodeid.startswith("tests/"):
            nodeid = nodeid[len("tests/"):]
        all_matches = find_all_matches(nodeid, conditions, session, dynamic_update_skip_reason, basic_facts)

        if all_matches:
            logger.debug('Found match "{}" for test case "{}"'.format(all_matches, item.nodeid))

            for match in all_matches:
                # match is a dict which has only one item, so we use match.values()[0] to get its value.
                for mark_name, mark_details in list(list(match.values())[0].items()):
                    if mark_name in ["regex", "use_longest"]:
                        continue
                    conditions_logical_operator = mark_details.get('conditions_logical_operator', 'AND').upper()
                    add_mark = False
                    if not mark_details:
                        add_mark = True
                    else:
                        mark_conditions = mark_details.get('conditions', None)
                        if not mark_conditions:
                            # Unconditionally add mark
                            add_mark = True
                        else:
                            add_mark = evaluate_conditions(dynamic_update_skip_reason, mark_details, mark_conditions,
                                                           basic_facts, conditions_logical_operator, session)

                    if add_mark:
                        reason = ''
                        if mark_details:
                            reason = mark_details.get('reason', '')
                            if isinstance(reason, list):
                                if conditions_logical_operator == "AND":
                                    reason = " and\n".join(reason)
                                else:
                                    reason = " or\n".join(reason)

                        if mark_name == 'xfail':
                            strict = False
                            if mark_details:
                                strict = mark_details.get('strict', False)

                            # --- Failure-Validated xfail ---
                            # Check if this xfail condition references known issues that have
                            # stored failure signatures.  If so, defer the xfail decision to
                            # runtime (pytest_runtest_makereport) where we can compare the
                            # actual failure against the reference signatures.
                            matched_conditions = ' '.join(mark_details.get('matched_conditions', []))
                            issue_urls = re.findall(r'https?://[^ )]+', matched_conditions)
                            has_files = issue_urls and has_any_stored_signatures(issue_urls)
                            signatures = load_signatures_for_issues(issue_urls) if has_files else {}
                            if signatures:
                                item._dynamic_xfail_info = {
                                    "issue_urls": issue_urls,
                                    "reason": reason,
                                    "strict": strict,
                                    "signatures": signatures,
                                }
                                logger.debug(
                                    f'Deferring xfail to runtime for {item.nodeid} (issues: {issue_urls})')
                                # Do NOT add the xfail mark - the hook will decide at runtime.
                                # Still record the xfail property for report XML compatibility.
                                item.user_properties.append(('xfail', strict))
                            else:
                                # Fall back to static xfail (current behavior).
                                # If signature files exist but contained no valid signatures,
                                # add a note so the engineer knows the file is broken.
                                xfail_reason = reason
                                if has_files:
                                    xfail_reason = (f"{reason}\n[Failure-Validated xfail: "
                                                    f"signature file(s) found for "
                                                    f"{', '.join(issue_urls)} but no valid "
                                                    f"signatures could be loaded. "
                                                    f"Falling back to static xfail.]")
                                    logger.warning(
                                        f"Signature file(s) found for {issue_urls} but no "
                                        f"valid signatures loaded. Falling back to static "
                                        f"xfail for {item.nodeid}.")
                                mark = getattr(pytest.mark, mark_name)(reason=xfail_reason, strict=strict)
                                # To generate xfail property in the report xml file
                                item.user_properties.append(('xfail', strict))
                                logger.debug('Adding mark {} to {}'.format(mark, item.nodeid))
                                item.add_marker(mark)
                        else:
                            mark = getattr(pytest.mark, mark_name)(reason=reason)
                            logger.debug('Adding mark {} to {}'.format(mark, item.nodeid))
                            item.add_marker(mark)


def _update_allure_result_for_teardown(item, report, xfail_reason):
    """Directly update Allure's test_result for a teardown xfail.

    Allure's teardown handler only updates the test result for FAILED/BROKEN
    status, and ignores SKIPPED. Since we set report.outcome to "skipped"
    for pytest's benefit, we need to directly update Allure's internal
    test_result object to show the xfail status and message.
    """
    try:
        allure_listener = None
        for plugin in item.config.pluginmanager.get_plugins():
            if type(plugin).__name__ == "AllureListener":
                allure_listener = plugin
                break
        if allure_listener is None:
            return
        uuid = allure_listener._cache.get(item.nodeid)
        if uuid is None:
            return
        test_result = allure_listener.allure_logger.get_test(uuid)
        if test_result is None:
            return

        from allure_commons.model2 import Status, StatusDetails
        message = f"XFAIL {xfail_reason}\n\n{report.longreprtext}" if report.longreprtext else f"XFAIL {xfail_reason}"
        test_result.status = Status.SKIPPED
        test_result.statusDetails = StatusDetails(
            message=message,
            trace=report.longreprtext or "")
    except Exception as e:
        logger.debug(f"Could not update Allure result for teardown xfail: {e}")


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    """Hook for Failure-Validated xfail: validate test failures against known issue signatures.

    When a test has ``_dynamic_xfail_info`` (set during collection), this hook intercepts the
    test result and compares the actual failure against stored reference signatures.

    - If the failure matches a known issue (same_issue): report as xfail (expected failure).
    - If the failure is different (different_issue): report as a real failure.

    This hook acts on all phases (setup, call, teardown) because failures in
    fixture setup/teardown (e.g. yang_validation_check) are real issues that
    should also be validated against stored signatures.
    """
    outcome = yield
    report = outcome.get_result()
    if not report.failed:
        return

    dynamic_xfail_info = getattr(item, "_dynamic_xfail_info", None)
    if dynamic_xfail_info is None:
        return

    # If a setup failure was already handled by FV-xfail, skip the call
    # phase (which fails with KeyError because the fixture is unavailable).
    if report.when == "call" and getattr(item, "_fvxfail_setup_handled", False):
        report.outcome = "skipped"
        report.wasxfail = dynamic_xfail_info["reason"]
        return

    # Skip loganalyzer teardown failures.
    if report.when == "teardown" and call.excinfo is not None:
        trace_text = report.longreprtext or ""
        if "tests/common/plugins/loganalyzer/__init__.py" in trace_text:
            logger.debug(f"Skipping FV-xfail for {item.nodeid}: loganalyzer teardown failure.")
            return

    if call.excinfo is None:
        logger.warning(f"Test {item.nodeid} failed in {report.when} but no excinfo available. "
                       f"Falling back to xfail.")
        report.outcome = "skipped"
        report.wasxfail = dynamic_xfail_info["reason"]
        return

    current_failure = {
        "exception_type": call.excinfo.typename,
        "message": call.excinfo.exconly(),
        "stack_trace": report.longreprtext,
    }

    signatures = dynamic_xfail_info.get("signatures", {})
    decision, detail = evaluate_failure(current_failure, signatures)

    logger.info(
        f"Failure-Validated xfail for {item.nodeid} ({report.when}): decision={decision}, detail={detail}")

    xfail_reason = f"{dynamic_xfail_info['reason']}\n[Failure-Validated xfail: {detail}]"

    if decision == "same_issue":
        # Override report to xfail (expected failure)
        report.outcome = "skipped"
        report.wasxfail = xfail_reason
        if report.when == "setup":
            # Mark that setup was handled so the call phase (which fails
            # with KeyError because the fixture is unavailable) is skipped.
            item._fvxfail_setup_handled = True
        elif report.when == "teardown":
            # For teardown: Allure ignores skipped teardown reports, so
            # directly update Allure's test_result to show the xfail.
            _update_allure_result_for_teardown(item, report, xfail_reason)
    else:
        # different_issue: leave as a real failure.
        # Do NOT set report.wasxfail -- that tells pytest/JUnit/Allure this
        # is an expected failure, which suppresses the exit code, writes
        # <skipped> in JUnit XML, and prefixes the Allure message with "XFAIL".
        issue_urls = dynamic_xfail_info.get('issue_urls', [])
        fv_note = (f"\n[Failure-Validated xfail: Known issues {', '.join(issue_urls)} "
                   f"did NOT match. {detail}]")
        # Append note to the failure representation so it appears in
        # terminal output and in Allure's trace field (longreprtext).
        # longreprtext is a read-only property derived from longrepr,
        # so we modify longrepr directly.
        if report.longrepr is not None:
            report.longrepr = str(report.longrepr) + fv_note
