import os
import argparse
import math
import logging
from constant import PR_CHECKER_TOPOLOGY_NAME, MAX_INSTANCE_NUMBER, MAX_GET_TOKEN_RETRY_TIMES
from azure.kusto.data import KustoConnectionStringBuilder, KustoClient

logging.basicConfig(level=logging.INFO)


def parse_list_from_str(s):
    # Since Azure Pipeline doesn't support to receive an empty parameter,
    # We use ' ' as a magic code for empty parameter.
    # So we should consider ' ' as en empty input.
    if isinstance(s, str):
        s = s.strip()
    if not s:
        return None
    return [single_str.strip()
            for single_str in s.split(',')
            if single_str.strip()]


def get_access_token():
    managed_identity_id = os.environ.get("SONIC_AUTOMATION_UMI")

    if managed_identity_id:
        az_login_cmd = f"az login --identity --client-id {managed_identity_id}"
        az_login_attempts = 0
        while az_login_attempts < MAX_GET_TOKEN_RETRY_TIMES:
            try:
                result = os.popen(az_login_cmd)
                result.read()
                break
            except Exception as exception:
                az_login_attempts += 1
                raise Exception(
                    f"Failed to az login with exception: {repr(exception)}. "
                    f"Retry {MAX_GET_TOKEN_RETRY_TIMES - az_login_attempts} times to login."
                )

        if az_login_attempts >= MAX_GET_TOKEN_RETRY_TIMES:
            raise Exception(f"Failed to az login after {MAX_GET_TOKEN_RETRY_TIMES} attempts.")

    # 2. Get access token with re-try
    get_token_cmd = "az account get-access-token --resource https://api.kusto.windows.net --query accessToken -o tsv"
    get_token_attempts = 0
    while get_token_attempts < MAX_GET_TOKEN_RETRY_TIMES:
        try:
            result = os.popen(get_token_cmd)
            access_token = result.read()
            if not access_token:
                raise Exception("Parse token from stdout failed, accessToken is None.")

            return access_token

        except Exception as exception:
            get_token_attempts += 1
            raise Exception(f"Failed to get token with exception: {repr(exception)}.")

    # If az get token failed, return with exception
    if get_token_attempts >= MAX_GET_TOKEN_RETRY_TIMES:
        raise Exception(f"Failed to get token after {MAX_GET_TOKEN_RETRY_TIMES} attempts")


def execute_query(client, query):
    try:
        return client.execute("SonicTestData", query)
    except Exception as e:
        raise Exception("Query results from Kusto fails, error {}".format(e))


def get_running_time_on_other_topologies(client, scripts, topology, branch):
    """
    Estimate the running time of scripts that have no history on the topology.

    A script newly added to a checker has no history on its topology until the baseline test runs it.
    Most scripts also run on other topologies, so we take the longest of the script's average running
    times in the recent 5 baseline test plans of each other checker. A script without any history
    gets the default 1800s.
    """
    checkers = ", ".join(f"'{kusto_topology}', '{test_plan_name}'"
                         for name, (kusto_topology, test_plan_name) in PR_CHECKER_TOPOLOGY_NAME.items()
                         if name != topology)
    script_list = ", ".join(f"'{script}'" for script in scripts)
    query = f"let Checkers = datatable(Topology: string, Checker: string) [{checkers}];" \
            "let FilteredTestPlans = TestPlans " \
            "| where TestPlanType == 'PR' and Result == 'FINISHED' " \
            f"and TestBranch == '{branch}' and TestPlanName contains '_BaselineTest_' " \
            "| join kind=inner (Checkers) on Topology | where TestPlanName contains Checker " \
            "| order by Checker asc, UploadTime desc | extend Rank = row_number(1, prev(Checker) != Checker) " \
            "| where Rank <= 5 | project TestPlanId, Checker;" \
            "V2TestCases | where TestPlanId in ((FilteredTestPlans | project TestPlanId)) " \
            f"| where FilePath in ({script_list}) | where Result !in ('failure', 'error') " \
            "| lookup kind=inner (FilteredTestPlans) on TestPlanId " \
            "| summarize TotalRuntime = sum(Runtime), ActualCount = count_distinct(TestPlanId) by FilePath, Checker " \
            "| summarize RunningTime = max(TotalRuntime / ActualCount) by FilePath"
    response = execute_query(client, query)

    running_time = {row["FilePath"]: row["RunningTime"] for row in response.primary_results[0]}
    scripts_running_time = {script: running_time.get(script) or 1800 for script in scripts}
    logging.info(f"Time for each test script without history on {topology}, "
                 f"from the other topologies: {scripts_running_time}")
    return scripts_running_time


def main(scripts, topology, branch, prepare_time, target_pr_test_time):
    ingest_cluster = os.getenv("TEST_REPORT_QUERY_KUSTO_CLUSTER_BACKUP")
    access_token = get_access_token()

    if not ingest_cluster or not access_token:
        raise RuntimeError(
            "Could not load Kusto Credentials from environment")

    try:
        kcsb = KustoConnectionStringBuilder.with_aad_application_token_authentication(ingest_cluster,
                                                                                      access_token)  # noqa: F841
        client = KustoClient(kcsb)
    except Exception as e:
        raise Exception("Connect to kusto fails, error {}".format(e))

    scripts = parse_list_from_str(scripts)

    scripts_running_time = {}
    scripts_without_history = []

    for script in scripts:
        # As baseline test is the universal set of PR test
        # we get the historical running time of one script here
        # We get recent 5 test plans and calculate the average running time
        query = "let FilteredTestPlans = TestPlans " \
                "| where TestPlanType == 'PR' and Result == 'FINISHED' " \
                f"and Topology == '{PR_CHECKER_TOPOLOGY_NAME[topology][0]}'" \
                f"and TestBranch == '{branch}' and TestPlanName contains '{PR_CHECKER_TOPOLOGY_NAME[topology][1]}'" \
                "and TestPlanName contains '_BaselineTest_' | order by UploadTime desc | take 5;" \
                "V2TestCases | join kind=inner( FilteredTestPlans ) on TestPlanId" \
                f"| where FilePath == '{script}' | where Result !in ('failure', 'error')" \
                "| summarize TotalRuntime = sum(Runtime), ActualCount = count_distinct(TestPlanId)"
        response = execute_query(client, query)

        for row in response.primary_results[0]:
            # We have obtained the results of the most recent five times.
            # To get the result for a single time, we divide by the number of test plans that ran the script,
            # as a newly added script has not run in all of them yet.
            running_time = row["TotalRuntime"]
            actual_count = row["ActualCount"]
            if running_time > 0:
                scripts_running_time[script] = running_time / actual_count

        # There is no relevant records in Kusto
        if script not in scripts_running_time:
            scripts_without_history.append(script)

    if scripts_without_history:
        scripts_running_time.update(get_running_time_on_other_topologies(client, scripts_without_history,
                                                                         topology, branch))
    total_running_time = sum(scripts_running_time.values())
    logging.info(f"Time for each test script: {scripts_running_time}")
    logging.info(f"Total running time: {total_running_time}")
    # Total running time is calculated by seconds, divide by 60 to get minutes
    # Our goal is to limit the whole PR testing into 120 minutes
    # As we need some time to prepare testbeds, the prepare time should be subtracted.
    # Obtain the number of instances by rounding up the calculation.
    # To prevent unexpected situations, we set the maximum number of instance
    print(min(math.ceil(total_running_time / 60 / (target_pr_test_time - prepare_time)), MAX_INSTANCE_NUMBER))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument("--topology", help="The topology of testplan", type=str, default="")
    parser.add_argument("--scripts", help="Test scripts to be executed", type=str, default="")
    parser.add_argument("--branch", help="Test branch", type=str, default="")
    parser.add_argument("--prepare_time", help="Time for preparing testbeds", type=int, default=30)
    parser.add_argument("--target_pr_test_time", help="Target PR test time", type=int, default=120)
    args = parser.parse_args()

    scripts = args.scripts
    topology = args.topology
    branch = args.branch
    prepare_time = args.prepare_time
    target_pr_test_time = args.target_pr_test_time
    main(scripts, topology, branch, prepare_time, target_pr_test_time)
