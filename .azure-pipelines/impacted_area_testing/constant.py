# Now, we only have below types of PR checker
# - dpu
# - dualtor-t0
# - dualtor-aa-vpp
# - dualtor-vpp
# - multi-asic-t1-lag
# - t0
# - t0-2vlans
# - t0-sonic
# - t0-vpp
# - t1-lag
# - t1-lag-vpp
PR_TOPOLOGY_TYPE = ["t0_checker", "t0-2vlans_checker", "t0-sonic_checker", "t0-vpp_checker",
                    "t1_checker", "t1-multi-asic_checker", "t1-lag-vpp_checker", "dpu_checker",
                    "dualtor_checker", "dualtor-aa-vpp_checker", "dualtor-vpp_checker", "t2_checker"]

EXCLUDE_TEST_SCRIPTS = [
    "test_posttest.py",
    "test_pretest.py"
]

# The mapping of topology type in PR test and topology recorded in kusto and the name of PR test.
PR_CHECKER_TOPOLOGY_NAME = {
    "t0": ["t0", "kvmtest-t0_"],
    "t0-2vlans": ["t0", "kvmtest-t0-2vlans_"],
    "t0-sonic": ["t0-64-32", "kvmtest-t0-sonic_"],
    "t0-vpp": ["t0-vpp", "kvmtest-t0-vpp_"],
    "t1": ["t1-lag", "kvmtest-t1-lag_"],
    "t1-multi-asic": ["t1-8-lag", "kvmtest-multi-asic-t1-lag_"],
    "t1-lag-vpp": ["t1-lag-vpp", "kvmtest-t1-lag-vpp_"],
    "dpu": ["dpu", "kvmtest-dpu_"],
    "dualtor": ["dualtor", "kvmtest-dualtor-t0_"],
    "dualtor-aa-vpp": ["dualtor-aa-vpp", "kvmtest-dualtor-aa-vpp_"],
    "dualtor-vpp": ["dualtor-vpp", "kvmtest-dualtor-vpp_"],
    "t2": ["t2", "kvmtest-t2_"]
}

# Dedup rules: for each (keep_in, remove_from) pair, control-plane tests
# that appear in both checkers will be removed from 'remove_from'.
# Data-plane tests (detected automatically via traffic-pattern scanning)
# are always kept in both.
# Rules are evaluated against the *original* checker contents
# (order-independent).
# Only PR builds apply these rules (get_test_scripts.py --dedup-control-plane);
# the baseline keeps every script.
# A rule is skipped unless INCLUDE_JOBS enables a job of
# REQUIRED_PR_CHECKER_JOBS for its keep_in checker, so a script is never
# dropped in favour of a job that will not run or cannot fail the build.
#
# To extend: add more pairs to cover additional topology overlaps,
# e.g. ("t1_checker", "t2_checker") once t2 tests are stable.
CONTROL_PLANE_DEDUP_RULES = [
    ("t0_checker", "t1_checker"),
]

# The multi-asic-t1 job also reads t1_checker, but the dedup only targets the
# t1-lag job. When the dedup removes scripts from t1_checker, the original list
# is kept under this key, which the multi-asic-t1 job reads before t1_checker.
MULTI_ASIC_T1_CHECKER = "multi-asic-t1-lag_checker"

# Jobs in pr_test_template.yml, by their INCLUDE_JOBS name, that run each
# checker's scripts. Keep in sync with the job conditions in that template.
PR_CHECKER_JOBS = {
    "t0_checker": ["t0_job", "t0_csonic_job"],
    "t0-2vlans_checker": ["t0_2vlans_job"],
    "t0-sonic_checker": ["t0_sonic_job"],
    "t0-vpp_checker": ["t0_vpp_job"],
    "t1_checker": ["t1_job", "t1_multi_asic_job"],
    MULTI_ASIC_T1_CHECKER: ["t1_multi_asic_job"],
    "t1-lag-vpp_checker": ["t1_lag_vpp_job"],
    "dpu_checker": ["dpu_job"],
    "dualtor_checker": ["dualtor_job"],
    "dualtor-aa-vpp_checker": ["dualtor_aa_vpp_job"],
    "dualtor-vpp_checker": ["dualtor_vpp_job"],
    "t2_checker": ["t2_job"],
}

# Jobs in pr_test_template.yml with continueOnError: true, whose failures do
# not fail the build.
OPTIONAL_PR_JOBS = ["t0_csonic_job", "dualtor_vpp_job"]

# The jobs of each checker whose failures fail the build. The dedup only drops
# a script in favour of these jobs, and a topology that none of them deploys
# is checked against the testbed file that every test plan parses. Both only
# count the jobs that INCLUDE_JOBS enables.
REQUIRED_PR_CHECKER_JOBS = {checker: [job for job in jobs if job not in OPTIONAL_PR_JOBS]
                            for checker, jobs in PR_CHECKER_JOBS.items()}

MAX_INSTANCE_NUMBER = 40
MAX_GET_TOKEN_RETRY_TIMES = 3

# Changed files that never widen the impacted area. They are excluded from the
# PR trigger in azure-pipelines.yml, so keep the two lists in sync.
EXCLUDED_PATHS = r"^(\.github|docs|sdn_tests)/|^LICENSE$|\.md$"

# Topologies deployed by the jobs that run each checker's scripts in
# pr_test_template.yml. A change to a topology file or to the cEOS templates
# its neighbours render selects the full list of these checkers.
# test_plan.py also reads the test set of .azure-pipelines/pr_test_scripts.yaml
# named by the topology.
PR_CHECKER_TOPOLOGIES = {
    "t0_checker": ["t0"],
    "t0-2vlans_checker": ["t0"],
    "t0-sonic_checker": ["t0-64-32"],
    "t0-vpp_checker": ["t0-vpp"],
    "t1_checker": ["t1-lag", "t1-8-lag"],
    "t1-lag-vpp_checker": ["t1-lag-vpp"],
    "dpu_checker": ["dpu"],
    "dualtor_checker": ["dualtor"],
    "dualtor-aa-vpp_checker": ["dualtor-aa-vpp"],
    "dualtor-vpp_checker": ["dualtor-vpp"],
    "t2_checker": ["t2"],
}

# Checkers with a job whose neighbours are cEOS (the eos role) or SONiC (the
# sonic role, VM_TYPE csonic or vsonic).
SONIC_NEIGHBOR_CHECKERS = ["t0_checker", "t0-sonic_checker"]
CEOS_NEIGHBOR_CHECKERS = [checker for checker in PR_CHECKER_TOPOLOGIES if checker != "t0-sonic_checker"]
