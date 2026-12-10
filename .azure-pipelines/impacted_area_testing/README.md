## Background
In current PR testing process, a fixed set of test scripts is executed regardless of the change scope.
This approach lacks flexibility. On the one hand, if changes are only related to a few lines of codebase,
we may don't need to run the whole scope. On the other hand, if there are new added test scripts,
we need to add them manually.

With approximately 570 test scripts running, the process has become excessively large and the runtime increased significantly.
Due to the maximum execution time limit, more instances are needed to run the tests in parallel.
For example, to meet this requirement, we need 20 instances for t0 and 25 instances for t1.
The cost per PR has reached $35, and we will use $23,000 per month to run PR testing, which is considerably high.

To address these issues, we propose a new PR testing model called 'Impacted Area-Based PR Testing.

## Preparation
We can organize the codebase in this way:
```
sonic-mgmgt
     | - .azure-pipelines
     | - ansible
     | - docs
     | - ......
     | - tests
           |
           | - common      ---------- shared
           | - arp         -----|
           | - ecmp             | --- features
           | - vlan             |
           | - ......      -----|
```
Under sonic-mgmt, there are several top-level folders such as `.azure-pipelines`, `ansible`, `docs`, `tests`, and more.
Except for the `tests` folder and the files whose impact is known (see Design), we classify all other folders as part of the shared section of the repo.

Within the `tests` folder, there are multiple second-level directories.
Among them, the common folder is also considered part of the shared section.
Other folders, such as `arp`, `ecmp`, and similar directories, are classified as feature-specific parts.

Scripts in the common folder fall under the shared section and can be utilized across different folders.
In contrast, scripts in other folders belong to the features section, representing specific functionalities such as arp, ecmp, and vlan,
and are intended for use within their respective folders.
This hierarchy helps us more effectively identify the impacted areas for the new PR testing process.

However, the previous code had numerous cross-feature dependencies.
To achieve our goal, we carried out some preparatory work by eliminating these cross-feature dependencies.


## Design
### Impcated Area
To take advantage of such code structure, we introduce a new term called `impacted area`, which represents the scope of PR testing.
`get_test_scripts.py --diff-base <commit>` keeps, from the full list of each PR checker, only the scripts that the changed files can impact.
The rules are in `impact_rules.py`.

We can determine the changed files using command `git diff`.
In a PR build, the diff is taken against the first parent of the PR's merge commit, which is the target branch tip.
A pipeline of another repository, such as sonic-buildimage, runs the PR tests on a checkout of sonic-mgmt whose diff has nothing to do with the change under test.
`get-impacted-area.yml` passes no diff base when the checked-out commit is not the source version of the build, so such a build runs every script.
The diff uses `--no-renames`, so it lists both the old path and the new path of a moved file.
Files excluded from the PR trigger in `azure-pipelines.yml` (`.github`, `docs`, `sdn_tests`, `LICENSE` and `*.md`) cannot affect test results, so they are ignored (`EXCLUDED_PATHS`).
Each other file is classified by the first matching rule:

| Changed file | Selected scripts |
|---|---|
| Unit tests of the pipelines, such as `test_get_test_scripts.py` | None |
| Files that build and run the PR test plans, such as `azure-pipelines.yml`, `pr_test_template.yml`, `test_plan.py` and this folder | Every script |
| `pr_test_scripts.yaml` | The scripts added to a test set, and the scripts of a changed `specific_param` entry, on the checkers whose jobs read the test set. `test_plan.py` reads the test set named by the job's topology (`PR_CHECKER_TOPOLOGIES`) |
| Files that do not affect a test run, such as other pipelines, linter settings, `spytest`, `tools` and the unit tests of ansible modules | None |
| `ansible/vars/topo_*.yml` | The full lists of the checkers deploying the topology, directly or through a symlink. Every test plan parses the topology of every testbed in `ansible/vtestbed.yaml` (`tests/common/testbed.py`), so a topology that no enabled required job deploys selects every script if a testbed there uses it or if that file cannot be read. No checker deploying such a topology has scripts and a job of `REQUIRED_PR_CHECKER_JOBS` that `INCLUDE_JOBS` enables, as for `t0-64` and `dualtor-vpp`, or for `t0` with `INCLUDE_JOBS` `t0_csonic_job,t1_job`. A HwSKU topology file, which has no `topology` key, also selects every script |
| `ansible/roles/eos/templates/*` | The full lists of the cEOS neighbour checkers whose topologies render the template |
| Other files of `ansible/roles/eos` or `ansible/roles/sonic` | The full lists of the cEOS or SONiC neighbour checkers |
| `tests/common/plugins/conditional_mark/tests_mark_conditions*.yaml` | The scripts matched by the changed keys |
| A script in the list of a checker | The script |
| Another test module, or a unit test | None |
| Shared test code: files at the top of `tests`, under `tests/common*` or `tests/scripts`, or in a folder without test scripts, such as `saitests` and `ptftests` | Every script |
| Any other file under `tests` | The scripts of its feature folder |
| Any other file | Every script |

A changed file under `tests` also selects what the files depending on it select, transitively, so a file that shared test code depends on selects every script:
- The importers of a python file, following imports and the `pytest_plugins` of conftest files.
  A star import of a package also imports the submodules that its `__all__` names, so it may load any of them.
- The callers of `importlib.import_module`, `__import__` and `pytest.importorskip` that may load a python file.
  The module name is traced through str literals, f-strings, `+`, `%`, `str.format`, conditional expressions and the assignments of the names it uses.
  A part that cannot be traced matches any name, a name that cannot be traced at all matches any module under the folder of the caller, and more than 16 possible names match any module.
  The fromlist of `__import__` also imports the submodules it names, or any submodule of the package for a `*` or a fromlist that cannot be traced.
- The files that name the path relative to `tests` of a helper or data file of a feature folder, such as `tests/common/arp_utils.py` naming `arp/files/ferret.py`.
  Only the str literals of a python file count, not its docstrings or comments. The conditional mark files only name the scripts they mark, so they do not count.

A file that a symlink under `tests` points to is also classified as the symlink's path.
For example, `tests/acl/templates/acltb_table.j2` also selects the `show_techsupport` scripts.

An empty diff, as in a build of the target branch, or a failure to classify the changes selects every script.
If every changed file is ignored or has no impact, no checker runs.
`get_test_scripts.py` logs the rule matched by each file to stderr, so the "Get impacted area" step shows why each script was selected.

The rules cannot follow a path built from parts, a reference from outside `tests`, a module loaded from a computed file path, such as by `importlib.util.spec_from_file_location`, or a module name passed between functions.
A bare import that only resolves with the folder of the running script on `sys.path`, such as `import proto_utils` in `tests/common/ha/smartswitch_ha_gnmi_utils.py`, loads a module of the feature folder of that script, which a change to the module selects.
Baseline testing (see Safeguard) still runs every script.

The `Pre_test` stage of `azure-pipelines.yml` runs the unit tests of this folder, so a change that breaks the rules fails before any test plan is created.

### Distribute scripts to PR checkers
In our new PR test, we will have multiple PR checkers classified by topology type.
To distribute all required scripts for each PR checker, which means,
these scripts should not only within the scope that we changed, but also meet the requirement of topology.

We can suggest two approaches to achieve this:
- One approach is by using the `--topology` parameter supported by pytest.
It compares against the topology marked with `pytest.mark.topology` in script,
and if the mark matches, the script is deemed necessary.
However, this method triggers pytest's collection process for each script,
leading to unnecessary time consumption, which is not expected.

- Another approach is to collect and analyze all scripts before execution.
Each script includes the `pytest.mark.topology` marker to indicate the applicable topology it can run on.
We will perform a global scan of all test scripts in the impacted area to identify this marker and extract its value,
which represents the topology type compatible with the script.
After determining the valid topology for each script, we can distribute the script to corresponding PR checkers.
This method eliminates unnecessary processes by executing only the on-demand scripts, resulting in reduced running time.

### Implement dynamic instances
Since the scope of PR testing is dynamic and determined by the impacted area,
the number of instances required also needs to be dynamic to ensure cost efficiency.
To achieve this, we must accurately estimate the total execution time in advance,
allowing us to allocate the appropriate number of instances.
This estimation can be achieved by analyzing historical data,
which provides insights into execution times for similar scenarios.

We now have a Kusto table that logs details about the execution of test cases,
including the running time, date, results, and more.
To determine the preset running time for each test script,
we will calculate the average running time over the latest five baseline test plans of the checker that ran the script.
If no relevant records are found in Kusto, for example when a script is newly added to a checker,
we will use the longest of its average running times in the latest five baseline test plans of each other checker.
Only a script that has no records on any checker will use the default value(1800s per script).
This approach allows us to estimate the total execution time for our scripts accurately.

Using this information, we will evenly distribute the scripts across instances,
ensuring that the workload is balanced of each instance.
Ideally, each instance will run its assigned scripts in approximately 1.5 hours,
leaving additional time for tasks such as testbed preparation and clean-up and keeping the total runtime within 2 hours.

`calculate-instance-numbers.yml` reuses `jq` when it is already available on the agent.
Otherwise it installs `jq` with the existing APT lock timeout and fails the step immediately if installation fails.
Preinstalling `jq` on agents avoids per-job APT operations and contention with background updates.

## Advantages
Impacted area based PR testing runs test scripts on demand, reducing the overall scale of the PR test and saving execution time.
And instances will be allocated as needed, resulting in more cost-efficient resource usage.
Additionally, the PR testing will be more flexible as we can collect test scripts automatically rather than hard code.

## Safeguard
As impacted area based PR testing would not cover all test scripts, we need a safeguard to run all test scripts daily to prevent any unforeseen issues.
Fortunately, we have Baseline testing to do so.
Baseline testing involves running all test scripts in the test plan daily to ensure the overall stability of the system and identify potential issues.
For the same reason, the control-plane dedup in `CONTROL_PLANE_DEDUP_RULES` only applies to PR builds, so baseline testing still runs every script on every topology.
Within a PR build, a dedup rule only applies when `INCLUDE_JOBS` enables a job that runs the checker keeping the script (see `PR_CHECKER_JOBS`). Jobs with `continueOnError: true` (`OPTIONAL_PR_JOBS`, such as the t0 cSONiC job) do not count, because their failures do not fail the build.
The dedup also only affects the t1-lag job: the multi-asic-t1 job keeps the original `t1_checker` list, which is passed as `multi-asic-t1-lag_checker` when the dedup changes `t1_checker`.
We conduct five rounds of baseline testing each day, and if any issues are detected, an ADO is automatically created, and email alerts are sent to notify the relevant teams.
