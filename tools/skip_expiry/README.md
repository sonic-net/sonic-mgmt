# Skip Expiry Workflow Utilities

This directory contains reusable Python components for scheduled workflows that
manage GitHub issue expiry policies for conditional mark entries.

## Current entrypoint

- `run_skip_issue_expiry.py`

## Reusable modules

- `skip_issue_expiry_impl/config.py`: config loading and validation
- `skip_issue_expiry_impl/conditional_marks.py`: extract GitHub issues from `skip` and `xfail` conditions
- `skip_issue_expiry_impl/github_api.py`: GitHub REST API wrapper
- `skip_issue_expiry_impl/expiry.py`: issue expiry state transitions and idempotent notifications

## Local run example

```bash
python tools/skip_expiry/run_skip_issue_expiry.py \
  --repo-root . \
  --config .github/SKIP_EXPIRY_CONFIG.yaml \
  --conditional-mark-dir tests/common/plugins/conditional_mark
```

Required environment variables:

- `GITHUB_TOKEN`
- Optional: `SKIP_EXPIRY_BOT_LOGIN` (defaults to `github-actions[bot]`)
- Optional: `GITHUB_REPOSITORY` (used as default for `--target-repo`)

## Reporting token renewal

The workflow passes the existing `GH_APP_ID` and `GH_APP_PRIVATE_KEY` secrets,
plus the token action's installation ID, to the reporter. Before each project
API request, the reporter checks its cached token and renews it when five minutes
or less remain. Renewed tokens keep the original repository scope and App
permissions, and are masked in GitHub Actions logs. Issue operations continue
using the job's `GITHUB_TOKEN`.

For local reporting, provide `PROJECT_ID` and `GITHUB_APP_TOKEN` (or
`GH_APP_TOKEN`). To enable renewal, also provide `GH_APP_ID`,
`GH_APP_PRIVATE_KEY`, `GH_APP_INSTALLATION_ID`, and `GITHUB_REPOSITORY`
(`owner/repo`). Without App credentials, reporting still accepts a fixed token,
but logs a warning because it cannot renew that token. Incomplete renewal
credentials fail reporting rather than silently falling back to a fixed token.

## Branches scanned and the expired label

Issues are collected from the conditional marks on `master` and on every
release branch that `.github/SKIP_EXPIRY_CONFIG.yaml` selects (the same set
the close guard protects), so an issue referenced only on a release branch is
still evaluated for expiry. Each branch is fetched into `--repo-root` as
`origin/<branch>` and its conditional mark files are read from git objects, so
the scan never checks anything out or touches the working tree. A mark file
that fails to parse on any branch fails the scan, and a failed or empty scan
removes no labels.

`skip-wf-issue-expired` therefore marks an open issue that some branch still
references. If the label is removed by hand from an issue the workflow has
already expired, the next run puts it back (without repeating the expiry
comment). When no scanned branch references a labelled issue any more, the
workflow removes the label and posts a comment carrying
`<!-- skip-expiry:state=unreferenced -->`. The stale-issue workflow
(`close-stale.yml`) exempts this label, so it never closes an issue a skip
still depends on. That relies on `expiry.default_days` in
`.github/SKIP_EXPIRY_CONFIG.yaml` staying below the stale workflow's
`days-before-stale`; `tests/unit_test_close_stale_workflow.py` checks both
this and that the exempted label matches `EXPIRED_LABEL`.

## Branch-specific project views

The workflow on `master` reports the branches listed in `report.branches` in
`.github/SKIP_EXPIRY_CONFIG.yaml`. The configured branches are `master` and
`202605`; omitting this setting reports only `master`. This list controls
dashboard rows, not which releases receive issue expiry protection.

To prepare the existing GitHub Project:

1. Add a **Text** field named `branch`. Reporting fails if this field is missing
   or has a different type.
2. Keep the existing `PROJECT_ID` and GitHub App credentials. The app must have
   permission to update the project.
3. Run the workflow manually with `no_op` enabled to preview changes.
4. Run with `no_op` disabled to populate both branches. Existing managed rows
   without a branch are assigned to `master` in place, preserving their item IDs
   and manually entered fields. Items without a `test_id` are left untouched.
5. Add `branch:master` to existing view filters. Create a release view with
   `branch:202605`, or combine it with an existing filter, for example
   `branch:202605 days_to_expiry:1..7`.

The reporter matches rows by `(branch, test_id)`, so the same test can have a row
on each branch and both can link to the same GitHub issue. Issue metadata is
evaluated once per issue per run and reused across branches.

After successfully scanning and updating a branch, the reporter archives its
rows whose test IDs are no longer in that branch's conditional marks. Archiving
removes the rows from active views; it does not delete or close GitHub issues.
Failed or empty branch scans leave that branch's existing report rows unchanged
and fail the workflow. A failed row update skips archiving for that branch.
No-op mode logs migration, row updates, and archiving without changing the
project. Removing a branch from `report.branches` leaves its existing rows
untouched.

## Cross-repository issue references

Conditional mark files may contain GitHub issue URLs from multiple repositories.
This workflow only mutates issues from a single target repository (`owner/repo`),
which defaults to `GITHUB_REPOSITORY` (or `sonic-net/sonic-mgmt` when unset).

Cross-repo references are detected but skipped to avoid `403` failures when the
workflow token does not have write access outside the target repository.
