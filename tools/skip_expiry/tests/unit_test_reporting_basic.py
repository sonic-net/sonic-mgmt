from typing import List

import pytest
import requests

from tools.skip_expiry.skip_issue_expiry_impl import reporting
from tools.skip_expiry.skip_issue_expiry_impl.reporting import (
    _cap_backoff,
    _is_rate_limit_graphql_error,
    _parse_retry_after,
    ProjectV2Reporter,
    TestReportData as ReportData,
)


def _make_reporter() -> ProjectV2Reporter:
    reporter = ProjectV2Reporter.__new__(ProjectV2Reporter)
    reporter.token = "token"
    reporter.token_provider = None
    reporter.project_id = "project"
    reporter.dry_run = False
    reporter.existing_items = {}
    reporter.existing_field_values = {}
    reporter.field_map = {}
    reporter.created_count = 0
    reporter.updated_count = 0
    reporter.skipped_count = 0
    return reporter


def test_cap_backoff_caps_to_max() -> None:
    assert _cap_backoff(3.0, 60.0) == 3.0
    assert _cap_backoff(120.0, 60.0) == 60.0


def test_parse_retry_after_seconds_and_fallback() -> None:
    assert _parse_retry_after("2.5", 1.0) == 2.5
    assert _parse_retry_after("", 1.0) == 1.0
    assert _parse_retry_after("not-a-date", 1.0) == 1.0


def test_is_rate_limit_graphql_error_detects_rate_limit_signals() -> None:
    errors: List[object] = [
        {"type": "RATE_LIMITED", "message": "too many requests"},
    ]
    assert _is_rate_limit_graphql_error(errors) is True
    assert _is_rate_limit_graphql_error([{"type": "OTHER", "message": "failed"}]) is False


@pytest.mark.parametrize(
    "headers,attempt,expected",
    [
        ({"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "10"}, 0, 15),
        ({"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "3600", "Retry-After": "7200"}, 0, 7200),
        ({"X-RateLimit-Remaining": "1", "X-RateLimit-Reset": "3600", "Retry-After": "42"}, 0, 42),
        ({"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "invalid"}, 0, 60),
        ({}, 1, 120),
        ({}, 4, 300),
    ],
)
def test_rate_limit_delay_respects_reset_and_retry_after(monkeypatch, headers, attempt, expected) -> None:
    """Wait for primary quota reset or follow the secondary-limit retry delay."""
    monkeypatch.setattr(reporting.time, "time", lambda: 0)
    response = requests.Response()
    response.headers.update(headers)
    assert reporting._rate_limit_delay(response, attempt) == expected


@pytest.mark.parametrize("outcome", ["success", "missing-result", "error", "dry-run"])
def test_row_update_batches_changes_and_only_caches_success(outcome) -> None:
    """Send typed changes and clears together without caching a failed or partial batch."""
    reporter = _make_reporter()
    reporter.dry_run = outcome == "dry-run"
    reporter.field_map = {
        name: {"id": name, "dataType": data_type}
        for name, data_type in {
            "branch": "TEXT", "test_id": "TEXT", "owner": "TEXT", "issue_url": "TEXT",
            "expiry_date": "DATE", "issue_closed_at": "DATE", "age_days": "NUMBER",
            "is_permanent_skip": "TEXT", "current_status": "SINGLE_SELECT",
        }.items()
    }
    reporter.field_map["current_status"]["options"] = [{"id": "open", "name": "not-expired"}]
    cached = {
        "branch": "202605", "test_id": "a.py", "owner": "alice", "issue_url": "unchanged",
        "expiry_date": "2026-12-10", "issue_closed_at": "2026-12-01",
        "age_days": 6, "is_permanent_skip": "true", "current_status": "expired",
    }
    reporter.existing_field_values = {("202605", "a.py"): dict(cached)}
    row = ReportData(
        "a.py", "a.py", "2026-12-11", "not-expired", "unchanged", "bob",
        {"age_days": 7, "issue_closed_at": None, "is_permanent_skip": False}, branch="202605",
    )
    calls = []

    def request(query, variables):
        calls.append((query, variables))
        if outcome == "error":
            raise RuntimeError("batch failed")
        aliases = list(variables)[:1] if outcome == "missing-result" else variables
        return {alias: {"projectV2Item": {"id": "item1"}} for alias in aliases}

    reporter.graphql_request = request
    if outcome in ("error", "missing-result"):
        with pytest.raises(RuntimeError, match="batch failed|Missing field update result"):
            reporter.update_project_item("item1", row)
        assert reporter.existing_field_values[("202605", "a.py")] == cached
        assert reporter.updated_count == 0
        return

    reporter.update_project_item("item1", row)
    assert len(calls) == (0 if reporter.dry_run else 1)
    if calls:
        query, variables = calls[0]
        assert "clearProjectV2ItemFieldValue" in query
        assert {value["fieldId"]: value.get("value") for value in variables.values()} == {
            "expiry_date": {"date": "2026-12-11"}, "current_status": {"singleSelectOptionId": "open"},
            "owner": {"text": "bob"}, "age_days": {"number": 7.0}, "issue_closed_at": None,
            "is_permanent_skip": {"text": "false"},
        }
    assert reporter.updated_count == 1
    assert reporter.existing_field_values[("202605", "a.py")]["owner"] == "bob"
    reporter.update_project_item("item1", row)
    assert len(calls) == (0 if reporter.dry_run else 1)
    assert reporter.skipped_count == 1


def test_update_single_select_field_clears_when_option_missing() -> None:
    """Cache a missing option as cleared and retry when the option becomes available."""
    reporter = _make_reporter()
    reporter.field_map = {
        "expiry_bucket": {
            "id": "field-1",
            "name": "expiry_bucket",
            "dataType": "SINGLE_SELECT",
            "options": [{"id": "opt-1", "name": "expired"}],
        }
    }

    calls = []
    reporter.graphql_request = lambda query, variables: (
        calls.append((query, variables)) or {"input0": {"projectV2Item": {"id": "item1"}}}
    )
    reporter.existing_field_values[("master", "a.py")] = {
        "branch": "master", "test_id": "a.py", "expiry_bucket": "expired",
    }
    row = ReportData("a.py", "a.py", "", "", "", "", {"expiry_bucket": ">30d"})
    reporter.update_project_item("item1", row)
    assert "clearProjectV2ItemFieldValue" in calls[0][0]
    assert calls[0][1] == {"input0": {"projectId": "project", "itemId": "item1", "fieldId": "field-1"}}
    assert reporter.existing_field_values[("master", "a.py")]["expiry_bucket"] is None

    reporter.field_map["expiry_bucket"]["options"].append({"id": "opt-2", "name": ">30d"})
    reporter.update_project_item("item1", row)
    assert len(calls) == 2
    assert calls[1][1]["input0"]["value"] == {"singleSelectOptionId": "opt-2"}
    assert reporter.existing_field_values[("master", "a.py")]["expiry_bucket"] == ">30d"
    reporter.update_project_item("item1", row)
    assert len(calls) == 2
    assert reporter.skipped_count == 1


def _project_item(item_id: str, **fields: str) -> dict:
    return {
        "id": item_id,
        "fieldValues": {"nodes": [{"text": value, "field": {"name": name}} for name, value in fields.items()]},
    }


def test_branch_rows_migrate_and_repeat_updates_without_duplicates(monkeypatch) -> None:
    """Keep legacy master rows and release rows independent across report runs."""
    items = [
        _project_item("legacy", test_id="test_a.py", owner="alice"),
        _project_item("manual"),
        dict(_project_item("archived", test_id="old.py"), isArchived=True),
    ]
    mutations = []
    field_requests = []

    def request(self, query, variables):
        if "addProjectV2DraftIssue" in query:
            item = _project_item("release")
            items.append(item)
            mutations.append("create")
            return {"addProjectV2DraftIssue": {"projectItem": {"id": item["id"]}}}
        if "updateProjectV2ItemFieldValue" in query:
            field_requests.append(variables)
            result = {}
            for alias, update in variables.items():
                item = next(item for item in items if item["id"] == update["itemId"])
                nodes = item["fieldValues"]["nodes"]
                nodes[:] = [node for node in nodes if node["field"]["name"] != update["fieldId"]]
                value = update["value"]["text"]
                nodes.append({"text": value, "field": {"name": update["fieldId"]}})
                mutations.append((item["id"], update["fieldId"], value))
                result[alias] = {"projectV2Item": {"id": item["id"]}}
            return result
        return {"node": {"items": {"nodes": items, "pageInfo": {"hasNextPage": False}}}}

    monkeypatch.setattr(ProjectV2Reporter, "graphql_request", request)
    monkeypatch.setattr(
        ProjectV2Reporter, "_fetch_project_fields",
        lambda self: {name: {"id": name, "dataType": "TEXT"} for name in ("branch", "test_id", "owner")},
    )
    reporter = ProjectV2Reporter("token", "project")
    assert mutations == [("legacy", "branch", "master")]
    for branch in ("master", "202605"):
        row = ReportData("test_a.py", "test_a.py", "", "", "", branch + "-owner", {}, branch=branch)
        reporter.upsert_project_item(row)
    assert reporter.find_existing_item("test_a.py", "master") == "legacy"
    assert reporter.find_existing_item("test_a.py", "202605") == "release"
    assert len(field_requests) == 3
    assert len(field_requests[-1]) == 3
    before = list(mutations)

    reporter = ProjectV2Reporter("token", "project")
    for branch in ("master", "202605"):
        row = ReportData("test_a.py", "test_a.py", "", "", "", branch + "-owner", {}, branch=branch)
        reporter.upsert_project_item(row)
    assert mutations == before
    assert reporter.existing_field_values[("master", "test_a.py")]["owner"] == "master-owner"
    assert reporter.existing_field_values[("202605", "test_a.py")]["owner"] == "202605-owner"
    assert len(items) == 4


def test_reporter_requires_branch_text_field(monkeypatch) -> None:
    """Reject an unprepared project instead of mixing branches."""
    monkeypatch.setattr(ProjectV2Reporter, "_fetch_project_fields", lambda self: {})
    with pytest.raises(ValueError, match="Text field named 'branch'"):
        ProjectV2Reporter("token", "project")


@pytest.mark.parametrize("dry_run", [False, True])
def test_legacy_migration_respects_dry_run(dry_run: bool) -> None:
    reporter = _make_reporter()
    reporter.dry_run = dry_run
    reporter.field_map = {"branch": {"id": "branch", "dataType": "TEXT"}}
    writes = []

    def request(query, variables):
        if "updateProjectV2ItemFieldValue" in query:
            writes.append(variables)
            return {alias: {"projectV2Item": {"id": "legacy"}} for alias in variables}
        return {"node": {"items": {"nodes": [_project_item("legacy", test_id="a.py")]}}}

    reporter.graphql_request = request
    reporter.fetch_project_items()
    assert len(writes) == (0 if dry_run else 1)
    assert reporter.find_existing_item("a.py", "master") == "legacy"
    assert reporter.find_existing_item("a.py", "202605") is None


@pytest.mark.parametrize("dry_run", [False, True])
def test_archive_only_removes_absent_rows_from_the_scanned_branch(dry_run: bool) -> None:
    reporter = _make_reporter()
    reporter.dry_run = dry_run
    reporter.existing_items = {
        ("master", "old.py"): "master",
        ("202605", "old.py"): "old",
        ("202605", "active.py"): "active",
    }
    calls = []
    reporter.graphql_request = lambda query, variables: calls.append(variables)

    reporter.archive_stale_items("202605", {"active.py"})

    assert calls == ([] if dry_run else [{"projectId": "project", "itemId": "old"}])
    assert (("202605", "old.py") in reporter.existing_items) == dry_run
    assert reporter.find_existing_item("old.py", "master") == "master"
    assert reporter.find_existing_item("active.py", "202605") == "active"
