from typing import Any, Dict, List

import pytest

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


def test_apply_field_update_if_changed_updates_cache_only_on_change() -> None:
    reporter = _make_reporter()
    reporter.existing_field_values = {("master", "test/a.py::test_x"): {"owner": "alice"}}

    calls: List[Dict[str, Any]] = []

    def updater(item_id: str, field_name: str, value: object) -> None:
        calls.append({"item_id": item_id, "field": field_name, "value": value})

    changed = reporter._apply_field_update_if_changed(
        item_id="item1",
        test_id="test/a.py::test_x",
        field_name="owner",
        value="alice",
        updater=updater,
    )
    assert changed is False
    assert calls == []

    changed = reporter._apply_field_update_if_changed(
        item_id="item1",
        test_id="test/a.py::test_x",
        field_name="owner",
        value="bob",
        updater=updater,
    )
    assert changed is True
    assert len(calls) == 1
    assert reporter.existing_field_values[("master", "test/a.py::test_x")]["owner"] == "bob"


def test_update_single_select_field_clears_when_option_missing() -> None:
    reporter = _make_reporter()
    reporter.field_map = {
        "current_status": {
            "id": "field-1",
            "name": "current_status",
            "dataType": "SINGLE_SELECT",
            "options": [{"id": "opt-1", "name": "expired"}],
        }
    }

    cleared: List[Dict[str, str]] = []

    def fake_clear(item_id: str, field_name: str) -> None:
        cleared.append({"item_id": item_id, "field_name": field_name})

    reporter._clear_field_value = fake_clear  # type: ignore[method-assign]

    reporter._update_single_select_field("item1", "current_status", "not-expired")

    assert cleared == [{"item_id": "item1", "field_name": "current_status"}]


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

    def request(self, query, variables):
        if "addProjectV2DraftIssue" in query:
            item = _project_item("release")
            items.append(item)
            mutations.append("create")
            return {"addProjectV2DraftIssue": {"projectItem": {"id": item["id"]}}}
        if "updateProjectV2ItemFieldValue" in query:
            item = next(item for item in items if item["id"] == variables["itemId"])
            nodes = item["fieldValues"]["nodes"]
            nodes[:] = [node for node in nodes if node["field"]["name"] != variables["fieldId"]]
            nodes.append({"text": variables["value"], "field": {"name": variables["fieldId"]}})
            mutations.append((item["id"], variables["fieldId"], variables["value"]))
            return {}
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
            return {}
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
