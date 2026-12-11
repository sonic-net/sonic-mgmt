import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
import requests

from tools.skip_expiry.skip_issue_expiry_impl import app_auth, cli, reporting


def _response(status: int, payload: dict) -> requests.Response:
    response = requests.Response()
    response.status_code = status
    response._content = json.dumps(payload).encode()
    return response


@pytest.fixture
def reporting_client(monkeypatch):
    """Create a reporter with controlled time and no real GitHub requests."""
    for name, value in {
        "GITHUB_TOKEN": "job-token",
        "PROJECT_ID": "project",
        "GH_APP_ID": "123",
        "GH_APP_PRIVATE_KEY": "test\\nprivate-key",
        "GH_APP_INSTALLATION_ID": "456",
        "GITHUB_REPOSITORY": "sonic-net/sonic-mgmt",
        "GITHUB_ACTIONS": "true",
    }.items():
        monkeypatch.setenv(name, value)
    clock = SimpleNamespace(now=datetime(2026, 12, 8, tzinfo=timezone.utc), fail=False)
    minted = []
    sent = []

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return clock.now

    def sign(claims, key, algorithm):
        assert key == "test\nprivate-key"
        assert algorithm == "RS256"
        assert claims["iss"] == "123"
        assert claims["iat"] < clock.now.timestamp() < claims["exp"] <= clock.now.timestamp() + 600
        return "signed-app-jwt"

    def mint(session, method, url, **kwargs):
        assert method == "POST"
        assert url == "https://api.github.com/app/installations/456/access_tokens"
        assert session.headers["Authorization"] == "Bearer signed-app-jwt"
        assert kwargs["json"] == {"repositories": ["sonic-mgmt"]}
        if clock.fail:
            return _response(401, {"message": "Authentication failed"})
        token = f"fresh-token-{len(minted) + 1}"
        minted.append(token)
        return _response(201, {"token": token, "expires_at": (clock.now + timedelta(hours=1)).isoformat()})

    def post(url, **kwargs):
        assert url == reporting.GITHUB_GRAPHQL_URL
        sent.append(kwargs["headers"]["Authorization"])
        return _response(200, {"data": {"ok": True}})

    monkeypatch.setattr(app_auth, "datetime", Clock)
    monkeypatch.setattr(app_auth.jwt, "encode", sign)
    monkeypatch.setattr(requests.Session, "request", mint)
    monkeypatch.setattr(requests, "post", post)
    monkeypatch.setattr(reporting.time, "sleep", lambda seconds: None)
    monkeypatch.setattr(
        reporting.ProjectV2Reporter, "_fetch_project_fields",
        lambda self: {"branch": {"id": "branch", "dataType": "TEXT"}},
    )
    monkeypatch.setattr(reporting.ProjectV2Reporter, "fetch_project_items", lambda self: [])
    with cli._reporting_auth_env("initial-app-token"):
        reporter = reporting.create_reporter_from_env()
    assert reporter is not None
    return reporter, clock, minted, sent


def test_reporting_renews_tokens_across_multiple_hours(reporting_client, capsys, caplog, monkeypatch) -> None:
    """Reuse valid tokens, renew before expiry, and retain separate issue authentication."""
    reporter, clock, minted, sent = reporting_client
    caplog.set_level("DEBUG")
    start = clock.now
    for minutes in (0, 54, 55, 61, 121):
        clock.now = start + timedelta(minutes=minutes)
        assert reporter.graphql_request("query { test }", {}) == {"ok": True}

    assert minted == ["fresh-token-1", "fresh-token-2", "fresh-token-3"]
    assert sent == [f"Bearer fresh-token-{number}" for number in (1, 1, 2, 2, 3)]
    assert capsys.readouterr().out.splitlines() == [f"::add-mask::{token}" for token in minted]
    assert all(token not in caplog.text for token in minted)
    assert "private-key" not in caplog.text
    assert cli.os.environ["GITHUB_TOKEN"] == "job-token"


@pytest.mark.parametrize("status", [503, 200, 403, 429])
def test_graphql_retry_rechecks_token_expiry(reporting_client, monkeypatch, status) -> None:
    """A retry after a long delay must not resend a now-expired token."""
    reporter, clock, minted, sent = reporting_client
    waits = []

    def sleep(seconds):
        waits.append(seconds)
        clock.now += timedelta(seconds=seconds)

    def post(url, **kwargs):
        sent.append(kwargs["headers"]["Authorization"])
        if len(sent) == 1:
            if status == 503:
                clock.now += timedelta(hours=1)
                return _response(status, {})
            response = _response(status, {"errors": [{"type": "RATE_LIMIT", "message": "API rate limit exceeded"}]})
            response.headers.update({
                "X-RateLimit-Remaining": "0",
                "X-RateLimit-Reset": str(int((clock.now + timedelta(hours=1)).timestamp())),
                "Retry-After": "1",
            })
            return response
        return _response(200, {"data": {"ok": True}})

    monkeypatch.setattr(requests, "post", post)
    monkeypatch.setattr(reporting.time, "time", lambda: clock.now.timestamp())
    monkeypatch.setattr(reporting.time, "sleep", sleep)

    assert reporter.graphql_request("query { test }", {}) == {"ok": True}
    assert len(minted) == 2
    assert sent == ["Bearer fresh-token-1", "Bearer fresh-token-2"]
    assert waits == ([1] if status == 503 else [3605])


def test_failed_renewal_does_not_send_an_expired_token(reporting_client) -> None:
    """Propagate renewal failures instead of falling back to an expired token."""
    reporter, clock, minted, sent = reporting_client
    reporter.graphql_request("query { test }", {})
    clock.now += timedelta(hours=1)
    clock.fail = True

    with pytest.raises(requests.HTTPError, match="401"):
        reporter.graphql_request("query { test }", {})

    assert minted == ["fresh-token-1"]
    assert sent == ["Bearer fresh-token-1"]


@pytest.mark.parametrize("partial_credentials", [False, True])
def test_fixed_token_compatibility_and_incomplete_credentials(monkeypatch, caplog, partial_credentials) -> None:
    """Keep token-only callers working, but reject partially configured renewal."""
    monkeypatch.setenv("PROJECT_ID", "project")
    monkeypatch.setenv("GITHUB_TOKEN", "fixed-token")
    for name in ("GH_APP_ID", "GH_APP_PRIVATE_KEY", "GH_APP_INSTALLATION_ID"):
        monkeypatch.delenv(name, raising=False)
    if partial_credentials:
        monkeypatch.setenv("GH_APP_ID", "123")
    monkeypatch.setattr(reporting, "ProjectV2Reporter", lambda **kwargs: kwargs)

    reporter = reporting.create_reporter_from_env(force_dry_run=True)

    if partial_credentials:
        assert reporter is None
        assert "Token renewal requires" in caplog.text
    else:
        assert reporter["token"] == "fixed-token"
        assert reporter["token_provider"] is None
        assert reporter["dry_run"] is True
        assert "fixed token without renewal" in caplog.text
