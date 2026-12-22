import logging
import os
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Callable, Dict, List, Optional, Set, Tuple

import requests

from .app_auth import GitHubAppTokenProvider

logger = logging.getLogger(__name__)

GITHUB_GRAPHQL_URL = "https://api.github.com/graphql"
_INVALID_FIELD_VALUE = object()


def _cap_backoff(backoff_secs: float, max_backoff_seconds: float) -> float:
    return min(backoff_secs, max_backoff_seconds)


def _parse_retry_after(retry_after_header: str, default_backoff: float) -> float:
    header = (retry_after_header or "").strip()
    if not header:
        return default_backoff

    try:
        return float(header)
    except ValueError:
        try:
            dt = parsedate_to_datetime(header)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return max(0.0, (dt - datetime.now(timezone.utc)).total_seconds())
        except Exception:
            logger.warning(
                "Retry-After header not parseable (%r); using default backoff %.1fs",
                header,
                default_backoff,
            )
            return default_backoff


def _is_rate_limit_graphql_error(errors: List[object]) -> bool:
    for err in errors:
        if not isinstance(err, dict):
            continue
        err_type = str((err.get("type") or "")).upper()
        msg = str((err.get("message") or "")).lower()
        if err_type in {"RATE_LIMIT", "RATE_LIMITED", "ABUSE_DETECTED"}:
            return True
        if "rate limit" in msg or "secondary rate limit" in msg:
            return True
    return False


def _rate_limit_delay(response: requests.Response, attempt: int) -> float:
    retry_after = max(0.0, _parse_retry_after(response.headers.get("Retry-After", ""), 0.0))
    reset = response.headers.get("X-RateLimit-Reset", "")
    if reset and response.headers.get("X-RateLimit-Remaining") in (None, "0"):
        try:
            return max(retry_after, max(0.0, float(reset) - time.time()) + 5.0)
        except ValueError:
            logger.warning("X-RateLimit-Reset header not parseable (%r)", reset)
    return retry_after or _cap_backoff(60.0 * (2 ** attempt), 300.0)


def _graphql_request_with_token(
    token: str, query: str, variables: dict, token_provider: Optional[Callable[[], str]] = None
) -> dict:
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "sonic-mgmt-skip-expiry-reporting",
    }

    max_retries = 3
    backoff_factor = 1.0
    max_backoff_seconds = 60.0

    for attempt in range(max_retries + 1):
        try:
            headers["Authorization"] = f"Bearer {token_provider() if token_provider else token}"
            response = requests.post(
                GITHUB_GRAPHQL_URL,
                headers=headers,
                json={"query": query, "variables": variables},
                timeout=30,
            )
            rate_limited = response.status_code == 429 or (
                response.status_code == 403
                and (
                    response.headers.get("X-RateLimit-Remaining") == "0"
                    or "rate limit" in response.text.lower()
                )
            )
            if rate_limited and attempt < max_retries:
                retry_after = _rate_limit_delay(response, attempt)
                logger.warning(
                    "GraphQL rate limited (%d); retrying in %.1fs (attempt %d/%d)",
                    response.status_code,
                    retry_after,
                    attempt + 1,
                    max_retries + 1,
                )
                time.sleep(retry_after)
                continue

            if response.status_code >= 500 and attempt < max_retries:
                sleep_secs = _cap_backoff(backoff_factor * (2 ** attempt), max_backoff_seconds)
                logger.warning(
                    "GraphQL request failed with %d; retrying in %.1fs (attempt %d/%d)",
                    response.status_code,
                    sleep_secs,
                    attempt + 1,
                    max_retries + 1,
                )
                time.sleep(sleep_secs)
                continue

            response.raise_for_status()
            payload = response.json()
            errors = payload.get("errors") or []
            if errors:
                if attempt < max_retries and _is_rate_limit_graphql_error(errors):
                    retry_after = _rate_limit_delay(response, attempt)
                    logger.warning(
                        "GraphQL rate-limit error payload; retrying in %.1fs (attempt %d/%d)",
                        retry_after,
                        attempt + 1,
                        max_retries + 1,
                    )
                    time.sleep(retry_after)
                    continue
                raise RuntimeError(f"GraphQL errors: {errors}")
            return payload.get("data") or {}
        except requests.RequestException as exc:  # pragma: no cover - runtime protection
            if attempt < max_retries:
                sleep_secs = _cap_backoff(backoff_factor * (2 ** attempt), max_backoff_seconds)
                logger.warning(
                    "GraphQL request exception, retrying in %.1fs (attempt %d/%d): %s",
                    sleep_secs,
                    attempt + 1,
                    max_retries + 1,
                    exc,
                )
                time.sleep(sleep_secs)
                continue
            logger.error("GraphQL request failed after retries: %s", exc)
            raise
        except Exception as exc:  # pragma: no cover - runtime protection
            logger.error("GraphQL request failed: %s", exc)
            raise

    raise RuntimeError("Unexpected GraphQL retry termination")


def graphql_request(query: str, variables: dict) -> dict:
    """Execute a GraphQL request using GITHUB_TOKEN from environment."""
    token = os.getenv("GITHUB_TOKEN", "").strip()
    if not token:
        raise ValueError("GITHUB_TOKEN is required")
    return _graphql_request_with_token(token, query, variables)


@dataclass
class TestReportData:
    test_id: str
    title: str
    expiry_date: str
    current_status: str
    issue_url: str
    owner: str
    fields: Dict[str, object]
    branch: str = "master"


class ProjectV2Reporter:
    """Maintains skip-expiry report rows in a GitHub Project V2."""

    def __init__(
        self, token: str, project_id: str, dry_run: bool = False,
        token_provider: Optional[Callable[[], str]] = None,
    ) -> None:
        self.token = (token or "").strip()
        self.token_provider = token_provider
        self.project_id = (project_id or "").strip()
        self.dry_run = dry_run

        if not self.token:
            raise ValueError("GITHUB_TOKEN is required for Project V2 reporting")
        if not self.project_id:
            raise ValueError("PROJECT_ID is required for Project V2 reporting")

        self.existing_items: Dict[Tuple[str, str], str] = {}
        self.existing_field_values: Dict[Tuple[str, str], Dict[str, object]] = {}
        self.field_map: Dict[str, Dict[str, object]] = {}
        self.created_count = 0
        self.updated_count = 0
        self.skipped_count = 0

        self.field_map = self._fetch_project_fields()
        if str((self._field("branch") or {}).get("dataType")) != "TEXT":
            raise ValueError("Create a Text field named 'branch' in the project before enabling reporting")
        self.fetch_project_items()

    def graphql_request(self, query: str, variables: dict) -> dict:
        """Execute a GraphQL request with retry/backoff on transient failures."""
        return _graphql_request_with_token(self.token, query, variables, self.token_provider)

    def _fetch_project_fields(self) -> Dict[str, Dict[str, object]]:
        query = """
        query($projectId: ID!) {
          node(id: $projectId) {
            ... on ProjectV2 {
              fields(first: 100) {
                nodes {
                  ... on ProjectV2Field {
                    id
                    name
                    dataType
                  }
                  ... on ProjectV2SingleSelectField {
                    id
                    name
                    dataType
                    options {
                      id
                      name
                    }
                  }
                  ... on ProjectV2IterationField {
                    id
                    name
                    dataType
                  }
                }
              }
            }
          }
        }
        """

        data = self.graphql_request(query, {"projectId": self.project_id})
        fields = (((data.get("node") or {}).get("fields") or {}).get("nodes") or [])

        field_map: Dict[str, Dict[str, object]] = {}
        for field in fields:
            if not isinstance(field, dict):
                continue
            name = (field.get("name") or "").strip()
            field_id = field.get("id")
            if not name or not field_id:
                continue
            field_map[name.lower()] = field

        logger.info("Loaded %d Project V2 field definitions", len(field_map))
        return field_map

    def fetch_project_items(self) -> List[Dict[str, str]]:
        """Fetch active managed items, migrating legacy rows to master."""
        query = """
        query($projectId: ID!, $cursor: String) {
          node(id: $projectId) {
            ... on ProjectV2 {
              items(first: 100, after: $cursor) {
                nodes {
                  id
                  isArchived
                  content {
                    ... on DraftIssue {
                      title
                    }
                    ... on Issue {
                      title
                    }
                    ... on PullRequest {
                      title
                    }
                  }
                  fieldValues(first: 100) {
                    nodes {
                      ... on ProjectV2ItemFieldTextValue {
                        text
                        field {
                          ... on ProjectV2Field {
                            id
                            name
                          }
                          ... on ProjectV2SingleSelectField {
                            id
                            name
                          }
                          ... on ProjectV2IterationField {
                            id
                            name
                          }
                        }
                      }
                      ... on ProjectV2ItemFieldDateValue {
                        date
                        field {
                          ... on ProjectV2Field {
                            id
                            name
                          }
                          ... on ProjectV2SingleSelectField {
                            id
                            name
                          }
                          ... on ProjectV2IterationField {
                            id
                            name
                          }
                        }
                      }
                      ... on ProjectV2ItemFieldNumberValue {
                        number
                        field {
                          ... on ProjectV2Field {
                            id
                            name
                          }
                          ... on ProjectV2SingleSelectField {
                            id
                            name
                          }
                          ... on ProjectV2IterationField {
                            id
                            name
                          }
                        }
                      }
                      ... on ProjectV2ItemFieldSingleSelectValue {
                        name
                        field {
                          ... on ProjectV2Field {
                            id
                            name
                          }
                          ... on ProjectV2SingleSelectField {
                            id
                            name
                          }
                          ... on ProjectV2IterationField {
                            id
                            name
                          }
                        }
                      }
                    }
                  }
                }
                pageInfo {
                  hasNextPage
                  endCursor
                }
              }
            }
          }
        }
        """

        cursor = None
        records: List[Dict[str, str]] = []
        existing_items: Dict[Tuple[str, str], str] = {}
        existing_field_values: Dict[Tuple[str, str], Dict[str, object]] = {}

        while True:
            data = self.graphql_request(query, {"projectId": self.project_id, "cursor": cursor})
            items = ((((data.get("node") or {}).get("items") or {}).get("nodes")) or [])
            page_info = (((data.get("node") or {}).get("items") or {}).get("pageInfo") or {})

            for item in items:
                if not isinstance(item, dict):
                    continue

                item_id = (item.get("id") or "").strip()
                if not item_id or item.get("isArchived"):
                    continue

                test_id = self._extract_test_id(item)
                if not test_id:
                    continue

                field_values = self._extract_field_values(item)
                branch = str(field_values.get("branch") or "").strip()
                if not branch:
                    branch = "master"
                    self._update_text_field(item_id, "branch", branch)
                    field_values["branch"] = branch
                key = (branch, test_id)
                if key in existing_items:
                    logger.warning(
                        "Duplicate project item for branch=%s test_id=%s (existing=%s new=%s); using first",
                        branch,
                        test_id,
                        existing_items[key],
                        item_id,
                    )
                    continue

                existing_items[key] = item_id
                existing_field_values[key] = field_values
                records.append({"item_id": item_id, "test_id": test_id, "branch": branch})

            if not page_info.get("hasNextPage"):
                break
            cursor = page_info.get("endCursor")

        self.existing_items = existing_items
        self.existing_field_values = existing_field_values
        logger.info("Cached %d existing project item(s)", len(existing_items))
        return records

    def _extract_field_values(self, item: Dict[str, object]) -> Dict[str, object]:
        field_values = (((item.get("fieldValues") or {}).get("nodes")) or [])
        normalized: Dict[str, object] = {}
        for value in field_values:
            if not isinstance(value, dict):
                continue
            field = value.get("field") or {}
            if not isinstance(field, dict):
                continue
            field_name = str(field.get("name") or "").strip().lower()
            if not field_name:
                continue

            if "text" in value:
                text = value.get("text")
                normalized[field_name] = str(text).strip() if text is not None else None
                continue
            if "date" in value:
                date_value = value.get("date")
                normalized[field_name] = str(date_value).strip() if date_value is not None else None
                continue
            if "number" in value:
                number_value = value.get("number")
                normalized[field_name] = float(number_value) if number_value is not None else None
                continue
            if "name" in value:
                name_value = value.get("name")
                normalized[field_name] = str(name_value).strip() if name_value is not None else None
                continue
        return normalized

    def _normalize_outgoing_value(self, field_name: str, value: object) -> object:
        if value is None or value == "":
            return None

        field = self._field(field_name)
        data_type = str((field or {}).get("dataType") or "").upper()

        if data_type == "NUMBER":
            try:
                return float(value)
            except (TypeError, ValueError):
                logger.warning("Invalid numeric value for field '%s': %r", field_name, value)
                return _INVALID_FIELD_VALUE

        if isinstance(value, bool):
            return "true" if value else "false"
        if isinstance(value, list):
            return ", ".join(str(item) for item in value)
        return str(value)

    def _cached_field_value(self, test_id: str, field_name: str, branch: str = "master") -> object:
        return self.existing_field_values.get((branch, test_id.strip()), {}).get(field_name.lower())

    def _set_cached_field_value(
        self, test_id: str, field_name: str, value: object, branch: str = "master"
    ) -> None:
        normalized_test_id = (test_id or "").strip()
        if not normalized_test_id:
            return
        self.existing_field_values.setdefault((branch, normalized_test_id), {})[field_name.lower()] = value

    def _extract_test_id(self, item: Dict[str, object]) -> str:
        field_values = (((item.get("fieldValues") or {}).get("nodes")) or [])
        for value in field_values:
            if not isinstance(value, dict):
                continue
            field = value.get("field") or {}
            field_name = ((field.get("name") or "").strip()).lower()
            if field_name == "test_id":
                text = (value.get("text") or "").strip()
                if text:
                    return text

        # Do not fall back to title — only rows that opted in via the test_id
        # text field are managed; hand-created items are left untouched.
        return ""

    def find_existing_item(self, test_id: str, branch: str = "master") -> Optional[str]:
        return self.existing_items.get((branch, test_id.strip()))

    def _field(self, field_name: str) -> Optional[Dict[str, object]]:
        return self.field_map.get(field_name.lower())

    def create_project_item(self, test_data: TestReportData) -> Optional[str]:
        if self.dry_run:
            logger.info("[DRY-RUN] create project item for test_id=%s", test_data.test_id)
            self.created_count += 1
            return None

        mutation = """
        mutation($projectId: ID!, $title: String!) {
          addProjectV2DraftIssue(input: {projectId: $projectId, title: $title}) {
            projectItem {
              id
            }
          }
        }
        """

        data = self.graphql_request(mutation, {"projectId": self.project_id, "title": test_data.title})
        project_item = (((data.get("addProjectV2DraftIssue") or {}).get("projectItem")) or {})
        item_id = (project_item.get("id") or "").strip()
        if not item_id:
            logger.error("Failed to create project item for test_id=%s", test_data.test_id)
            return None

        key = (test_data.branch, test_data.test_id)
        self.existing_items[key] = item_id
        self.existing_field_values[key] = {}
        self.created_count += 1
        logger.info("Created project row for test_id=%s", test_data.test_id)
        return item_id

    def _update_text_field(self, item_id: str, field_name: str, value: str) -> None:
        self._update_fields(item_id, {field_name: value})

    def _update_fields(self, item_id: str, values: Dict[str, object]) -> Dict[str, object]:
        declarations: List[str] = []
        mutations: List[str] = []
        variables: Dict[str, Dict[str, object]] = {}
        applied_values: Dict[str, object] = {}
        for field_name, value in values.items():
            field = self._field(field_name)
            if not field or not field.get("id"):
                logger.warning("Project field '%s' not found or has no id; skipping update", field_name)
                continue

            data_type = str(field.get("dataType") or "").upper()
            field_value: Optional[Dict[str, object]] = None
            if value is not None:
                if data_type == "SINGLE_SELECT":
                    option_id = next(
                        (
                            option.get("id") for option in field.get("options") or []
                            if isinstance(option, dict)
                            and str(option.get("name") or "").strip().lower() == str(value).lower()
                        ),
                        None,
                    )
                    if option_id:
                        field_value = {"singleSelectOptionId": option_id}
                    elif field_name == "current_status":
                        logger.warning(
                            "No current_status single-select option found for '%s'; trying text update", value
                        )
                        field_value = {"text": str(value)}
                    else:
                        logger.warning(
                            "No single-select option found for field '%s' value '%s'; clearing field instead",
                            field_name, value,
                        )
                else:
                    value_type = {"DATE": "date", "NUMBER": "number"}.get(data_type, "text")
                    field_value = {value_type: value}

            variable = f"input{len(variables)}"
            input_value: Dict[str, object] = {
                "projectId": self.project_id, "itemId": item_id, "fieldId": field["id"]
            }
            if field_value is None:
                operation = "clearProjectV2ItemFieldValue"
                input_type = "ClearProjectV2ItemFieldValueInput"
            else:
                operation = "updateProjectV2ItemFieldValue"
                input_type = "UpdateProjectV2ItemFieldValueInput"
                input_value["value"] = field_value
            declarations.append(f"${variable}: {input_type}!")
            mutations.append(f"{variable}: {operation}(input: ${variable}) {{ projectV2Item {{ id }} }}")
            variables[variable] = input_value
            applied_values[field_name] = value if field_value is not None else None

        if not mutations:
            return {}
        if self.dry_run:
            logger.info("[DRY-RUN] update %d field(s) for item %s", len(mutations), item_id)
            return applied_values

        # Assignments and clears are idempotent, so a partially applied batch is safe to retry.
        query = f"mutation({', '.join(declarations)}) {{ {' '.join(mutations)} }}"
        data = self.graphql_request(query, variables)
        for variable in variables:
            if ((data.get(variable) or {}).get("projectV2Item") or {}).get("id") != item_id:
                raise RuntimeError(f"Missing field update result for item {item_id}: {variable}")
        return applied_values

    def update_project_item(self, item_id: str, test_data: TestReportData) -> None:
        if not item_id:
            self.skipped_count += 1
            logger.warning("Skipping update with empty item_id for test_id=%s", test_data.test_id)
            return

        values = {
            "branch": test_data.branch,
            "test_id": test_data.test_id,
            "expiry_date": test_data.expiry_date,
            "current_status": test_data.current_status,
            "issue_url": test_data.issue_url,
            "owner": test_data.owner,
            **test_data.fields,
        }
        changed: Dict[str, object] = {}
        for field_name, value in values.items():
            desired = self._normalize_outgoing_value(field_name, value)
            if desired is _INVALID_FIELD_VALUE:
                continue
            current = self._cached_field_value(test_data.test_id, field_name, test_data.branch)
            if current == desired or (desired is None and current == ""):
                continue
            changed[field_name] = desired

        applied_values = self._update_fields(item_id, changed)
        if not applied_values:
            logger.info("No project field changes for test_id=%s; skipped update", test_data.test_id)
            self.skipped_count += 1
            return

        for field_name, value in applied_values.items():
            self._set_cached_field_value(
                test_data.test_id, field_name, value, test_data.branch
            )
        self.updated_count += 1
        logger.info(
            "Updated project row for test_id=%s with %d changed field(s)", test_data.test_id, len(applied_values)
        )

    def upsert_project_item(self, test_data: TestReportData) -> None:
        if not test_data.test_id:
            self.skipped_count += 1
            logger.info("Skipping project upsert for row with missing test_id")
            return

        item_id = self.find_existing_item(test_data.test_id, test_data.branch)
        if item_id:
            self.update_project_item(item_id, test_data)
            return

        item_id = self.create_project_item(test_data)
        if item_id is None and not self.dry_run:
            raise RuntimeError(f"Failed to create report row for {test_data.branch}: {test_data.test_id}")

        if item_id:
            self.update_project_item(item_id, test_data)

    def archive_stale_items(self, branch: str, active_test_ids: Set[str]) -> None:
        """Archive absent exclusions only for a branch whose complete scan succeeded."""
        mutation = """
        mutation($projectId: ID!, $itemId: ID!) {
          archiveProjectV2Item(input: {projectId: $projectId, itemId: $itemId}) {
            item { id }
          }
        }
        """
        for key, item_id in list(self.existing_items.items()):
            item_branch, test_id = key
            if item_branch != branch or test_id in active_test_ids:
                continue
            if self.dry_run:
                logger.info("[DRY-RUN] archive branch=%s test_id=%s item=%s", branch, test_id, item_id)
                continue
            self.graphql_request(mutation, {"projectId": self.project_id, "itemId": item_id})
            del self.existing_items[key]
            self.existing_field_values.pop(key, None)
            logger.info("Archived branch=%s test_id=%s item=%s", branch, test_id, item_id)

    def summary(self) -> Dict[str, int]:
        return {
            "created": self.created_count,
            "updated": self.updated_count,
            "skipped": self.skipped_count,
        }


def create_reporter_from_env(force_dry_run: bool = False) -> Optional[ProjectV2Reporter]:
    token = os.getenv("GITHUB_TOKEN", "").strip()
    project_id = os.getenv("PROJECT_ID", "").strip()
    dry_run_raw = os.getenv("SKIP_EXPIRY_REPORT_DRY_RUN", "false").strip().lower()
    dry_run = force_dry_run or dry_run_raw in {"1", "true", "yes", "on"}

    if not project_id:
        logger.info("PROJECT_ID is not set; skip Project V2 reporting")
        return None

    try:
        app_id = os.getenv("GH_APP_ID", "").strip()
        private_key = os.getenv("GH_APP_PRIVATE_KEY", "").strip().replace("\\n", "\n")
        installation_id = os.getenv("GH_APP_INSTALLATION_ID", "").strip()
        repository = os.getenv("GITHUB_REPOSITORY", "").strip()
        token_provider: Optional[Callable[[], str]] = None
        if any((app_id, private_key, installation_id)):
            if not all((app_id, private_key, installation_id)) or repository.count("/") != 1:
                raise ValueError(
                    "Token renewal requires GH_APP_ID, GH_APP_PRIVATE_KEY, GH_APP_INSTALLATION_ID "
                    "and GITHUB_REPOSITORY (owner/repo)"
                )
            token_provider = GitHubAppTokenProvider(
                app_id, private_key, int(installation_id), repository.split("/")[1]
            )
        else:
            logger.warning("GitHub App credentials not configured; reporting uses a fixed token without renewal")
        return ProjectV2Reporter(
            token=token, project_id=project_id, dry_run=dry_run, token_provider=token_provider
        )
    except Exception:
        logger.exception("Failed to initialize Project V2 reporter; reporting disabled")
        return None
