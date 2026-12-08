import logging
import os
from datetime import datetime, timedelta, timezone
from typing import Optional

import jwt

from .github_api import GitHubApiClient

logger = logging.getLogger(__name__)


class GitHubAppTokenProvider:
    """Cache a repository-scoped reporting token and renew it before expiry."""

    def __init__(self, app_id: str, private_key: str, installation_id: int, repository: str) -> None:
        self._app_id = app_id
        self._private_key = private_key
        self._installation_id = installation_id
        self._repository = repository
        self._token = ""
        self._expires_at: Optional[datetime] = None

    def __call__(self) -> str:
        now = datetime.now(timezone.utc)
        if self._expires_at and now + timedelta(minutes=5) < self._expires_at:
            return self._token

        app_jwt = jwt.encode(
            {"iat": int(now.timestamp()) - 60, "exp": int(now.timestamp()) + 540, "iss": self._app_id},
            self._private_key,
            algorithm="RS256",
        )
        client = GitHubApiClient(token=app_jwt)
        payload = client.create_installation_token(self._installation_id, self._repository)
        token = payload.get("token")
        expiry = payload.get("expires_at")
        if not isinstance(token, str) or not token or not isinstance(expiry, str):
            raise ValueError("GitHub App token response must include token and expires_at")
        expires_at = datetime.fromisoformat(expiry.replace("Z", "+00:00"))
        if expires_at.tzinfo is None or expires_at <= now:
            raise ValueError("GitHub App returned an expired token or an expiry without a timezone")
        if os.getenv("GITHUB_ACTIONS") == "true":
            print(f"::add-mask::{token}", flush=True)
        self._token = token
        self._expires_at = expires_at
        logger.info("Renewed GitHub App reporting token; expires at %s", expires_at.isoformat())
        return token
