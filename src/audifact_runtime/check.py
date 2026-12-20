"""Ask Audifact whether one local hash matches the ledger.

The request is the org API key, the agent public key, the event hash,
the field name, and the hash. Canonical bytes are not sent.
"""

from __future__ import annotations

from typing import Any

import requests


class AudifactHashCheck:
    """POST /events/hash-check. A true or false answer, or no answer."""

    def __init__(self, *, api_key: str, base_url: str, timeout: float):
        self._api_key = api_key
        self._url = base_url.rstrip("/") + "/events/hash-check"
        self._timeout = timeout

    def matches(
        self,
        *,
        agent_public_key: str,
        event_hash: str,
        field: str,
        digest: str,
    ) -> bool | None:
        """True, false, or None when Audifact did not answer."""
        body = request_body(
            agent_public_key=agent_public_key,
            event_hash=event_hash,
            field=field,
            digest=digest,
        )
        try:
            response = requests.post(
                self._url,
                json=body,
                headers={
                    "Accept": "application/json",
                    "X-API-Key": self._api_key,
                },
                timeout=self._timeout,
                allow_redirects=False,
            )
        except requests.RequestException:
            return None
        if response.status_code != 200:
            return None
        try:
            answer = response.json()
        except ValueError:
            return None
        if answer is True or answer is False:
            return answer
        return None


def request_body(
    *,
    agent_public_key: str,
    event_hash: str,
    field: str,
    digest: str,
) -> dict[str, Any]:
    """The only JSON this check sends."""
    return {
        "agent_public_key": agent_public_key,
        "event_hash": event_hash,
        "field": field,
        "hash": digest,
    }
