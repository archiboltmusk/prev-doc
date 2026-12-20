"""Pluggable ABDM/ABHA gateway adapter (L8: offline-first degradation).

When ABDM gateway credentials are absent or the gateway is unavailable, events
stay safely anchored in the local SQLite/Postgres outbox without blocking OPDs.
"""

import os
from typing import Any, Dict


class ABDMAdapter:
    def __init__(self) -> None:
        self.gateway_url = os.getenv("ABDM_GATEWAY_URL", "").strip()
        self.client_id = os.getenv("ABDM_CLIENT_ID", "").strip()

    @property
    def is_live(self) -> bool:
        return bool(self.gateway_url and self.client_id)

    def sync_event_anchor(self, event_hash: str, patient_token: str) -> Dict[str, Any]:
        if not self.is_live:
            return {"status": "queued_local", "adapter": "local_outbox", "event_hash": event_hash}
        return {"status": "pending_remote_dispatch", "adapter": "abdm_hip", "event_hash": event_hash}

    def sync_consent_artefact(self, consent_id: str, abdm_artefact_id: str | None) -> Dict[str, Any]:
        if not self.is_live or not abdm_artefact_id:
            return {"status": "queued_local", "adapter": "local_outbox", "consent_id": consent_id}
        return {"status": "linked", "adapter": "abdm_consent", "abdm_artefact_id": abdm_artefact_id}
