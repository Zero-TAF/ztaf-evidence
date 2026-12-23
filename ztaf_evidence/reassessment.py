"""Append-only reassessment signal ledger for immutable AVA snapshots.

Signals record reasons to revalidate continued use. They never mutate an AVA,
rewrite a decision record, or establish that a vulnerability is exploitable.
"""
from __future__ import annotations

import copy
import hashlib
import json
from typing import Optional

from .assessments import AssessmentRegistry, AssessmentError

SIGNAL_HASH_PREFIX = "zt-signal-sha256:"
GENESIS = "zt-signal-genesis"


def canonical_bytes(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def signal_content_hash(signal: dict) -> str:
    content = {key: value for key, value in signal.items() if key != "event_hash"}
    return SIGNAL_HASH_PREFIX + hashlib.sha256(canonical_bytes(content)).hexdigest()


class ReassessmentSignalError(Exception):
    """Raised when a reassessment signal cannot be safely retained."""


class ReassessmentSignalLedger:
    """Append-only, hash-chained signals bound to exact AVA snapshots."""

    def __init__(self):
        self._events: list[dict] = []

    def record_signal(self, registry: AssessmentRegistry, signal: dict) -> dict:
        if not isinstance(registry, AssessmentRegistry):
            raise ReassessmentSignalError("an AssessmentRegistry is required")
        if not isinstance(signal, dict):
            raise ReassessmentSignalError("signal must be a JSON object")

        candidate = copy.deepcopy(signal)
        required = {"signal_id", "ava_id", "ava_hash", "trigger_type",
                    "observed_at", "source_ref"}
        missing = sorted(required - set(candidate))
        if missing:
            raise ReassessmentSignalError(f"signal missing required fields: {missing}")
        for field in required:
            if not isinstance(candidate.get(field), str) or not candidate[field].strip():
                raise ReassessmentSignalError(f"{field} must be a non-empty string")
        if any(event["signal_id"] == candidate["signal_id"] for event in self._events):
            raise ReassessmentSignalError(f"duplicate signal_id: {candidate['signal_id']}")

        artifact = registry.get(candidate["ava_id"])
        if artifact is None:
            raise ReassessmentSignalError("referenced AVA snapshot does not exist")
        if artifact.get("artifact_hash") != candidate["ava_hash"]:
            raise ReassessmentSignalError("signal AVA hash does not match the registered snapshot")

        previous = self._events[-1]["event_hash"] if self._events else GENESIS
        candidate["previous_event_hash"] = previous
        supplied = candidate.get("event_hash")
        computed = signal_content_hash(candidate)
        if supplied is not None and supplied != computed:
            raise ReassessmentSignalError("event_hash does not match canonical signal content")
        candidate["event_hash"] = computed
        self._events.append(candidate)
        return copy.deepcopy(candidate)

    def signals_for(self, ava_id: str, ava_hash: str) -> list[dict]:
        """Return signals for one exact snapshot; never resolves a mutable 'latest' alias."""
        return copy.deepcopy([
            event for event in self._events
            if event["ava_id"] == ava_id and event["ava_hash"] == ava_hash
        ])

    def continued_use_status(self, ava_id: str, ava_hash: str) -> str:
        """Report signal presence, not an overall currency or permission decision."""
        return ("reassessment_required" if self.signals_for(ava_id, ava_hash)
                else "no_reassessment_signal_recorded")

    def export(self) -> dict:
        return {
            "zt_reassessment_signal_ledger_version": "0.1.0",
            "events": copy.deepcopy(self._events),
            "head": {
                "event_count": len(self._events),
                "last_event_hash": self._events[-1]["event_hash"] if self._events else None,
            },
        }

    def verify(self) -> tuple[bool, Optional[str]]:
        seen = set()
        previous = GENESIS
        for index, event in enumerate(self._events):
            if event.get("signal_id") in seen:
                return False, f"duplicate signal_id at index {index}"
            if event.get("previous_event_hash") != previous:
                return False, f"previous_event_hash mismatch at index {index}"
            if event.get("event_hash") != signal_content_hash(event):
                return False, f"event hash mismatch at index {index}"
            seen.add(event.get("signal_id"))
            previous = event["event_hash"]
        return True, None

    @staticmethod
    def verify_export(exported: dict) -> tuple[bool, Optional[str]]:
        if not isinstance(exported, dict):
            return False, "ledger export must be an object"
        events = exported.get("events")
        if not isinstance(events, list):
            return False, "ledger events must be an array"
        ledger = ReassessmentSignalLedger()
        ledger._events = copy.deepcopy(events)
        ok, reason = ledger.verify()
        if not ok:
            return False, reason
        head = exported.get("head")
        if not isinstance(head, dict):
            return False, "ledger head must be an object"
        if head.get("event_count") != len(events):
            return False, "head event_count mismatch"
        expected_last = events[-1]["event_hash"] if events else None
        if head.get("last_event_hash") != expected_last:
            return False, "head last_event_hash mismatch"
        return True, None
