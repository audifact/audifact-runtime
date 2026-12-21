"""Compare the local second record with itself and with the ledger.

Nothing in the local rows is uploaded. The ledger is asked for a yes or
no on each stored hash, and for whether each saved outcome is recorded
with that row's decision.
"""

from __future__ import annotations

from typing import Protocol

from audifact_runtime.hashing import sha256_hex
from audifact_runtime.local import LocalRecord, UnreadableLocalRow


class HashChecker(Protocol):
    def matches(
        self,
        *,
        agent_public_key: str,
        event_hash: str,
        field: str,
        digest: str,
    ) -> bool | None:
        """True, false, or None when the check did not answer."""


class OutcomeDecisionChecker(Protocol):
    def outcome_decision_matches(
        self,
        *,
        agent_public_key: str,
        outcome_event_hash: str,
        decision_event_hash: str,
    ) -> bool | None:
        """True, false, or None when the check did not answer."""


def compare_records(
    records: list[LocalRecord | UnreadableLocalRow],
    checker: HashChecker,
    outcome_decision_checker: OutcomeDecisionChecker,
) -> list[str]:
    """Lines that do not line up. An empty list means the record lines up."""
    problems: list[str] = []
    outcome_owners: dict[str, str] = {}
    for record in records:
        if isinstance(record, UnreadableLocalRow):
            problems.append(f"the local row {record.name} could not be read")
            continue
        decision = record.decision_event_hash
        decision_digest = sha256_hex(record.decision_bytes)
        outcome_digest = (
            sha256_hex(record.outcome_bytes) if record.outcome_bytes is not None else None
        )
        local_mismatch = decision_digest != record.tool_call_sha256
        if outcome_digest is None:
            if record.result_sha256 or record.outcome_event_hash:
                local_mismatch = True
        elif not record.result_sha256 or outcome_digest != record.result_sha256:
            local_mismatch = True
        if local_mismatch:
            problems.append(
                f"local content no longer matches its stored hash for decision {decision}"
            )
        if record.outcome_bytes is None:
            problems.append(
                f"an outcome is missing from the local record for decision {decision}"
            )
        elif record.outcome_pending:
            problems.append(
                f"an outcome is still waiting to be sent for decision {decision}"
            )
        if (
            record.outcome_decision_event_hash
            and record.outcome_decision_event_hash != decision
        ):
            problems.append(
                f"an outcome is saved with a different decision than {decision}"
            )
        if record.outcome_event_hash:
            owner = outcome_owners.get(record.outcome_event_hash)
            if owner is not None and owner != decision:
                problems.append(
                    f"an outcome is saved with a different decision than {decision}"
                )
            else:
                outcome_owners[record.outcome_event_hash] = decision

        public_key = record.agent_public_key or ""
        if not public_key:
            problems.append(f"the ledger check did not answer for decision {decision}")
        else:
            _ask(
                problems,
                checker,
                agent_public_key=public_key,
                event_hash=decision,
                field="tool_call_sha256",
                digest=decision_digest,
                label=f"decision {decision}",
            )
        if record.outcome_event_hash and outcome_digest is not None:
            if not public_key:
                problems.append(
                    f"the ledger check did not answer for outcome {record.outcome_event_hash}"
                )
                problems.append(
                    f"the outcome decision check did not answer for outcome {record.outcome_event_hash}"
                )
            else:
                _ask(
                    problems,
                    checker,
                    agent_public_key=public_key,
                    event_hash=record.outcome_event_hash,
                    field="result_sha256",
                    digest=outcome_digest,
                    label=f"outcome {record.outcome_event_hash}",
                )
                _ask_outcome_decision(
                    problems,
                    outcome_decision_checker,
                    agent_public_key=public_key,
                    outcome_event_hash=record.outcome_event_hash,
                    decision_event_hash=decision,
                )
    return problems


def _ask(
    problems: list[str],
    checker: HashChecker,
    *,
    agent_public_key: str,
    event_hash: str,
    field: str,
    digest: str,
    label: str,
) -> None:
    try:
        answer = checker.matches(
            agent_public_key=agent_public_key,
            event_hash=event_hash,
            field=field,
            digest=digest,
        )
    except Exception:
        answer = None
    if answer is True:
        return
    if answer is False:
        problems.append(f"the ledger does not match {label}")
        return
    problems.append(f"the ledger check did not answer for {label}")


def _ask_outcome_decision(
    problems: list[str],
    checker: OutcomeDecisionChecker,
    *,
    agent_public_key: str,
    outcome_event_hash: str,
    decision_event_hash: str,
) -> None:
    try:
        answer = checker.outcome_decision_matches(
            agent_public_key=agent_public_key,
            outcome_event_hash=outcome_event_hash,
            decision_event_hash=decision_event_hash,
        )
    except Exception:
        answer = None
    if answer is True:
        return
    if answer is False:
        problems.append(
            f"the ledger records outcome {outcome_event_hash} with a different decision than {decision_event_hash}"
        )
        return
    problems.append(
        f"the outcome decision check did not answer for outcome {outcome_event_hash}"
    )
