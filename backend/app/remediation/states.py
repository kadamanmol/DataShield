"""Remediation states, who may change them, and what each change does to the finding.

Pure: no database, so the unit tests run it directly.

  open                  nobody is on it yet
  in_progress           someone is fixing it
  fixed_pending_verify  someone says it is fixed; the next scan decides
  verified              a scan no longer produced the finding (set by scans only)
  dismissed             accepted risk, false positive or other (needs a reason); the finding
                        is suppressed while dismissed and open again when reopened

People (owners and admins, or the remediation's assignee) move between the states below;
only a scan sets verified, and a scan moves verified back to open when the finding returns:

  open, in_progress, fixed_pending_verify  -> each other, or dismissed
  verified                                 -> open (reopen by hand)
  dismissed                                -> open or in_progress (the finding reopens)
"""

from dataclasses import dataclass

STATES = ("open", "in_progress", "fixed_pending_verify", "verified", "dismissed")
DISMISS_REASONS = ("accepted_risk", "false_positive", "other")
ACTIVE = ("open", "in_progress", "fixed_pending_verify")
# A scan that no longer produces the finding verifies these (open ones stay open: nobody said
# they fixed anything).
VERIFY_FROM = ("in_progress", "fixed_pending_verify")
MANAGER_ROLES = ("owner", "admin")
NOTE_MAX = 2000

_BY_PEOPLE: dict[str, tuple[str, ...]] = {
    "open": ("in_progress", "fixed_pending_verify", "dismissed"),
    "in_progress": ("open", "fixed_pending_verify", "dismissed"),
    "fixed_pending_verify": ("open", "in_progress", "dismissed"),
    "verified": ("open",),
    "dismissed": ("open", "in_progress"),
}


class ChangeError(ValueError):
    """A change a person may not make. status is the HTTP status to answer with."""

    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


@dataclass(frozen=True)
class Outcome:
    state: str
    dismissed_reason: str | None
    # What the change does to the finding: "suppressed", "open" or None (left alone).
    finding_status: str | None


def may_change(role: str, user_id: object, assignee_id: object | None) -> bool:
    """Owners and admins change any remediation; anyone else only one assigned to them."""
    return role in MANAGER_ROLES or (assignee_id is not None and assignee_id == user_id)


def may_assign(role: str) -> bool:
    return role in MANAGER_ROLES


def transition(
    current: str | None,
    wanted: str | None,
    reason: str | None,
    current_reason: str | None = None,
) -> Outcome:
    """Check one state change (current None = the remediation is being created as open).

    wanted None keeps the state. A reason is needed to dismiss and refused otherwise; a
    remediation that stays dismissed keeps its reason unless a new one is given."""
    start = current or "open"
    target = wanted or start
    if target not in STATES:
        raise ChangeError(422, "Unknown state")
    if reason is not None and reason not in DISMISS_REASONS:
        raise ChangeError(422, "Unknown dismiss reason")
    if target == "verified" and start != "verified":
        raise ChangeError(422, "Only a scan can verify a fix")
    if target != start and target not in _BY_PEOPLE[start]:
        raise ChangeError(422, f"Can't go from {start} to {target}")
    if target == "dismissed":
        if reason is None and start != "dismissed":
            raise ChangeError(422, "Dismissing needs a reason")
        if start == "dismissed":
            return Outcome("dismissed", reason or current_reason, None)
        return Outcome("dismissed", reason, "suppressed")
    if reason is not None:
        raise ChangeError(422, "A reason is only for dismissing")
    return Outcome(target, None, "open" if start == "dismissed" else None)


def clean_note(note: str | None) -> str | None:
    """Plain text up to NOTE_MAX characters; no control characters but tab and new lines.
    An empty note clears it."""
    if note is None:
        return None
    if len(note) > NOTE_MAX:
        raise ChangeError(422, f"A note is at most {NOTE_MAX} characters")
    if any((ord(c) < 32 and c not in "\t\n\r") or ord(c) == 127 for c in note):
        raise ChangeError(422, "A note can't hold control characters")
    return note if note.strip() else None
