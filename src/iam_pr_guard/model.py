"""Plain data passed between the loader, the rules and the report."""
from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field

SEVERITIES = ("block", "review", "info")


@dataclass(frozen=True)
class Binding:
    """One member holding one role on one project (a flattened IAM binding)."""

    project: str
    environment: str
    role: str
    member: str
    expires: dt.date | None = None
    ticket: str | None = None

    @property
    def key(self):
        # An expiry is an IAM condition, so the same role+member with another expiry is another binding.
        return (self.project, self.role, self.member, self.expires)


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str  # one of SEVERITIES
    message: str
    where: str = ""


@dataclass
class ProjectFile:
    name: str
    project: str | None = None  # set only when the id is valid and matches the file name
    environment: str | None = None
    bindings: list[Binding] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    broken: bool = False  # unreadable, so its bindings are unknown and it stays out of the diff


@dataclass
class Result:
    branch: str
    ticket: str | None
    verdict: str  # PASS | REVIEW | BLOCK
    added: list[Binding]
    removed: list[Binding]
    findings: list[Finding]
