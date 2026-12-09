"""Render a review result as a pull-request comment (Markdown) or as JSON."""
from __future__ import annotations

import dataclasses
import json
import re
from collections import Counter

from . import __version__
from .model import SEVERITIES, Result

MARKER = "<!-- iam-pr-guard -->"  # lets the workflow find and update its own comment
MAX_ROWS = 50  # rows per table before the rest is summarised
MAX_CHARS = 60_000  # GitHub rejects comments longer than 65,536 characters
MAX_VALUE = 200  # characters kept from any single value taken from the pull request
HEADLINE = {"PASS": "🟢", "REVIEW": "🟡", "BLOCK": "🔴"}
SEVERITY = {"block": "⛔ block", "review": "⚠️ review", "info": "ℹ️ info"}
NEXT_STEP = {
    "PASS": "No policy issues found. An approver still confirms that the change matches the ticket.",
    "REVIEW": "An approver must look at the flagged items before merging.",
    "BLOCK": "Fix the blocking items and push again; this pull request cannot be merged as is.",
}
SAFE = re.compile(r"[\w.@:/+-]+")
_BREAKS = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")  # anything that could start a new Markdown line
_PUNCTUATION = re.compile(r"([\\`*_\[\]|~])")  # links, images, emphasis, code and table cells
# GitHub turns these into mentions, issue links and URLs even after a backslash; a zero-width space stops it.
# GitHub counts only ASCII letters, digits and _ as word characters, so "é@octocat" is still a mention.
_AUTOLINKS = re.compile(r"(?<![A-Za-z0-9_])@(?=\w)|#(?=\w)|(?<=\w):(?=//)|w(?=ww\.)|(?<![A-Za-z0-9_])G(?=H-\d)",
                        re.IGNORECASE)


def _clip(value) -> str:
    text = str(value).encode("utf-8", "backslashreplace").decode("utf-8")  # a lone surrogate cannot be written
    text = _BREAKS.sub(" ", text)
    return text if len(text) <= MAX_VALUE else text[:MAX_VALUE - 1] + "…"


def _text(value) -> str:
    """Untrusted text as inert Markdown: no line breaks, HTML, web links, mentions or emphasis."""
    text = _AUTOLINKS.sub(lambda m: m.group() + "\u200b", _clip(value))
    return _PUNCTUATION.sub(r"\\\1", text).replace("<", "&lt;").replace(">", "&gt;")


def _code(value) -> str:
    value = _clip(value)
    return f"`{value}`" if SAFE.fullmatch(value) else _text(value)


def _shown(findings: list, limit: int) -> list:
    """At most `limit` findings, keeping one of every rule so a long list cannot hide a different problem."""
    first = {}
    for i, f in enumerate(findings):
        first.setdefault(f.rule, i)
    keep = set(sorted(first.values())[:limit])
    for i in range(len(findings)):  # then the rest in report order: block before review before info
        if len(keep) >= limit:
            break
        keep.add(i)
    return [f for i, f in enumerate(findings) if i in keep]


def to_markdown(r: Result) -> str:
    """The pull-request comment, shortened until it fits in one GitHub comment."""
    rows = MAX_ROWS
    md = _render(r, rows)
    while len(md) > MAX_CHARS and rows > 1:
        rows //= 2
        md = _render(r, rows)
    return md


def _render(r: Result, max_rows: int) -> str:
    projects = {b.project for b in r.added + r.removed}
    lines = [
        MARKER,
        f"## {HEADLINE[r.verdict]} IAM PR Guard: {r.verdict}",
        "",
        (f"**Ticket:** {_text(r.ticket or 'none')} · **Branch:** {_code(r.branch)} · **Changes:** "
         f"{len(r.added)} added, {len(r.removed)} removed in {len(projects)} project(s)"),
        "",
    ]
    changes = [("➕ add", b) for b in r.added] + [("➖ remove", b) for b in r.removed]
    if changes:
        lines += ["| Change | Project | Env | Role | Member | Expires |", "|---|---|---|---|---|---|"]
        lines += [f"| {change} | {_code(b.project)} | {_text(b.environment)} | {_code(b.role)} | "
                  f"{_code(b.member)} | {b.expires or '—'} |" for change, b in changes[:max_rows]]
        if len(changes) > max_rows:
            lines.append(f"\n_…and {len(changes) - max_rows} more changes not shown; "
                         "the JSON report has the full list._")
    else:
        lines.append("_No IAM binding changes._")

    lines += ["", "### Findings", ""]
    if r.findings:
        lines += ["| Severity | Rule | Finding |", "|---|---|---|"]
        shown = _shown(r.findings, max_rows)
        lines += [f"| {SEVERITY[f.severity]} | {f.rule} | {_text(f.message)}<br><sub>{_text(f.where)}</sub> |"
                  for f in shown]
        if len(shown) < len(r.findings):
            hidden = Counter(f.rule for f in r.findings) - Counter(f.rule for f in shown)
            counts = ", ".join(f"{rule} ×{n}" for rule, n in sorted(hidden.items()))
            lines.append(f"\n_…and {len(r.findings) - len(shown)} more findings not shown ({counts}); "
                         "the JSON report has the full list._")
    else:
        lines.append("No findings.")
    lines += ["", f"**Next step:** {NEXT_STEP[r.verdict]}", "",
              (f"<sub>iam-pr-guard {__version__} · rules from the base branch policy · "
               "a first-pass check, not an approval</sub>")]
    return "\n".join(lines) + "\n"


def to_json(r: Result) -> str:
    data = dataclasses.asdict(r)
    data["summary"] = {"added": len(r.added), "removed": len(r.removed),
                       **{s: sum(f.severity == s for f in r.findings) for s in SEVERITIES}}
    data["tool"] = f"iam-pr-guard {__version__}"
    return json.dumps(data, indent=2, default=str) + "\n"
