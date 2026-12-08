"""Compare the base and head IAM state of a pull request and apply the review policy."""
from __future__ import annotations

import datetime as dt
import re

from .loader import TICKET, parse_file
from .model import SEVERITIES, Binding, Finding, Result

PUBLIC = {"allUsers", "allAuthenticatedUsers"}


def review(base: dict[str, str | bytes], head: dict[str, str | bytes], branch: str, policy: dict,
           today: dt.date, policy_changed: bool = False, policy_error: str | None = None) -> Result:
    """Review one pull request. `base` and `head` map file name -> file content.

    `policy_error` says why the policy edited by the pull request would not load, if it would not.
    """
    envs = policy["environments"]
    old = {name: parse_file(name, text, envs) for name, text in base.items()}
    new = {name: parse_file(name, text, envs) for name, text in head.items()}

    # Only files this pull request touched are re-validated.
    changed = {name for name in new if base.get(name) != head[name]}
    touched = changed or base.keys() - head.keys() or policy_changed
    findings = [f for name in sorted(changed) for f in new[name].findings]
    broken = {name for name, pf in new.items() if pf.broken}
    before = {b.key: b for name, pf in old.items() if name not in broken for b in pf.bindings}
    after = {b.key: b for pf in new.values() for b in pf.bindings}
    added = sorted((after[k] for k in after.keys() - before.keys()), key=_order)
    removed = sorted((before[k] for k in before.keys() - after.keys()), key=_order)

    match = re.fullmatch(policy["ticket_branch_pattern"], branch)
    ticket = match.group(1) if match else None
    if not ticket and touched:  # a pull request that changes no IAM file (code, docs) is not an access request
        findings.append(Finding("TICKET-001", "block", _branch_problem(branch), "branch"))
    if policy_error:
        findings.append(Finding("POLICY-001", "block", "the edited policy does not load, so every later review "
                                f"would fail: {policy_error}", "policy.yaml"))
    elif policy_changed:
        findings.append(Finding("POLICY-001", "review", "this pull request edits the review policy; "
                                "it was checked with the policy from the base branch", "policy.yaml"))
    # Environments are compared per project id, so renaming a file cannot hide a relabel.
    was, now = _environments(old.values()), _environments(new.values())
    for project in sorted(was.keys() & now.keys()):
        if was[project] != now[project]:
            findings.append(Finding("ENV-001", "review", f"environment changes from {was[project]} to "
                                    f"{now[project]}; later requests for this project will be judged as "
                                    f"{now[project]}", project))
    # A new project's label is unverified, and deleting a prod project then adding it back as dev is a relabel.
    for project in sorted(pf.project for name, pf in new.items() if name not in base and pf.project in now):
        findings.append(Finding("ENV-001", "review", f"new project file declared as {now[project]}; later "
                                f"requests for this project will be judged as {now[project]}", project))

    # A grant added in the same pull request as a relabel is judged by the stricter environment.
    prod = {p for p, env in [*was.items(), *now.items()] if env in policy["prod_environments"]}
    known = {pf.project for pf in old.values() if pf.project}  # a project file added by this PR vouches for nothing
    for b in added:
        findings += [Finding(rule, severity, message, _where(b))
                     for rule, severity, message in _check(b, policy, today, ticket, b.project in prod, known)]

    projects = {b.project for b in added + removed}
    if len(added) > policy["max_new_bindings"] or len(projects) > policy["max_projects"]:
        findings.append(Finding(
            "SCOPE-001", "review",
            f"{len(added)} new bindings, changes in {len(projects)} projects; one request should stay within "
            f"{policy['max_new_bindings']} new bindings and {policy['max_projects']} projects", "pull request"))
    findings += [Finding("REMOVE-001", "info", "access removed; confirm it matches the request", _where(b))
                 for b in removed]

    findings.sort(key=lambda f: (SEVERITIES.index(f.severity), f.rule, f.where))
    severities = {f.severity for f in findings}
    verdict = "BLOCK" if "block" in severities else "REVIEW" if "review" in severities else "PASS"
    return Result(branch, ticket, verdict, added, removed, findings)


def _environments(files) -> dict[str, str]:
    return {pf.project: pf.environment for pf in files if pf.project and pf.environment}


def _branch_problem(branch: str) -> str:
    named = TICKET.search(branch)
    if named:
        return (f"branch {branch!r} names {named.group()} but does not match the branch pattern; expected "
                "something like feature/RITM0012345-a1b2 (lowercase letters and digits after the hyphen)")
    return f"branch {branch!r} does not name a request ticket; expected something like feature/RITM0012345-a1b2"


def _check(b: Binding, policy: dict, today: dt.date, ticket: str | None, in_prod: bool, known: set):
    """Yield (rule, severity, message) for one new binding."""
    kind, _, identity = b.member.partition(":")
    domain = identity.rsplit("@", 1)[-1].lower()
    if b.role in policy["blocked_roles"]:
        yield "ROLE-001", "block", f"{b.role} is a basic role; request a predefined role scoped to the need"
    elif b.role in policy["review_roles"] or any(k.lower() in b.role.lower()
                                                 for k in policy["review_role_keywords"]):
        yield "ROLE-002", "review", f"{b.role} is high-privilege (privilege escalation or broad access)"
    elif b.role not in policy["pre_approved_roles"]:
        yield "ROLE-003", "review", f"{b.role} is not pre-approved; check it is the narrowest role for the need"
    if b.member in PUBLIC:
        yield "MEMBER-001", "block", f"{b.member} would make the resource public"
    elif kind in ("user", "group", "domain") and domain not in {d.lower() for d in policy["allowed_domains"]}:
        yield "MEMBER-002", "block", f"{domain} is not an allowed domain"
    elif kind == "domain":
        yield "MEMBER-004", "review", f"grants access to every account in {domain}; prefer a group"
    elif kind in ("principal", "principalSet") or ".svc.id.goog[" in identity:  # GKE: PROJECT.svc.id.goog[ns/sa]
        yield "MEMBER-005", "review", "identity from a workload or workforce pool; check the pool and what it matches"
    elif kind == "serviceAccount" and domain.removesuffix(".iam.gserviceaccount.com") not in known:
        yield "MEMBER-005", "review", f"service account from outside this repository's projects ({domain})"
    if kind == "user" and in_prod and b.expires is None:
        yield ("MEMBER-003", "review",
               "individual user in production without an expiry; prefer a group or temporary access")
    if b.expires is not None:
        days = (b.expires - today).days
        if days < 0:
            yield "EXPIRY-001", "block", f"expiry {b.expires} is already in the past"
        elif days > policy["max_expiry_days"]:
            yield "EXPIRY-001", "review", f"expiry is {days} days away; the limit is {policy['max_expiry_days']}"
    if ticket and b.ticket and b.ticket != ticket:
        yield "TICKET-002", "review", f"binding cites {b.ticket} but the branch is for {ticket}"


def _where(b: Binding) -> str:
    return f"{b.project}: {b.role} → {b.member}"


def _order(b: Binding):
    return (b.project, b.role, b.member, b.expires or dt.date.min)
