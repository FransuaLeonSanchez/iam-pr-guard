"""Read IAM project files and the review policy, validating their shape."""
from __future__ import annotations

import datetime as dt
import os
import re
import reprlib
from pathlib import Path

import yaml

from .model import Binding, Finding, ProjectFile

PROJECT_ID = re.compile(r"[a-z][a-z0-9-]{4,28}[a-z0-9]")
ROLE = re.compile(r"roles/[A-Za-z0-9_.]+|(projects|organizations)/[a-z0-9-]+/roles/[A-Za-z0-9_.]+")
_EMAIL = r"[A-Za-z0-9._%+'-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"
MEMBER = re.compile(rf"(user|group):{_EMAIL}"
                    r"|serviceAccount:[A-Za-z0-9._%+-]+@(?:[a-z0-9-]+\.)*gserviceaccount\.com"
                    r"|serviceAccount:[a-z][a-z0-9-]{4,28}[a-z0-9]\.svc\.id\.goog\[[a-z0-9.-]+/[a-z0-9.-]+\]"  # GKE pods
                    r"|domain:[A-Za-z0-9.-]+\.[A-Za-z]{2,}|allUsers|allAuthenticatedUsers"
                    r"|principal(?:Set)?://iam\.googleapis\.com/\S+")  # workload and workforce identity pools
TICKET = re.compile(r"RITM\d{7}")
ISO_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
FILE_KEYS = {"project", "environment", "bindings"}
ENTRY_KEYS = {"role", "members", "expires", "ticket"}
POLICY_LISTS = {"environments", "prod_environments", "allowed_domains", "blocked_roles", "review_roles",
                "review_role_keywords", "pre_approved_roles"}
POLICY_LIMITS = {"max_expiry_days", "max_new_bindings", "max_projects"}
POLICY_KEYS = POLICY_LISTS | POLICY_LIMITS | {"ticket_branch_pattern"}
_SHORT = reprlib.Repr()  # repr() with limits: a few lines of YAML aliases can expand to millions of items
_SHORT.maxlevel, _SHORT.maxlist, _SHORT.maxdict, _SHORT.maxstring, _SHORT.maxother = 2, 4, 4, 200, 200


class _Loader(yaml.SafeLoader):
    """safe_load without merge keys (<<): PyYAML 6.0.3 and 6.0.4 disagree on which merged value wins."""

    def flatten_mapping(self, node):
        if any(key.tag == "tag:yaml.org,2002:merge" for key, _ in node.value):
            raise yaml.constructor.ConstructorError(None, None, "merge keys (<<) are not allowed", node.start_mark)
        super().flatten_mapping(node)


def read_dir(folder: Path) -> dict[str, bytes]:
    """Map path (relative to `folder`) -> raw bytes for every file below it; parse_file decides what is valid."""
    if not folder.is_dir() or folder.is_symlink():
        raise ValueError(f"not a folder: {folder}")
    files = {}
    for root, dirs, names in os.walk(folder):  # os.walk does not follow links to folders
        for entry in [*dirs, *names]:
            if Path(root, entry).is_symlink():  # a link could point the review at files the merge will not have
                raise ValueError(f"symbolic link in a project folder: {Path(root, entry)}")
        files.update({Path(root, n).relative_to(folder).as_posix(): Path(root, n).read_bytes() for n in names})
    return dict(sorted(files.items()))


def load_policy(path: Path) -> dict:
    policy = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(policy, dict):
        raise ValueError(f"{path}: the policy must be a mapping")  # noqa: TRY004 - a bad file, reported to the user
    missing, unknown = POLICY_KEYS - policy.keys(), policy.keys() - POLICY_KEYS
    problems = [f"missing keys: {', '.join(sorted(missing))}"] if missing else []
    if unknown:
        problems.append(f"unknown keys: {', '.join(sorted(unknown))}")
    for key in sorted(POLICY_LISTS - missing):
        if not isinstance(policy[key], list) or not all(isinstance(v, str) for v in policy[key]):
            problems.append(f"{key} must be a list of strings")
    for key in sorted(POLICY_LIMITS - missing):
        if type(policy[key]) is not int or policy[key] < 0:  # not a bool, not "90"
            problems.append(f"{key} must be a whole number")
    if "ticket_branch_pattern" not in missing and _groups(policy["ticket_branch_pattern"]) != 1:
        problems.append("ticket_branch_pattern must be a regular expression with one group for the ticket")
    if not problems:  # values of the right type that could never match anything switch a rule off silently
        if not set(policy["prod_environments"]) <= set(policy["environments"]):
            problems.append("prod_environments must be listed in environments")
        roles = [r for key in ("blocked_roles", "review_roles", "pre_approved_roles") for r in policy[key]]
        if not_roles := [r for r in roles if not ROLE.fullmatch(r)]:
            problems.append(f"not a role name: {', '.join(not_roles)}")
    if problems:
        raise ValueError(f"{path}: " + "; ".join(problems))
    return policy


def _groups(pattern) -> int:
    try:
        return re.compile(pattern).groups if isinstance(pattern, str) else -1
    except re.error:
        return -1


def parse_file(name: str, text: str | bytes, environments: list[str]) -> ProjectFile:
    """Validate one project file and flatten it to one Binding per role and member."""
    pf = ProjectFile(name)

    def problem(message, where=name, rule="SCHEMA-001", severity="block"):
        pf.findings.append(Finding(rule, severity, message, where))

    def unreadable(message) -> ProjectFile:
        problem(message)
        pf.broken = True
        return pf

    if "/" in name or not name.endswith(".yaml"):
        return unreadable("unexpected file; each project is one <project-id>.yaml file directly in this folder")
    if isinstance(text, bytes):
        try:
            text = text.decode("utf-8")
        except UnicodeDecodeError as exc:
            return unreadable(f"not UTF-8 text (byte {exc.start}); Terraform reads project files as UTF-8")
    try:
        doc = yaml.load(text, Loader=_Loader)  # a SafeLoader subclass
    except yaml.YAMLError as exc:
        mark, reason = getattr(exc, "problem_mark", None), getattr(exc, "problem", None)
        return unreadable("not valid YAML" + (f" (line {mark.line + 1})" if mark else "")
                          + (f": {reason}" if reason else ""))
    except (ValueError, TypeError, RecursionError) as exc:  # an impossible date such as 2027-02-29, deep nesting
        return unreadable(f"not valid YAML: {exc}")
    if not isinstance(doc, dict) or not isinstance(doc.get("bindings"), list):
        return unreadable("expected a mapping with project, environment and a list of bindings")

    project, env = doc.get("project"), doc.get("environment")
    if not isinstance(project, str) or not PROJECT_ID.fullmatch(project):
        problem(f"invalid project id {_SHORT.repr(project)}")
    elif Path(name).stem != project:
        problem(f"project {_SHORT.repr(project)} does not match the file name")
    else:
        pf.project = project
    for key in sorted(set(doc) - FILE_KEYS, key=str):
        problem(f"unknown key {_SHORT.repr(key)}")
    if env in environments:
        pf.environment = env
    else:
        problem(f"environment must be one of {', '.join(environments)}; got {_SHORT.repr(env)}")

    seen = set()
    for i, entry in enumerate(doc["bindings"], 1):
        where = f"{name}, binding {i}"
        if not isinstance(entry, dict):
            problem("each binding must be a mapping", where)
            continue
        role, members = entry.get("role"), entry.get("members")
        expires, ticket = entry.get("expires"), entry.get("ticket")
        usable = True
        if not isinstance(role, str) or not ROLE.fullmatch(role):
            problem(f"invalid role {_SHORT.repr(role)}", where)
            usable = False
        if not isinstance(members, list) or not members:
            problem("members must be a non-empty list", where)
            usable, members = False, []
        if isinstance(expires, dt.datetime):
            expires = expires.date()
        if isinstance(expires, str) and ISO_DATE.fullmatch(expires):
            problem(f"expires {expires!r} is in quotes, so YAML reads it as text; write the date without quotes",
                    where)
            usable = False
        elif expires is not None and not isinstance(expires, dt.date):
            problem(f"expires must be a date like 2027-01-31; got {_SHORT.repr(expires)}", where)
            usable = False
        if ticket is not None and not (isinstance(ticket, str) and TICKET.fullmatch(ticket)):
            problem(f"invalid ticket {_SHORT.repr(ticket)}", where)
            ticket = None
        for key in sorted(set(entry) - ENTRY_KEYS, key=str):
            problem(f"unknown key {_SHORT.repr(key)}", where)
        for member in members:
            if not isinstance(member, str) or not MEMBER.fullmatch(member):
                problem(f"invalid member {_SHORT.repr(member)}", where)
            elif usable:
                binding = Binding(str(project), str(env), role, member, expires, ticket)
                if binding.key in seen:
                    problem(f"{member} is listed twice for {role}", where, "DUP-001", "info")
                else:
                    seen.add(binding.key)
                    pf.bindings.append(binding)
    return pf
