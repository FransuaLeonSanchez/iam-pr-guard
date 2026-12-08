"""Command line: `iam-pr-guard review` for one pull request, `iam-pr-guard batch` for the samples."""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
import sys
from pathlib import Path

import yaml

from . import __version__
from .loader import load_policy, read_dir
from .model import SEVERITIES
from .report import to_json, to_markdown
from .rules import review

FAILING = {"block": {"BLOCK"}, "review": {"BLOCK", "REVIEW"}, "never": set()}
VERDICTS = ("PASS", "REVIEW", "BLOCK")


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")  # reports contain emoji; Windows pipes default to cp1252
    parser = argparse.ArgumentParser(prog="iam-pr-guard",
                                     description="First-pass review of IAM access-request pull requests.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    one = sub.add_parser("review", help="review one change: base folder vs head folder")
    one.add_argument("--base", type=Path, required=True, help="project files before the change")
    one.add_argument("--head", type=Path, required=True, help="project files after the change")
    one.add_argument("--branch", required=True, help="pull request branch name")
    one.add_argument("--policy", type=Path, required=True, help="policy file from the base branch")
    one.add_argument("--head-policy", type=Path, help="policy file as edited by the pull request")
    one.add_argument("--today", type=dt.date.fromisoformat, default=dt.date.today(),
                     help="evaluation date, YYYY-MM-DD (default: today)")
    one.add_argument("--out-md", type=Path, help="write the Markdown report here instead of stdout")
    one.add_argument("--out-json", type=Path, help="also write a JSON report")
    one.add_argument("--fail-on", choices=FAILING, default="block",
                     help="verdicts that make the exit code 1 (default: block)")

    many = sub.add_parser("batch", help="review every sample request in a folder")
    many.add_argument("--base", type=Path, required=True, help="current project files")
    many.add_argument("--requests", type=Path, required=True, help="folder of request folders")
    many.add_argument("--policy", type=Path, required=True, help="policy file")
    many.add_argument("--out", type=Path, required=True, help="where to write reports and the summary")

    args = parser.parse_args(argv)
    try:
        policy = load_policy(args.policy)
        return _review(args, policy) if args.command == "review" else _batch(args, policy)
    except (OSError, ValueError, yaml.YAMLError) as exc:
        print(f"iam-pr-guard: error: {exc}", file=sys.stderr)
        return 2


def _review(args, policy: dict) -> int:
    policy_changed = args.head_policy is not None and (
        not args.head_policy.is_file() or args.head_policy.read_bytes() != args.policy.read_bytes())
    result = review(read_dir(args.base), read_dir(args.head), args.branch, policy, args.today, policy_changed,
                    _policy_error(args.head_policy) if policy_changed else None)
    markdown = to_markdown(result)
    if args.out_json:
        args.out_json.write_text(to_json(result), encoding="utf-8")
    if args.out_md:
        args.out_md.write_text(markdown, encoding="utf-8")
        print(f"{result.verdict}: {len(result.added)} added, {len(result.removed)} removed, "
              f"{len(result.findings)} finding(s)")
    else:
        print(markdown, end="")
    return int(result.verdict in FAILING[args.fail_on])


def _policy_error(path: Path) -> str | None:
    """Why the policy edited by the pull request would not load, or None if it loads."""
    try:
        load_policy(path)
    except (OSError, ValueError, yaml.YAMLError, RecursionError) as exc:
        return str(exc)
    return None


def _request(folder: Path) -> dict:
    """Read request.yaml and check the types the review relies on."""
    request = yaml.safe_load((folder / "request.yaml").read_text(encoding="utf-8"))
    if not isinstance(request, dict):
        raise ValueError("request.yaml must be a mapping")  # noqa: TRY004 - a bad file, reported to the user
    missing = {"title", "branch", "submitted"} - request.keys()
    problems = [f"missing keys: {', '.join(sorted(missing))}"] if missing else []
    for key in ("title", "branch"):
        if not isinstance(request.get(key, ""), str):
            problems.append(f"{key} must be text")
    if "submitted" in request and type(request["submitted"]) is not dt.date:  # a datetime is a date subclass
        problems.append("submitted must be a date written YYYY-MM-DD, without quotes or a time")
    if request.get("expect", "PASS") not in VERDICTS:
        problems.append(f"expect must be one of {', '.join(VERDICTS)}")
    rules = request.get("expected_rules", [])
    if not isinstance(rules, list) or not all(isinstance(rule, str) for rule in rules):
        problems.append("expected_rules must be a list of rule ids")
    if problems:
        raise ValueError("request.yaml: " + "; ".join(problems))
    return request


def _batch(args, policy: dict) -> int:
    """Each request folder holds request.yaml and the project files it changes (overlaid on --base)."""
    base = read_dir(args.base)
    args.out.mkdir(parents=True, exist_ok=True)
    rows = []
    for folder in sorted(p for p in args.requests.iterdir() if p.is_dir()):
        try:
            request = _request(folder)
            result = review(base, {**base, **read_dir(folder / "projects")}, request["branch"], policy,
                            request["submitted"])
        except (ValueError, yaml.YAMLError) as exc:
            raise ValueError(f"{folder}: {exc}") from exc
        (args.out / f"{folder.name}.md").write_text(to_markdown(result), encoding="utf-8")
        rules = " ".join(sorted({f.rule for f in result.findings}))
        expected_rules = request.get("expected_rules")
        expected_rules = None if expected_rules is None else " ".join(sorted(expected_rules))
        expected = request.get("expect", "")
        wrong = (expected and result.verdict != expected) or expected_rules not in (None, rules)
        rows.append({"request": folder.name, "title": request["title"], "branch": request["branch"],
                     "expected": expected, "verdict": result.verdict,
                     "added": len(result.added), "removed": len(result.removed),
                     **{s: sum(f.severity == s for f in result.findings) for s in SEVERITIES},
                     "rules": rules, "expected_rules": expected_rules,
                     "check": "MISMATCH" if wrong else "ok" if expected or expected_rules is not None else ""})
    if not rows:
        raise ValueError(f"no request folders in {args.requests}")

    (args.out / "summary.json").write_text(json.dumps(rows, indent=2) + "\n", encoding="utf-8")
    with open(args.out / "summary.csv", "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)

    name_width = max(len("request"), *(len(row["request"]) for row in rows))
    rules_width = max(len("rules"), *(len(row["rules"] or "-") for row in rows))
    print(f"{'request':<{name_width}} {'verdict':<7} {'+':>3} {'-':>3}  {'rules':<{rules_width}}  expected")
    for row in rows:
        print(f"{row['request']:<{name_width}} {row['verdict']:<7} {row['added']:>3} {row['removed']:>3}  "
              f"{row['rules'] or '-':<{rules_width}}  {row['check']}")
    return int(any(row["check"] == "MISMATCH" for row in rows))
