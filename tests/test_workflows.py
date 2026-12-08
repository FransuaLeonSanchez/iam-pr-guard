"""Security properties of the workflows, checked so a later edit cannot quietly drop one."""
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
GUARD = yaml.safe_load((ROOT / ".github" / "workflows" / "iam-pr-guard.yml").read_text(encoding="utf-8"))
STEPS = GUARD["jobs"]["review"]["steps"]
SCRIPT = "\n".join(step.get("run", "") for step in STEPS)


def test_every_action_is_pinned_to_a_full_commit_sha():
    for path in WORKFLOWS:
        uses = re.findall(r"uses:\s*(\S+)", path.read_text(encoding="utf-8"))
        assert uses and all(re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", u) for u in uses), path.name


def test_guard_runs_on_every_pull_request_into_main_and_again_when_its_base_changes():
    trigger = GUARD[True]["pull_request"]  # YAML 1.1 reads the key `on` as True
    assert trigger["branches"] == ["main"] and "paths" not in trigger
    assert {"opened", "synchronize", "reopened", "edited"} <= set(trigger["types"])


def test_guard_token_can_only_read_code_and_comment():
    assert GUARD["permissions"] == {"contents": "read", "pull-requests": "write"}


def test_reviewer_and_policy_come_from_the_base_commit():
    assert 'pip install --quiet "$RUNNER_TEMP/base"' in SCRIPT
    assert '--policy "$RUNNER_TEMP/base/policy.yaml"' in SCRIPT


def test_reports_are_written_outside_the_pull_request_checkout():
    assert '--out-md "$RUNNER_TEMP/report.md" --out-json "$RUNNER_TEMP/report.json"' in SCRIPT


def test_symbolic_links_fail_the_check():
    assert "git ls-files -s | awk '$1 == \"120000\"'" in SCRIPT


def test_gate_fails_closed_when_the_verdict_is_missing_or_unknown():
    gate = STEPS[-1]["run"]
    assert "jq -er .verdict" in gate and "PASS|REVIEW) ;;" in gate


def test_no_expression_is_pasted_into_a_script():
    assert "${{" not in SCRIPT


def test_code_owners_cover_everything_that_decides_a_verdict():
    owners = (ROOT / ".github" / "CODEOWNERS").read_text(encoding="utf-8")
    owned = {line.split()[0] for line in owners.splitlines() if line.strip() and not line.startswith("#")}
    assert {"/.github/", "/src/", "/pyproject.toml", "/policy.yaml"} <= owned


def test_ci_runs_both_sample_sets():
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "--requests samples/requests" in ci and "--requests samples/holdout" in ci


def test_samples_use_a_frozen_copy_of_the_iam_state_so_access_requests_cannot_break_ci():
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert ci.count("--base samples/base") == 2 and "iam/projects" not in ci
