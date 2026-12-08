import json
from pathlib import Path

import pytest

from iam_pr_guard.cli import main

ROOT = Path(__file__).resolve().parents[1]
POLICY = str(ROOT / "policy.yaml")
BASE = "project: acme-dev-sales-raw\nenvironment: dev\nbindings: []\n"
OWNER = BASE.replace("bindings: []", "bindings:\n  - role: roles/owner\n    members:\n"
                     "      - group:data-engineering@acme-corp.com")


def folder(path, text):
    path.mkdir()
    (path / "acme-dev-sales-raw.yaml").write_text(text, encoding="utf-8")
    return str(path)


def review_args(tmp_path, head_text, *extra):
    return ["review", "--base", folder(tmp_path / "base", BASE),
            "--head", folder(tmp_path / "head", head_text),
            "--branch", "feature/RITM0042101-a7k2", "--policy", POLICY, "--today", "2026-12-10", *extra]


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def test_blocking_verdict_fails_the_check(tmp_path):
    out = tmp_path / "report.json"
    assert main(review_args(tmp_path, OWNER, "--out-json", str(out))) == 1
    assert read_json(out)["verdict"] == "BLOCK"


def test_fail_on_never_reports_without_failing(tmp_path):
    assert main(review_args(tmp_path, OWNER, "--fail-on", "never")) == 0


def test_fail_on_review_also_fails_for_review_verdicts(tmp_path):
    viewer = OWNER.replace("roles/owner", "roles/viewer")
    assert main(review_args(tmp_path, viewer, "--fail-on", "review")) == 1


def test_markdown_report_is_written_to_a_file(tmp_path):
    out = tmp_path / "report.md"
    main(review_args(tmp_path, OWNER, "--out-md", str(out)))
    assert "ROLE-001" in out.read_text(encoding="utf-8")


def test_policy_edited_by_the_pr_is_flagged(tmp_path):
    edited = tmp_path / "policy.yaml"
    edited.write_text(Path(POLICY).read_text(encoding="utf-8").replace("max_projects: 3", "max_projects: 99"),
                      encoding="utf-8")
    out = tmp_path / "report.json"
    main(review_args(tmp_path, BASE, "--head-policy", str(edited), "--out-json", str(out)))
    assert [f["rule"] for f in read_json(out)["findings"]] == ["POLICY-001"]


def test_policy_deleted_by_the_pr_is_flagged(tmp_path):
    out = tmp_path / "report.json"
    main(review_args(tmp_path, BASE, "--head-policy", str(tmp_path / "gone.yaml"), "--out-json", str(out)))
    assert [(f["rule"], f["severity"]) for f in read_json(out)["findings"]] == [("POLICY-001", "block")]


def test_policy_edit_that_would_break_every_later_review_blocks(tmp_path):
    edited = tmp_path / "policy.yaml"
    edited.write_text(Path(POLICY).read_text(encoding="utf-8").replace("prod_environments: [prod]",
                                                                         "prod_environments: [production]"),
                      encoding="utf-8")
    out = tmp_path / "report.json"
    assert main(review_args(tmp_path, BASE, "--head-policy", str(edited), "--out-json", str(out))) == 1
    assert [(f["rule"], f["severity"]) for f in read_json(out)["findings"]] == [("POLICY-001", "block")]


def test_missing_policy_is_a_usage_error(tmp_path):
    args = review_args(tmp_path, BASE)
    args[args.index("--policy") + 1] = str(tmp_path / "missing.yaml")
    assert main(args) == 2


def test_impossible_expiry_date_is_a_blocking_finding_not_a_crash(tmp_path):
    out = tmp_path / "report.json"
    bad_date = OWNER.replace("roles/owner", "roles/viewer") + "    expires: 2027-02-29\n"
    assert main(review_args(tmp_path, bad_date, "--out-json", str(out))) == 1
    assert [f["rule"] for f in read_json(out)["findings"]] == ["SCHEMA-001"]


REQUEST = "title: Read access\nbranch: feature/RITM0042101-a7k2\nsubmitted: 2026-12-10\n"


def run_batch(tmp_path, request_text, name="r1"):
    request = tmp_path / "requests" / name
    (request / "projects").mkdir(parents=True)
    (request / "request.yaml").write_text(request_text, encoding="utf-8")
    return main(["batch", "--base", folder(tmp_path / "base", BASE), "--requests", str(tmp_path / "requests"),
                 "--policy", POLICY, "--out", str(tmp_path / "out")])


@pytest.mark.parametrize("request_text", [
    "- title\n- branch\n- submitted\n",
    REQUEST.replace("2026-12-10", "'2026-12-10'"),
    REQUEST.replace("2026-12-10", "2026-12-10T09:30:00"),
    REQUEST.replace("2026-12-10", "2026-02-30"),
    REQUEST.replace("feature/RITM0042101-a7k2", "12345"),
    REQUEST + "expect: OK\n",
    REQUEST + "expected_rules: ROLE-001\n",
    REQUEST.replace("Read access", "2026-12-10"),
], ids=["list", "quoted-date", "datetime", "impossible-date", "number-branch", "unknown-verdict", "rules-not-list",
        "date-title"])
def test_malformed_request_is_a_usage_error_that_names_the_request(tmp_path, capsys, request_text):
    assert run_batch(tmp_path, request_text, name="r1-malformed") == 2
    assert "r1-malformed" in capsys.readouterr().err


def test_batch_flags_findings_that_differ_from_the_expected_rules(tmp_path, capsys):
    assert run_batch(tmp_path, REQUEST + "expect: PASS\nexpected_rules: [ROLE-001]\n") == 1
    assert "MISMATCH" in capsys.readouterr().out


def test_batch_table_stays_aligned_for_long_request_names(tmp_path, capsys):
    run_batch(tmp_path, REQUEST, name="r1-" + "long-name-" * 4)
    header, row = capsys.readouterr().out.splitlines()[:2]
    assert header.index("verdict") == row.index("PASS")


def test_sample_requests_get_their_expected_verdicts(tmp_path):
    code = main(["batch", "--base", str(ROOT / "iam" / "projects"),
                 "--requests", str(ROOT / "samples" / "requests"), "--policy", POLICY, "--out", str(tmp_path)])
    rows = read_json(tmp_path / "summary.json")
    assert code == 0 and len(rows) == 10
    assert [r["verdict"] for r in rows] == [r["expected"] for r in rows]
    assert (tmp_path / "summary.csv").exists() and (tmp_path / "03-owner-external-prod.md").exists()
