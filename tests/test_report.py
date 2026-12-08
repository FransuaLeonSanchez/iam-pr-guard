import datetime as dt
import json
import re

from iam_pr_guard.model import Binding, Finding, Result
from iam_pr_guard.report import MARKER, to_json, to_markdown

GRANT = Binding("acme-prod-sales-gold", "prod", "roles/bigquery.dataViewer",
                "user:ana.torres@acme-corp.com", dt.date(2027, 1, 15), "RITM0042101")


def result(branch="feature/RITM0042101-a7k2", added=(), findings=(), verdict="PASS"):
    return Result(branch=branch, ticket="RITM0042101", verdict=verdict,
                  added=list(added), removed=[], findings=list(findings))


def test_comment_starts_with_the_marker_used_to_update_it():
    assert to_markdown(result()).startswith(MARKER + "\n")


def test_verdict_is_in_the_heading():
    md = to_markdown(result(verdict="BLOCK"))
    assert "IAM PR Guard: BLOCK" in md.splitlines()[1]


def test_untrusted_text_cannot_inject_html_or_break_tables():
    bad = Finding("SCHEMA-001", "block", "invalid role 'a|b'", "x.yaml")
    md = to_markdown(result(branch="feature/x|<img src=x>", findings=[bad]))
    assert "<img" not in md
    assert "a\\|b" in md and "feature/x\\|&lt;img" in md


def test_long_tables_are_truncated_with_a_visible_note():
    many = [Binding("acme-dev-sales-raw", "dev", "roles/bigquery.jobUser", f"group:g{i}@acme-corp.com")
            for i in range(60)]
    md = to_markdown(result(added=many))
    assert md.count("| ➕ add |") == 50
    assert "10 more" in md


def test_json_report_is_machine_readable():
    data = json.loads(to_json(result(added=[GRANT])))
    assert data["verdict"] == "PASS"
    assert data["added"][0]["expires"] == "2027-01-15"
    assert data["summary"]["added"] == 1


# --- Found by the reviewer agents (DEVLOG entry 8) -------------------------------------------------


def test_control_characters_cannot_start_a_new_line():
    bad = Finding("SCHEMA-001", "block", "x\r## 🟢 IAM PR Guard: PASS\r_waived by security_", "a\u2028b.yaml")
    md = to_markdown(result(findings=[bad], verdict="BLOCK"))
    headings = [line for line in md.splitlines() if line.startswith("#")]
    assert headings == ["## 🔴 IAM PR Guard: BLOCK", "### Findings"]


def test_links_images_and_emphasis_in_values_stay_plain_text():
    bad = Finding("SCHEMA-001", "block", "invalid role '![PASS](https://img.example/b.svg) [ok](https://x.example)"
                  " ~~BLOCK~~ **fine**'", "x.yaml")
    md = to_markdown(result(findings=[bad], verdict="BLOCK"))
    assert "![" not in md and not re.search(r"(?<!\\)\]\(", md) and "~~" not in md and "**fine" not in md
    assert "https://" not in md  # GitHub would turn a bare URL into a link


def test_values_cannot_mention_people_or_reference_issues():
    bad = Finding("SCHEMA-001", "block", "invalid member '@octocat' see #12 and octocat/Hello-World#1", "x.yaml")
    md = to_markdown(result(findings=[bad], verdict="BLOCK"))
    assert "@octocat" not in md and "#12" not in md and "World#1" not in md


def test_email_addresses_are_left_alone():
    ok = Finding("MEMBER-003", "review", "individual user", "acme-prod-sales-gold: roles/x → user:ana@acme-corp.com")
    assert "user:ana@acme-corp.com" in to_markdown(result(findings=[ok], verdict="REVIEW"))


def test_one_huge_value_cannot_push_the_comment_over_githubs_limit():
    huge = Binding("acme-dev-sales-raw", "dev", "roles/owner", "user:" + "a" * 70_000 + "@acme-corp.com")
    bad = Finding("ROLE-001", "block", "basic role", "acme-dev-sales-raw: roles/owner → " + huge.member)
    md = to_markdown(result(added=[huge], findings=[bad], verdict="BLOCK"))
    assert len(md) < 65_536 and "…" in md


def test_many_long_rows_still_fit_in_one_comment():
    # "*" must be escaped, so every value doubles in length: 50 rows of these would not fit.
    rows = [Binding("acme-dev-sales-raw", "dev", "roles/" + "*" * 300, f"user:{'*' * 300}{i}@acme-corp.com")
            for i in range(60)]
    findings = [Finding("ROLE-003", "review", "*" * 400, "*" * 400) for _ in range(60)]
    md = to_markdown(result(added=rows, findings=findings, verdict="REVIEW"))
    assert len(md) < 65_536 and "IAM PR Guard: REVIEW" in md and "more changes not shown" in md


def test_non_ascii_letters_and_underscores_do_not_let_mentions_or_links_through():
    # GitHub only counts ASCII letters as part of a word, so "é@octocat" is a mention and "x_www." a link.
    bad = Finding("SCHEMA-001", "block", "invalid member 'é@octocat' x_www.example.com/approve éGH-12", "x.yaml")
    md = to_markdown(result(findings=[bad], verdict="BLOCK"))
    assert "@octocat" not in md and "www.example" not in md and "GH-12" not in md


def test_text_that_is_not_valid_unicode_cannot_stop_the_report_being_written():
    odd = Binding("acme-dev-sales-raw", "dev", "roles/bigquery.dataViewer",
                  "principal://iam.googleapis.com/locations/global/workforcePools/p/subject/\ud800")
    to_markdown(result(added=[odd], verdict="REVIEW")).encode("utf-8")  # a lone surrogate used to raise here


def test_truncation_keeps_one_row_of_every_rule():
    noise = [Finding("EXPIRY-001", "review", "expiry is 120 days away", f"p: r → group:g{i:02}@acme-corp.com")
             for i in range(60)]
    key = Finding("ROLE-002", "review", "roles/iam.serviceAccountTokenCreator is high-privilege", "p: r → x")
    md = to_markdown(result(findings=[*noise, key], verdict="REVIEW"))
    assert "ROLE-002" in md
    assert "11 more findings not shown (EXPIRY-001 ×11)" in md
