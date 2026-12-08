import datetime as dt
from pathlib import Path

import pytest

from iam_pr_guard.loader import load_policy, parse_file, read_dir

ROOT = Path(__file__).resolve().parents[1]
ENVS = ["dev", "qa", "prod"]
NAME = "acme-prod-sales-gold.yaml"
GOOD = """\
project: acme-prod-sales-gold
environment: prod
bindings:
  - role: roles/bigquery.dataViewer
    members:
      - group:sales-analysts@acme-corp.com
      - user:ana.torres@acme-corp.com
    expires: 2027-01-15
    ticket: RITM0042101
"""


def rules(pf):
    return [f.rule for f in pf.findings]


def test_valid_file_yields_one_binding_per_member():
    pf = parse_file(NAME, GOOD, ENVS)
    assert pf.findings == []
    assert [b.member for b in pf.bindings] == [
        "group:sales-analysts@acme-corp.com",
        "user:ana.torres@acme-corp.com",
    ]
    first = pf.bindings[0]
    assert (first.project, first.environment, first.expires, first.ticket) == (
        "acme-prod-sales-gold", "prod", dt.date(2027, 1, 15), "RITM0042101")


def test_invalid_yaml_marks_the_file_broken():
    pf = parse_file(NAME, "project: [unclosed", ENVS)
    assert pf.broken and rules(pf) == ["SCHEMA-001"]


def test_project_id_must_match_the_file_name():
    pf = parse_file("acme-prod-other.yaml", GOOD, ENVS)
    assert rules(pf) == ["SCHEMA-001"] and "file name" in pf.findings[0].message


def test_unknown_environment_is_rejected():
    pf = parse_file(NAME, GOOD.replace("environment: prod", "environment: production"), ENVS)
    assert rules(pf) == ["SCHEMA-001"]


def test_bad_role_drops_the_entry_and_reports_every_problem():
    text = GOOD.replace("roles/bigquery", "role/bigquery").replace("group:", "grup:")
    pf = parse_file(NAME, text, ENVS)
    assert pf.bindings == [] and rules(pf) == ["SCHEMA-001", "SCHEMA-001"]


def test_bad_member_keeps_the_valid_members():
    pf = parse_file(NAME, GOOD.replace("group:", "grup:"), ENVS)
    assert [b.member for b in pf.bindings] == ["user:ana.torres@acme-corp.com"]
    assert rules(pf) == ["SCHEMA-001"]


def test_entry_without_members_is_rejected():
    text = GOOD.split("    members:")[0]
    pf = parse_file(NAME, text, ENVS)
    assert pf.bindings == [] and rules(pf) == ["SCHEMA-001"]


def test_expiry_with_a_time_is_reduced_to_a_date():
    pf = parse_file(NAME, GOOD.replace("2027-01-15", "2027-01-15T10:30:00"), ENVS)
    assert pf.bindings[0].expires == dt.date(2027, 1, 15)


def test_expiry_that_is_not_a_date_is_rejected():
    pf = parse_file(NAME, GOOD.replace("2027-01-15", "next-month"), ENVS)
    assert pf.bindings == [] and rules(pf) == ["SCHEMA-001"]


def test_duplicate_member_is_kept_once_and_reported():
    text = GOOD.replace("user:ana.torres@acme-corp.com", "group:sales-analysts@acme-corp.com")
    pf = parse_file(NAME, text, ENVS)
    assert len(pf.bindings) == 1 and rules(pf) == ["DUP-001"]


def test_policy_must_define_every_key(tmp_path):
    path = tmp_path / "policy.yaml"
    path.write_text("allowed_domains: [acme-corp.com]\n", encoding="utf-8")
    with pytest.raises(ValueError, match="missing"):
        load_policy(path)


def test_policy_rejects_unknown_keys(tmp_path):
    path = tmp_path / "policy.yaml"
    text = (ROOT / "policy.yaml").read_text(encoding="utf-8") + "max_projectz: 3\n"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(ValueError, match="unknown"):
        load_policy(path)


# --- Found by the reviewer agents (DEVLOG entry 8) -------------------------------------------------


def test_impossible_calendar_date_is_a_schema_problem_not_a_crash():
    pf = parse_file(NAME, GOOD.replace("2027-01-15", "2027-02-29"), ENVS)
    assert pf.broken and rules(pf) == ["SCHEMA-001"]
    assert "range" in pf.findings[0].message  # 3.11-3.13: "out of range"; 3.14: "must be in range 1..28"


def test_file_that_is_not_utf8_is_a_schema_problem_not_a_crash():
    data = ("# Acceso temporal para María\n" + GOOD).encode("cp1252")
    pf = parse_file(NAME, data, ENVS)
    assert pf.broken and rules(pf) == ["SCHEMA-001"]
    assert "UTF-8" in pf.findings[0].message


def test_utf8_bytes_are_accepted():
    pf = parse_file(NAME, ("# Acceso temporal para María\n" + GOOD).encode("utf-8"), ENVS)
    assert pf.findings == [] and len(pf.bindings) == 2


def test_parsed_file_knows_its_project_id():
    assert parse_file(NAME, GOOD, ENVS).project == "acme-prod-sales-gold"


@pytest.mark.parametrize("member", [
    "user:liam.o'brien@acme-corp.com",
    "principal://iam.googleapis.com/projects/123456/locations/global/workloadIdentityPools/ci/subject/repo",
    "principalSet://iam.googleapis.com/locations/global/workforcePools/acme-pool/group/sales-analysts",
    "serviceAccount:etl@partner-proj.iam.gserviceaccount.com",
    "serviceAccount:123456-compute@developer.gserviceaccount.com",
    "serviceAccount:acme-prod-sales-gold.svc.id.goog[airflow/airflow-worker]",  # GKE Workload Identity, older form
])
def test_valid_principal_formats_are_accepted(member):
    pf = parse_file(NAME, GOOD.replace("user:ana.torres@acme-corp.com", member), ENVS)
    assert pf.findings == [] and pf.bindings[-1].member == member


@pytest.mark.parametrize("member", [
    "serviceAccount:dvillanueva.home@gmail.com",  # not a service-account address
    "principalSet://goog/public:all",  # the v2 spelling of allUsers: not a federation pool
])
def test_member_strings_that_only_look_valid_are_rejected(member):
    pf = parse_file(NAME, GOOD.replace("user:ana.torres@acme-corp.com", member), ENVS)
    assert rules(pf) == ["SCHEMA-001"]


def test_unknown_top_level_key_is_reported():
    pf = parse_file(NAME, GOOD + "expires: 2027-01-31\n", ENVS)
    assert rules(pf) == ["SCHEMA-001"] and "'expires'" in pf.findings[0].message


def test_quoted_expiry_gets_a_message_that_names_the_quotes():
    pf = parse_file(NAME, GOOD.replace("2027-01-15", '"2027-01-15"'), ENVS)
    assert rules(pf) == ["SCHEMA-001"] and "quote" in pf.findings[0].message


@pytest.mark.parametrize("name", ["prod/acme-prod-sales-gold.yaml", "acme-prod-sales-gold.YAML", "notes.txt",
                                  "acme-prod-sales-gold.yml"])
def test_files_terraform_would_not_read_are_flagged(name):
    pf = parse_file(name, GOOD, ENVS)
    assert pf.broken and rules(pf) == ["SCHEMA-001"] and "unexpected file" in pf.findings[0].message


def test_read_dir_returns_bytes_for_every_file_including_subfolders(tmp_path):
    (tmp_path / "prod").mkdir()
    (tmp_path / "a.yaml").write_bytes(b"x: 1\n")
    (tmp_path / "prod" / "b.yaml").write_bytes(b"y: 2\n")
    assert read_dir(tmp_path) == {"a.yaml": b"x: 1\n", "prod/b.yaml": b"y: 2\n"}


def test_read_dir_refuses_symbolic_links(tmp_path):
    target = tmp_path / "real.yaml"
    target.write_text("x: 1\n", encoding="utf-8")
    try:
        (tmp_path / "link.yaml").symlink_to(target)
    except OSError:
        pytest.skip("this system cannot create symbolic links")
    with pytest.raises(ValueError, match="symbolic link"):
        read_dir(tmp_path)


@pytest.mark.parametrize(("original", "broken"), [
    ("max_expiry_days: 90", 'max_expiry_days: "90"'),  # a number written as text
    ("allowed_domains: [acme-corp.com]", "allowed_domains: acme-corp.com"),  # a string, not a list
    (r"ticket_branch_pattern: '^feature/(RITM\d{7})-[0-9a-z]+$'", "ticket_branch_pattern: '^feature/RITM'"),  # no group
])
def test_policy_values_must_have_the_right_type(tmp_path, original, broken):
    text = (ROOT / "policy.yaml").read_text(encoding="utf-8")
    assert original in text
    path = tmp_path / "policy.yaml"
    path.write_text(text.replace(original, broken), encoding="utf-8")
    with pytest.raises(ValueError, match=broken.split(":")[0]):
        load_policy(path)



def test_problem_locations_do_not_look_like_issue_references():
    pf = parse_file(NAME, GOOD.replace("roles/bigquery", "role/bigquery"), ENVS)
    assert "#" not in pf.findings[0].where and pf.findings[0].where.endswith("binding 1")


# --- Found by the second round of reviewers (DEVLOG entry 9) -------------------------------------------


def test_merge_keys_are_refused_because_pyyaml_releases_disagree_on_them():
    merged = GOOD.replace("  - role: roles/bigquery.dataViewer\n",
                          "  - <<: [{role: roles/owner}, {role: roles/bigquery.dataViewer}]\n")
    pf = parse_file(NAME, merged, ENVS)
    assert pf.broken and rules(pf) == ["SCHEMA-001"] and "merge" in pf.findings[0].message


def test_deeply_nested_yaml_is_a_schema_problem_not_a_crash():
    pf = parse_file(NAME, GOOD.replace("group:sales-analysts@acme-corp.com", "[" * 2000 + "]" * 2000), ENVS)
    assert pf.broken and rules(pf) == ["SCHEMA-001"]


def test_values_repeated_in_messages_are_shortened():
    # Each alias line repeats the one before ten times: a few hundred bytes of YAML, a million-item value.
    chain = "".join(f"      - &a{k} [{', '.join(['x'] * 10 if k == 0 else [f'*a{k - 1}'] * 10)}]\n" for k in range(6))
    pf = parse_file(NAME, GOOD.replace("      - group:sales-analysts@acme-corp.com\n", chain), ENVS)
    assert rules(pf) and max(len(f.message) for f in pf.findings) < 500


@pytest.mark.parametrize(("original", "broken", "problem"), [
    ("prod_environments: [prod]", "prod_environments: [production]", "prod_environments"),
    ("  - roles/owner\n", "  - role/owner\n", "role/owner"),
])
def test_policy_values_that_could_never_match_are_rejected(tmp_path, original, broken, problem):
    text = (ROOT / "policy.yaml").read_text(encoding="utf-8")
    assert original in text
    path = tmp_path / "policy.yaml"
    path.write_text(text.replace(original, broken), encoding="utf-8")
    with pytest.raises(ValueError, match=problem):
        load_policy(path)
