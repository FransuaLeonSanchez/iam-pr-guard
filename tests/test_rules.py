import datetime as dt
from pathlib import Path

import pytest
import yaml

from iam_pr_guard.loader import load_policy
from iam_pr_guard.rules import review

ROOT = Path(__file__).resolve().parents[1]
POLICY = load_policy(ROOT / "policy.yaml")
TODAY = dt.date(2026, 12, 10)
BRANCH = "feature/RITM0042101-a7k2"
EXISTING = {"role": "roles/bigquery.dataViewer", "members": ["group:sales-analysts@acme-corp.com"]}


def files(*entries, env="prod", name="acme-prod-sales-gold"):
    doc = {"project": name, "environment": env, "bindings": [EXISTING, *entries]}
    return {f"{name}.yaml": yaml.safe_dump(doc, sort_keys=False)}


def grant(role, member, **extra):
    return {"role": role, "members": [member], **extra}


def run(*entries, env="prod", branch=BRANCH, **kwargs):
    return review(files(env=env), files(*entries, env=env), branch, POLICY, TODAY, **kwargs)


def rules(result):
    return sorted({f.rule for f in result.findings})


def test_group_read_access_passes():
    r = run(grant("roles/bigquery.dataViewer", "group:bi-developers@acme-corp.com"))
    assert (r.verdict, r.findings, len(r.added), r.ticket) == ("PASS", [], 1, "RITM0042101")


def test_branch_without_ticket_blocks():
    r = run(grant("roles/bigquery.dataViewer", "group:bi-developers@acme-corp.com"), branch="fix-access")
    assert (r.verdict, rules(r), r.ticket) == ("BLOCK", ["TICKET-001"], None)


def test_basic_role_blocks():
    r = run(grant("roles/owner", "group:bi-developers@acme-corp.com"))
    assert (r.verdict, rules(r)) == ("BLOCK", ["ROLE-001"])


@pytest.mark.parametrize("role", [
    "roles/iam.serviceAccountTokenCreator",  # listed in review_roles
    "roles/storage.admin",                   # matched by the "admin" keyword
    "roles/compute.instanceAdmin.v1",        # keyword match is case-insensitive
])
def test_high_privilege_roles_need_review(role):
    r = run(grant(role, "group:bi-developers@acme-corp.com"))
    assert (r.verdict, rules(r)) == ("REVIEW", ["ROLE-002"])


def test_role_outside_the_pre_approved_list_needs_review():
    r = run(grant("roles/pubsub.publisher", "group:bi-developers@acme-corp.com"))
    assert (r.verdict, rules(r)) == ("REVIEW", ["ROLE-003"])


def test_grant_to_a_whole_allowed_domain_needs_review():
    r = run(grant("roles/bigquery.dataViewer", "domain:acme-corp.com"))
    assert (r.verdict, rules(r)) == ("REVIEW", ["MEMBER-004"])


@pytest.mark.parametrize("member", ["allUsers", "allAuthenticatedUsers"])
def test_public_principals_block(member):
    r = run(grant("roles/storage.objectViewer", member))
    assert (r.verdict, rules(r)) == ("BLOCK", ["MEMBER-001"])


@pytest.mark.parametrize("member", ["user:someone@gmail.com", "group:Partners@Other-Corp.com",
                                   "domain:gmail.com"])
def test_identity_outside_allowed_domains_blocks(member):
    r = run(grant("roles/bigquery.dataViewer", member, expires=dt.date(2027, 1, 10)))
    assert (r.verdict, rules(r)) == ("BLOCK", ["MEMBER-002"])


def test_domain_check_ignores_case():
    r = run(grant("roles/bigquery.dataViewer", "group:BI-Developers@ACME-Corp.com"))
    assert r.verdict == "PASS"


def test_prod_user_without_expiry_needs_review():
    r = run(grant("roles/bigquery.dataViewer", "user:ana.torres@acme-corp.com"))
    assert (r.verdict, rules(r)) == ("REVIEW", ["MEMBER-003"])


def test_dev_user_without_expiry_passes():
    r = run(grant("roles/bigquery.dataViewer", "user:ana.torres@acme-corp.com"), env="dev")
    assert r.verdict == "PASS"


def test_past_expiry_blocks():
    r = run(grant("roles/bigquery.dataViewer", "user:ana.torres@acme-corp.com",
                  expires=dt.date(2026, 12, 9)))
    assert (r.verdict, rules(r)) == ("BLOCK", ["EXPIRY-001"])


def test_expiry_at_the_limit_passes_and_one_day_more_needs_review():
    at_limit = TODAY + dt.timedelta(days=POLICY["max_expiry_days"])
    ok = run(grant("roles/bigquery.dataViewer", "user:ana.torres@acme-corp.com", expires=at_limit))
    late = run(grant("roles/bigquery.dataViewer", "user:ana.torres@acme-corp.com",
                     expires=at_limit + dt.timedelta(days=1)))
    assert (ok.verdict, late.verdict, rules(late)) == ("PASS", "REVIEW", ["EXPIRY-001"])


def test_binding_ticket_must_match_the_branch_ticket():
    r = run(grant("roles/bigquery.dataViewer", "group:bi-developers@acme-corp.com",
                  ticket="RITM0000001"))
    assert (r.verdict, rules(r)) == ("REVIEW", ["TICKET-002"])


def test_removal_is_reported_as_info_only():
    old = files(grant("roles/bigquery.jobUser", "group:bi-developers@acme-corp.com"))
    r = review(old, files(), BRANCH, POLICY, TODAY)
    assert (r.verdict, rules(r), len(r.removed)) == ("PASS", ["REMOVE-001"], 1)


def test_changing_an_expiry_is_a_removal_plus_a_new_grant():
    before = files(grant("roles/bigquery.jobUser", "user:ana.torres@acme-corp.com",
                         expires=dt.date(2026, 12, 31)))
    after = files(grant("roles/bigquery.jobUser", "user:ana.torres@acme-corp.com",
                        expires=dt.date(2027, 1, 31)))
    r = review(before, after, BRANCH, POLICY, TODAY)
    assert (len(r.added), len(r.removed), r.verdict) == (1, 1, "PASS")


def test_request_with_too_many_bindings_needs_review():
    many = [grant("roles/bigquery.dataViewer", f"group:team-{i}@acme-corp.com") for i in range(11)]
    r = run(*many)
    assert (r.verdict, rules(r)) == ("REVIEW", ["SCOPE-001"])


def test_request_touching_too_many_projects_needs_review():
    names = [f"acme-dev-project-{i}" for i in range(4)]
    base = {k: v for n in names for k, v in files(env="dev", name=n).items()}
    head = {k: v for n in names for k, v in files(
        grant("roles/bigquery.jobUser", "group:bi-developers@acme-corp.com"), env="dev", name=n).items()}
    r = review(base, head, BRANCH, POLICY, TODAY)
    assert (r.verdict, rules(r)) == ("REVIEW", ["SCOPE-001"])


def test_environment_change_needs_review():
    r = review(files(), files(env="dev"), BRANCH, POLICY, TODAY)
    assert (r.verdict, rules(r)) == ("REVIEW", ["ENV-001"])


def test_policy_change_needs_review():
    r = run(policy_changed=True)
    assert (r.verdict, rules(r)) == ("REVIEW", ["POLICY-001"])


def test_unchanged_files_are_not_rechecked():
    legacy = {"legacy.yaml": "project: Legacy_Project\nenvironment: prod\nbindings: []\n"}
    r = review(legacy, legacy, BRANCH, POLICY, TODAY)
    assert (r.verdict, r.findings) == ("PASS", [])


def test_unreadable_file_does_not_show_its_bindings_as_removed():
    r = review(files(), {"acme-prod-sales-gold.yaml": "project: [unclosed"}, BRANCH, POLICY, TODAY)
    assert (r.verdict, rules(r), r.removed) == ("BLOCK", ["SCHEMA-001"], [])


def test_blocking_findings_come_first():
    r = run(grant("roles/owner", "user:ana.torres@acme-corp.com"))
    assert [(f.rule, f.severity) for f in r.findings] == [("ROLE-001", "block"), ("MEMBER-003", "review")]


# --- Found by the reviewer agents (DEVLOG entry 8) -------------------------------------------------


def test_renaming_the_file_does_not_hide_an_environment_change():
    head = {"acme-prod-sales-gold.yml": files(env="dev")["acme-prod-sales-gold.yaml"]}
    r = review(files(), head, BRANCH, POLICY, TODAY)
    assert (r.verdict, rules(r)) == ("BLOCK", ["REMOVE-001", "SCHEMA-001"])  # round 2: only .yaml is read


def test_prod_rules_still_apply_to_grants_added_while_relabelling_prod_as_dev():
    head = files(grant("roles/bigquery.dataViewer", "user:ana.torres@acme-corp.com"), env="dev")
    r = review(files(env="prod"), head, BRANCH, POLICY, TODAY)
    assert rules(r) == ["ENV-001", "MEMBER-003"]


def test_removals_count_towards_the_number_of_projects():
    names = ["acme-prod-sales-gold", "acme-prod-finance-gold", "acme-dev-sales-raw", "acme-qa-marketing-silver"]
    base = {k: v for n in names for k, v in files(name=n).items()}
    r = review(base, {}, BRANCH, POLICY, TODAY)
    assert (r.verdict, rules(r)) == ("REVIEW", ["REMOVE-001", "SCOPE-001"])


def test_branch_with_a_ticket_but_a_wrong_suffix_says_what_is_wrong():
    r = run(grant("roles/bigquery.dataViewer", "group:bi-developers@acme-corp.com"),
            branch="feature/RITM0042101-add-bq-viewer")
    message = next(f.message for f in r.findings if f.rule == "TICKET-001")
    assert "RITM0042101" in message and "does not name" not in message


def test_federated_identity_goes_to_review():
    member = "principalSet://iam.googleapis.com/locations/global/workforcePools/acme-pool/group/sales"
    r = run(grant("roles/bigquery.dataViewer", member))
    assert (r.verdict, rules(r)) == ("REVIEW", ["MEMBER-005"])


@pytest.mark.parametrize(("member", "expected"), [
    ("serviceAccount:etl@partner-proj.iam.gserviceaccount.com", ["MEMBER-005"]),
    ("serviceAccount:123456-compute@developer.gserviceaccount.com", ["MEMBER-005"]),
    ("serviceAccount:etl@acme-prod-sales-gold.iam.gserviceaccount.com", []),
])
def test_service_accounts_from_outside_the_repository_go_to_review(member, expected):
    assert rules(run(grant("roles/bigquery.dataViewer", member))) == expected


def test_a_pull_request_can_fix_an_impossible_date_on_the_base_branch():
    entry = grant("roles/bigquery.dataViewer", "group:bi-developers@acme-corp.com", expires=dt.date(2027, 2, 28))
    head = files(entry)
    base = {name: text.replace("2027-02-28", "2027-02-29") for name, text in head.items()}
    r = review(base, head, BRANCH, POLICY, TODAY)
    assert (r.verdict, len(r.added)) == ("PASS", 2)  # the base file is unreadable, so all of head is re-checked


def test_yaml_in_a_subfolder_is_not_silently_ignored():
    owner = files(grant("roles/owner", "user:someone@gmail.com"))["acme-prod-sales-gold.yaml"]
    r = review(files(), {**files(), "prod/acme-prod-sales-gold.yaml": owner}, BRANCH, POLICY, TODAY)
    assert (r.verdict, rules(r)) == ("BLOCK", ["SCHEMA-001"])


# --- Found by the first live pull request and the second round of reviewers (DEVLOG entry 9) ------------


def test_a_pull_request_that_changes_no_project_file_needs_no_ticket():
    r = review(files(), files(), "fix/python-3.14-date-message", POLICY, TODAY)
    assert (r.verdict, r.findings) == ("PASS", [])


@pytest.mark.parametrize(("head", "policy_changed"), [({}, False), (files(), True)], ids=["deleted-file", "policy"])
def test_deleting_a_project_file_or_editing_the_policy_still_needs_a_ticket(head, policy_changed):
    assert "TICKET-001" in rules(review(files(), head, "cleanup", POLICY, TODAY, policy_changed))


def test_a_project_file_added_by_the_same_pull_request_does_not_vouch_for_its_service_account():
    member = "serviceAccount:exporter@partner-analytics-prod.iam.gserviceaccount.com"
    head = {**files(grant("roles/bigquery.dataViewer", member)),
            "partner-analytics-prod.yaml": "project: partner-analytics-prod\nenvironment: dev\nbindings: []\n"}
    assert "MEMBER-005" in rules(review(files(), head, BRANCH, POLICY, TODAY))


def test_a_new_project_file_needs_its_environment_checked():
    new = files(name="acme-dev-finance-gold", env="dev")  # e.g. a deleted prod project coming back as dev
    r = review(files(), {**files(), **new}, BRANCH, POLICY, TODAY)
    assert (r.verdict, rules(r)) == ("REVIEW", ["ENV-001"])


def test_gke_workload_identity_members_go_to_review_as_pool_identities():
    r = run(grant("roles/bigquery.dataViewer", "serviceAccount:acme-prod-sales-gold.svc.id.goog[airflow/worker]"))
    assert (r.verdict, rules(r)) == ("REVIEW", ["MEMBER-005"]) and "pool" in r.findings[0].message


def test_an_edited_policy_that_cannot_be_loaded_blocks():
    r = run(policy_changed=True, policy_error="policy.yaml: prod_environments must be listed in environments")
    assert (r.verdict, rules(r)) == ("BLOCK", ["POLICY-001"]) and "prod_environments" in r.findings[0].message
