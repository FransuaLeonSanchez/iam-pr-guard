# iam-pr-guard

> A first-pass reviewer for Google Cloud IAM access requests that arrive as pull requests. It reads the YAML change, checks it against a written policy and posts a **PASS / REVIEW / BLOCK** verdict on the pull request before a human approves it.

[![CI](https://github.com/FransuaLeonSanchez/iam-pr-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/FransuaLeonSanchez/iam-pr-guard/actions/workflows/ci.yml)

<p align="center"><img src="docs/img/report-block.png" width="88%" alt="iam-pr-guard report for a request that grants roles/owner to a gmail.com account: verdict BLOCK with three findings"></p>

Final project for **Artificial Intelligence Practice** at Hanyang Cyber University (fall 2026, Prof. Sungsik Wang). I built it with an LLM coding agent, Claude Code. The prompts and the debugging story are in [How I built it](#how-i-built-it-with-an-llm-coding-agent) and in [DEVLOG.md](DEVLOG.md). The slides are in [docs/slides.pdf](docs/slides.pdf).

> **Demo data notice:** every project, person, group and ticket number in this repository is fictional (`acme-corp.com`). The tool never calls Google Cloud. It only reads YAML files, so everything runs offline in about a second.

## The problem

At work I am one of the approvers of an IAM-as-code repository on Google Cloud. Every access request is a ServiceNow ticket (a RITM), every ticket becomes a pull request that edits YAML bindings, and Terraform applies the change after the merge. About 120 of these pull requests went through review in four weeks of November and December 2026.

Most of them are fine, but each one needs the same checks by hand:

- **Traceability**: does the branch name the ticket, and does the change belong to it?
- **Least privilege** (Saltzer & Schroeder, 1975): is it a basic role such as `roles/owner`, or a role that can impersonate service accounts?
- **Who gets access**: a personal Gmail account, a whole domain, or `allUsers`?
- **Temporary access**: does it expire, and not a year from now?

Doing this by eye on every pull request is slow, and a long queue is exactly when a mistake slips through.

## What it does

`iam-pr-guard` runs on every pull request into `main`. It:

1. validates the YAML files the pull request changed;
2. works out which bindings are **added** and which are **removed** (base branch vs pull request);
3. applies the [17 rules](#rules) configured in [`policy.yaml`](policy.yaml);
4. on pull requests that change `iam/` or `policy.yaml`, posts one comment and updates it on every later push (pull requests from forks get none); every run writes the report to the job summary and keeps the full JSON report with the run;
5. fails the check on **BLOCK**, or if the verdict cannot be read, so with [branch protection](#using-it-on-a-real-repository) the pull request cannot be merged.

A PASS is not an approval. A person still approves every pull request; the tool takes over the mechanical part so the approver can focus on whether the access makes sense.

## Quick start

Requires Python 3.11 or newer. The only runtime dependency is PyYAML.

```bash
git clone https://github.com/FransuaLeonSanchez/iam-pr-guard.git
cd iam-pr-guard
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -e .                   # same as: pip install -r requirements.txt, plus the CLI

# 1) Review the 10 sample requests against the demo IAM state
iam-pr-guard batch --base samples/base --requests samples/requests --policy policy.yaml --out out
```

```text
request                  verdict   +   -  rules                           expected
01-dev-read-group        PASS      1   0  -                               ok
02-prod-temporary-user   PASS      2   0  -                               ok
03-owner-external-prod   BLOCK     1   0  MEMBER-002 MEMBER-003 ROLE-001  ok
04-public-bucket         BLOCK     1   0  MEMBER-001                      ok
05-token-creator-prod    REVIEW    1   0  ROLE-002                        ok
06-branch-without-ticket BLOCK     1   0  TICKET-001                      ok
07-revoke-leaver         PASS      0   1  REMOVE-001                      ok
08-bulk-onboarding       REVIEW   12   0  SCOPE-001                       ok
09-typo-in-request       BLOCK     0   0  SCHEMA-001                      ok
10-long-expiry           REVIEW    1   0  EXPIRY-001 TICKET-002           ok
```

Each request also gets its Markdown report in `out/<request>.md`, plus `out/summary.csv` and `out/summary.json`. A request folder holds `request.yaml` (title, branch, submission date, optionally `expect` and `expected_rules`) and a `projects/` folder with the project files it changes. `batch` exits with `1` if any request gets a different verdict or, when `expected_rules` is given, a different list of rules.

The samples are written against `samples/base/`, a frozen copy of the demo IAM state. `iam/projects/` holds the same five files, but it is the folder the pull-request check protects, so an access request can change it without breaking the samples.

```bash
# 2) Review one change: compare two folders of project files (this is what the GitHub Action does)
cp -r samples/base /tmp/head
cp samples/requests/03-owner-external-prod/projects/* /tmp/head/
iam-pr-guard review --base samples/base --head /tmp/head \
  --branch feature/RITM0042103-c9p4 --policy policy.yaml --today 2026-12-10

# 3) Run the tests and the linter
pip install -r requirements-dev.txt
pytest -q
ruff check .
```

`review` prints the Markdown report (or writes it with `--out-md`, plus `--out-json`). Its exit code is `1` when the verdict should fail the check (`--fail-on block|review|never`, default `block`) and `2` for usage errors such as a missing policy file.

## How it works

```mermaid
flowchart LR
  PR["Pull request<br/>feature/RITM0042103-c9p4"] --> GA["GitHub Action<br/>on: pull_request"]
  BASE["Base commit<br/>reviewer + policy.yaml"] --> GA
  GA --> L["Load and validate<br/>changed YAML files"]
  L --> D["Diff<br/>added / removed bindings"]
  D --> R["17 rules<br/>from policy.yaml"]
  R --> V{"Verdict"}
  V -->|"report.md"| C["Sticky PR comment<br/>+ job summary"]
  V -->|"BLOCK"| G["Failed check<br/>merge blocked"]
```

| Stage | Module | What it does |
|---|---|---|
| Load | [`loader.py`](src/iam_pr_guard/loader.py) | Parses each project file and flattens it to one `Binding(project, role, member, expires)` per member, reporting schema problems instead of crashing. |
| Diff + rules | [`rules.py`](src/iam_pr_guard/rules.py) | Compares base and head, then applies the request-level and per-binding rules. |
| Report | [`report.py`](src/iam_pr_guard/report.py) | Renders the Markdown comment (escaping untrusted text) and the JSON report. |
| CLI | [`cli.py`](src/iam_pr_guard/cli.py) | `review` for one pull request, `batch` for a folder of sample requests. |
| CI | [`.github/workflows/iam-pr-guard.yml`](.github/workflows/iam-pr-guard.yml) | Runs the review on pull requests, posts the comment and gates the merge. |

Design decisions, and why:

- **No LLM at run time.** A security gate has to give the same answer every time, explain each finding and keep IAM data inside the company. Plain rules do that, cost nothing per run and cannot be talked out of a BLOCK by text hidden in a pull request. The LLM was my partner for *building* the tool.
- **The reviewer and the policy are installed from the base commit.** A pull request that edits the rules or `policy.yaml` is still judged by the old ones, and a policy edit gets POLICY-001. The workflow file is the exception: for `pull_request` events GitHub runs it as it is in the pull request (GitHub, n.d.-a), so a pull request could edit it. That is why [`CODEOWNERS`](.github/CODEOWNERS) covers `.github/`, `src/`, `pyproject.toml` and `policy.yaml`, and why the [setup below](#using-it-on-a-real-repository) requires code-owner review.
- **The check is the signal; the comment is for reading.** Any workflow in a repository can post as `github-actions[bot]`, so approvers rely on the required check, not on the colour of the comment.
- **Unknown means review.** A role that is not on the pre-approved list goes to a person (ROLE-003), and so do an identity the repository cannot vouch for (MEMBER-005) and a project it has never seen (ENV-001), the same way a model should not trust an input unlike anything it was trained on.
- **Only what changed.** Bindings already on the base branch are not re-reported, and schema errors are reported only for files the pull request touched. A pull request that changes no IAM file and not the policy, such as a code or documentation change, needs no ticket.
- **Untrusted text is made inert.** Branch names, file names and YAML values can contain Markdown or HTML, so the report turns line breaks into spaces, escapes Markdown punctuation and HTML, and breaks `@mentions`, `#123` references and web addresses with a zero-width space, because on GitHub a backslash does not stop them. A pull request cannot fake a heading, a green banner, an image, a mention or a link to another site. E-mail addresses are left alone, so they still show as `mailto:` links.
- **The workflow follows GitHub's hardening advice:** `pull_request` rather than `pull_request_target`, minimal `permissions`, the branch name passed through an environment variable instead of being pasted into the script, and actions pinned to commit SHAs (GitHub, n.d.-b). It also writes its reports outside the checkout, refuses symbolic links and fails closed: anything other than PASS or REVIEW, including a missing report, fails the check.

## Rules

Severities: **block** fails the check, **review** asks the approver to look closely, **info** is for awareness. The verdict is BLOCK if any finding blocks, otherwise REVIEW if any finding needs review, otherwise PASS.

| Rule | Severity | Fires when | Why |
|---|---|---|---|
| TICKET-001 | block | the pull request changes the IAM files or the policy, and its branch is not `feature/RITM<7 digits>-<suffix>`, with a suffix of lowercase letters and digits | every access change must trace back to an approved request |
| TICKET-002 | review | an added binding cites a different ticket than the branch | usually a copy-paste from another request |
| SCHEMA-001 | block | invalid YAML (including merge keys `<<`, which PyYAML releases resolve differently) or text that is not UTF-8, a file that is not `<project-id>.yaml` directly in the folder (`.yml` included), unknown environment, malformed role, member, expiry or ticket, unknown keys | Terraform would fail later, or apply something nobody meant |
| DUP-001 | info | the same member is listed twice for the same role | harmless but noisy |
| ROLE-001 | block | `roles/owner` or `roles/editor` | basic roles are far broader than any data request needs |
| ROLE-002 | review | a role in `review_roles` (service-account impersonation, `roles/viewer`, `roles/bigquery.dataOwner`, `roles/secretmanager.secretAccessor`) or any role whose name contains "admin" | these roles allow privilege escalation or very broad access |
| ROLE-003 | review | any other role that is not in `pre_approved_roles` | an unfamiliar role is never approved by default |
| MEMBER-001 | block | `allUsers` or `allAuthenticatedUsers` | the resource would become public |
| MEMBER-002 | block | a `user:`, `group:` or `domain:` outside `allowed_domains` | personal or external accounts |
| MEMBER-003 | review | an individual `user:` in a prod project with no expiry | prefer groups, or temporary access |
| MEMBER-004 | review | a `domain:` grant | it gives access to every account in the company |
| MEMBER-005 | review | a service account whose project has no file on the base branch (a file added by the same pull request does not count), or an identity from a workload or workforce pool (`principal://`, `principalSet://`, GKE's `PROJECT.svc.id.goog[namespace/name]`) | the repository cannot vouch for who controls that identity |
| EXPIRY-001 | block / review | the expiry is before today / more than `max_expiry_days` (90) away | temporary access must really be temporary; a far-off date is usually a typo in the year |
| SCOPE-001 | review | more than 10 new bindings, or changes (added or removed) in more than 3 projects | a large request deserves a second look |
| ENV-001 | review | a project's `environment` changes (compared by project id), or the pull request adds a new project file; grants added in the same pull request are judged by the stricter environment | relabelling prod as dev, directly or by deleting a project and adding it back, would skip the prod rules |
| POLICY-001 | review / block | the pull request edits `policy.yaml` / the edited policy is missing or does not load | the policy needs its owner's approval, and a broken one would make every later review fail |
| REMOVE-001 | info | access is removed | low risk, but it should match the ticket |

The lists behind these rules (allowed domains, blocked, review and pre-approved roles, limits) live in [`policy.yaml`](policy.yaml), so a team can adapt them without touching the code. The policy file is checked when it is loaded: values of the wrong type, environments that are not listed and role names that could never match are errors, not silently unused rules. The defaults follow Google Cloud's guidance on basic roles and groups (Google Cloud, 2026a) and on service-account impersonation (Google Cloud, 2026b); the member formats, including the public principals `allUsers` and `allAuthenticatedUsers`, follow Google Cloud (2026c).

## Results

| Check | Result |
|---|---|
| Development set: the 10 requests in [`samples/requests`](samples/requests), written while the rules were being built | 10/10 expected verdicts (3 PASS, 3 REVIEW, 4 BLOCK) |
| Held-out set: 16 requests in [`samples/holdout`](samples/holdout), written by two agents that never saw the code, **first run** | 16/16 verdicts and 16/16 exact lists of rules |
| Adversarial review, round 1: two reviewers tried to break the tool and its GitHub Action | 21 problems found (4 high), all fixed test-first ([DEVLOG #8](DEVLOG.md#8-two-reviewers-tried-to-break-it)) |
| Adversarial review, round 2: a correctness reviewer and a claims auditor, each finding checked by an agent told to refute it | 17 distinct problems confirmed (1 high, 3 medium), plus one found by the first real pull request; all fixed test-first or corrected here ([DEVLOG #9](DEVLOG.md#9-the-first-real-pull-request-and-a-second-review-round)) |
| Tests over the loader, the rules, the report, the CLI and the workflows | 131 (one needs symbolic links, so it is skipped on Windows) |
| Mutation check: 40 realistic bugs injected one at a time (an off-by-one on the expiry limit, a missing HTML escape, a relabel judged by the new environment only, …) | 40/40 caught by the tests |
| Speed | about a second for a whole batch, against minutes of reading per request |

Held-out confusion matrix, first run:

| expected ↓ / tool → | PASS | REVIEW | BLOCK |
|---|---|---|---|
| **PASS** | 7 | 0 | 0 |
| **REVIEW** | 0 | 6 | 0 |
| **BLOCK** | 0 | 0 | 3 |

A perfect held-out score deserves a caveat. The testers labelled the cases from the same written rules, so the score shows that the code does what the rules say, on requests it was not tuned on. It does not show that the rules are the right ones; the adversarial reviewers and, later, real pull requests answer that (see [DEVLOG.md](DEVLOG.md)).

After the review fixes the held-out verdicts are still 16/16. One label changed on purpose: h15 gives a partner company's service account read access to finance data, which the new rule MEMBER-005 now also flags, so its expected rules gained MEMBER-005 (the verdict stays REVIEW; the change is noted in the file). The second round of fixes changed no sample's verdict or rules. CI runs both sample sets on every push to `main` and on every pull request.

```bash
# Reproduce the held-out run
iam-pr-guard batch --base samples/base --requests samples/holdout --policy policy.yaml --out out/holdout
```

## Repository map

```text
iam-pr-guard/
├── src/iam_pr_guard/        # the tool: loader, rules, report, CLI (about 620 lines)
├── tests/                   # pytest suite (131 tests)
├── policy.yaml              # the review policy: domains, role lists, limits
├── iam/projects/            # demo IAM state: 5 fictional projects (dev, qa, prod), guarded by the PR check
├── samples/
│   ├── base/                # frozen copy of that state, which the sample requests are written against
│   ├── requests/            # 10 development requests with their expected verdicts
│   └── holdout/             # 16 held-out requests written by two independent agents
├── .github/
│   ├── CODEOWNERS           # who must approve changes to the workflow, the code and the policy
│   └── workflows/
│       ├── iam-pr-guard.yml # the PR check: review, comment, gate
│       └── ci.yml           # lint + tests + both sample sets, on pushes to main and pull requests
├── docs/                    # slides (PDF + HTML source) and screenshots
├── DEVLOG.md                # problem-solving log: symptom, cause, fix, re-check
├── requirements.txt         # runtime dependency (PyYAML)
└── requirements-dev.txt     # pytest + ruff
```

## How I built it with an LLM coding agent

I built the project in one working session with **Claude Code** (model Claude Opus 5.5) on Windows 11, with Python 3.12, Git Bash and the GitHub CLI. The agent could read and write files, run commands and start sub-agents in parallel. I set the goal and the limits, and every claim had to come with evidence: a test run, a batch result or a reviewer's reproduction.

The topic came out of my work context. The agent proposed three candidates (this reviewer, a cost-label checker for cloud resources and a linter for Airflow DAGs), and this one won because it is the check I repeat most often and because its output is easy to measure: a verdict is either right or wrong.

### The workflow, step by step

The course describes machine-learning work as five steps. I kept the same shape, because a rule-based reviewer runs the same risk as a model: it can fit the examples it was built on and fail on new ones.

| Step | In this project |
|---|---|
| 1. Define | My review work as a three-class classification problem: each pull request is PASS, REVIEW or BLOCK. Success means the right verdict on requests the rules were not written for. |
| 2. Data | A demo IAM state (5 fictional projects in dev, qa and prod) and 10 labelled requests: the development set. |
| 3. Build | Tests first: 51 tests written and seen failing before the code existed, then the implementation until they passed. |
| 4. Optimize | Linter, a mutation check (first 11 injected bugs, finally 40, all caught), a held-out set written by two independent agents, and two rounds of adversarial reviewers whose findings were all fixed test-first. |
| 5. Deploy | A GitHub Action that comments on the pull request and blocks the merge on BLOCK, plus CI for the repository itself. |

### Core prompts

These prompts shaped the project (shortened; `…` marks cuts). The first one is mine. The agent wrote the others for its sub-agents, and each applies a prompting technique from the course: a clear role, delimiters around the material, an explicit output format, step-by-step reasoning and hard limits.

| # | From → to | Prompt | Technique |
|---|---|---|---|
| 1 | me → agent | “Build my AI Practice final project as a tool for a real task from my job. Read the brief, the course material and my past submissions first, then deliver the code, sample data, tests, README and slides. Ask me only if something cannot be found.” | goal, context first, explicit deliverables |
| 2 | agent → 4 research sub-agents | “Gather the authoritative facts that justify the default policy rules of an automated first-pass reviewer for GCP IAM access requests, with official URLs … official Google Cloud and GitHub documentation only.” Search queries could not mention me or my employer. The other three read the course material and my past submissions. | role, trusted sources only, privacy limit, JSON output schema |
| 3 | agent (build) | Worked under a test-driven rule: “No production code without a failing test first.” One rule at a time: write the test, watch it fail, write the minimum code, watch it pass. | small, verifiable steps |
| 4 | agent → 2 held-out testers | “You are an independent tester building a HELD-OUT evaluation set … Your labels must come only from applying the written spec below by hand … Do NOT open src … and do NOT run iam-pr-guard … Independence is the whole point … work out the added/removed tuples and every rule that fires, step by step.” The spec sits between `=== SPEC ===` and `=== END SPEC ===`. | role, delimited spec, step by step, limits |
| 5 | agent → 2 reviewers | “Try to make the tool give a wrong verdict or crash on inputs a real IAM-as-code repository could contain … Report only problems you can demonstrate … If you find nothing real, return an empty list. An empty list is a good result, not a failure.” A second reviewer took the attacker's view of the GitHub Action and the report. | adversarial role, evidence required, permission to find nothing |

The last line of prompt 5 matters: without it, a reviewer asked to find bugs tends to invent some.

### Problem solving

Every problem went the same way: **symptom → root cause → fix → re-check**, with a measurement at the end. The full story is in [DEVLOG.md](DEVLOG.md).

| # | Symptom | Root cause | Fix and re-check |
|---|---|---|---|
| [2](DEVLOG.md#2-the-data-generator-stopped-before-writing-anything) | The data generator stopped with `unexpected EOF` and wrote no files | heredocs behind a leading `cd` in the agent's shell tool | moved the generator to a script file; 28 files written in one run |
| [3](DEVLOG.md#3-one-sample-was-cut-a-line-short) | A sample ended with a binding that had no members | `head -n 13` kept the first line of the binding to remove | `head -n 12`; sample 07 is PASS with one REMOVE-001 |
| [4](DEVLOG.md#4-tests-first-then-a-check-on-the-tests) | All 51 tests passed on the first green run, which proves little | a test that never failed may test nothing | mutation check: 11 injected bugs, 11 caught |
| [6](DEVLOG.md#6-the-research-changed-two-rules) | The research found two gaps in the rules | whole-domain grants and unlisted roles passed silently | MEMBER-004 and ROLE-003, test-first |
| [7](DEVLOG.md#7-a-held-out-set-written-by-agents-that-never-saw-the-code) | A score on the development set proves little | those requests were written alongside the rules | 16 held-out requests from agents that never saw the code: 16/16 on the first run |
| [8](DEVLOG.md#8-two-reviewers-tried-to-break-it) | Two reviewers broke it 21 ways: an impossible date crashed the review, a renamed file hid a prod → dev relabel, a symbolic link or a retargeted pull request could switch the gate off, YAML values could inject links and headings into the comment | missing checks at the edges: parsing, file names, the workflow and GitHub's Markdown | each finding reproduced as a failing test, then fixed; 113 tests, 22/22 mutations caught, both sample sets still right |
| [9](DEVLOG.md#9-the-first-real-pull-request-and-a-second-review-round) | The first real pull request, a one-line test fix, got BLOCK; a second review found a YAML merge key that changed the verdict with the PyYAML version, and claims the code did not back | TICKET-001 applied to pull requests that are not access requests; edge cases in parsing and Markdown; a README that said more than the setup guaranteed | fixed test-first and corrected in the docs; 130 tests, 40/40 mutations caught, both sample sets unchanged |

What I learned about working with the agent:

- **It needs a way to be wrong out loud.** The test-first rule, the expected verdicts and the held-out set turned "it works" into numbers the agent could not argue with.
- **Its confident claims need an adversary.** The first workflow said in a comment that code from a pull request never runs with a write token. That is false for branches in the same repository, and only the security reviewer, told to attack, caught it.
- **Independence has to be designed.** The held-out testers saw only the written rules, never the code; otherwise they would have tested what the code does instead of what it should do.
- **Real use finds what reviews miss.** Four reviewer agents went through the tool, and none of them asked what happens to a pull request that is not an access request. The first real one answered it within a minute.

## Using it on a real repository

1. Put the IAM files in `iam/projects/`, one `<project-id>.yaml` per project, and adapt `policy.yaml` and the owners in [`.github/CODEOWNERS`](.github/CODEOWNERS).
2. Protect `main` with a branch ruleset: require a pull request with at least one approval, dismiss stale approvals when new commits are pushed, require review from code owners, require the status check `review` from GitHub Actions, and allow no bypass. Without the approval count, a pull request that only changes `iam/` gets a green check on REVIEW and could be merged by its author.
3. Leave the gate as it is: the check fails on BLOCK, on a missing or unreadable report and on symbolic links, and it runs again when someone changes the base branch of a pull request.
4. Pull requests from forks get a read-only token, so they get no comment; the check and the job summary still work.

In this demo the tool lives in the same repository as the IAM files and is installed from the base commit. A real setup can install it from a pinned commit of this repository instead.

## Limitations and next steps

- The tool checks what is written in the YAML, not what a role really grants: the role lists in `policy.yaml` carry that knowledge, and they need an owner.
- Temporary access is modelled as a simple `expires` date. Real IAM conditions are CEL expressions, which this demo does not parse.
- A permanent grant to a group passes, while the same grant with an expiry a year away goes to review. That is on purpose: EXPIRY-001 is there to catch a wrong year in temporary access, and in prod only individual users need an expiry (MEMBER-003). A team that wants every permanent prod grant reviewed would need one more rule.
- Google-managed service agents and default service accounts (for example `…@gcp-sa-bigquery.iam.gserviceaccount.com`) do not belong to a project in the repository, so they go to review (MEMBER-005). The tool also does not know about separation-of-duties pairs or resource-level bindings (buckets, datasets).
- The workflow's protections are checked by tests that read the workflow file and by the reviewers' reading of GitHub's documentation. They have not yet been exercised on a live repository with branch protection.
- A natural next step is an optional plain-language summary for the approver written by an LLM. It would be advisory only: it could explain a finding, never turn a BLOCK into a PASS.

## References

Google Cloud. (2026a, December 7). *Use IAM securely*. Google Cloud Documentation. https://docs.cloud.google.com/iam/docs/using-iam-securely

Google Cloud. (2026b, December 7). *Best practices for using service accounts securely*. Google Cloud Documentation. https://docs.cloud.google.com/iam/docs/best-practices-service-accounts

Google Cloud. (2026c, December 7). *Principal identifiers*. Google Cloud Documentation. https://docs.cloud.google.com/iam/docs/principal-identifiers

GitHub. (n.d.-a). *Events that trigger workflows*. GitHub Docs. Retrieved December 8, 2026, from https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows

GitHub. (n.d.-b). *Secure use reference*. GitHub Docs. Retrieved December 8, 2026, from https://docs.github.com/en/actions/reference/security/secure-use

Saltzer, J. H., & Schroeder, M. D. (1975). The protection of information in computer systems. *Proceedings of the IEEE, 63*(9), 1278–1308. https://doi.org/10.1109/PROC.1975.9939

## License

[MIT](LICENSE). The sample data is fictional and free to reuse.
