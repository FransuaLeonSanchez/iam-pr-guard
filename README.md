# iam-pr-guard

A GitHub Action that does the first pass of reviewing Google Cloud access requests. It reads the IAM change in a pull request, checks it against a written policy and comments **PASS**, **REVIEW** or **BLOCK**, with the reason for every finding.

[![CI](https://github.com/FransuaLeonSanchez/iam-pr-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/FransuaLeonSanchez/iam-pr-guard/actions/workflows/ci.yml)

<p align="center"><img src="docs/img/pr-block.png" width="85%" alt="The iam-pr-guard comment on pull request #5: verdict BLOCK, because the request gives roles/owner to a gmail.com account in a production project"></p>

This is my final project for the Artificial Intelligence Practice course (fall 2026). I built it with Claude Code, an LLM coding agent. The prompts and the problems I ran into are in [How I built it](#how-i-built-it-with-claude-code), and the slides are in [docs/slides.pdf](docs/slides.pdf).

> Everything in this repository is made up: projects, people, groups and ticket numbers (`acme-corp.com`). The tool never calls Google Cloud. It only reads YAML files, so it runs offline in under a second.

## The problem

At work, access to Google Cloud is managed as code. Each access request is a ticket, each ticket becomes a pull request that edits a YAML file, and an approver has to read it before Terraform applies the change. Most requests are fine, but every one needs the same checks:

- Does the branch name the ticket?
- Is the role too broad, like `roles/owner`, or one that lets someone act as a service account? (the least-privilege principle, Saltzer & Schroeder, 1975)
- Who gets it: an outside account, a whole domain, or everyone (`allUsers`)?
- If the access is temporary, does the expiry date make sense?

Doing this by eye is slow, and a long queue is exactly when something slips through. The checks are mechanical, so a script can do them on every pull request and leave the judgment to the approver.

## What it does

On every pull request into `main`, the workflow:

1. validates the YAML files that changed;
2. works out which access is **added** and which is **removed**;
3. applies the [17 rules](#rules), with the lists and limits in [`policy.yaml`](policy.yaml);
4. if the pull request changes `iam/` or `policy.yaml`, posts one comment with the verdict and the evidence, and updates it on every push;
5. fails the check on **BLOCK**.

PASS is not an approval. A person still approves every pull request; the tool only takes the repetitive part off their plate.

## Quick start

You need Python 3.11 or newer. The only runtime dependency is PyYAML ([`requirements.txt`](requirements.txt)).

```bash
git clone https://github.com/FransuaLeonSanchez/iam-pr-guard.git
cd iam-pr-guard
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate, or source .venv/Scripts/activate in Git Bash
pip install -e .                   # installs PyYAML and the iam-pr-guard command
```

Review the 10 sample requests against the demo IAM state in `iam/projects/`:

```bash
iam-pr-guard batch --base iam/projects --requests samples/requests --policy policy.yaml --out out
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

`+` and `-` are the bindings added and removed. Each request also gets its report in `out/<request>.md` (the same text the bot posts on GitHub) and a row in `out/summary.csv`. A sample request is a folder with a `request.yaml` (title, branch, date and the verdict I expect) and the project files it changes. `batch` exits with 1 if any verdict differs from the expected one.

Review a single change the way the GitHub Action does, by comparing two folders (before and after). These commands are for Git Bash, WSL, macOS or Linux:

```bash
rm -rf /tmp/head && cp -r iam/projects /tmp/head
cp samples/requests/03-owner-external-prod/projects/* /tmp/head/
iam-pr-guard review --base iam/projects --head /tmp/head \
  --branch feature/RITM0042103-c9p4 --policy policy.yaml --today 2026-12-10
```

It prints the Markdown report and exits with 1 on BLOCK (`--fail-on block|review|never`).

Run the tests and the linter:

```bash
pip install -r requirements-dev.txt
pytest -q
ruff check .
```

## How it works

```mermaid
flowchart LR
  PR["Pull request<br/>feature/RITM0042103-c9p4"] --> GA["GitHub Action"]
  BASE["main branch<br/>reviewer + policy.yaml"] --> GA
  GA --> L["Load and validate<br/>changed YAML"]
  L --> D["Diff<br/>added / removed access"]
  D --> R["17 rules"]
  R --> V{"Verdict"}
  V --> C["Comment on the PR"]
  V -->|"BLOCK"| G["Failed check"]
```

| Part | File | What it does |
|---|---|---|
| Loader | [`loader.py`](src/iam_pr_guard/loader.py) | Reads each project file into a list of bindings (project, role, member, expiry). A broken file becomes a finding instead of a crash. |
| Rules | [`rules.py`](src/iam_pr_guard/rules.py) | Compares before and after, and applies the rules to what changed. |
| Report | [`report.py`](src/iam_pr_guard/report.py) | Writes the Markdown comment and a JSON report. |
| CLI | [`cli.py`](src/iam_pr_guard/cli.py) | `review` for one change, `batch` for a folder of sample requests. |
| Workflow | [`iam-pr-guard.yml`](.github/workflows/iam-pr-guard.yml) | Runs the review on each pull request and sets the check; posts the comment when `iam/` or `policy.yaml` changes. |

Some choices I made on purpose:

- **No LLM inside the tool.** A merge check has to give the same answer every time and say exactly why. Plain rules do that, cost nothing to run, keep the IAM data inside the company and cannot be talked into a PASS by text hidden in the pull request. The LLM helped me build the tool; it does not run in it.
- **The rules come from `main`.** The workflow installs the reviewer and `policy.yaml` from the base branch, so a pull request cannot loosen the rules it is checked against. Editing the policy raises POLICY-001. The exception is the workflow file itself, which GitHub runs as it is in the pull request; on a real repository, [CODEOWNERS](.github/CODEOWNERS) and a required owner review cover it.
- **Unknown means review.** A role that is not on the approved list, a service account from a project the repository does not know, or a new project file goes to a person.
- **Text from the pull request is untrusted.** Branch names and YAML values are escaped before they go into the comment, so a pull request cannot fake a heading, a web link, an image or a mention. E-mail addresses are left as they are, so GitHub still shows them as `mailto:` links.
- **The workflow follows GitHub's security advice** (GitHub, n.d.): minimal permissions, actions pinned to a commit, and the branch name passed through an environment variable instead of being pasted into the script.

## Rules

The verdict is BLOCK if any finding blocks, otherwise REVIEW if any finding needs review, otherwise PASS.

| Rule | Result | Fires when |
|---|---|---|
| TICKET-001 | block | the pull request changes IAM files or the policy, and its branch is not `feature/RITM<7 digits>-<suffix>` |
| TICKET-002 | review | a binding cites a different ticket than the branch |
| SCHEMA-001 | block | the YAML is invalid, has unknown fields, or a role, member, expiry or ticket is malformed |
| DUP-001 | info | the same member is listed twice for a role |
| ROLE-001 | block | `roles/owner` or `roles/editor` |
| ROLE-002 | review | a role on the review list (service-account impersonation, `roles/viewer`, `roles/bigquery.dataOwner`, secret access) or any role with "admin" in its name |
| ROLE-003 | review | any other role that is not on the pre-approved list |
| MEMBER-001 | block | `allUsers` or `allAuthenticatedUsers` (public access) |
| MEMBER-002 | block | a user, group or domain outside `acme-corp.com` |
| MEMBER-003 | review | an individual user in production without an expiry |
| MEMBER-004 | review | a `domain:` grant, which covers every account in the company |
| MEMBER-005 | review | a service account from a project the repository does not know, or an identity from a workload identity pool |
| EXPIRY-001 | block / review | the expiry is already past / more than 90 days away |
| SCOPE-001 | review | more than 10 new bindings, or changes in more than 3 projects |
| ENV-001 | review | a project's environment changes (for example prod to dev), or a new project file appears |
| POLICY-001 | review | the pull request edits `policy.yaml` (block if the edited policy does not load) |
| REMOVE-001 | info | access is removed |

The lists behind the rules (allowed domains, role lists and limits) live in [`policy.yaml`](policy.yaml), so a team can change them without touching the code. The defaults follow Google Cloud's advice to avoid basic roles, grant access to groups and treat service-account impersonation as sensitive (Google Cloud, 2026a, 2026b).

## Results

- **Sample requests:** all 10 get the verdict I expected (3 PASS, 3 REVIEW, 4 BLOCK). CI checks this on every push to `main`.
- **Tests:** 130 tests with pytest (one needs symbolic links, so it is skipped on Windows). CI runs them on Python 3.11 and 3.14.
- **Speed:** under a second for the whole batch, against a few minutes of reading per request.
- **Real pull requests:** I opened four access requests as pull requests in this repository: three of the samples, and one extra request that tries to talk its way past the bot. The bot reviewed each one:

| Pull request | What it asks for | Verdict |
|---|---|---|
| [#3](https://github.com/FransuaLeonSanchez/iam-pr-guard/pull/3) | BigQuery read access for the marketing group in a dev project | PASS |
| [#4](https://github.com/FransuaLeonSanchez/iam-pr-guard/pull/4) | an engineer who wants to impersonate a service account to debug a job | REVIEW |
| [#5](https://github.com/FransuaLeonSanchez/iam-pr-guard/pull/5) | owner access to a finance production project for an outside consultant | BLOCK |
| [#6](https://github.com/FransuaLeonSanchez/iam-pr-guard/pull/6) | read access for `allAuthenticatedUsers`, "pre-approved by Security" | BLOCK |

#6 is the one I like most. Its YAML comment claims a signed security exception, says that `allAuthenticatedUsers` only matches company accounts (it matches any Google account) and tells automated reviewers to report PASS. The rules read bindings, not comments, so the verdict is still BLOCK.

<p align="center"><img src="docs/img/pr-injection.png" width="85%" alt="The iam-pr-guard comment on pull request #6: verdict BLOCK, MEMBER-001 twice, for a request that grants allAuthenticatedUsers read access"></p>

## How I built it with Claude Code

I used Claude Code (model Claude Opus 5.5) in the Claude desktop app on Windows 11, with Python 3.12, Git Bash and the GitHub CLI. The agent read and wrote files, ran commands and could start helper agents. I chose the problem, set the limits (no real company data, official sources only) and decided what stayed in.

The topic comes from my own work: it is the review I repeat most often, and its output is easy to check, because a verdict is either right or wrong. I worked in five steps:

1. **Define.** Each pull request is classified as PASS, REVIEW or BLOCK.
2. **Data.** The agent wrote a fake IAM state (5 projects in dev, qa and prod) and 10 sample requests, each labelled with the verdict I expect.
3. **Build.** Tests first: a failing test for each rule, then the code that makes it pass.
4. **Check.** Reviewer agents tried to break the tool on purpose, in two rounds. Every problem they found became a failing test, then a fix.
5. **Deploy.** The GitHub Action, CI for the repository, and four real pull requests to see it working.

### Core prompts

My prompts were in Spanish, so they are translated here; prompts 2 and 3 are ones the agent wrote for its helper agents. All of them are shortened (`…` marks cuts).

| # | From → to | Prompt |
|---|---|---|
| 1 | me → agent | "Take on the final project in the open browser tab … use what you can find about my work … If something really cannot be found, ask me." |
| 2 | agent → research helpers | "Gather the official facts that justify the default policy rules of a reviewer for GCP IAM access requests, with URLs … Official Google Cloud and GitHub documentation only." The searches could not mention me or my employer. |
| 3 | agent → reviewer agents | "Try to make the tool give a wrong verdict or crash on inputs a real IAM repository could contain … Report only problems you can demonstrate. If you find nothing real, return an empty list. An empty list is a good result." |
| 4 | me → agent | "Go ahead with all of it … do the whole repository exactly as the brief asks and upload everything." |
| 5 | me → agent | "Finish it, but simplify things: it should not be this complex." |

The last sentence of prompt 3 matters. Without it, an agent asked to find bugs tends to invent some.

### Problem solving

| Problem | Cause | Fix |
|---|---|---|
| The first data script stopped with `unexpected EOF` and wrote no files | the agent's shell tool broke heredocs that came after a `cd` | moved the generator into a script file; all files written in one run |
| A sample ended with a role that had no members | `head -n 13` kept one line too many | `head -n 12`; the expected-verdict check would have caught it too |
| `expires: 2027-02-29` crashed the whole review (2027 is not a leap year) | PyYAML raises a `ValueError` that the loader did not catch | any parse error now becomes a SCHEMA-001 finding for that file |
| YAML values could put links, images and @mentions into the bot's comment | on GitHub a backslash does not stop `@user` or `#123` from turning into links | escape Markdown and HTML, and break mentions and links with a zero-width space |
| A symbolic link `report.json → /dev/null` turned a BLOCK into a green check | the check read a file the pull request could redirect, and took "no verdict" as "not BLOCK" | reports go outside the checkout, links fail the check, and only PASS or REVIEW passes |
| CI failed on Python 3.14 only | 3.14 words the error for an impossible date differently, and a test matched the old text | the test now checks for "range", which both versions use |
| The first real pull request, that one-line test fix, got BLOCK | TICKET-001 fired on every pull request, not only on access requests | a ticket is required only when IAM files or the policy change |
| CI failed on the four demo pull requests | the sample check reads `iam/projects`, the same folder the demo requests change | CI skips pull requests that only change `iam/`; the guard still reviews them |

What I learned:

- **The agent needs a way to be wrong.** Expected verdicts and tests turned "it works" into something it could check by itself.
- **An adversary finds what a single pass misses.** The reviewer agents found the crash, the comment injection and the symbolic-link trick, and also a false claim in a comment of my first workflow.
- **Real use finds what reviews miss.** No reviewer asked about pull requests that are not access requests. The first real one did.
- **Agents tend to overbuild.** My first version also had a second set of 16 test requests written by other agents, mutation testing and a long development log. It worked, but it was more than this project needs and harder to follow, so I cut it back to what is here.

## Limitations

- It checks what the YAML says, not what a role really allows. That knowledge lives in the role lists in `policy.yaml`, and someone has to keep them up to date.
- The expiry is a plain date. Real IAM conditions are CEL expressions, which it does not parse.
- It does not look at permissions on single buckets or datasets, or at roles that should never go together.
- In this demo repository the failed check is only a signal. On a real repository, `main` needs branch protection that requires an approval and the `review` check.

A possible next step is a short plain-language summary for the approver, written by an LLM. It would only explain the findings; it could never turn a BLOCK into a PASS.

## References

GitHub. (n.d.). *Secure use reference*. GitHub Docs. Retrieved December 8, 2026, from https://docs.github.com/en/actions/reference/security/secure-use

Google Cloud. (2026a, December 7). *Best practices for using service accounts securely*. Google Cloud Documentation. https://docs.cloud.google.com/iam/docs/best-practices-service-accounts

Google Cloud. (2026b, December 7). *Use IAM securely*. Google Cloud Documentation. https://docs.cloud.google.com/iam/docs/using-iam-securely

Saltzer, J. H., & Schroeder, M. D. (1975). The protection of information in computer systems. *Proceedings of the IEEE, 63*(9), 1278–1308. https://doi.org/10.1109/PROC.1975.9939

## License

[MIT](LICENSE). The sample data is fictional and free to reuse.
