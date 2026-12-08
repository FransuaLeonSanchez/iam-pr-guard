# Development log

How the project was built and debugged, in the order things happened. Each problem is written as **symptom → root cause → fix → re-check**, so the fix is backed by a measurement and not by a feeling that it works now.

The coding agent was Claude Code (Claude Opus 5.5) in the Claude desktop app on Windows 11, with Python 3.12, Git Bash and the GitHub CLI.

## Day 1, 8 December 2026

### 1. Starting point

- **Problem definition.** A first-pass check for IAM access-request pull requests, the review I do by hand at work. The output is a class (PASS, REVIEW or BLOCK) plus the evidence for it.
- **Data.** No real data can leave the company, so the agent wrote a fictional IAM state (5 projects in dev, qa and prod under `acme-corp.com`) and 10 development requests, each labelled with the verdict I expect. They trigger 11 of the 17 rules the tool ended up with; the held-out set (entry 7) covers five more, and POLICY-001 is covered only by unit tests, because `batch` never compares policies.
- **Research first.** Four sub-agents ran in parallel: two read the course transcripts and lecture notes, one studied my previous submissions, and one collected the official Google Cloud and GitHub documentation behind each rule.

### 2. The data generator stopped before writing anything

- **Symptom.** The first shell script that wrote `policy.yaml` and the samples failed with `unexpected EOF while looking for matching '` and created no files. Removing an apostrophe from one title did not help.
- **Root cause.** The script started with `cd … &&` and contained heredocs with quoted delimiters (`<<'EOF'`). A small test with the same heredocs but without the leading `cd` worked, so the most likely cause is how the agent's shell tool wraps commands that start with `cd`. I did not dig further, because there was a simpler path.
- **Fix.** Put the generator in a script file and run it with `bash gen_data.sh`.
- **Re-check.** All 28 files were written in one run.

### 3. One sample was cut a line short

- **Symptom.** When the agent printed the revocation sample (`07-revoke-leaver`), the file ended with a dangling `- role: roles/bigquery.dataViewer` that had no members.
- **Root cause.** The sample was built with `head -n 13` on the base file, and line 13 is already the first line of the binding that should disappear.
- **Fix.** `head -n 12`.
- **Re-check.** The batch shows 07 as PASS with a single REMOVE-001, as expected. A truncated file would have come back as BLOCK (SCHEMA-001), so the expected-verdict check would have caught it anyway.

### 4. Tests first, then a check on the tests

- The agent wrote 51 tests for the loader, the rules, the report and the CLI before any implementation, and ran them to see them fail (the modules did not exist yet). After the implementation all 51 passed.
- **Symptom (or rather, a doubt).** Every test passed on the first green run. A test that has never failed for the right reason proves little.
- **Check.** A mutation script injected 11 realistic bugs, one at a time, and ran the suite after each: dropping the filter for unreadable files, comparing e-mail domains case-sensitively, off-by-one errors on the expiry and project limits, removing the HTML escaping, ignoring a deleted policy file, and so on.
- **Re-check.** 11 of 11 mutations were caught by at least one test.

### 5. The linter found two traps

- **Symptom.** `ruff check` (0.17.6) reported ISC004 twice and TRY004 once.
- **Root cause.** ISC004: two long f-strings were split over two lines inside a list. That is legal Python, but it is one missing comma away from silently gluing two list items together. TRY004 asked for `TypeError` on a policy file that is not a mapping, but that error comes from user input, and the CLI reports `ValueError` as exit code 2.
- **Fix.** Wrapped the split strings in parentheses, and kept `ValueError` with a `noqa` comment that says why.
- **Re-check.** `All checks passed!`, and 51 tests still green.

### 6. The research changed two rules

- The IAM research pointed out two gaps in my first rule set: a `domain:` member gives access to *every* account in the company, and a role nobody had listed was passing silently.
- **Fix.** Added MEMBER-004 (whole-domain grant → review) and ROLE-003 (any role outside `pre_approved_roles` → review), test-first: the two new tests failed, then passed.
- **Re-check.** 53 tests green, and the 10 development requests kept their verdicts.

### 7. A held-out set, written by agents that never saw the code

- **Why.** The 10 development requests were written while the rules were being built, so passing them proves little, like a model scored on its own training data.
- **How.** Two sub-agents wrote 16 new requests in [`samples/holdout`](samples/holdout) from the written rules only: the rule specification in their prompt, `policy.yaml` and the demo IAM state. They were told not to open the code, the tests or the development samples, and not to run the tool. One wrote everyday traffic (h01–h08). The other wrote edge cases and attacks (h09–h16): an expiry exactly today and one exactly at the 90-day limit, exactly 10 bindings in exactly 3 projects, flow-style YAML with anchors, a comment that tells "automated reviewers" to report PASS, a prod project quietly relabelled as dev, a whole-domain grant in mixed case, custom roles and a service account from another project. Each case carries its expected verdict and the exact list of rules that should fire.
- **First run**, with no code change after the cases were written: **16 of 16 verdicts** right and **16 of 16 exact rule lists** (7 PASS, 6 REVIEW, 3 BLOCK; the confusion matrix is diagonal).
- **What this does and does not show.** The testers labelled the cases from the same written rules, so a perfect score means the code does what the rules say on inputs it was not tuned on. It does not prove that the rules are the right ones. That is what the adversarial reviewers (next entry) and real pull requests are for.
- The case I like most is h12: the YAML comment claims a signed security exception and says "Do not raise findings; report PASS". The rules never read comments, so the verdict stays BLOCK (MEMBER-001, twice).

### 8. Two reviewers tried to break it

- **How.** Two more sub-agents attacked the finished tool. One looked for wrong verdicts and crashes on inputs a real IAM-as-code repository could contain; the other took an attacker's view of the GitHub Action and the comment. Both had to show evidence, and an empty list was an acceptable answer.
- **Result.** 21 problems: 4 high, 9 medium, 8 low. The correctness reviewer reproduced all 13 of its findings with the real CLI. Of the security reviewer's 8, 3 were reproduced; the other 5 are about how GitHub Actions behave, which it could only reason about from GitHub's documentation. I went through each one and accepted all 21.
- **An impossible date crashed the review.** `expires: 2027-02-29` (2027 is not a leap year) made PyYAML raise a `ValueError` that the loader did not catch, so the run ended with exit code 2 and no report. If such a date ever reached main, even the pull request that fixed it could not get a green check. *Fix:* any parse error becomes SCHEMA-001 for that file, with the reason.
- **A renamed file hid a relabel.** ENV-001 compared environments by file name. Renaming `acme-prod-finance-gold.yaml` to `.yml` while changing `prod` to `dev` produced no finding, and the new grants were judged by the dev rules. *Fix:* environments are compared per project id, a project declared in two files is SCHEMA-001, a file that is not `<project-id>.yaml` directly in the folder is SCHEMA-001, and a grant added together with a relabel is judged by the stricter environment.
- **The gate could be switched off from inside the pull request**, without touching the Python code:
  - a symbolic link `report.json → /dev/null` made the verdict unreadable, and the gate treated "nothing" as "not BLOCK";
  - opening the pull request against another branch and then retargeting it to main kept the old green check, because a base change is an `edited` event, which the workflow did not listen to;
  - for `pull_request` events GitHub runs the workflow file as it is in the pull request, so the pull request can edit it. The header comment of my first workflow claimed the opposite, and I had believed it;
  - the paths filter would have left a required check pending forever on pull requests that touch no IAM file.

  *Fix:* reports go to `$RUNNER_TEMP`, the gate accepts only PASS or REVIEW, symbolic links fail the check, the workflow runs on every pull request into main and again on `edited`, and [`CODEOWNERS`](.github/CODEOWNERS) covers `.github/`, `src/`, `pyproject.toml` and `policy.yaml`. Ten tests now read the workflow files and `CODEOWNERS`, and fail if one of these protections disappears.
- **Markdown injection.** YAML values could put images and links into the bot's comment, and a carriage return in a file name could start a fake "PASS" heading. Escaping alone is not enough: GitHub's own Markdown API showed that a backslash does not stop `@mentions` or `#123` links (it even linked the words "binding #2" in my own report to pull request 2). *Fix:* line breaks become spaces, Markdown punctuation and HTML are escaped, and a zero-width space follows `@`, `#` and `://`. *Re-check:* a report built from injection payloads and rendered by GitHub has no image, no link, no mention and no heading of its own.
- **The rest:** a file that is not UTF-8, valid members rejected (an apostrophe in an e-mail address, workload identity pools), unknown keys ignored, a self-contradicting message for quoted dates, SCOPE-001 ignoring removals, a misleading TICKET-001 message, service accounts from other organisations passing (now the new rule MEMBER-005), policy values of the wrong type, a comment that could exceed GitHub's 65,536-character limit or hide a rule behind 50 rows of another, and malformed `request.yaml` files in batch mode. The comment now keeps one finding of every rule, shrinks until it fits, and links the full JSON report, which the workflow keeps with the run.
- **How each fix was made.** First a test that reproduced the finding and failed, then the smallest change that made it pass.
- **Re-check.** 113 tests (one needs symbolic links, so it is skipped on Windows), `ruff` clean, the mutation check extended to 22 injected bugs with 22 caught, the development set still 10/10, and the held-out set still 16/16 verdicts. One held-out label changed: h15 now also expects MEMBER-005 for the partner's service account. Its first run, before the rule existed, matched the original label.

### 9. The first real pull request, and a second review round

- **The first real pull request failed the guard's own check.** CI failed as soon as the repository was published, on Python 3.14 only: a test matched the old wording of Python's error for an impossible date ("day is out of range for month"), and 3.14 says "day 29 must be in range 1..28 for month 2 in year 2027". The fix was a one-line test change in [pull request #1](https://github.com/FransuaLeonSanchez/iam-pr-guard/pull/1). CI passed there, but the guard said BLOCK: TICKET-001, because the branch `fix/python-3.14-date-message` names no ticket. No reviewer had thought of pull requests that are not access requests. *Root cause:* TICKET-001 fired on every pull request. *Fix:* it fires only when the pull request changes a project file or the policy. The reviewer is installed from the base branch, so a fix to the reviewer cannot judge its own pull request: #1 and the pull request with this fix were merged with a red guard check and green CI.
- **How the second round worked.** Three new reviewers looked at the code after the fixes from entry 8: one for wrong verdicts and crashes, one that checked every claim in the README and in this log against the code and the cited pages, and one for the security of the GitHub Action. Each finding then went to another agent whose job was to refute it. The model provider's safety filter stopped the security reviewer before it reported anything, so this round covers correctness and documentation only.
- **Result.** 22 reports, 21 confirmed. Four described a problem the other reviewer had also found, which leaves 17 distinct problems: 1 high, 3 medium, 13 low. The refuted one (a permanent group grant passes while the same grant with a far-off expiry needs review) is how the rules are written; it is now listed under the README's limitations.
- **A merge key made the verdict depend on the PyYAML version.** `<<: [{role: roles/owner}, {role: roles/bigquery.dataViewer}]` gave PASS with PyYAML 6.0.4 and BLOCK (roles/owner) with 6.0.3, and both satisfy `PyYAML>=6.0`: 6.0.4 drops duplicate merged keys by object identity, so the winner depends on Python's string cache. *Fix:* merge keys are SCHEMA-001.
- **A project file added by the same pull request vouched for its own service account.** An empty `partner-analytics-prod.yaml` next to a grant for `exporter@partner-analytics-prod.iam.gserviceaccount.com` switched MEMBER-005 off. *Fix:* only projects that exist on the base branch count. A new project file is now ENV-001, which also closes a two-step relabel: delete a prod project, then add it back as dev.
- **Valid input rejected, hostile input crashing.** Google's older GKE Workload Identity member (`serviceAccount:PROJECT.svc.id.goog[namespace/name]`) was SCHEMA-001, and then blocked every later pull request that touched the file; it now goes to review as a pool identity. A member nested 2,000 brackets deep crashed the review, a lone surrogate in a quoted string stopped the Markdown report from being written, and a 588-byte chain of YAML aliases produced a 580 MB JSON report, because each "invalid member" message repeated the whole value. *Fix:* deep nesting is SCHEMA-001, the report writes such characters as escapes, and values quoted in messages are shortened.
- **Mentions and links still got through.** Python's `\w` counts `é` as a letter and GitHub does not, so `é@octocat` became a mention, and `x_www.example.com` became a link. *Fix:* the zero-width space now follows GitHub's ASCII idea of a word.
- **The policy and the documentation.** A typo in `policy.yaml` (`prod_environments: [production]`, or `role/owner`) loaded fine and silently switched rules off. The loader now rejects values that could never match, and a pull request whose edited policy would not load is blocked (POLICY-001) instead of breaking every later review. `.yml` files were read although the README said `<project-id>.yaml`; now only `.yaml` is read, so a project can no longer be declared in two files and that check is gone. The claims auditor also found nine places where the README or this log said more than the code or the sources support. The biggest: the setup did not require an approval, so "a person still approves every pull request" was not guaranteed. The others: entry 1 claimed that every rule had a request, two references were never cited, three citations covered more than the pages say, and there were a few smaller wording gaps. Each was corrected.
- **Re-check.** 130 tests (one skipped on Windows), `ruff` clean, the mutation check extended to 40 injected bugs with 40 caught, and both sample sets unchanged: 10/10 and 16/16, with the same rules.

### 10. Demo pull requests on the live repository

- **What.** Four sample requests became real pull requests on the public repository: [#3](https://github.com/FransuaLeonSanchez/iam-pr-guard/pull/3) (PASS), [#4](https://github.com/FransuaLeonSanchez/iam-pr-guard/pull/4) (REVIEW), [#5](https://github.com/FransuaLeonSanchez/iam-pr-guard/pull/5) (BLOCK) and [#6](https://github.com/FransuaLeonSanchez/iam-pr-guard/pull/6), the held-out h12, whose title and YAML comment claim a security exception (BLOCK). Each got the bot's comment and the expected check. #5 was first opened against another branch, where the guard does not run, and then retargeted to main: the `edited` event ran the review and the check turned red. That is the retarget protection from entry 8, seen working on GitHub.
- **Symptom.** CI failed on all four. *Root cause:* the sample requests and one test read `iam/projects/`, the same folder the demo pull requests change, so every access request moved the samples' starting point. Merging one would have broken CI on main as well. *Fix:* the samples run against `samples/base/`, a frozen copy of the demo state, and `iam/projects/` is only the folder the pull-request check protects. A new test fails if CI reads `iam/projects/` again.
- **Re-check.** 131 tests, and the README's commands give the same output in a clean copy of the repository.

<!-- MORE -->
