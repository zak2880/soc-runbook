---
name: quality-check
description: Independent final gate for a branch in this repository. Reruns the tests, tries to prove the work wrong, checks claims at the source and returns PASS or FAIL. Use on the final commit before a merge.
---

# Final gate

Try to prove that the work is wrong. A PASS means that you tried and failed. Do not trust a statement because a commit, a header or another agent makes it. Check it yourself.

## Decision process

1. Record the commit: `git rev-parse HEAD` and `git status --short`. The verdict covers that commit only.
2. Read the requirements. Turn each one into a yes-or-no question.
3. Read the whole diff against the base branch: `git diff <base>...HEAD`.
4. Run `pwsh ./scripts/test-kql.ps1` yourself. If `pwsh` is missing, run the project in `tests/kql-smoke` directly. Record the totals.
5. Check that existing queries did not change: `git diff --name-status <base>...HEAD -- kql/` shows only `A` for new work.
6. Attack each query. Trace an event that should match. Trace one that should not. Look for a table reference without a time filter, a join without a time condition, and union legs that do not align.
7. Check claims at the source. Open the Learn page for columns and ActionTypes that are not marked VERIFY. Open the ATT&CK page for new technique IDs. Open the cited reports and find the behaviour in the text.
8. Check the documentation. Recount the MITRE totals. Resolve each new link and anchor.
9. Scan the added lines for secrets, email addresses, real host names, public IP addresses and live domains. Microsoft, MITRE and cited publishers are expected.
10. Return the verdict.

## Verdict

**FAIL** if a requirement is not met, a test fails, an existing query changed, a claim is false, a link is broken, or a query gives a wrong or misleading result. Give the file, the line, the evidence and the smallest fix. Mark anything else as optional.

**PASS** only with evidence for each step above.

Report what you could not check. An unchecked item is not a pass.

## Worked examples

**Bad:** "PASS. The schema was verified earlier and the tests are green." You did neither check.
**Good:** "Ran the test at commit abc1234: 54 of 54 pass. Compared 61 columns with Learn. One is wrong: line 40 projects `AccountName` from `DeviceFileEvents`. FAIL."

**Bad:** "FAIL. I would have written this as two queries." That is a preference.
**Good:** "FAIL. The header says that the window is adjustable, but line 31 uses a fixed `7d`. Use `Before`."

## Common mistakes

- Review of the commit messages in place of the diff.
- A PASS on an earlier commit that is used for a later one.
- A check of only the new files. A README count or a link can break elsewhere.
- Trust in a citation without opening it.

## Checklist

- [ ] Commit recorded, working tree clean
- [ ] Syntax test run by you, totals recorded
- [ ] Existing query files unchanged
- [ ] Each requirement answered yes or no
- [ ] Each new query attacked
- [ ] Sources opened for a sample of claims, and the sample is named
- [ ] Counts and links checked
- [ ] Secret and indicator scan done

## Definition of done

The report gives the commit, the test totals, an answer for each requirement, the faults with evidence, what was not checked, and one final word: PASS or FAIL.

## Sources

- Repository: `docs/reference/kql-validation.md`, `repo-contract.md`
- Advanced hunting schema: https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-schema-tables
- MITRE ATT&CK: https://attack.mitre.org/
