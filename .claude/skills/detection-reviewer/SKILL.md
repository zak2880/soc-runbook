---
name: detection-reviewer
description: How to review a KQL detection or investigation query for logic faults, false positives, missed activity and performance, and return PASS or FAIL. Use after the schema check and before documentation.
---

# Reviewing a query

Read the query before its header. Write down what it does, then compare that with what the header says.

## Decision process

1. **Trace a true positive.** Invent one realistic event. Take its values through each line. If a line drops it, that is a fault.
2. **Trace evasions.** Try a renamed binary, different case, `.exe` in the command line, quoted paths, 32-bit paths, `-` in place of `/`, and a gap longer than the window.
3. **Trace benign activity.** Try a browser update, a per-user installer, a management agent, a backup job and an administrator script. Estimate how many rows a normal device gives.
4. **Check joins.** Look for a wrong kind, empty keys, process ID reuse, no time condition, and rows multiplied by the join.
5. **Check nulls and unions.** Look for rows lost in a comparison with null, and for legs with different columns or types.
6. **Check cost.** Time and device filters must come first in every table reference. Regex must come after a cheap filter.
7. **Check the claim.** The header must state limits, benign causes and any licence. It must not call a correlation a cause.
8. **Check overlap.** Search `kql/` for a query that gives the same result.

## Verdict

- **FAIL**: a realistic true positive is dropped without a stated limit; the result is wrong or misleading; the noise hides the signal; a filter is missing from a table reference; or the query repeats an existing one.
- **PASS**: none of these is true. List small improvements separately and mark them optional.

A FAIL needs a line, an example event, the wrong result, and the smallest fix. Style is not a reason to FAIL.

## Worked examples

**Bad review:** "FAIL. May cause false positives. Consider tuning." The writer cannot act on it.
**Good review:** "FAIL, line 24. `FileName == "powershell.exe"` is case-sensitive. An event with `PowerShell.EXE` is dropped. Use `=~`."

**Bad review:** "PASS. The logic looks good." There is no evidence of a test.
**Good review:** "PASS. Traced: a `.lnk` created in the user Startup folder by `wscript.exe` reaches the output. Traced: `OneDriveSetup.exe` setting its Run value also appears; the header names it as benign. Optional: project `PreviousFileName`."

## Common mistakes

- A FAIL for a limit that the header states and the telemetry causes.
- A request for exclusions that also hide attacks.
- Trust in the header, or in the writer's summary.
- A review of the changed lines only. A fix can break another leg.

## Checklist

- [ ] One true positive and one benign event traced through each query
- [ ] At least two evasions tried
- [ ] Each join and union checked
- [ ] Filters checked in each table reference
- [ ] Header compared with behaviour
- [ ] Overlap checked

## Definition of done

Each query has PASS or FAIL. Each FAIL has a line, an example and a fix. Each PASS names the events that were traced.

## Sources

- Repository: `docs/reference/common-false-positives.md`, `docs/reference/escalation-triggers.md`
- Advanced hunting best practices: https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-best-practices
- join: https://learn.microsoft.com/en-us/kusto/query/join-operator
- ATT&CK detection strategies: https://attack.mitre.org/detectionstrategies/
