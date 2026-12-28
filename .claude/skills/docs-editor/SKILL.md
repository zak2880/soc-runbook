---
name: docs-editor
description: How to update this repository's README files, MITRE map, playbook links and reference guides so that they match the queries. Use after queries are added or changed and have passed review.
---

# Editing the documentation

The query is the source of truth. Read each `.kql` file before you describe it.

## Decision process

1. List the new or changed queries and their `// MITRE:` lines.
2. Update these files, in this order:
   - `kql/README.md`: one row per query under its folder heading, with file link, what it detects, and MITRE IDs. Copy the IDs from the query header.
   - `README.md`: the folder row in the KQL library table, the row in the Reference table for a new guide, and the ATT&CK coverage counts.
   - `MITRE-mapping.md`: the technique rows, then the "Coverage by tactic" counts, then the totals.
   - `repo-contract.md`: the folder in the Structure block, and new tables in the table list.
   - Playbooks: a link at the step where the analyst needs the query. Add one sentence. Do not rewrite the step.
3. Count again from the MITRE tables. Do not add to the old number.
4. Open each relative link target. Check each `#anchor` against the heading.

## MITRE map rules

- **Query** means that a linked `.kql` file implements the detection. **Guidance** means that a document describes it. **Gap** means neither.
- If a Gap or Guidance technique now has a query, change its status and both counts.
- If a query adds to an existing row, add the link to that row. Do not create a second row for the same behaviour.
- The per-tactic count uses the strongest status for each ID in that tactic. The total counts each ID once.
- A triage query with `n/a (triage)` does not change the map.

## Style

- UK English: behaviour, defence, organise. Keep official names: the ATT&CK tactic is "Defense Impairment", and product names keep their spelling.
- Short sentences. Say what to do, then what to expect.
- Dates are DD/MM/YYYY in new prose. Keep the date format that a file already uses.
- Say "a reason to look", not "proof", for a hunting hit.
- Defang indicators: `hxxps://example[.]com`.

## Worked examples

**Bad row:** `| loader.kql | Detects all loaders | T1105 |`. There is no link, and the claim is false.
**Good row:** `| [example.kql](malware/example.kql) | Script host writes an executable to a user-writable path and starts it within 10 minutes | T1105, T1059.007 |`

**Bad count:** 39 becomes 42 because three queries were added. Two of them use techniques that were already counted.
**Good count:** count the unique IDs in the tables by status, then update the text.

## Common mistakes

- A description copied from the plan instead of the query.
- New folder added to `kql/README.md` but not to `repo-contract.md`.
- A guide that repeats a playbook. Link to the playbook instead.
- Unrelated tidying in the same change.

## Checklist

- [ ] Each new query has a row, and each row matches its header
- [ ] MITRE statuses, tactic counts and totals agree in both files
- [ ] New folders are in `README.md` and `repo-contract.md`
- [ ] Links and anchors resolve
- [ ] Guides cite their sources
- [ ] No unrelated edits; no `.kql` edits

## Definition of done

A reader can find each new query from `README.md`, `kql/README.md` and the relevant playbook, and every count can be reproduced from the tables.

## Sources

- Repository: `repo-contract.md`, `kql/README.md`, `MITRE-mapping.md`
- MITRE ATT&CK: https://attack.mitre.org/
- Microsoft Style Guide: https://learn.microsoft.com/en-us/style-guide/welcome/
