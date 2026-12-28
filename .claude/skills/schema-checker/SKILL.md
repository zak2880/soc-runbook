---
name: schema-checker
description: How to verify KQL tables, columns and ActionType values against Microsoft Learn, and when to add a VERIFY line. Use after any query is written or changed.
---

# Checking KQL against the published schema

The repository's syntax test checks grammar only. A misspelt column passes it. This check finds that error.

## Decision process

For each query:

1. List each table, each column with its table, and each literal value compared with `ActionType` or another fixed-value column.
2. Compare the columns with [reference/table-columns.md](reference/table-columns.md). It is a dated copy of Microsoft Learn. If a name is missing there, open the live page before you report a fault.
3. Trace renamed columns. After `project`, `summarize` or a `let`, only the new names exist.
4. Check types. `AdditionalFields` is a string in the Device, Email and Alert tables but dynamic in `CloudAppEvents` and `IdentityLogonEvents`, ports are integers, and process IDs are long.
5. For each ActionType or fixed value, search Microsoft Learn for the exact spelling.
6. Give one status to each name:
   - **CONFIRMED**: a Learn page shows it. Give the URL.
   - **VERIFY**: no Learn page shows it, or Learn shows a different spelling. Give the header line to add.
   - **WRONG**: Learn contradicts it. This is a FAIL.

Microsoft directs readers to the in-portal schema reference for ActionType values. Many real values are therefore absent from Learn. Absent means VERIFY, not WRONG. A blog, or another file in this repository, does not confirm a value.

## VERIFY line

State what is not confirmed and give a query that settles it:
```
// VERIFY: ActionType "ScheduledTaskCreated" is not listed on Microsoft Learn:
// DeviceEvents | where Timestamp > ago(1d) | summarize count() by ActionType
```
One VERIFY entry may cover several names in the same table.

## Worked examples

**Bad:** `DeviceFileEvents | project AccountName`. The table has no `AccountName`. The syntax test passes, but the query fails in the portal. Status: WRONG.
**Good:** `project AccountName = InitiatingProcessAccountName`. Status: CONFIRMED.

**Bad report:** "ConnectionSuccess is used in other queries here, so it is fine." Another query is not a source.
**Good report:** "ConnectionSuccess: CONFIRMED", with the URL of a Learn page that shows it, or VERIFY if you found none.

## Common mistakes

- `FileOriginReferrerUrl` exists in `DeviceFileEvents`, not in `DeviceEvents`.
- `InitiatingProcessParentFileName` is the grandparent in a `DeviceProcessEvents` row, not the parent.
- `RemoteUrl` may hold a host name only.
- `UrlClickEvents` has `AccountUpn`, not `AccountName` or `DeviceName`.
- JSON keys inside `AdditionalFields` are not columns. Learn rarely lists them, so use VERIFY.
- `LatestDeliveryAction` and `LatestDeliveryLocation` are not in the Streaming API, so they can be absent in Sentinel.

## Checklist

- [ ] Each table and column checked, in each leg and each `let`
- [ ] Renamed columns traced to the end of the query
- [ ] Types checked in joins, unions and comparisons
- [ ] Each ActionType has a status, and a URL if CONFIRMED
- [ ] Each VERIFY name appears in the query's header
- [ ] Licence or service needed by each table is stated in the header

## Definition of done

Each name has a status with evidence, and the result for each query is PASS or FAIL. A query passes when nothing is WRONG and each VERIFY name has its header line.

## Sources

- Schema tables: https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-schema-tables
- Table pages: listed in [reference/table-columns.md](reference/table-columns.md)
- ASR ActionTypes: https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference
- Repository: `docs/reference/kql-validation.md`
