---
name: kql-writer
description: How to write KQL for Defender XDR Advanced Hunting and Microsoft Sentinel in this repository, including the file header, placeholders, T0 anchoring, performance, joins, unions and null handling. Use when creating or fixing any .kql file.
---

# Writing KQL for this repository

Read `repo-contract.md`, `kql/README.md` and one query in the target folder first. For the header template and longer patterns, read [reference/patterns.md](reference/patterns.md).

## Decision process

1. **What question does the query answer?** Write it as the first header line. One file holds one query.
2. **Does a query already answer it?** Search `kql/`. If so, link to it. Do not copy it.
3. **Which table records the behaviour?** Read the columns in `../schema-checker/reference/table-columns.md`. Defender for Endpoint does not record plain file reads or network byte counts.
4. **Investigation or hunt?** An investigation query filters on one device around T0. A hunt keeps the same inputs and says which line to remove.
5. **Is a correlation needed?** Prefer one table, then `union`, then `join`. Each step costs more.
6. **Write, test, then try to break it.** Think of one real event that should match and one benign event that should not. Trace both through each line.

## Rules

**Filter early.** Put the `Timestamp` filter first and the device filter second, in every table reference, including inside each `let` and each side of a join. Then filter on `ActionType`, then on text. Do this before `extend`, `parse_json` and regex.

**T0 anchoring.** Use `Timestamp between ((T0 - Before) .. (T0 + After))`. Do not use `ago()` in an investigation query: it moves with the clock, so tomorrow's rerun gives a different answer. Advanced Hunting holds 30 days of native data.

**Timestamp or TimeGenerated.** Defender tables use `Timestamp`. Sentinel-only tables (`SigninLogs`, `OfficeActivity`, `CommonSecurityLog`) use `TimeGenerated`. Do not mix them in a union without renaming one.

**`has` or `contains`.** `has` matches whole terms and uses the index. A term is a run of letters and digits, so punctuation splits terms.
- Use `has` for a complete word: `ProcessCommandLine has "urlcache"`.
- `has` misses part of a word: `has "Upload"` does not match `UploadFile`. Use `contains` or a regex, and say why in a comment.
- A phrase in `has` needs the terms in order with the same separators: `has "bcdedit /set"` misses `bcdedit.exe /set`.
- Put a cheap filter before a regex.

**Case.** `=~` and `in~` ignore case. `==` and `in` do not. File names and account names vary in case, so use `=~` or `in~`. `matches regex` is case-sensitive unless it starts with `(?i)`.

**Join kind and size.** Always write `kind=`. The default, `innerunique`, removes duplicate left rows by key and can lose evidence. Put the smaller table on the left. Filter both sides on time and device. Reduce each side to the needed columns. After a join on device or user alone, add a time condition; without one, each row pairs with every row. `leftouter` keeps unmatched left rows only if later `where` lines allow nulls.

**Process identity.** Process IDs are reused. Join a process on `DeviceId`, process ID and creation time. Do not join on file name alone.

**Union alignment.** Project the same column names, types and order in every leg. A type mismatch creates two columns, such as `Port_long` and `Port_int`. Cast with `tostring()`. Use `""` for a string that a leg does not have.

**Dynamic parsing.** `AdditionalFields` is a string in the Defender XDR Device, Email and Alert tables, and dynamic in `CloudAppEvents` and `IdentityLogonEvents`. Use `tostring()` before you mix it with strings. Filter first, then use `parse_json()` once in an `extend`, then cast each value: `tostring(Info.DriveLetter)`. Keys often have no published list, so add a VERIFY line.

**Null handling.** An empty string is not null: test strings with `isempty()` and `isnotempty()`. Other types use `isnull()`. With a null value, `==`, `<` and `>` drop the row without a warning, but `!=` against a non-null value keeps it. Test with `isnull()` first. `SHA256` is often empty; project `SHA1` too. In `strcat()`, an empty value leaves stray separators; use `iff()` where it matters.

**Joins on empty keys.** Two empty strings match. Filter out empty keys before a join on a hash, URL or account.

## Worked examples

**1. Correlation**

Bad: no `kind`, no filter on the right, no time condition. It loses left rows and pairs unrelated events.
```kql
DeviceFileEvents
| where Timestamp > ago(7d)
| join DeviceProcessEvents on SHA1
```
Good: each side is filtered, empty keys are removed, and the order in time is tested.
```kql
let Dropped = DeviceFileEvents
| where Timestamp between ((T0 - Before) .. (T0 + After))
| where DeviceName startswith Device
| where ActionType in ("FileCreated", "FileRenamed") and isnotempty(SHA1)
| project FileTime = Timestamp, DeviceId, SHA1, FolderPath;
Dropped
| join kind=inner (DeviceProcessEvents
    | where Timestamp between ((T0 - Before) .. (T0 + After))
    | where DeviceName startswith Device and isnotempty(SHA1)
    | project ProcTime = Timestamp, DeviceId, SHA1, ProcessCommandLine) on DeviceId, SHA1
| where ProcTime >= FileTime
```

**2. String matching**

Bad: `ProcessCommandLine has "bcdedit /set"` misses `bcdedit.exe /set {default} recoveryenabled no`.
Good: `ProcessCommandLine has "bcdedit" and ProcessCommandLine has "recoveryenabled"`. Each term is indexed, and the order and the extension do not matter.

**3. Union**

Bad: one leg projects `RemotePort` as an int and the other as `""`. The result has two port columns.
Good: every leg projects `RemoteDestination` as a string, such as `strcat(RemoteIP, ":", tostring(RemotePort))`, or `""`.

## Common mistakes

- `!has` or `!in~` on an optional column that also hides the evidence.
- A regex path without the escaped backslash. In `@"..."` use `\\` for one literal backslash; in a plain string use `"\\"`.
- Exclusions by file name only. An attacker can use that name. Prefer a path, and say what the exclusion hides.
- A header that claims more than the query does.
- `order by` in the middle of a query. Sort once, at the end.
- A `where` on a computed column when a table column would work.

## Checklist

- [ ] Header follows the template; the second line is `// Runs in:`
- [ ] Placeholders come from `kql/README.md`
- [ ] Time and device filters are in every table reference
- [ ] Every join states `kind=` and has a time condition
- [ ] Every union leg has the same columns and types
- [ ] Unconfirmed names have a `// VERIFY:` line
- [ ] Benign causes and blind spots are in the header
- [ ] No hash, domain or IP address used as the detection
- [ ] The syntax test passes

## Definition of done

`pwsh ./scripts/test-kql.ps1` passes, each checklist item is true, and you can name one event that matches and one that does not. The syntax test does not check tables or columns.

## Sources

- Repository: `repo-contract.md`, `kql/README.md`, `docs/reference/kql-validation.md`
- Advanced hunting best practices: https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-best-practices
- KQL best practices: https://learn.microsoft.com/en-us/kusto/query/best-practices
- String operators: https://learn.microsoft.com/en-us/kusto/query/datatypes-string-operators
- join: https://learn.microsoft.com/en-us/kusto/query/join-operator
- union: https://learn.microsoft.com/en-us/kusto/query/union-operator
- Null values: https://learn.microsoft.com/en-us/kusto/query/scalar-data-types/null-values
- Advanced hunting limits: https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-limits
