# KQL patterns

## File header

```kql
// <Area> — <what it shows>
// Runs in: Defender XDR Advanced Hunting (also works in Sentinel when the table is streamed)
// MITRE: T0000.000, or n/a (triage)
// What it covers, what a hit means, how to read the result
// Needs: table and licence, if any table is not from Defender for Endpoint
// Benign causes: ...
// Cannot show: ...
// VERIFY: <name that Microsoft Learn does not confirm>; <short query to check it>
// Ref: docs/...
```

Leave one blank line, then the inputs. Keep the comment above `T0` exactly as shown.

```kql
// REPLACE: incident time (T0, UTC) on the next line before running
let T0 = datetime(PASTE_TIME_UTC);
// REPLACE: short device name (e.g. PC01); startswith matches the FQDN, case-insensitive
let Device = "HOSTNAME";
// OPTIONAL: SAM account name (e.g. jsmith); leave unchanged, or set to "", to include every account
let User = "USERNAME";
// The name is split so that a replace-all of the placeholder cannot switch the filter off
let AllUsers = isempty(User) or User == strcat("USER", "NAME");
let Before = 1h;
let After = 4h;
```

Optional user filter: `| where AllUsers or AccountName =~ User`.

## Attack-chain columns

Queries in `kql/attack-chain/` return these columns, in this order. All are strings except `Timestamp`.

`Timestamp, Stage, Activity, DeviceName, AccountName, ProcessName, ParentProcess, CommandLine, FilePath, NetworkDestination, SourceTable`

- `Stage` is one of: Origin, Download, Execution, Persistence, C2, Exfiltration.
- `Activity` says why the row is there.
- `ProcessName` is the process that did the action. In a process event it is the new process, and `ParentProcess` is the process that started it.
- `FilePath` is `FolderPath`. Do not add `FileName` to it unless the path does not already end with it.
- A stage label is a guide for the analyst, not proof of cause.

## Behaviour, not indicators

A list of product or service names is acceptable as context, such as file-sharing services. It must not be the only reason for a hit if a behaviour is available. Attackers change names.

## Correlate two behaviours on one process

1. Build each side with `DeviceId`, the process ID, the process creation time and one time column.
2. Summarise each side to one row per process.
3. Join with `kind=inner`, and test the time order.

## Estate-wide use

State in the header which line to remove. Without the device filter, reduce the window first: Advanced Hunting has row, time and CPU limits.
