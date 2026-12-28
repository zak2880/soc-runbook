# Attack-chain walkthrough

Work backwards from an alert to the origin, then forwards to exfiltration, with the queries in [kql/attack-chain/](../../kql/attack-chain/).

Stage labels are a guide for the analyst, not proof of cause. A hit is a reason to look. The queries are syntax-checked and have not been run on live data; each file's `VERIFY` notes list what to test in your tenant.

The scenario playbooks still set the order of containment and response. Start with the playbook for your alert (for example [C2 beaconing](../scenarios/08-c2-beaconing/playbook.md) or [initial access](../scenarios/10-initial-access/playbook.md)) and use this to build the chain.

## Set the inputs

| Input | Set it to |
|-------|-----------|
| `T0` | UTC time of the event you are working from. Start with the earliest malicious event you know |
| `Device` | Short device name, for example `PC01`. Check `DeviceName` in the results, as `PC01` also matches `PC010` |
| `User` | SAM account name, for example `jsmith`. Leave `USERNAME`, or set it to `""`, to include every account. Do that if the chain may run as SYSTEM or a service |
| `Upn` | Mail address, in `origin.kql` and `full-timeline.kql` only. Left as `PASTE_UPN_HERE`, there are no email or click rows |
| `Before`, `After` | The window around `T0`. Each file has its own default |

Every file returns the same columns: `Timestamp`, `Stage`, `Activity`, `DeviceName`, `AccountName`, `ProcessName`, `ParentProcess`, `CommandLine`, `FilePath`, `NetworkDestination`, `SourceTable`.

## Which query first

- A TI file or network-match alert: [post-alert-quick-triage.kql](../../kql/triage/post-alert-quick-triage.kql). It starts 1h before `T0` and includes credential theft, defence impairment, alerts and your IOC.
- You need the shape of the whole incident: [full-timeline.kql](../../kql/attack-chain/full-timeline.kql). It starts 24h before `T0`. It uses fewer conditions than the stage files, so an empty stage is not final.
- You have one question, or a stage in the timeline is empty or interesting: run that stage file.

## Stages

| Stage | Query | Tables | Needs |
|-------|-------|--------|-------|
| Origin | [origin.kql](../../kql/attack-chain/origin.kql) | `EmailEvents`, `EmailAttachmentInfo`, `EmailUrlInfo`, `UrlClickEvents`, `DeviceFileEvents`, `DeviceEvents`, `DeviceProcessEvents` | Defender for Endpoint; Defender for Office 365 for mail and clicks (Safe Links) |
| Download | [download.kql](../../kql/attack-chain/download.kql) | `DeviceFileEvents` | Defender for Endpoint |
| Execution | [execution.kql](../../kql/attack-chain/execution.kql) | `DeviceProcessEvents`, `DeviceFileEvents` | Defender for Endpoint |
| Persistence | [persistence.kql](../../kql/attack-chain/persistence.kql) | `DeviceFileEvents`, `DeviceRegistryEvents`, `DeviceProcessEvents`, `DeviceEvents` | Defender for Endpoint |
| C2 | [c2.kql](../../kql/attack-chain/c2.kql) | `DeviceNetworkEvents` | Defender for Endpoint |
| Exfiltration | [exfiltration.kql](../../kql/attack-chain/exfiltration.kql) | `DeviceProcessEvents`, `DeviceFileEvents`, `DeviceNetworkEvents`, `DeviceEvents` | Defender for Endpoint |

A missing table fails the whole query. Without Defender for Office 365, delete the mail and click blocks and their names in the last `union`, as the file header says.

## Backwards: from the alert to the origin

Skip to the step that matches your alert. At each step, write down the time, path, account and SHA1 before you move on.

1. **From a C2 or persistence alert to execution.**
   - C2: in `c2.kql`, carry `FilePath` (the program that connected), `AccountName` and `Timestamp`.
   - Persistence: in `persistence.kql`, carry what the entry starts. It is in `Activity` for a registry value, and in `FilePath` for a Startup folder file. For a row from a task or service command, it is in `CommandLine` (`/tr`, `binPath` or the PowerShell action). For a `ScheduledTaskCreated` or `ServiceInstalled` event, read the raw fields in `Activity`, and `FilePath` for a service. In the other rows, `CommandLine` is the process that made the entry.
   - Set `T0` to the earliest `Timestamp` found. Run `execution.kql`.
2. **From execution to download.** Find the row for that program in `FilePath`, `CommandLine` or `Activity`. "Runs or opens a file written ..." in `Activity` gives the landed path, the writing process, the delay in seconds and sometimes the URL. Set `T0` to the write time (run time minus the delay). Run `download.kql`; raise `Before` if the file is older than 4h.
3. **From download to origin.** Find the file in `FilePath`. Carry `NetworkDestination` (the origin URL), the file name, the SHA1 and referrer in `Activity`, and `ProcessName` (browser, mail client or archive tool). If the writer is an archive tool, find the archive's own row and repeat. Set `T0` to its `Timestamp` and run `origin.kql` with `Upn` set.
4. **Read the origin.** Match the URL host or file name against `NetworkDestination` and `FilePath` in the email, click, download-source and URL-opened rows. A "USB drive" row points to removable media. If nothing fits, raise `Before`: mail can arrive days before it is opened.

## Forwards: from the origin to exfiltration

Start from the origin time and run each file in turn. For each, set `T0` to the earliest event of the previous stage and keep the account and path in view.

1. **Execution** (`execution.kql`): what ran the delivered file, and what that process started. Raise `After` if the user opened it late.
2. **Persistence** (`persistence.kql`, 24h either side): entries that start a file or command from step 1. Then use the [persistence playbook](../scenarios/04-persistence-detected/playbook.md).
3. **C2** (`c2.kql`, 24h after): destinations used by those programs. For timing, run the [beacon queries](../../kql/network/beacon-interval-regularity.kql).
4. **Exfiltration** (`exfiltration.kql`, 24h after): an archive followed by an upload, a transfer tool or a USB write. A connection row does not show that data left. Confirm volume with [firewall-large-outbound-transfer.kql](../../kql/exfiltration/firewall-large-outbound-transfer.kql).

To look further than a window allows, move `T0` forward and run again. Advanced Hunting holds 30 days.

## Worked example (fictional)

Alert: unusual connection from `PC01`, user `jsmith`, at 14:05.

1. `c2.kql`, `T0` = 14:05. A row shows `C:\Users\jsmith\AppData\Roaming\updater.exe` connecting to `c2.example[.]com`, first at 13:52.
2. `execution.kql`, `T0` = 13:52. `updater.exe` "Runs or opens a file written 40s earlier by powershell.exe". Earlier rows show `wscript.exe`, started by `explorer.exe`, opening `invoice.js`, and then starting `powershell.exe`.
3. `download.kql`, `T0` = 13:51. `invoice.zip` was written by `msedge.exe` at 13:47 from `hxxps://files.example[.]com/invoice.zip`, and `invoice.js` was unpacked at 13:49.
4. `origin.kql`, `T0` = 13:47, `Upn` = `jsmith@example.com`. An email at 09:10 carries a URL on `files.example[.]com`, followed by a Safe Links click at 13:46.
5. Forwards: `persistence.kql` shows a Run key for `updater.exe`. `exfiltration.kql` returns nothing.

Record: email, link click, ZIP, JavaScript, PowerShell, `updater.exe`, Run key, C2. Exfiltration: not seen, which is not the same as none. Then scope the sender, URL and hash across the estate.

## An empty result

It means that no row matched these conditions, for these inputs, in the telemetry that exists. It does not clear the device. Check:

- `T0` is in UTC, and the window reaches the event.
- `User` is not hiding SYSTEM or another account. Set it back to `USERNAME`.
- `Upn` is set, and matches the mail address.
- The device was onboarded and reporting then, and the data is under 30 days old.
- The "Cannot show" and `VERIFY` lines in the file header. For example, C2 inside a browser and uploads through a browser to storage services are not visible.

Record "not seen" with the query, window and inputs.

## Stop and escalate

Do not finish the chain first. Stop and follow [Escalation triggers](escalation-triggers.md#escalate-immediately--no-exceptions) as soon as you see one, for example a live C2 session, lateral movement, credential dumping, shadow copy deletion or data leaving. Send the chain you have, with its gaps marked.
