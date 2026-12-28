# KQL query library

Index of all queries in this library. MITRE IDs follow [MITRE-mapping.md](../MITRE-mapping.md) (ATT&CK v20.0); `n/a (triage)` marks scoping queries that detect no technique. Each file contains a single query with a comment block explaining what it detects, what the key thresholds are, and which doc it relates to.

All queries are syntax-checked by the harness in `tests/kql-smoke/`. See [docs/reference/kql-validation.md](../docs/reference/kql-validation.md) for details.

Replace placeholders before running:

- `HOSTNAME` — the **short** device name (e.g. `PC01`). Queries match it with `DeviceName startswith "HOSTNAME"`, which is case-insensitive and also matches the FQDN that `DeviceName` stores. It also matches longer names that share the prefix (`PC01` matches `PC010`), so check `DeviceName` in the results. In [malware/](#malware), [dns-tunnelling.kql](network/dns-tunnelling.kql), [beacon-after-hours.kql](network/beacon-after-hours.kql), [new-local-accounts-created.kql](identity/new-local-accounts-created.kql) and [clickfix-lolbin-from-browser-explorer.kql](process/clickfix-lolbin-from-browser-explorer.kql) you can set it to `""` for an estate-wide hunt; shorten `Before` and `After` first.
- `USERNAME` — the SAM account name (e.g. `jsmith`), not the UPN. In [attack-chain/](#attack-chain) and [malware/](#malware) it is optional: leave it as `USERNAME`, or set it to `""`, to include every account.
- `PASTE_UPN_HERE` — optional, used by [attack-chain/origin.kql](attack-chain/origin.kql) and [attack-chain/full-timeline.kql](attack-chain/full-timeline.kql): the user's UPN or mail address (e.g. `jsmith@example.com`). Leave it to skip the email and click rows.
- `Before` / `After` — in [attack-chain/](#attack-chain), [malware/](#malware) and the four queries named in the `HOSTNAME` bullet, how far either side of `T0` to search. Each file has its own defaults; change them as needed.
- `PASTE_SHA1_HERE` / `PASTE_SHA256_HERE` — file hashes. SHA256 is often empty in Defender tables; paste SHA1 too.
- `IOC` — optional, used only by [triage/post-alert-quick-triage.kql](triage/post-alert-quick-triage.kql): the IP, domain, URL fragment, file name or SHA1 from the alert. Leave it as `PASTE_IOC_HERE` to skip the indicator rows.
- `T0` — the incident time in UTC, on the line under `// REPLACE: incident time`. Both the `.kql` files and the copies embedded in `docs/` use `datetime(PASTE_TIME_UTC)`, which fails to parse until replaced. For a routine hunt, set `T0` to `now()`.

Each query's second header line says where it runs (`// Runs in:`). Defender tables use `Timestamp`; Sentinel-only tables (`SigninLogs`, `AADNonInteractiveUserSignInLogs`, `OfficeActivity`, `CommonSecurityLog`) use `TimeGenerated`. Advanced Hunting holds 30 days of native data.

---

## process/

| File | What it detects | MITRE |
|------|----------------|-------|
| [suspicious-powershell.kql](process/suspicious-powershell.kql) | Encoded commands, download cradles, fileless execution, evasion flags | T1059.001, T1027 |
| [office-spawning-shells.kql](process/office-spawning-shells.kql) | Office applications spawning cmd, PowerShell, mshta, or LOLBins | T1566.001, T1204.002 |
| [lolbin-sweep.kql](process/lolbin-sweep.kql) | All LOLBin abuse in one query — certutil, mshta, regsvr32, rundll32, wmic, bitsadmin | T1218.005, T1218.010, T1218.011, T1059.001, T1059.007, T1105, T1140, T1047, T1197, T1003.001, T1490 |
| [processes-in-time-window.kql](process/processes-in-time-window.kql) | All process events on a device within a specific time window | n/a (triage) |
| [credential-access-sweep.kql](process/credential-access-sweep.kql) | Mimikatz, DCSync, Kerberoasting, AS-REP roasting, token manipulation | T1003.001, T1003.002, T1003.003, T1003.006, T1558.003, T1558.004 |
| [clickfix-lolbin-from-browser-explorer.kql](process/clickfix-lolbin-from-browser-explorer.kql) | LOLBin spawned from explorer.exe/browser with encoded/hidden command line, with the nearest browser process start in the 5 minutes before, if any | T1204.004 |

---

## network/

| File | What it detects | MITRE |
|------|----------------|-------|
| [beacon-high-connection-count.kql](network/beacon-high-connection-count.kql) | Devices hitting the same external IP 30+ times per day | T1071.001 |
| [beacon-interval-regularity.kql](network/beacon-interval-regularity.kql) | Low standard deviation of connection intervals — catches jittered beacons | T1071.001 |
| [beacon-after-hours.kql](network/beacon-after-hours.kql) | More than 10 outbound connections to external addresses from one device in one night, 01:00 to 04:59 UTC | T1071.001 |
| [beacon-suspicion-score.kql](network/beacon-suspicion-score.kql) | Combined score across count, after-hours activity, and port consistency | T1071.001 |
| [dns-tunnelling.kql](network/dns-tunnelling.kql) | Many different long names under one parent domain from one device (hex, base32, base64 or other text), as in DNS tunnelling | T1071.004 |
| [lateral-movement-scanning.kql](network/lateral-movement-scanning.kql) | Device probing internal IPs on SMB, RDP, WinRM, and WMI ports | T1046 |
| [unusual-outbound-ports.kql](network/unusual-outbound-ports.kql) | Connections on known C2 and reverse shell ports (4444, 50050, 1337, etc.) | T1571 |
| [lots-suspicious-process-to-cloud.kql](network/lots-suspicious-process-to-cloud.kql) | Non-browser process connecting to Discord CDN, Telegram, Pastebin, paste sites | T1102 |
| [lots-scripting-engine-to-cloud-storage.kql](network/lots-scripting-engine-to-cloud-storage.kql) | Scripting engines reaching OneDrive, SharePoint, GitHub, Google Drive | T1102 |
| [lots-dead-drop-resolver.kql](network/lots-dead-drop-resolver.kql) | Scripting engine hits paste service then immediately connects to a raw IP | T1102.001 |
| [lots-exfiltration-via-cloud.kql](network/lots-exfiltration-via-cloud.kql) | Non-browser connections to cloud storage (connection count; no volume data) | T1567.002 |
| [clickfix-callout-correlation.kql](network/clickfix-callout-correlation.kql) | Confirms a ClickFix LOLBin reached its staging/C2 domain | T1071.001 |
| [clickfix-tenant-wide-ioc-hunt.kql](network/clickfix-tenant-wide-ioc-hunt.kql) | Union hunt for a known ClickFix domain across process, network, URL-click, and email-URL telemetry | n/a (triage) |
| [clickfix-etherhiding-rpc-callout.kql](network/clickfix-etherhiding-rpc-callout.kql) | Non-browser process connecting to a BSC/EVM RPC host — EtherHiding smart-contract C2 | T1102 |

---

## persistence/

| File | What it detects | MITRE |
|------|----------------|-------|
| [registry-run-key-modifications.kql](persistence/registry-run-key-modifications.kql) | Modifications to HKCU/HKLM Run, RunOnce, and Winlogon keys | T1547.001, T1547.004 |
| [scheduled-task-creation.kql](persistence/scheduled-task-creation.kql) | New scheduled tasks created via schtasks.exe | T1053.005 |
| [new-services-installed.kql](persistence/new-services-installed.kql) | New Windows services installed on a device | T1543.003 |
| [wmi-subscription-creation.kql](persistence/wmi-subscription-creation.kql) | WMI event filter, consumer, and binding creation | T1546.003 |

---

## files/

| File | What it detects | MITRE |
|------|----------------|-------|
| [executables-in-suspicious-paths.kql](files/executables-in-suspicious-paths.kql) | Executables and scripts written to Temp, AppData, ProgramData, Public | n/a (triage) |
| [hash-sweep-across-estate.kql](files/hash-sweep-across-estate.kql) | Known-bad SHA1/SHA256 appearing on any device in the estate | n/a (triage) |

---

## identity/

| File | What it detects | MITRE |
|------|----------------|-------|
| [lsass-access-credential-dump.kql](identity/lsass-access-credential-dump.kql) | Non-Windows process opening lsass.exe | T1003.001 |
| [user-on-multiple-devices.kql](identity/user-on-multiple-devices.kql) | Account appearing on 3+ devices via network or RDP logon | T1021.001 |
| [new-local-accounts-created.kql](identity/new-local-accounts-created.kql) | New local user accounts, and accounts added to the local Administrators group | T1136.001, T1098.007 |
| [all-alerts-for-device.kql](identity/all-alerts-for-device.kql) | All Defender alerts for a specific device in the last 7 days | n/a (triage) |
| [entra-impossible-travel.kql](identity/entra-impossible-travel.kql) | Account signing in from two different countries within 1 hour | T1078 |
| [entra-mfa-fatigue.kql](identity/entra-mfa-fatigue.kql) | 5+ failed MFA prompts in 10 minutes against a single account | T1621 |
| [browser-credential-theft.kql](identity/browser-credential-theft.kql) | Browser credential/cookie store copied by a non-browser process, stealer tooling, headless browser with remote debugging port | T1555.003, T1539 |
| [credential-store-and-secret-hunting.kql](identity/credential-store-and-secret-hunting.kql) | Credential Manager, KeePass vaults, passwords searched for in files, cloud/dev tokens and private keys, saved remote-access credentials | T1555.004, T1555.005, T1552.001, T1552.002, T1552.004, T1552.006 |
| [credential-dump-artefacts.kql](identity/credential-dump-artefacts.kql) | lsass dump tools, ntdsutil IFM, esentutl, shadow-copy copies, and the dump files and hive copies they leave | T1003.001, T1003.002, T1003.003 |
| [entra-signin-after-endpoint-compromise.kql](identity/entra-signin-after-endpoint-compromise.kql) | Sign-ins for an account from 24h before T0 onward, flagging IPs not seen in the 30 days before that, including non-interactive (Sentinel) | T1078.004, T1550.001 |

---

## exfiltration/

| File | What it detects | MITRE |
|------|----------------|-------|
| [archive-staging.kql](exfiltration/archive-staging.kql) | Password-protected or bulk archive creation and archive files in staging paths, with size | T1560.001, T1074.001 |
| [exfil-tools-and-cli.kql](exfiltration/exfil-tools-and-cli.kql) | rclone, Mega, WinSCP/scp/sftp/ftp, curl and PowerShell uploads, cloud CLI copies, BITS uploads | T1048, T1567.002 |
| [exfil-services-and-webhooks.kql](exfiltration/exfil-services-and-webhooks.kql) | Anonymous file drops, paste sites, webhook/messaging APIs and tunnel services (connection counts) | T1567.002, T1567.004, T1572 |
| [firewall-large-outbound-transfer.kql](exfiltration/firewall-large-outbound-transfer.kql) | Megabytes sent from a device's IPs to public destinations, from firewall logs (Sentinel) | T1041, T1048 |
| [usb-removable-media.kql](exfiltration/usb-removable-media.kql) | USB mounts and file writes to the mounted drive letters | T1052.001 |
| [m365-mailbox-forwarding-rules.kql](exfiltration/m365-mailbox-forwarding-rules.kql) | Inbox rules (OWA, PowerShell and Outlook client), transport rules and mailbox settings that forward, redirect or hide mail; added mailbox permissions (Sentinel) | T1114.003, T1564.008, T1098.002 |

---

## attack-chain/

One query per stage for one device and user around `T0`, plus a full timeline. Stage labels are a guide for the analyst, not proof of cause. How to use them: [attack-chain walkthrough](../docs/reference/attack-chain-walkthrough.md).

| File | What it detects | MITRE |
|------|----------------|-------|
| [origin.kql](attack-chain/origin.kql) | Delivered email, Safe Links clicks, mail-client files, web download sources, URLs opened from apps and USB use | T1566.001, T1566.002, T1204.001, T1091 |
| [download.kql](attack-chain/download.kql) | Files with a web origin, and risky file types written by browsers, mail clients, script hosts, downloaders or unpackers | T1105, T1553.005 |
| [execution.kql](attack-chain/execution.kql) | Processes that run a recently written file, or start in a suspicious way | T1204.002, T1553.005, T1218.003, T1218.004, T1218.005, T1218.007, T1218.010, T1218.011 |
| [persistence.kql](attack-chain/persistence.kql) | Startup folders, Run keys, Winlogon, scheduled tasks, services and WMI subscriptions | T1547.001, T1547.004, T1053.005, T1543.003, T1546.003 |
| [c2.kql](attack-chain/c2.kql) | First public connection of each suspicious process to each destination and port | T1071.001, T1102, T1571 |
| [exfiltration.kql](attack-chain/exfiltration.kql) | Archives, transfer tools, uploads, file-drop and storage connections, and USB writes in time order | T1560.001, T1074.001, T1048, T1567.002, T1052.001 |
| [full-timeline.kql](attack-chain/full-timeline.kql) | One stage-labelled timeline from origin to exfiltration, with stronger conditions than the stage files | n/a (triage) |

---

## malware/

Behaviour hunts for infostealers, loaders, remote-access tools and ransomware preparation. They take the same `T0`, `Device`, `User`, `Before` and `After` inputs as [attack-chain/](#attack-chain): `User` is optional (leave `USERNAME`, or set `""`), and here `Device` can be `""` for an estate-wide hunt. A hit is a reason to look, not proof.

Guides: [infostealers](../docs/reference/malware-infostealers.md), [loaders](../docs/reference/malware-loaders.md), [remote access trojans and RMM](../docs/reference/malware-remote-access-trojans.md), [ransomware precursors](../docs/reference/malware-ransomware-precursors.md).

| File | What it detects | MITRE |
|------|----------------|-------|
| [infostealer-browser-secret-decryption.kql](malware/infostealer-browser-secret-decryption.kql) | DPAPI decrypt of browser-labelled data by a process that is not that browser, with any public connection that follows | T1555.003, T1041 |
| [loader-dll-sideloading.kql](malware/loader-dll-sideloading.kql) | DLL not signed and trusted, loaded from a signed or unknown program's own user-writable folder, recently written | T1574.001 |
| [loader-bare-process-callout.kql](malware/loader-bare-process-callout.kql) | System tool run with no arguments that connects to a public address | T1055 |
| [rat-remote-tool-hands-on.kql](malware/rat-remote-tool-hands-on.kql) | RMM or remote desktop tool that starts shells, recon, installers or a second remote tool | T1219.002 |
| [ransomware-recon-burst.kql](malware/ransomware-recon-burst.kql) | 4+ different recon types by one account on one device in 15 minutes | T1482, T1018, T1087.002, T1057, T1082 |
| [ransomware-service-stop-burst.kql](malware/ransomware-service-stop-burst.kql) | 5+ different services or processes stopped, disabled or killed in 10 minutes | T1489 |
| [ransomware-remote-execution-fanout.kql](malware/ransomware-remote-execution-fanout.kql) | One source and account running remote commands against 3+ targets, or a target list, in 30 minutes | T1021.002, T1569.002, T1047 |

---

## triage/

| File | What it detects | MITRE |
|------|----------------|-------|
| [post-alert-quick-triage.kql](triage/post-alert-quick-triage.kql) | One timeline of suspicious process, network, file, registry, lsass and alert activity on a device around T0, plus optional IOC rows. Run straight after a TI file or network-match alert | n/a (triage) |
| [verify-actiontypes.kql](triage/verify-actiontypes.kql) | Which unverified `ActionType` names the tenant records: event count and last seen, 30 days by default. "Not seen" does not prove that a name is wrong | n/a (triage) |

---

## ransomware/

| File | What it detects | MITRE |
|------|----------------|-------|
| [vss-shadow-copy-deletion.kql](ransomware/vss-shadow-copy-deletion.kql) | vssadmin, wmic shadowcopy delete, bcdedit recovery disabled | T1490 |
| [mass-file-renames.kql](ransomware/mass-file-renames.kql) | 20+ file renames per minute from a single process | T1486 |
| [defence-evasion-defender-disabled.kql](ransomware/defence-evasion-defender-disabled.kql) | Defender disabled via registry keys | T1685 |
| [event-log-clearing.kql](ransomware/event-log-clearing.kql) | wevtutil cl or Clear-EventLog used to destroy forensic evidence | T1685.005 |
