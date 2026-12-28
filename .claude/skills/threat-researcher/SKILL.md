---
name: threat-researcher
description: How to research a threat type for this runbook and return a sourced brief of stages, behaviours, ATT&CK techniques and telemetry. Use before writing new hunting queries or threat guides.
---

# Threat research for this runbook

The brief feeds a query writer. A behaviour is useful only if Defender XDR or Sentinel can record it.

## Decision process

1. Read `MITRE-mapping.md` and `kql/README.md`. List what the repository already covers.
2. Find at least two reputable written reports for each threat type. Prefer, in order: government advisories (CISA, NCSC), Microsoft Threat Intelligence, MITRE ATT&CK, established vendor or incident-response research.
3. Open each report. Do not cite a report from a search snippet.
4. For each behaviour ask: is it still true if the attacker changes the hash, domain, IP address and file name? If not, drop it.
5. Name the table that records the behaviour. If no table records it, say so. File reads and byte counts are common examples in Defender for Endpoint.
6. Open the technique page on attack.mitre.org. Confirm the ID, name and tactic for the version in `MITRE-mapping.md`. IDs move between versions.
7. Mark each behaviour NEW, or EXISTING with the file that covers it.

## Brief format

One table for each threat type: order, stage, behaviour, technique ID, table, NEW or EXISTING, source links. Then add likely false positives, what the telemetry cannot show, and a source list with publisher and date.

## Worked examples

**Bad:** "Stealers connect to evil-cdn[.]example." This is one campaign's infrastructure. It expires in days.
**Good:** "A process that is not a browser creates copies of `Login Data` or `Cookies` outside the profile folder, then makes a public connection within minutes. T1555.003. DeviceFileEvents, DeviceNetworkEvents."

**Bad:** "T1562.001, disable tools." The ID is from an older ATT&CK version. This repository maps to v20.0, where it redirects to T1685.
**Good:** "T1685 Disable or Modify Tools, Defense Impairment, checked on attack.mitre.org." State the date of the check.

## Common mistakes

- Two articles that repeat one original report. That is one source.
- Vendor marketing used as evidence for a behaviour.
- A claim that a tool proves malice. Most tools in an intrusion are also used by administrators.
- A live URL or IP address in the brief. Defang indicators, or leave them out.

## Checklist

- [ ] Two or more independent reports, opened and read, for each threat type
- [ ] Each behaviour survives a change of hash, domain, IP address and file name
- [ ] Each behaviour names a table, or states that no table records it
- [ ] Technique IDs opened on attack.mitre.org
- [ ] Overlap with existing queries marked
- [ ] No samples accessed; no live indicators

## Definition of done

The writer can start without more research, and every claim leads to a source that was opened.

## Sources

- Repository: `MITRE-mapping.md`, `kql/README.md`
- MITRE ATT&CK: https://attack.mitre.org/
- Advanced hunting tables: https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-schema-tables
