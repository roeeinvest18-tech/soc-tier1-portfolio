# Roee Nir | SOC Tier 1 Portfolio

SOC analyst training projects in Splunk SPL, Wireshark, and Windows endpoint DFIR. The case studies show how I review evidence, document uncertainty, and decide what to escalate.

## Start here: Meridian analyst handover

[Read the analyst handover](https://github.com/roeeinvest18-tech/meridian-soc-investigation/blob/main/report/HANDOVER.md) · [Open the full investigation repository](https://github.com/roeeinvest18-tech/meridian-soc-investigation)

I served as Case Lead for this simulated team investigation. I owned the executive summary, severity assessment, UTC timeline, and response recommendations.

## Focused case studies

| Case | Analyst decision or finding | Supporting work |
| --- | --- | --- |
| [Outbound transfer triage](02-exfiltration-triage/README.md) | Recommended escalation after isolating an unusual outbound session. Destination approval and file contents remained unresolved. | [Wireshark workflow and stream reference](02-exfiltration-triage/queries.txt) |
| [ARP gateway impersonation review](01-arp-spoofing-mitm/README.md) | Identified a source-versus-destination filter mismatch and documented the evidence needed to verify affected endpoints. | [Recorded filters and validation notes](01-arp-spoofing-mitm/queries.txt) |
| [Splunk detection logic review](03-spl-detection-tuning/README.md) | Flagged an exclusion applied to every host and a process search with no event count or threshold. | [SPL fragments and review notes](03-spl-detection-tuning/queries.txt) |
| [Windows endpoint DFIR triage](04-windows-endpoint-dfir/README.md) | Located renamed Mimikatz directories hidden under `AppData\Local`, confirmed Registry Run persistence, and extracted recent `.DOCX` access via `.lnk` `TargetPath` parsing. Recommended immediate host isolation and credential scoping. | [PowerShell DFIR commands and artifact reference](04-windows-endpoint-dfir/supporting-work.md) |
| [Active Directory LDAP enumeration triage](05-ad-ldap-enumeration-splunk/README.md) | Broadened a constrained `SilkService-Log` SPL search to `All time` and surfaced 541 LDAP user-enumeration events across 13 process groups, including low-volume SPN queries on `BLUE.corp.local` bypassed by a `count > 10` threshold. | [Splunk SPL and SilkETW LDAP reference](05-ad-ldap-enumeration-splunk/supporting-work.md) |
| [LLMNR/NBT-NS poisoning triage](06-llmnr-responder-sysmon22/README.md) | Diagnosed a cross-schema field mismatch on a zero-result Event 4648 search, pivoted to Sysmon Event ID 22, and isolated 3 name-resolution events poisoned by `10.10.0.221` affecting `JOLENE_MCGEE` and `NETWORK SERVICE`. | [Splunk SPL pivot and Sysmon Event 22 reference](06-llmnr-responder-sysmon22/supporting-work.md) |

The packet, Splunk SPL, and Windows endpoint DFIR cases publish analysis notes, commands, and queries from training exercises. Original captures, raw lab artifacts, and screenshots are unavailable in this repository. Case 03 documents a logic review with validation still pending.

[CV project summary](CV_PROJECT_SUMMARY.md)
