# Roee Nir | SOC Tier 1 Portfolio

SOC analyst training projects in Splunk SPL, Wireshark, and incident triage. The case studies show how I review evidence, document uncertainty, and decide what to escalate.

## Start here: Meridian analyst handover

[Read the analyst handover](https://github.com/roeeinvest18-tech/meridian-soc-investigation/blob/main/report/HANDOVER.md) · [Open the full investigation repository](https://github.com/roeeinvest18-tech/meridian-soc-investigation)

I served as Case Lead for this simulated team investigation. I owned the executive summary, severity assessment, UTC timeline, and response recommendations.

## Focused case studies

| Case | Analyst decision or finding | Supporting work |
| --- | --- | --- |
| [Outbound transfer triage](02-exfiltration-triage/README.md) | Recommended escalation after isolating an unusual outbound session. Destination approval and file contents remained unresolved. | [Wireshark workflow and stream reference](02-exfiltration-triage/queries.txt) |
| [ARP gateway impersonation review](01-arp-spoofing-mitm/README.md) | Identified a source-versus-destination filter mismatch and documented the evidence needed to verify affected endpoints. | [Recorded filters and validation notes](01-arp-spoofing-mitm/queries.txt) |
| [Splunk detection logic review](03-spl-detection-tuning/README.md) | Flagged an exclusion applied to every host and a process search with no event count or threshold. | [SPL fragments and review notes](03-spl-detection-tuning/queries.txt) |

The packet cases publish analysis notes and filters. The original captures are unavailable in this repository. The SPL case documents a logic review with validation still pending.

[CV project summary](CV_PROJECT_SUMMARY.md)
