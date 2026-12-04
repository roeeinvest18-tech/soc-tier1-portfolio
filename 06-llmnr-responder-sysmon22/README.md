# LLMNR/NBT-NS Poisoning (Responder-Like) Triage — Sysmon Event ID 22 Pivot

## Scenario

During a Hack The Box Academy Splunk investigation (*Detecting Windows Attacks with Splunk*, `10.129.228.133:8000`), an analyst was tasked with identifying mistyped or non-existent file-share names resolved to suspected spoofing IP `10.10.0.221` (with partial baseline names `myshare` and `myfileshar3` and one unresolved share name). The triage objective was to isolate the name-resolution events in Splunk and determine whether credential transmission could be confirmed.

## Initial Evidence

An initial Splunk Enterprise `9.1.0.1` query searched Windows Security Event ID `4648` (`index=main EventCode IN (4648) QueryResults="*10.10.0.221*"`) and returned `0 events`. Rather than closing the search as negative, the analyst audited the query's schema assumptions across log sources.

## Investigation

Run Event 4648 search → diagnose zero-result schema mismatch → pivot to Sysmon Event ID 22 (`All time`) → isolate 3 poisoned resolution events → document corrected field projection and credential-transmission gap:

1. **Diagnose the Event 4648 zero-result query.** Confirmed `index=main EventCode IN (4648) QueryResults="*10.10.0.221*"` returned `0 events` because Windows Security Event ID `4648` records explicit credential usage (`Target_Server_Name`) and does not include Sysmon's `QueryResults` field.
2. **Pivot to Sysmon DNS/name-resolution telemetry.** Re-ran the search against Sysmon Event ID `22` (`index=main sysmon eventid 22 QueryResults="*10.10.0.221*"`) across `All time`, surfacing `3 events` in `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`.
3. **Review returned event metadata.** Observed three resolution hits matching `*10.10.0.221*` on `2023-07-25` across user `JOLENE_MCGEE` and `NETWORK SERVICE` (timestamps displayed without explicit UTC offset suffix).
4. **Identify column-projection gap and write corrected SPL.** Noted that the initial table retained Event `4648` columns (`Target_Server_Name`, `Message`), hiding Sysmon's `QueryName`, `Computer`, and `Image` fields; documented a corrected Sysmon Event `22` table projection for follow-up extraction.

## Queries

See [Splunk SPL pivot and Sysmon Event 22 reference](supporting-work.md).

## Findings

- **Observed:** Searching `index=main EventCode IN (4648) QueryResults="*10.10.0.221*"` returned `0 events`. Pivoting to `index=main sysmon eventid 22 QueryResults="*10.10.0.221*"` over `All time` returned `3 events` in `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational` (timestamps displayed without explicit UTC offset suffix): `2023-07-25 13:01:20` (`JOLENE_MCGEE`), `2023-07-25 13:01:52` (`NETWORK SERVICE`), and `2023-07-25 13:07:05` (`NETWORK SERVICE`), each matching `QueryResults="*10.10.0.221*"`.
- **Analytical Assessment:** Name-resolution responses resolving to `10.10.0.221` across both an interactive user (`JOLENE_MCGEE`) and a system service account (`NETWORK SERVICE`) are consistent with LLMNR/NBT-NS poisoning (Responder-style spoofing). The initial zero-result outcome was caused by a cross-schema field mismatch rather than an absence of malicious name resolution.
- **Not retained in the published analysis:** Exact `QueryName` values (including the missing third share name alongside baseline `myshare` and `myfileshar3`), originating `Computer`, and initiating `Image`, because the retained table projection kept Event `4648` columns (`Target_Server_Name`, `Message`).
- **Cannot be determined from the published analysis:** Whether `JOLENE_MCGEE` or `NETWORK SERVICE` transmitted a NetNTLM hash or credentials to `10.10.0.221` (requires Windows Security Event ID `4648` or SMB/PCAP telemetry), and the identity or authorization status of `10.10.0.221`.
- **Lab indicator:** All IPs (`10.10.0.221`, `10.129.228.133`), accounts (`JOLENE_MCGEE`, `NETWORK SERVICE`), and share names (`myshare`, `myfileshar3`) belong to an HTB Academy training environment, not live production. Screenshots not published.

## Conclusion

Pivoting from a broken cross-schema `EventCode=4648` query to Sysmon Event ID `22` confirmed three name-resolution events pointing to `10.10.0.221`. However, because the retained table omitted `QueryName`, `Computer`, and `Image` and no Event `4648` or SMB capture was correlated, neither the missing third share name nor downstream NetNTLM credential transmission can be confirmed from the retained evidence alone.

## Tier 1 Decision

**Escalate for Sysmon Event 22 field extraction and Event 4648 / SMB credential-exposure verification.** Re-run the corrected Sysmon Event `22` table query to extract `Computer`, `Image`, and `QueryName` for all three `2023-07-25` events (`13:01:20`, `13:01:52`, `13:07:05`), and correlate Windows Security Event ID `4648` (using `Target_Server_Name`) and SMB/PCAP logs around `10.10.0.221` to determine whether `JOLENE_MCGEE` or `NETWORK SERVICE` sent outbound authentication traffic. No numeric severity is assigned without a defined severity matrix and asset context.

## Skills Demonstrated

- Diagnosing zero-result SIEM searches caused by cross-schema field mismatches (`EventCode=4648` vs. Sysmon `QueryResults`)
- Pivoting across Windows telemetry sources (`WinEventLog:Security` → `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational` Event ID `22`)
- Writing clean Splunk table projections (`Computer`, `user`, `Image`, `QueryName`, `QueryResults`) to surface missing IOCs
- Distinguishing name-resolution poisoning indicators from confirmed NetNTLM credential capture
- Documenting exact retained timestamps and field gaps without reconstructing unseen values

## MITRE ATT&CK

- **T1557.001 — Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning and SMB Relay (Provisional):** Supported by three Sysmon Event ID `22` resolutions matching `10.10.0.221` across `JOLENE_MCGEE` and `NETWORK SERVICE`, pending Security Event ID `4648` or SMB/PCAP telemetry confirming credential transmission.
