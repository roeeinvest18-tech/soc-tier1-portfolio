# Active Directory LDAP Enumeration & SPN Query Triage — Splunk & SilkETW Analysis

## Scenario

An Active Directory threat-hunting exercise in Hack The Box Academy (*Detecting Windows Attacks with Splunk*, target `10.129.228.133:8000`, `ACADEMY-SFUND-SOC9`) evaluated a baseline `SilkService-Log` LDAP enumeration detection rule. The objective was to identify blind spots in the existing SPL logic and surface all domain-account and Service Principal Name (SPN) enumeration activity across ingested telemetry.

## Initial Evidence

The baseline Splunk Enterprise `9.1.0.1` query searched `index=main source="WinEventLog:SilkService-Log"` but was restricted to a fixed epoch window (`earliest=1690195896 latest=1690285475`) and a volume filter (`| where count > 10`). Those constraints excluded both historical activity outside the epoch range and low-volume targeted LDAP queries.

## Investigation

Audit baseline SPL constraints → broaden time range and remove count threshold → parse SilkETW XML payload → isolate `samAccountType=805306368` queries → inspect low-volume SPN rows on `BLUE.corp.local` → document escalation and correlation gaps:

1. **Remove artificial scope limits.** Cleared the hardcoded `earliest=1690195896 latest=1690285475` bounds, set the Splunk Time Picker to `All time`, and removed `| where count > 10`.
2. **Parse SilkETW XML fields.** Extracted `XmlEventData` fields from the `Message` field using `spath input=Message` and `rename XmlEventData.* as *`.
3. **Filter for domain user-object LDAP queries.** Filtered on `SearchFilter="*(samAccountType=805306368)*"` and aggregated by `(ComputerName, ProcessName, ProcessId)`, returning `541 events` grouped into `13` distinct process groups (`Statistics (13)`).
4. **Inspect low-volume SPN queries on `BLUE.corp.local`.** Reviewed the top three visible rows (`ProcessName=N/A`, `count=2` each), observing LDAP filters enumerating enabled accounts with `servicePrincipalName=*` (excluding `krbtgt`) and one query explicitly targeting `samAccountName=sqlsvcaccount`.
5. **Identify telemetry correlation requirements.** Documented the need to join `ProcessId` (`10,776`, `10,096`, `100`) against Sysmon Event ID `1` to resolve the executing binary/user and check Windows Security Event ID `4769` for Kerberos TGS requests.

## Queries

See [Splunk SPL and SilkETW LDAP reference](supporting-work.md).

## Findings

- **Observed:** In Splunk Enterprise `9.1.0.1` (`10.129.228.133:8000`, `ACADEMY-SFUND-SOC9`), broadening `index=main source="WinEventLog:SilkService-Log"` to `All time` without `| where count > 10` returned `541 events` across `13` unique `(ComputerName, ProcessName, ProcessId)` groups. On `BLUE.corp.local`, three visible `count=2` rows logged `ProcessName=N/A` (timestamps displayed without explicit UTC offset suffix): `2023-07-26 16:38:49` (`ProcessId=10,776`) and `2023-07-27 09:33:38` (`ProcessId=100`) ran `(&(samAccountType=805306368)(servicePrincipalName=*)(!(UserAccountControl:1.2.840.113556.1.4.803:=2)))` excluding `krbtgt`, while `2023-07-26 16:43:38` (`ProcessId=10,096`) targeted `samAccountName=sqlsvcaccount`.
- **Analytical Assessment:** Low-volume (`count=2`) LDAP queries filtering for enabled accounts with populated `servicePrincipalName` attributes — and explicitly targeting `sqlsvcaccount` — match the reconnaissance precursor to Kerberoasting and expose a false-negative blind spot in high-volume (`count > 10`) BloodHound-style detection thresholds.
- **Not retained in the published analysis:** Rows 4–13 of `Statistics (13)` that fell below the visible Splunk viewport, as well as the Splunk server's local timezone offset for the displayed timestamps.
- **Cannot be determined from the published analysis:** The executing binary and user identity behind the `ProcessName=N/A` rows (requires Sysmon Event ID `1` correlation on `ProcessId` `10,776`, `10,096`, and `100`), and whether Kerberos TGS tickets were subsequently requested for `sqlsvcaccount` (requires Windows Security Event ID `4769` correlation).
- **Lab indicator:** All IPs (`10.129.228.133`), hostnames (`BLUE.corp.local`, `ACADEMY-SFUND-SOC9`), accounts (`sqlsvcaccount`), and queries belong to an HTB Academy training environment, not live production. Screenshots not published.

## Conclusion

The tuned SPL search confirms Active Directory user and SPN LDAP enumeration on `BLUE.corp.local`, including low-volume targeted queries against `sqlsvcaccount` that were suppressed by the baseline `count > 10` rule. While LDAP account discovery is directly observed in `SilkService-Log`, confirming whether the activity represents authorized administration or pre-Kerberoasting reconnaissance and subsequent ticket extraction requires process-creation (`Sysmon Event ID 1`) and Kerberos (`Event ID 4769`) correlation.

## Tier 1 Decision

**Escalate to Tier 2 / AD security for process attribution and Kerberos ticket correlation.** Low-volume SPN queries targeting `sqlsvcaccount` with `ProcessName=N/A` on `BLUE.corp.local` cannot be safely dismissed as benign without knowing the originating binary and user context. Handover should include the tuned SPL query, the three `BLUE.corp.local` timestamps (`2023-07-26 16:38:49`, `2023-07-26 16:43:38`, `2023-07-27 09:33:38`), `ProcessId` values (`10,776`, `10,096`, `100`), the captured LDAP filters, and requests to correlate Sysmon Event ID `1` and Security Event ID `4769` (plus reviewing rows 4–13 of `Statistics (13)`). No numeric severity is assigned without a defined severity matrix and asset context.

## Skills Demonstrated

- Auditing Splunk SPL detections for false negatives caused by hardcoded epoch ranges and volume thresholds (`count > 10`)
- Parsing nested XML event payloads in SPL using `spath` and `rename XmlEventData.* as *`
- Aggregating endpoint LDAP telemetry by host and process identifiers with `stats` and `convert ctime()`
- Recognizing Active Directory SPN enumeration filters (`samAccountType=805306368`, `servicePrincipalName=*`, `UserAccountControl`)
- Identifying cross-source correlation requirements (`Sysmon Event ID 1`, `Security Event ID 4769`) when `ProcessName` logs as `N/A`

## MITRE ATT&CK

- **T1087.002 — Account Discovery: Domain Account (Confirmed):** Directly observed in `WinEventLog:SilkService-Log` via repeated LDAP queries filtering `samAccountType=805306368` and `samAccountName=sqlsvcaccount`.
- **T1558.003 — Steal or Forge Kerberos Tickets: Kerberoasting (Provisional):** Supported by targeted LDAP enumeration of enabled accounts with `servicePrincipalName=*` and `sqlsvcaccount`, pending Windows Security Event ID `4769` correlation confirming TGS ticket requests.
