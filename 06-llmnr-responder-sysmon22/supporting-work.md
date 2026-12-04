# Splunk SPL Pivot and Sysmon Event 22 Reference

Supporting work for [LLMNR/NBT-NS Poisoning (Responder-Like) Triage — Sysmon Event ID 22 Pivot](README.md).

Screenshots not published. All indicators belong to an HTB Academy training environment (`10.129.228.133:8000`, Splunk Enterprise `9.1.0.1`).

## 1. Cross-Schema Mismatch (Step 1 — Zero Results)

```splunk
index=main EventCode IN (4648) QueryResults="*10.10.0.221*"
```

- **Observed result:** `0 events`.
- **Root cause:** Windows Security Event ID `4648` logs logon attempts using explicit credentials and populates fields such as `Target_Server_Name` and `Message`; it does not contain Sysmon's `QueryResults` field. Combining `EventCode=4648` with `QueryResults=*` therefore guaranteed an empty result set.

## 2. Sysmon Event ID 22 Pivot (Step 2 — 3 Events Isolated)

```splunk
index=main sysmon eventid 22 QueryResults="*10.10.0.221*"
```

Executed across `All time`, isolating `3 events` from `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`. Splunk displayed timestamps without an explicit UTC offset suffix:

| Timestamp (displayed) | EventCode | Source | Account | QueryResults match |
| --- | --- | --- | --- | --- |
| `2023-07-25 13:01:20` | `22` | `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational` | `JOLENE_MCGEE` | Matched `*10.10.0.221*` |
| `2023-07-25 13:01:52` | `22` | `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational` | `NETWORK SERVICE` | Matched `*10.10.0.221*` |
| `2023-07-25 13:07:05` | `22` | `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational` | `NETWORK SERVICE` | Matched `*10.10.0.221*` |

## 3. Corrected Table Projection for Follow-Up

The retained view kept Event `4648` columns (`Target_Server_Name`, `Message`), hiding the queried hostname/share string (`QueryName`), originating host (`Computer`), and process (`Image`). Use the projection below to extract the missing third share name (alongside baseline `myshare` and `myfileshar3`) and process context:

```splunk
index=main EventCode=22 QueryResults="*10.10.0.221*"
| table _time, Computer, user, Image, QueryName, QueryResults
| sort 0 _time
```

## 4. Evidence Gaps

- Exact `QueryName` values, originating `Computer`, and initiating `Image` were not captured in the retained table view.
- Whether `JOLENE_MCGEE` or `NETWORK SERVICE` transmitted a NetNTLM hash to `10.10.0.221` cannot be confirmed without Windows Security Event ID `4648` (`Target_Server_Name`) or SMB/PCAP telemetry.
