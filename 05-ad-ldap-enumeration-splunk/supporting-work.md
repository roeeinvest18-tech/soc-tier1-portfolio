# Splunk SPL and SilkETW LDAP Reference

Supporting work for [Active Directory LDAP Enumeration & SPN Query Triage — Splunk & SilkETW Analysis](README.md).

Screenshots not published. All indicators belong to an HTB Academy training environment (`10.129.228.133:8000`, Splunk Enterprise `9.1.0.1`, `ACADEMY-SFUND-SOC9`).

## 1. Tuned SPL Query

```splunk
index=main source="WinEventLog:SilkService-Log"
| spath input=Message
| rename XmlEventData.* as *
| table _time, ComputerName, ProcessName, ProcessId, DistinguishedName, SearchFilter
| sort 0 _time
| search SearchFilter="*(samAccountType=805306368)*"
| stats min(_time) as _time, max(_time) as maxTime, count, values(SearchFilter) as SearchFilter by ComputerName, ProcessName, ProcessId
| convert ctime(maxTime)
```

## 2. Baseline vs. Tuned Logic

| Component | Baseline rule | Tuned search | Analytical impact |
| --- | --- | --- | --- |
| Time window | Hardcoded `earliest=1690195896 latest=1690285475` | Splunk Time Picker set to `All time` | Prevents missing historical or shifted-window enumeration events |
| Volume threshold | `\| where count > 10` | Threshold removed | Surfaces low-volume (`count=2`) targeted SPN queries bypassed by BloodHound-oriented thresholds |
| Field extraction | Raw `SilkService-Log` | `spath input=Message` + `rename XmlEventData.* as *` | Exposes `ComputerName`, `ProcessName`, `ProcessId`, `DistinguishedName`, and `SearchFilter` |
| Aggregation | — | `stats min(_time) as _time, max(_time) as maxTime, count, values(SearchFilter) ...` | Produced `541 events` collapsed into `13` unique `(ComputerName, ProcessName, ProcessId)` rows |

## 3. Observed SIEM Rows (`BLUE.corp.local`)

Splunk displayed timestamps without an explicit UTC offset suffix. Rows 4–13 of `Statistics (13)` were below the visible viewport and are not retained here.

| Timestamp (displayed) | ComputerName | ProcessName | ProcessId | Count | SearchFilter summary |
| --- | --- | --- | --- | --- | --- |
| `2023-07-26 16:38:49` | `BLUE.corp.local` | `N/A` | `10,776` | `2` | `(&(samAccountType=805306368)(servicePrincipalName=*)(!(UserAccountControl:1.2.840.113556.1.4.803:=2)))` excluding `krbtgt` |
| `2023-07-26 16:43:38` | `BLUE.corp.local` | `N/A` | `10,096` | `2` | LDAP SPN filter explicitly targeting `samAccountName=sqlsvcaccount` |
| `2023-07-27 09:33:38` | `BLUE.corp.local` | `N/A` | `100` | `2` | LDAP filter targeting enabled accounts with populated `servicePrincipalName` excluding `krbtgt` |

## 4. Follow-Up Correlation Notes

- **Process attribution (`ProcessName=N/A`):** Pivot on `ProcessId` (`10,776`, `10,096`, `100`) and `ComputerName="BLUE.corp.local"` in Sysmon Event ID `1` (`Process Create`) to recover `Image`, `CommandLine`, and `User`.
- **Kerberoasting confirmation:** Query Windows Security Event ID `4769` (`A Kerberos service ticket was requested`) on the Domain Controller for `Service_Name=sqlsvcaccount` and weak encryption types (`0x17` / RC4) following `2023-07-26 16:43:38`.
