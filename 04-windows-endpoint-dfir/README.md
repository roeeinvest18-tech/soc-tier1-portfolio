# Windows Endpoint DFIR Triage — Hidden Tooling & Artifact Analysis

## Scenario

An endpoint forensics training investigation was initiated on a Windows host accessed over FreeRDP (`10.129.69.126`) to review pre-collected host telemetry for signs of unauthorized tooling, persistence mechanisms, and sensitive document access. The triage objective was to locate hidden credential-dumping artifacts, verify persistence entries, and identify recently accessed local files for escalation handoff.

## Initial Evidence

Pre-collected Velociraptor forensic archives (`Collection-*.zip`) were staged on the host under an elevated Windows PowerShell session (`PS C:\Users\Administrator\Desktop>`). Initial review focused on extracting the archives into `C:\Temp\Evidence\` and inspecting registry persistence, file-system directories, user `.lnk` shortcuts, and Sysmon process/file telemetry.

## Investigation

Extract Velociraptor archives → verify Registry Run persistence → pivot from recursive search false negative → parse user `.lnk` targets → correlate Sysmon process and file events → document escalation package:

1. **Extract collected forensic archives.** Iterated across `.\Collection-*.zip` with `Expand-Archive` to unpack artifacts into `C:\Temp\Evidence\1\results\` (including `Windows.Forensics.Usn.json`, `Windows.Timeline.Prefetch.json`, `Windows.Packs.LateralMovement%2FAmCache.json`, `ShimCache*.json`, and `Windows.Sysinternals.Autoruns.json`) and inspected initial USN journal records.
2. **Confirm Registry Run persistence.** Reviewed Autoruns / registry persistence data showing an entry under `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` pointing to `C:\Users\j0seph\AppData\Local\reverse.exe`.
3. **Resolve recursive search false negative.** An initial recursive search (`Get-ChildItem -Path C:\ -Recurse -Filter *mimi*`) returned no matching Mimikatz staging directory because `AppData` is hidden by default and the directory was renamed to `mimik`. Pivoting to structural subdirectories (`x64`, `Win32`) with `-Force` across `C:\Users` and `C:\ProgramData` uncovered `C:\Users\j0seph\AppData\Local\mimik\Win32` and `C:\Users\j0seph\AppData\Local\mimik\x64`.
4. **Recover recently accessed document target.** Enumerated `C:\Users\j0seph\AppData\Roaming\Microsoft\Windows\Recent\*.lnk` via the `WScript.Shell` COM object and filtered `TargetPath` values for `.docx`, identifying `C:\Users\Administrator\Desktop\Reports\reports\Washington Leak\insurance.DOCX`.
5. **Filter Sysmon telemetry for execution and file creation.** Queried `Microsoft-Windows-Sysmon/Operational` for Event IDs `1` and `11` matching `x64\`, `Win32\`, `mimi`, or `katz` while excluding noisy system paths (`spool\drivers`, `WinSxS`, `Program Files\Windows`).

## Queries

See [PowerShell DFIR commands and artifact reference](supporting-work.md).

## Findings

- **Observed:** On the lab endpoint (`10.129.69.126`, elevated PowerShell `PS C:\Users\Administrator\Desktop>`), extracted `Collection-*.zip` archives yielded Velociraptor JSON outputs (`Windows.Forensics.Usn.json`, `Windows.Timeline.Prefetch.json`, `Windows.Packs.LateralMovement%2FAmCache.json`, `ShimCache*.json`, `Windows.Sysinternals.Autoruns.json`). Persistence was present at `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` pointing to `C:\Users\j0seph\AppData\Local\reverse.exe`. Hidden directories `C:\Users\j0seph\AppData\Local\mimik\Win32` and `C:\Users\j0seph\AppData\Local\mimik\x64` were located under user `j0seph`, and `.lnk` `TargetPath` parsing under `j0seph\AppData\Roaming\Microsoft\Windows\Recent\` resolved `C:\Users\Administrator\Desktop\Reports\reports\Washington Leak\insurance.DOCX`.
- **Analytical Assessment:** Staging `Win32` and `x64` subdirectories inside a renamed, hidden `mimik` folder under `AppData\Local`, combined with a non-standard `Run` key pointing to `reverse.exe` and recent user shortcut resolution to an administrative `.DOCX` report, is consistent with credential-access tooling staging, persistence establishment, and access to sensitive local documents. The initial `*mimi*` search demonstrated how default directory visibility and tool renaming produce false negatives if searches do not account for hidden attributes and internal folder structure.
- **Not retained in the published analysis:** Exact UTC creation and access timestamps, SHA-256 hashes of `reverse.exe` and files inside `mimik\Win32` or `mimik\x64`, and full JSON or Sysmon event payloads.
- **Cannot be determined from the published analysis:** Whether LSASS memory was actively dumped (requires Sysmon Event ID `10` process-access telemetry), whether `insurance.DOCX` was exfiltrated off-host (requires network or proxy logs), and the initial access vector that placed `reverse.exe` and `mimik`.
- **Lab indicator:** All IPs (`10.129.69.126`), hostnames, accounts (`j0seph`, `Administrator`), and file paths belong to an HTB training environment, not live production. Screenshots not published.

## Conclusion

The retained endpoint artifacts confirm suspicious persistence (`reverse.exe` via `HKLM\...\Run`), hidden renamed tooling directories (`mimik\Win32`, `mimik\x64`) matching Mimikatz packaging, and recent shortcut resolution to `insurance.DOCX`. While these findings strongly justify containment and deeper IR investigation, active credential harvesting and external data exfiltration cannot be confirmed from the retained artifacts alone without Sysmon Event ID `10`, binary hashes, and network telemetry.

## Tier 1 Decision

**Isolate the host and initiate credential scoping for `j0seph` and `Administrator`.** Confirmed `HKLM\...\Run` persistence (`reverse.exe`) alongside hidden `mimik\Win32` and `mimik\x64` directories and access to an `Administrator` document represents an actionable endpoint compromise indicator that requires containment rather than monitoring. Escalation handover should include the `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` entry (`C:\Users\j0seph\AppData\Local\reverse.exe`), the hidden staging paths (`C:\Users\j0seph\AppData\Local\mimik\Win32` and `x64`), the resolved `.lnk` target (`C:\Users\Administrator\Desktop\Reports\reports\Washington Leak\insurance.DOCX`), and the extracted Velociraptor archive path (`C:\Temp\Evidence\1\results\`) so IR can collect hashes, Sysmon Event ID `10` logs, and outbound network records. No numeric severity is assigned without a defined severity matrix and asset context.

## Skills Demonstrated

- Extracting and triaging pre-collected Velociraptor JSON forensic artifacts via PowerShell
- Identifying and overcoming search false negatives caused by hidden `AppData` attributes and renamed tooling directories
- Inspecting Windows Registry `Run` persistence entries
- Parsing `.lnk` shortcut `TargetPath` metadata using the `WScript.Shell` COM object
- Filtering Sysmon Event ID `1` and `11` logs while excluding high-noise OS directories
- Separating verified endpoint facts from telemetry gaps requiring Sysmon Event ID `10` or network logs

## MITRE ATT&CK

- **T1547.001 — Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder (Confirmed):** Directly observed via the `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` entry referencing `C:\Users\j0seph\AppData\Local\reverse.exe`.
- **T1564.001 — Hide Artifacts: Hidden Files and Directories (Confirmed):** Directly observed via staging under the hidden `C:\Users\j0seph\AppData\Local\` hierarchy requiring `-Force` enumeration.
- **T1036 — Masquerading (Confirmed):** Directly observed via renaming the tooling parent folder to `mimik` to evade naive `*mimi*` keyword searches while preserving `Win32` and `x64` subdirectories.
- **T1003 — OS Credential Dumping (Provisional):** Supported by the `mimik\Win32` and `mimik\x64` directory layout, pending binary hashes and Sysmon Event ID `10` confirmation of LSASS access.
- **T1005 — Data from Local System (Provisional):** Supported by `.lnk` shortcut resolution pointing to `insurance.DOCX`, pending file-access auditing and network telemetry confirming collection or exfiltration.
