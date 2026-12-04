# PowerShell DFIR Commands and Artifact Reference

Supporting work for [Windows Endpoint DFIR Triage — Hidden Tooling & Artifact Analysis](README.md).

Screenshots not published. All indicators belong to an HTB training environment (`10.129.69.126`, elevated PowerShell `PS C:\Users\Administrator\Desktop>`).

## 1. False-Negative Search Pivot

An initial recursive file search missed the Mimikatz staging folder for two combined reasons:

```powershell
# Initial search (false negative)
Get-ChildItem -Path C:\ -Recurse -Filter *mimi*
```

1. **Hidden attributes:** `AppData` has the hidden attribute set, so `Get-ChildItem` skips it unless `-Force` is specified.
2. **Directory renaming:** The parent folder was renamed to `mimik` (without the `katz` suffix), while retaining the internal `Win32` and `x64` architecture subdirectories.

Pivoting to structural subdirectory names with `-Force` across user and program data roots exposed both paths:

```powershell
Get-ChildItem -Path C:\Users, C:\ProgramData -Recurse -Force -Directory -Include x64,Win32 -ErrorAction SilentlyContinue | Select-Object FullName
```

## 2. Verified PowerShell Commands Used

### Extract Velociraptor collection archives

Unpacks all `Collection-*.zip` archives sequentially into `C:\Temp\Evidence\<index>`:

```powershell
$i=1; Get-ChildItem .\Collection-*.zip | ForEach-Object { Expand-Archive -Path $_.FullName -DestinationPath "C:\Temp\Evidence\$i" -Force; $i++ }
```

### Preview extracted USN journal JSON records

Reads the first three lines of the extracted USN journal artifact to confirm schema and field layout before filtering:

```powershell
Get-Content C:\Temp\Evidence\1\results\Windows.Forensics.Usn.json -TotalCount 3
```

### Locate hidden architecture subdirectories (`x64`, `Win32`)

Enumerates hidden and non-hidden directories named `x64` or `Win32` under `C:\Users` and `C:\ProgramData`:

```powershell
Get-ChildItem -Path C:\Users, C:\ProgramData -Recurse -Force -Directory -Include x64,Win32 -ErrorAction SilentlyContinue | Select-Object FullName
```

### Parse `.lnk` shortcuts for recently accessed `.docx` files

Uses the `WScript.Shell` COM object to resolve shortcut `TargetPath` values in user `j0seph`'s `Recent` folder and filter for `.docx` documents:

```powershell
$sh = New-Object -ComObject WScript.Shell; Get-ChildItem C:\Users\j0seph\AppData\Roaming\Microsoft\Windows\Recent\*.lnk -Force | ForEach-Object { $sh.CreateShortcut($_.FullName).TargetPath } | Select-String -Pattern "\.docx"
```

### Filter Sysmon process creation (Event ID 1) and file creation (Event ID 11)

Queries `Microsoft-Windows-Sysmon/Operational` for relevant tooling indicators while suppressing common Windows system directory noise:

```powershell
Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -FilterXPath "*[System[(EventID=11 or EventID=1)]]" | Where-Object { $_.Message -match 'x64\\|Win32\\|mimi|katz' -and $_.Message -notmatch 'spool\\drivers|WinSxS|Program Files\\Windows' } | Select-Object -First 10 -ExpandProperty Message
```

## 3. Observed Artifacts Summary

| Artifact category | Observed value / path | Notes |
| --- | --- | --- |
| Registry Run persistence | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` → `C:\Users\j0seph\AppData\Local\reverse.exe` | Persistence mechanism observed in host configuration |
| Hidden tooling directories | `C:\Users\j0seph\AppData\Local\mimik\Win32`, `C:\Users\j0seph\AppData\Local\mimik\x64` | Located via `-Force` search on `x64`, `Win32` |
| Recent document `.lnk` target | `C:\Users\Administrator\Desktop\Reports\reports\Washington Leak\insurance.DOCX` | Resolved from `C:\Users\j0seph\AppData\Roaming\Microsoft\Windows\Recent\*.lnk` |
| Extracted Velociraptor files | `Windows.Forensics.Usn.json`, `Windows.Timeline.Prefetch.json`, `Windows.Packs.LateralMovement%2FAmCache.json`, `ShimCache*.json`, `Windows.Sysinternals.Autoruns.json` | Located under `C:\Temp\Evidence\1\results\` |

## 4. Evidence Gaps

- Exact UTC timestamps and SHA-256 hashes for `reverse.exe` and files inside `mimik\Win32` and `mimik\x64` are not retained in the published notes.
- LSASS memory-access verification requires Sysmon Event ID `10` correlation, and exfiltration assessment for `insurance.DOCX` requires network/proxy telemetry.
