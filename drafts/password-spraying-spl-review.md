# Password Spraying SPL Review — Event ID 4625 (Draft)

> **Status: Draft (Unpublished)** — Live Splunk execution output for `SQLSERVER.corp.local` is not yet retained; excluded from the main portfolio table until live telemetry is captured.

## Scenario & Objective

Review Splunk SPL detection logic for identifying password spraying against Windows hosts (including target scope `SQLSERVER.corp.local`) using Windows Security failed-logon telemetry (`EventCode=4625`).

The analytical objective is to distinguish **password spraying** (high distinct-user count `dc(user)` across short time windows from a single source IP) from **single-account brute force** (high failure volume against one user account), and to verify whether any sprayed attempt succeeded.

## SPL Query Under Review

```splunk
index=main source="WinEventLog:Security" EventCode=4625
| bin span=15m _time
| stats values(user) as Users, dc(user) as dc_user by src, Source_Network_Address, dest, EventCode, Failure_Reason
```

## Query Logic Breakdown

- **`bin span=15m _time`:** Groups failed logons into 15-minute buckets to bound spray bursts rather than aggregating across unrelated days. Note that `_time` should also be included in the `by` clause when charting or auditing per-bucket spikes across multiple windows.
- **`dc(user) as dc_user`:** Measures distinct targeted usernames per `(src, Source_Network_Address, dest, EventCode, Failure_Reason)` tuple to separate spray breadth (`dc_user` spike) from single-target brute force (`count` spike with `dc_user=1`).
- **`values(user) as Users`:** Preserves the targeted account list for Tier 1 scope review.

## Required Follow-Up Correlation (Once Executed Live)

1. **Confirm successful compromise (`EventCode=4624`):** Correlate `Source_Network_Address`, targeted `user` values, and `dest` against Windows Security Event ID `4624` to determine whether any sprayed credentials succeeded.
2. **Check Kerberos and NTLM authentication telemetry (`4771`, `4776`):**
   - Windows Security Event ID `4771` (Kerberos pre-authentication failed) on Domain Controllers.
   - Windows Security Event ID `4776` (Domain Controller attempted to validate credentials for an account), distinguishing status codes `0xC0000064` (username does not exist) and `0xC000006A` (user name is correct but password is wrong).

## Evidence Status

- **Observed live results:** None retained on disk for `SQLSERVER.corp.local` at time of drafting.
- **Next step before publishing:** Execute the SPL search in the live lab environment over `All time`, capture sanitized Splunk results showing `EventCode=4625` output for `SQLSERVER.corp.local`, and promote into the standard two-file case study format.
