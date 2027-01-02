# Wazuh Mini-SOC

A mini Security Operations Center built with Wazuh SIEM to practice SOC L1 detection engineering and alert triage.

## Architecture
Windows 11 endpoint (Wazuh Agent) -> Wazuh Manager in VirtualBox -> Wazuh Dashboard

## Detections
| # | Detection | Custom Rule | MITRE ATT&CK | Status |
|---|---|---|---|---|
| 1 | Brute-force login (fast + low-and-slow) | 100001, 100008 | T1110 Brute Force | Done |
| 2 | Malware / suspicious file | 100002 | T1204 User Execution | Done |
| 3 | Privilege escalation / new admin user | 100003 | T1136 Create Account | Done |
| 4 | File integrity change | 100004 | T1565 Data Manipulation | Done |
| 5 | Suspicious PowerShell encoded command | 100005 | T1059.001 PowerShell | Done |
| 6 | Persistence via Startup folder | 100006 | T1547.001 Registry Run Keys / Startup Folder | Done |
| 7 | New Windows service installed | 100007 | T1543.003 Windows Service | Done |

## Skills Practiced
- SIEM deployment and agent enrollment
- Custom correlation rule writing in local_rules.xml
- Threshold tuning and same-source grouping
- Positive and negative test cases for detection validation
- Alert triage and investigation
- MITRE ATT&CK mapping

## Detection 1: Brute-Force
See `detections/01-brute-force.md`

Fast rule 100001 detects 5 failed logins in 120 seconds. Low-and-slow rule 100008 detects 10 failed logins in 1 hour from the same source, covering attempts deliberately kept below the fast threshold.

## Detection 2: Malware/Suspicious File
See `detections/02-malware.md`

## Detection 3: Privilege Escalation / New Admin User
See `detections/03-privilege-escalation.md`

## Detection 4: File Integrity Change
See `detections/04-File-integrity-change.md`

## Detection 5: Suspicious PowerShell encoded command
See `detections/05-powershell-encoded.md`

## Detection 6: Persistence via Startup Folder
See `detections/06-Persistance-via-startup.md`

## Detection 7: New Windows Service Installed
See `detections/07-windows-service.md`

## Testing & Validation

Every detection was validated with an attack simulation and a legitimate/negative test to confirm tuning suppresses false positives. These test cases act as a regression set when rules are changed.

| # | Attack simulation | Custom alert | Negative test | Result |
| --- | --- | --- | --- | --- |
| 1 | 5 failed Windows logins in 120 seconds | 100001, Level 12 | Single failed login stays at built-in Level 5 | Detected |
| 1b | 10 failed Windows logins in 1 hour, spaced below fast threshold | 100008, Level 10 | 4 failed logins, then stop, no custom alert | Pending validation |
| 2 | EICAR test file in Downloads, forced Defender scan | 100002, Level 14 | Filter temporarily set to Low, Severe EICAR did not fire custom rule | Detected, severity filter verified |
| 3 | Unauthorized user `hacker_test` added `hacker2` to Administrators | 100003, Level 14 | Authorized admin `hp` added user, custom rule suppressed | Detected, whitelist verified |
| 4 | Modified, then deleted, file in `C:\Sensitive` | 100004, Level 12 | Added new file, only built-in 554 Level 5 | Detected, event-type tuning verified |
| 5 | `powershell.exe -EncodedCommand` with Base64 payload | 100005, Level 10 | Normal `Write-Host`, no alert | Detected, keyword tuning verified |
| 6 | Added `.bat` file to per-user Startup folder | 100006, Level 12 | Added `.txt` to Startup, only built-in 554 Level 5 | Detected, extension tuning verified |
| 7 | Installed service running `cmd.exe` as LocalSystem | 100007, Level 12 | Installed service from `C:\Program Files`, only built-in 61138 Level 5 | Detected, path tuning verified |

**Result: 7/7 original attack simulations detected. 6/6 negative tests correctly suppressed at custom-rule level. Low-and-slow brute-force rule added, validation pending.**
