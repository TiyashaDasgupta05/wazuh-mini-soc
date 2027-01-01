# Wazuh Mini-SOC

A mini Security Operations Center built with Wazuh SIEM to practice SOC L1 detection engineering and alert triage.

## Architecture
Windows 11 endpoint (Wazuh Agent) -> Wazuh Manager in VirtualBox -> Wazuh Dashboard

## Detections
| # | Detection | Custom Rule | MITRE ATT&CK | Status |
|---|---|---|---|---|
| 1 | Brute-force login | 100100 | T1110 Brute Force | Done |
| 2 | Malware / suspicious file | 100002 | T1204 User Execution | Done |
| 3 | Privilege escalation / new admin user | 100003 | T1136 Create Account | Done |
| 4 | File integrity change | 100004 | T1565 Data Manipulation | Done |

## Skills Practiced
- SIEM deployment and agent enrollment
- Custom correlation rule writing in local_rules.xml
- Alert triage and investigation
- MITRE ATT&CK mapping

## Detection 1: Brute-Force
See `detections/01-brute-force.md`

## Detection 2: Malware/Suspicious File
See `detections/02-malware.md`

## Detection 3: Privilege Escalation / New Admin User
See `detections/03-privilege-escalation.md`

## Detection 4: File Integrity Change
See `detections/04-File-integrity-change.md`
