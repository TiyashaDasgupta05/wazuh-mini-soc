# Detection 1: Brute-Force Login

## Goal
Detect repeated failed Windows logins that indicate a brute-force / password guessing attempt, including low-and-slow attempts designed to stay below a fast threshold.

## MITRE ATT&CK
- Tactic: Credential Access
- Technique: T1110 Brute Force

## How It Works
1. Windows generates Event ID 4625 for every failed logon
2. Wazuh agent forwards it to the Manager
3. Built-in Wazuh rule 60122 fires for each failure
4. My custom correlation rule 100001 fires when 5 failures happen within 120 seconds from the same source IP
5. My custom correlation rule 100008 fires when 10 failures happen within 3600 seconds (1 hour) from the same source IP

This reduces noise. One typo is not an alert, 5 in 2 minutes is. The second, slower rule catches an attacker who deliberately stays below the first threshold, for example 4 attempts, wait, then repeat.

Failures are grouped by `win.eventdata.ipAddress`, since Windows EventChannel logs store the source address there rather than in `srcip`. This prevents failures from different sources being counted together.

## Custom Rules: local_rules.xml
```xml
<group name="windows,custom_detection_1,">
  <rule id="100001" level="12" frequency="5" timeframe="120">
    <if_matched_sid>60122</if_matched_sid>
    <same_field>win.eventdata.ipAddress</same_field>
    <description>Custom Detection 1: Brute Force Attack Detected - 5 failed Windows logins in 2 minutes</description>
    <mitre>
      <id>T1110</id>
    </mitre>
    <group>authentication_failures,custom_detection,</group>
  </rule>

  <rule id="100008" level="10" frequency="10" timeframe="3600">
    <if_matched_sid>60122</if_matched_sid>
    <same_field>win.eventdata.ipAddress</same_field>
    <description>Custom Detection 1b: Low-and-Slow Brute Force - 10 failed Windows logins in 1 hour from same source</description>
    <mitre>
      <id>T1110</id>
    </mitre>
    <group>authentication_failures,custom_detection,</group>
  </rule>
</group>
```

## Result
- Built-in alert: Rule 60122, Level 5
- Fast brute-force alert: Rule 100001, Level 12, 5 failures in 120 seconds
- Low-and-slow brute-force alert: Rule 100008, Level 10, 10 failures in 3600 seconds

![Detection 1 Alert](../screenshots/02-brute-force-alert.png)

## Test Cases
| Test | Expected Result |
| --- | --- |
| 5 failed logins in 2 minutes from same source | Rule 100001 alerts |
| 10 failed logins in 1 hour from same source, spaced out | Rule 100008 alerts |
| 4 failed logins, then stop | No custom alert |
| Failed logins from different source IPs | Not counted together |

## Limitations
Threshold-based detection can always be evaded by staying below the threshold, for example 9 failures per hour. The slower rule reduces this blind spot but does not remove it. Lowering thresholds further would increase false positives from normal users mistyping passwords.

## Key Learning
One failed login is just a typo, not an attack. Correlation rules reduce noise by only alerting when the same behaviour repeats within a time window. A single fast threshold is not enough, since an attacker can deliberately go slower, so detections need multiple windows and same-source grouping to be reliable.
