# Detection 1: Brute-Force Login

## Goal
Detect repeated failed Windows logins that indicate a brute-force / password guessing attempt.

## MITRE ATT&CK
- Tactic: Credential Access
- Technique: T1110 Brute Force

## How It Works
1. Windows generates Event ID 4625 for every failed logon
2. Wazuh agent forwards it to the Manager
3. Built-in Wazuh rule 60122 fires for each failure
4. My custom correlation rule 100001 fires only when 5 failures happen within 120 seconds from the same source

This reduces noise. One typo is not an alert, 5 in 2 minutes is.

## Custom Rule: local_rules.xml
```xml
<group name="windows,custom_detection_1,">
  <rule id="100001" level="12" frequency="5" timeframe="120">
    <if_matched_sid>60122</if_matched_sid>
    <description>Custom Detection 1: Brute Force Attack Detected - 5 failed Windows logins in 2 minutes</description>
    <mitre>
      <id>T1110</id>
    </mitre>
    <group>authentication_failures,custom_detection,</group>
  </rule>
</group>
```

## Result
- Built-in alert: Rule 60122, Level 5
- Custom alert: Rule 100001, Level 12
- Description: Custom Detection 1: Brute Force Attack Detected - 5 failed Windows logins in 2 minutes

![Detection 1 Alert](../screenshots/02-brute-force-alert.png)

## Key Learning
One failed login is just a typo, not an attack. Correlation rules reduce noise by only alerting when the same behaviour repeats in a short time window, 5 failures in 120 seconds.
