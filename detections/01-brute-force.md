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
4. My custom correlation rule 100100 fires only when 5 failures happen within 120 seconds from the same source

This reduces noise. One typo is not an alert, 5 in 2 minutes is.

## Custom Rule: local_rules.xml
```xml
<group name="windows,authentication_failed,">
  <rule id="100100" level="10" frequency="5" timeframe="120">
    <if_matched_sid>60122</if_matched_sid>
    <same_source_ip />
    <description>Brute-force attack: 5 failed logons in 120 seconds</description>
    <mitre>
      <id>T1110</id>
    </mitre>
    <group>authentication_failures,pci_dss_10.2.4,pci_dss_10.2.5,gdpr_IV_35.7.d,hipaa_164.312.b,nist_800_53_AU.6,nist_800_53_AC.7,</group>
  </rule>
</group>
