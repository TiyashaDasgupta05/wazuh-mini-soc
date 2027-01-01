# Detection 3: Privilege Escalation / New Admin User

## Goal
Detect when a new user is created and added to the Administrators group, a common persistence and privilege escalation technique.

## MITRE ATT&CK
- Tactic: Privilege Escalation / Persistence
- Technique: T1136.001 Create Account: Local Account
- Technique: T1098 Account Manipulation

## How It Works
1. Attacker creates a new local user, Windows generates Event ID 4720
2. Attacker adds the user to Administrators, Windows generates Event ID 4732
3. Wazuh agent forwards both events to the Manager
4. Built-in Wazuh rule 60109 fires for user creation, and rule 60154 fires for Administrators group change
5. My custom rule 100003 fires on top of 60154 at Level 14

Creating a user alone is suspicious. Adding that user to Administrators is critical, so that is the event I alert on.

## Test
Ran in PowerShell as Administrator:

```powershell
net user hacker_test P@ssw0rd123! /add
net localgroup administrators hacker_test /add
```

## Custom Rule: local_rules.xml
```xml
<group name="windows,custom_detection_3,">
  <rule id="100003" level="14">
    <if_sid>60154</if_sid>
    <description>Custom Detection 3: User added to Administrators group - Privilege Escalation</description>
    <mitre>
      <id>T1136.001</id>
      <id>T1098</id>
    </mitre>
    <group>privilege_escalation,custom_detection,</group>
  </rule>
</group>
```

## Result
- Built-in alert: Rule 60154, Level 12
- Custom alert: Rule 100003, Level 14
- Description: Custom Detection 3: User added to Administrators group - Privilege Escalation

![Detection 3 Alert](../screenshots/04-privilege-escalation.png)

## Key Learning
Attackers do not always exploit a vulnerability to become admin. Creating their own admin account is simpler and gives them persistence. Monitoring group membership changes catches this even if the account creation is missed.
