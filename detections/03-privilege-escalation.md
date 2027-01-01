# Detection 3: Privilege Escalation / New Admin User

## Goal
Detect when an unauthorized user adds an account to the Administrators group, a common persistence and privilege escalation technique, while suppressing legitimate admin activity.

## MITRE ATT&CK
- Tactic: Privilege Escalation / Persistence
- Technique: T1136.001 Create Account: Local Account
- Technique: T1098 Account Manipulation

## How It Works
1. Attacker creates a new local user, Windows generates Event ID 4720
2. Attacker adds the user to Administrators, Windows generates Event ID 4732
3. Wazuh agent forwards both events to the Manager
4. Built-in Wazuh rule 60109 fires for user creation, and rule 60154 fires for Administrators group change
5. My custom rule 100003 fires on top of 60154 at Level 14, but only if the actor is not whitelisted

Creating a user alone is suspicious. Adding that user to Administrators is critical, so that is the event I alert on.

## Whitelist Logic
The important field is `subjectUserName`, the account performing the action, not the account being added.

I whitelisted:
- `hp` - my authorized admin account
- `SYSTEM` - Windows itself
- `.*\$` - machine accounts ending in $

Regex: `^(hp|SYSTEM|.*\$)$` with `negate="yes"`

This means: fire only if subjectUserName does NOT match the whitelist. Without this, every legitimate admin change I make would create a Level 14 false positive.

## Custom Rule: local_rules.xml
```xml
<group name="windows,privilege_escalation,">
  <rule id="100003" level="14">
    <if_sid>60154</if_sid>
    <field name="win.eventdata.subjectUserName" negate="yes">^(hp|SYSTEM|.*\$)$</field>
    <description>Unauthorized user added to Administrators group</description>
    <mitre>
      <id>T1136.001</id>
      <id>T1098</id>
    </mitre>
    <group>privilege_escalation,</group>
  </rule>
</group>
```

## Test

### Negative test (authorized admin - should NOT alert)
Ran as `hp` in PowerShell as Administrator:

```powershell
net user hacker_test P@ssw0rd123! /add
net localgroup administrators hacker_test /add
```

Result: Built-in 60154 fired, custom 100003 did not. Whitelist worked.

### Positive test (unauthorized admin - should alert)
Ran elevated as `hacker_test`:

```powershell
net user hacker2 P@ssw0rd123! /add
net localgroup administrators hacker2 /add
```

Result: Custom 100003 fired at Level 14.

Test accounts were deleted after testing.

## Result
- Authorized (`hp`): Rule 60154 only, no 100003
- Unauthorized (`hacker_test`): Rule 100003, Level 14
- Description: Unauthorized user added to Administrators group

![Detection 3 Alert](../screenshots/04-privilege-escalation.png)

## Key Learning
Attackers do not always exploit a vulnerability to become admin. Creating their own admin account is simpler and gives them persistence. Monitoring group membership changes catches this even if account creation is missed.

A detection without tuning is just noise. Adding a whitelist for the authorized admin and verifying it with both a negative and positive test is what makes this usable in a real SOC.
