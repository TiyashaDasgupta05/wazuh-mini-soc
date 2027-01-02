# Detection 7: Suspicious Windows Service Installed

## Goal
Detect an attacker installing a Windows service for persistence. A service can run as SYSTEM and start automatically at boot, before any user logs in.

## MITRE ATT&CK
- Tactic: Persistence, Privilege Escalation
- Technique: T1543.003 Create or Modify System Process: Windows Service

## How It Works
1. A new service is installed on Windows
2. Windows generates Event ID 7045 in the System log
3. Wazuh agent forwards it to the Manager, System channel is collected by default
4. Built-in Wazuh rule 61138 fires at Level 5
5. My custom rule 100007 fires at Level 12 only if the binary path looks suspicious

Service creation alone is not malicious, legitimate installers create services too. Alerting high on every service would create noise, so the custom rule checks the binary path.

Suspicious indicators:
- Binary runs from Temp, AppData, Downloads, or C:\Users\Public
- Binary is cmd.exe, powershell, rundll32, mshta, wscript, or cscript

## Test
PowerShell as Administrator:

```powershell
sc.exe create Detection7Test binPath= "C:\Windows\System32\cmd.exe /c echo detection7" start= demand
sc.exe create Detection7Legit binPath= "C:\Program Files\VendorApp\VendorService.exe" start= demand
```

The space after `binPath=` is required by sc.exe. `start= demand` means the service never ran and does not auto-start at boot.

Cleanup after testing:

```powershell
sc.exe delete Detection7Test
sc.exe delete Detection7Legit
```

## Custom Rule: local_rules.xml
```xml
<group name="windows,custom_detection_7,">
  <rule id="100007" level="12">
    <if_sid>61138</if_sid>
    <field name="win.eventdata.imagePath" type="pcre2">(?i)\\Temp\\|\\AppData\\|\\Downloads\\|\\Users\\Public\\|cmd\.exe|powershell|rundll32|mshta|wscript|cscript</field>
    <description>Custom Detection 7: Suspicious Windows service installed</description>
    <mitre>
      <id>T1543.003</id>
    </mitre>
    <group>persistence,custom_detection,</group>
  </rule>
</group>
```

## Result
- Suspicious service (cmd.exe): Rule 100007, Level 12
- Fake legitimate service (Program Files): Rule 61138 only, Level 5
- Key fields: `win.eventdata.serviceName`, `win.eventdata.imagePath`, `win.eventdata.accountName: LocalSystem`

![Detection 7 Alert](../screenshots/08-windows-service.png)

## Key Learning
Do not alert high on the event alone, alert on the suspicious context. Tuning by binary path separates attacker persistence from legitimate software installation.
