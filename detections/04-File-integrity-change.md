# Detection 4: Sensitive File Modified or Deleted (File Integrity Monitoring)

## Goal
Detect tampering with files in a sensitive folder, while ignoring normal file creation in the same folder.

## MITRE ATT&CK
- Tactic: Impact
- Technique: T1565.001 Data Manipulation: Stored Data Manipulation

## How It Works
1. Wazuh agent File Integrity Monitoring (FIM / syscheck) watches `C:\Sensitive` in realtime
2. When a file is modified, built-in rule 550 fires. When deleted, rule 553 fires. When added, rule 554 fires
3. My custom rule 100004 fires at Level 12 only for modification or deletion in the sensitive folder
4. Adding a new file does not create a custom alert

## Tuning Logic
Two filters were applied:

1. **Event type:** Parent rules are 550 (modified) and 553 (deleted), not 554 (added). Creating a new file is normal activity, modifying or deleting an existing sensitive file is tampering.
2. **Path:** Regex `c:\\sensitive` limits the alert to the sensitive folder. A file change elsewhere, for example a Windows system file during an update, will not create this Level 12 alert.

Important fields observed in the alert:
- `syscheck.path`: `c:\sensitive\confidential.txt` (lowercase, so regex must be lowercase)
- `syscheck.event`: `modified`
- `syscheck.diff`: `> tampered by attacker`

Limitation: This detection tells me a sensitive file changed, but not who changed it. Enabling whodata would add the user/process responsible, which is future work. Also, `report_changes` should never be enabled on a real secrets folder, because the file diff is sent to the manager. It was safe here because the file contained fake data.

## Agent Configuration: ossec.conf
Default FIM only monitored some Windows system files every 12 hours, and the Startup folder in realtime. I added this inside the `<syscheck>` section on the Windows agent (`C:\Program Files (x86)\ossec-agent\ossec.conf`, edited with Notepad as Administrator):

```xml
<directories realtime="yes" report_changes="yes">C:\Sensitive</directories>
```

- `realtime="yes"`: Alert immediately instead of waiting for the 12 hour scan
- `report_changes="yes"`: Include the text diff in the alert

Then restarted the agent with `Restart-Service WazuhSvc`.

Test folder setup:
```powershell
New-Item -ItemType Directory -Force C:\Sensitive
"fake confidential data - do not share" | Out-File -Encoding ascii C:\Sensitive\confidential.txt
```

## Custom Rule: local_rules.xml
```xml
<group name="syscheck,custom_detection_4,">
  <rule id="100004" level="12">
    <if_sid>550,553</if_sid>
    <regex>c:\\sensitive</regex>
    <description>Custom Detection 4: Sensitive file modified or deleted</description>
    <mitre>
      <id>T1565.001</id>
    </mitre>
    <group>file_integrity,custom_detection,</group>
  </rule>
</group>
```

## Test
### Positive test 1: Modify (should alert)
```powershell
Add-Content C:\Sensitive\confidential.txt "tampered by attacker"
```
Built-in rule 550 fired first at Level 7. After adding the custom rule and repeating the modification, custom rule 100004 fired at Level 12.

### Negative test: Add new file (should NOT alert)
```powershell
"new normal file" | Out-File -Encoding ascii C:\Sensitive\notes.txt
```
Built-in rule 554 (File added, Level 5) fired, custom rule 100004 correctly did not fire.

### Positive test 2: Delete (should alert)
```powershell
Remove-Item C:\Sensitive\notes.txt
```
Custom rule 100004 fired again, proving the 553 (deleted) parent branch also works.

## Result
- Modified sensitive file: Rule 100004, Level 12
- Added new file: Rule 554 only, Level 5, custom alert suppressed
- Deleted sensitive file: Rule 100004, Level 12

![Detection 4 Alert](../screenshots/04-File-integrity-change.png)

## Key Learning
FIM is only useful if you tell it what to watch. Default FIM would never have seen my sensitive folder, and without realtime it would have taken up to 12 hours.

Tuning by event type and path is what separates tampering from normal activity. The same folder produced three different outcomes depending on what happened to the file.

## Cleanup / Removal
To remove this detection: delete the `<directories realtime="yes" report_changes="yes">C:\Sensitive</directories>` line from the agent `ossec.conf`, restart the agent with `Restart-Service WazuhSvc`, and delete the `C:\Sensitive` folder. The custom rule can stay, it will simply never match.
