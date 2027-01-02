# Detection 6: Persistence via Startup Folder

## Goal
Detect an attacker achieving persistence by dropping an executable file into the per-user Windows Startup folder, while ignoring harmless files that Windows will not auto-run.

## MITRE ATT&CK
- Tactic: Persistence
- Technique: T1547.001 Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder

## How It Works
1. Anything placed in `C:\Users\hp\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup` is automatically run by Windows every time the user logs in
2. Wazuh agent File Integrity Monitoring (FIM / syscheck) watches that folder in realtime
3. When a file is added, built-in rule 554 fires at Level 5
4. My custom rule 100006 fires at Level 12 only if the added file is in a Startup folder AND has an executable file type
5. Adding a harmless file like `.txt` does not create a custom alert

## Tuning Logic
Two filters were applied in a single PCRE2 field match:

1. **Path:** `\\startup\\` limits the alert to a Startup folder. A `.bat` file created in Downloads is not persistence, the same file in Startup is.
2. **Extension:** `\.(bat|cmd|exe|lnk|ps1|vbs|js|scr)$` limits the alert to file types Windows will actually auto-run at logon. A `.txt` file in Startup does nothing.

Important fields observed in the alert:
- `syscheck.path`: `c:\users\hp\appdata\roaming\microsoft\windows\start menu\programs\startup\test-persistence.bat` (lowercase)
- `syscheck.event`: `added`

Debugging note: The dashboard shows the field as `syscheck.path`, but the rule engine calls it `file`. Using `<field name="syscheck.path">` silently never matched. Changing to `<field name="file">` fixed it. Also, only one `<regex>` element is allowed per rule, the manager failed to reload with two, so both filters were combined into one PCRE2 field.

Limitation: This only detects persistence via the Startup folder. Attackers also use Registry Run keys, Scheduled Tasks, and Services, which need separate detections. It also only fires on file creation, a file already present before monitoring started becomes part of the FIM baseline and never alerts.

## Agent Configuration: ossec.conf
Default FIM only watched the all-users Startup folder, `%PROGRAMDATA%\Microsoft\Windows\Start Menu\Programs\Startup`. Writing there needs admin rights. An attacker without admin uses the per-user Startup folder instead, which was not watched at all, so the first test file produced no alert.

I added this inside the `<syscheck>` section on the Windows agent (`C:\Program Files (x86)\ossec-agent\ossec.conf`, edited with Notepad as Administrator), below the `C:\Sensitive` line from Detection 4:

```xml
<directories realtime="yes">C:\Users\hp\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup</directories>
```

Then restarted the agent with `Restart-Service WazuhSvc`.

Timing issue found: The first retest still produced no alert. The agent restarted at 12:48:25, the test file was created at 12:48:54, but realtime FIM only started at 12:49:07 after the baseline scan finished. The file was absorbed into the baseline. Deleting and recreating it after realtime started fixed it.

## Custom Rule: local_rules.xml
```xml
<group name="syscheck,custom_detection_6,">
  <rule id="100006" level="12">
    <if_sid>554</if_sid>
    <field name="file" type="pcre2">\\startup\\.*\.(bat|cmd|exe|lnk|ps1|vbs|js|scr)$</field>
    <description>Custom Detection 6: Persistence via Startup folder</description>
    <mitre>
      <id>T1547.001</id>
    </mitre>
    <group>persistence,custom_detection,</group>
  </rule>
</group>
```

## Test
### Positive test: Add executable file (should alert)
```powershell
"echo persistence-test" | Out-File -Encoding ascii "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup\test-persistence.bat"
```
Custom rule 100006 fired at Level 12.

### Negative test: Add text file (should NOT alert)
```powershell
"hello" | Out-File -Encoding ascii "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup\notes.txt"
```
Built-in rule 554 (File added, Level 5) fired, custom rule 100006 correctly did not fire.

Note: When retesting, delete the file, wait 5 seconds with `Start-Sleep 5`, then recreate it. Without the wait, FIM may register a modification instead of an addition.

## Result
- Added `.bat` to Startup: Rule 100006, Level 12
- Added `.txt` to Startup: Rule 554 only, Level 5, custom alert suppressed

![Detection 6 Alert](../screenshots/07-startup.png)

## Key Learning
Default monitoring watched the Startup folder an attacker cannot write to without admin, and ignored the one they can. Checking what a default config actually covers, and as which user, matters as much as writing the rule.

The same parent rule 554 that was deliberately ignored in Detection 4 is the entire signal here. Whether "file added" is noise or an attack depends completely on where the file was added.

## Cleanup / Removal
To remove this detection: delete the test files from the Startup folder, remove the per-user Startup `<directories>` line from the agent `ossec.conf`, and restart the agent with `Restart-Service WazuhSvc`. The custom rule can stay, it will simply never match.
