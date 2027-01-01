# Detection 5: Suspicious PowerShell Encoded Command

## Goal
Detect suspicious PowerShell execution patterns, like encoded commands and download cradles, while ignoring normal PowerShell use.

## MITRE ATT&CK
- Tactic: Execution
- Technique: T1059.001 Command and Scripting Interpreter: PowerShell

## How It Works
1. Windows ScriptBlock Logging records every PowerShell code block as Event 4104 in `Microsoft-Windows-PowerShell/Operational`, decoded
2. Wazuh agent forwards that channel to the manager
3. Built-in parent rule 91802 matches Event 4104 at Level 0, so normal PowerShell creates no alert
4. My custom rule 100005 fires at Level 10 only if the script block text contains a classic attacker pattern
5. Normal commands like `Write-Host` do not create a custom alert

## Tuning Logic
Keyword filter on `win.eventdata.scriptBlockText`:

`EncodedCommand|Invoke-Expression|DownloadString|FromBase64String|Net.WebClient`

These are patterns attackers use to hide code, execute a string as code, or download code from the internet. Normal admin PowerShell rarely uses them.

Important fields observed in the alert:
- `win.system.eventID`: `4104`
- `win.eventdata.scriptBlockText`: the actual PowerShell code, decoded

Noise discovered: Enabling ScriptBlock Logging immediately showed Wazuh's own SCA compliance check running `secedit /export` via PowerShell every few seconds, built-in rule 91816. It does not contain any of my keywords, so rule 100005 correctly ignores it. No exclusion rule was needed.

Limitation: This is keyword detection. An attacker who obfuscates code to avoid all five keywords, for example using aliases or string concatenation, would not match. The encoded gibberish itself also does not match, detection relies on the `EncodedCommand` flag in the launcher or attacker keywords in the decoded payload.

## Agent Configuration: ossec.conf
By default, PowerShell was not logged and not forwarded, so an encoded command ran completely invisible in Wazuh. Two fixes were needed.

First, enable ScriptBlock Logging in Windows, PowerShell as Administrator:
```powershell
New-Item -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -Force
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -Name EnableScriptBlockLogging -Value 1
```

Second, add this to the Windows agent `ossec.conf` (`C:\Program Files (x86)\ossec-agent\ossec.conf`, edited with Notepad as Administrator), next to the Defender localfile from Detection 2:
```xml
<localfile>
  <location>Microsoft-Windows-PowerShell/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

Then restarted the agent with `Restart-Service WazuhSvc`.

## Custom Rule: local_rules.xml
```xml
<group name="powershell,custom_detection_5,">
  <rule id="100005" level="10">
    <if_sid>91802</if_sid>
    <field name="win.eventdata.scriptBlockText" type="pcre2">(?i)EncodedCommand|Invoke-Expression|DownloadString|FromBase64String|Net\.WebClient</field>
    <description>Custom Detection 5: Suspicious PowerShell encoded/download execution</description>
    <mitre>
      <id>T1059.001</id>
    </mitre>
    <group>powershell,custom_detection,</group>
  </rule>
</group>
```

## Test
### Positive test: Encoded command (should alert)
```powershell
$code = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("Write-Host detection5test"))
powershell.exe -EncodedCommand $code
```
Custom rule 100005 fired at Level 10. The alert matched the outer launcher script block containing the word `EncodedCommand`. The inner decoded payload, `Write-Host detection5test`, was also logged separately as Event 4104, proving Windows decodes encoded commands in ScriptBlock Logging.

### Negative test: Normal PowerShell (should NOT alert)
```powershell
Write-Host normaltest
```
No alert. Generic Event 4104 stayed at Level 0 under parent rule 91802, custom rule 100005 correctly did not fire.

## Result
- Encoded PowerShell command: Rule 100005, Level 10
- Normal PowerShell command: No alert, suppressed at Level 0
- Wazuh SCA `secedit` PowerShell noise: Rule 91816 only, custom alert suppressed

![Detection 5 Alert](../screenshots/06-powershell-encoded.png)

## Key Learning
Wazuh cannot detect what Windows does not log, and cannot alert on what the agent does not forward. The detection failed twice before the rule was even written, first at logging, then at collection.

Level 0 parent rules are a feature, not a bug. All PowerShell is collected, only suspicious patterns surface as alerts. That tuning is what separates attacker PowerShell from normal admin PowerShell.

## Cleanup / Removal
To remove this detection: delete the PowerShell `<localfile>` block from the agent `ossec.conf`, restart the agent with `Restart-Service WazuhSvc`, and remove the ScriptBlock Logging registry key. The custom rule can stay, it will simply never match.
