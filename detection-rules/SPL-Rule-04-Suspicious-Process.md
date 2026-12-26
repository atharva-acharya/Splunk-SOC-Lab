# SPL Rule 04: Suspicious LOLBin Execution (WMIC + reg.exe)
**MITRE ATT&CK:** T1059.003 (Command and Scripting Interpreter: Windows Command Shell)  
**Severity:** Medium  
**Sourcetype:** wineventlog:security (EventCode 4688)  
**Index:** botsv3  

> **Corrected December 2026.** The first version treated any co-execution as anomalous; a recheck of the logs showed the WMIC and reg.exe launches here are harmless queries, likely from Splunk's own add-on scripts.

## Detection Logic
```spl
index=botsv3 sourcetype="wineventlog:security" EventCode=4688
| where New_Process_Name IN (
    "C:\\Windows\\System32\\wbem\\WMIC.exe",
    "C:\\Windows\\System32\\reg.exe",
    "C:\\Windows\\System32\\cmd.exe"
  )
| bucket _time span=5m
| stats dc(New_Process_Name) as distinct_tools count by _time, host
| where distinct_tools >= 2
| sort -count
| table _time, host, distinct_tools, count
```

## Rule Rationale
Flags hosts that run two or more of cmd.exe, WMIC.exe and reg.exe within 5
minutes. Attackers can use these built-in tools, but so does normal software.
A hit is a prompt to read the command lines, not proof of an attack.

## Key Indicators
- WMIC.exe or reg.exe with a command line that is not already known
- A parent process that is unusual for that host
- Commands that write to the registry or act on a remote host

## Known False Positives
- `wmic os get LocalDateTime /value` and `reg query` on the Uninstall keys,
  started by cmd.exe under the machine account. Likely Splunk's own Windows
  add-on scripts. These made up all 536 WMIC and 523 reg.exe launches in the
  4688 events.

## Tuning Idea (not tested)
Exclude the known command lines, not whole programs:
```spl
index=botsv3 sourcetype="wineventlog:security" EventCode=4688 (New_Process_Name=*WMIC.exe OR New_Process_Name=*reg.exe)
| where NOT (like(Process_Command_Line,"%os get LocalDateTime%") OR like(Process_Command_Line,"%query%Uninstall%"))
| table _time, host, Creator_Process_Name, Process_Command_Line
```

## Response Actions
1. Read the full command line
2. Identify the parent process that started WMIC or reg.exe
3. Review the process tree on the affected host
4. If a command writes to the registry, check the key it changed
5. Correlate with network connections from the same host at the same time
