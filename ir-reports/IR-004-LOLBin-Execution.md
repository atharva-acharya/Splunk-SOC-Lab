# IR-004: WMIC and reg.exe Alert: Splunk's Own Scripts (Likely)

| Field | Detail |
|-------|--------|
| **Incident ID** | IR-004 |
| **Date** | 2018-08-20 |
| **Severity** | Informational |
| **Status** | Closed: false positive |
| **MITRE ATT&CK** | T1059.003: Windows Command Shell (what the rule watches; no attack found in the alerted commands) |
| **Analyst** | Atharva Acharya |
| **Dataset** | BOTS v3 (index=botsv3) |

> **Corrected December 2026.** The first version said the WMIC and reg.exe launches fitted post-exploitation and that command lines were not captured. A recheck of the logs showed the command lines are in the 4688 events. They are harmless queries, likely run by Splunk's own Windows add-on scripts.

---

## 1. Executive Summary

SPL Rule 04 flagged hosts running `cmd.exe`, `WMIC.exe` and `reg.exe` close together. All 536 WMIC launches are `wmic os get LocalDateTime /value`. All 523 reg.exe launches are `reg query` on the Uninstall keys. All were started by `cmd.exe` under the machine account.

The commands are harmless (proven). That they all come from Splunk's own Windows add-on scripts is likely, but not proven for each event. The alert is a false positive.

---

## 2. Detection

**Initial Alert:** SPL Rule 04: Suspicious LOLBin Execution (T1059.003)

**Detection Query:**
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

The rule fires when a host runs two or more of the three programs within 5 minutes. It does not read the command line. The tools are worth watching because attackers can use them too.

---

## 3. Investigation

### 3.1 Execution Volume

**Query: process execution counts by binary**
```spl
index=botsv3 sourcetype="wineventlog:security" EventCode=4688
| stats count by New_Process_Name
| sort -count
| head 15
```

- `cmd.exe`: 1,091 executions, too noisy to alert on alone
- `WMIC.exe`: 536 executions
- `reg.exe`: 523 executions

A high count alone does not show abuse. The command lines had to be read.

### 3.2 Command Lines and Parent Process

**Query: group each launch by command line and parent**
```spl
index=botsv3 sourcetype=wineventlog* EventCode=4688 (New_Process_Name=*WMIC.exe OR New_Process_Name=*reg.exe)
| eval k=case(like(Process_Command_Line,"%LocalDateTime%"),"wmic time",like(Process_Command_Line,"%query%Uninstall%"),"reg query Uninstall",true(),"OTHER")
| stats count dc(host) by k Creator_Process_Name
```

| Program | Launches (4688) | Command | Parent |
|---------|-----------------|---------|--------|
| WMIC.exe | 536 of 536 | `wmic os get LocalDateTime /value` | cmd.exe |
| reg.exe | 523 of 523 | `reg query` on Uninstall keys | cmd.exe |

Both commands only read information. One reads the system time. The other lists installed software.

### 3.3 Link to Splunk's Scripts

Sysmon shows the same commands (476 WMIC and 461 reg.exe launches). Only 7 of the Sysmon parent lines name the `Splunk_TA_windows` script folder directly. The rest show a `cmd.exe` child. The link to Splunk for those rests on the identical pattern, so it is likely, not proven.

---

## 4. Timeline

| Time (UTC) | Event |
|------------|-------|
| 2018-08-20 (through the day) | WMIC.exe time queries, 536 total |
| 2018-08-20 (through the day) | reg.exe Uninstall key queries, 523 total |

---

## 5. Findings

- All WMIC and reg.exe command lines in the 4688 events are the two read-only queries above (proven)
- Splunk's own add-on scripts are the likely source (not proven for each event)
- The 1,091 `cmd.exe` launches were not checked one by one
- No persistence, registry change or remote execution appears in these WMIC and reg.exe commands
- **Real attacker activity was missed.** Windows commands run by the attacker exist on FYODOR-L in this dataset, and this rule did not single them out:
  - 10:08:17 and 10:08:35: new local user `svcvnc` created and made administrator
  - 10:09:44: scheduled task `Updater` created to run as SYSTEM
  - 10:43:10: `hdoor.exe` scanned 192.168.9.1 to 192.168.9.50

---

## 6. MITRE ATT&CK Mapping

| Technique | ID | Detail |
|-----------|----|--------|
| Windows Command Shell | T1059.003 | What the rule watches. The alerted commands are benign |

---

## 7. Recommendations

1. **Exclude the known command lines, not whole programs.** Excluding all of WMIC or reg.exe would hide misuse. Possible tuned search (not tested):

```spl
index=botsv3 sourcetype="wineventlog:security" EventCode=4688 (New_Process_Name=*WMIC.exe OR New_Process_Name=*reg.exe)
| where NOT (like(Process_Command_Line,"%os get LocalDateTime%") OR like(Process_Command_Line,"%query%Uninstall%"))
| table _time, host, Creator_Process_Name, Process_Command_Line
```

2. **Tighten the exclusion** to the exact command lines and the script parent where the logs show it (not tested). The wildcard patterns above are broad.
3. **Add separate rules** for new local accounts, additions to the Administrators group and new scheduled tasks (not tested).

---

## 8. Artifacts

| Type | Value |
|------|-------|
| Alerted binaries | C:\Windows\System32\wbem\WMIC.exe, C:\Windows\System32\reg.exe, C:\Windows\System32\cmd.exe |
| Benign command | wmic os get LocalDateTime /value |
| Benign command | reg query on the Uninstall keys |
| Event source | wineventlog:security (EventCode 4688), Sysmon |
| Verdict | False positive; Splunk add-on scripts (likely) |
