# Splunk SIEM Investigation Lab

## In 30 seconds

**Question:** Using the public BOTS v3 dataset in Splunk, which alerts are a real attack and which are normal activity?

**Finding:** 5 SPL rules, 1 real attack. Rule 02 found a web server break-in: a Struts exploit (likely CVE-2017-9791), a local privilege escalation exploit that gave root, a UID 0 backdoor account and a reverse shell. The attack was run from a staff laptop that had already been taken over after a phishing email. The other 4 rules most likely flagged normal activity: web browsing, Chrome's start-up DNS checks, Splunk's own scripts and the AWS SSM agent.

**Recommendation:** Patch the Struts application and rebuild the server and the laptop. Tune the 4 noisy rules before using them: group DNS by source address, exclude known command lines, and check which program made a request before calling it theft.

**Skills shown:** Splunk Enterprise, SPL, HTTP, DNS, Windows and AWS log analysis, attack timeline reconstruction, false positive analysis, MITRE ATT&CK, incident reporting.

**Start here:** [IR-002 Apache Struts RCE](ir-reports/IR-002-Apache-Struts-RCE.md), the full attack from first command to root, rebuilt command by command.

---

A hands-on SOC analyst portfolio project using Splunk Enterprise and the BOTS v3 (Boss of the SOC) dataset. Five SPL detection rules, each with an investigation report that says what the alert really was.

## Corrections, December 2026

The first version of this lab called all five alerts attacks. The reports were rechecked against the logs, using the copy of BOTS v3 in the TryHackMe Splunk 3 room, and corrected:

- **IR-001:** none of the five addresses is shown scanning. It looks like normal browsing.
- **IR-002:** the attack is real, but the CVE, the times (one hour late), the attacker's origin and the way root was gained were wrong.
- **IR-003:** the random DNS names are very likely Chrome starting up, not data theft.
- **IR-004:** the WMIC and reg.exe commands are harmless and likely come from Splunk's own scripts.
- **IR-005:** the AWS metadata requests are likely the normal SSM agent, not credential theft.

---

## Contents

- [In 30 seconds](#in-30-seconds)
- [Corrections, December 2026](#corrections-december-2026)
- [Lab Overview](#lab-overview)
- [Environment](#environment)
- [Dataset](#dataset)
- [Detection Rules](#detection-rules)
- [Incident Reports](#incident-reports)
- [MITRE ATT&CK Coverage](#mitre-attck-coverage)
- [What Happened](#what-happened)
- [What These Rules Missed](#what-these-rules-missed)
- [Repository Structure](#repository-structure)
- [Related Projects](#related-projects)

---

## Lab Overview

| Component | Detail |
|-----------|--------|
| **SIEM** | Splunk Enterprise 10.4.0 |
| **Dataset** | BOTS v3 (Boss of the SOC v3) |
| **Detection Rules** | 5 SPL analytics rules |
| **IR Reports** | 5 investigation-led reports |
| **Result** | 1 real attack, 4 likely false positives |
| **Attack Surface** | Web application, Windows endpoints, AWS cloud |

---

## Environment

**Host:** Windows 11, Intel i7-13700HX, 32GB RAM  
**Splunk:** Enterprise 10.4.0, local installation  
**Index:** `botsv3`

Splunk Enterprise was installed natively on the Windows host (not virtualised) to maximise ingestion performance for the BOTS v3 dataset (~30GB uncompressed). The BOTS v3 app package was installed directly via the Splunk web UI.

---

## Dataset

**BOTS v3 (Boss of the SOC Version 3)** is a realistic attack dataset produced by Splunk for CTF-style security investigations. It contains log data from a simulated enterprise environment under active attack, spanning web servers, Windows endpoints, AWS infrastructure, and network traffic.

| Sourcetype | Event Count | Use |
|------------|-------------|-----|
| `syslog` | 283,976 | Linux system logs |
| `stream:ip` | 227,872 | Network IP flows |
| `stream:dns` | 218,456 | DNS query/response |
| `stream:udp` | 157,960 | UDP traffic |
| `winhostmon` | 129,679 | Windows host monitoring |
| `aws:cloudwatchlogs` | 115,145 | AWS CloudWatch |
| `aws:cloudwatchlogs:vpcflow` | 97,448 | VPC flow logs |
| `wineventlog:security` | 46,469 | Windows Security events |
| `stream:http` | 24,191 | HTTP traffic |
| `aws:cloudtrail` | 6,571 | AWS API audit logs |
| `xmlwineventlog:microsoft-windows-sysmon/operational` | 9,212 | Sysmon events |

---

## Detection Rules

Five SPL analytics rules across web, endpoint, DNS and cloud logs. The technique is what each rule looks for, not proof that it happened.

| # | Rule | Looks for | MITRE ID | Sourcetype | What it found |
|---|------|-----------|----------|------------|---------------|
| 01 | [Web Reconnaissance](detection-rules/SPL-Rule-01-Web-Recon.md) | Active Scanning | T1595.002 | stream:http | Likely normal browsing |
| 02 | [Apache Struts RCE](detection-rules/SPL-Rule-02-Struts-RCE.md) | Exploit Public-Facing Application | T1190 | stream:http | **Real attack** |
| 03 | [DNS Exfiltration](detection-rules/SPL-Rule-03-DNS-Exfiltration.md) | Exfiltration Over DNS | T1048.003 | stream:dns | Very likely Chrome |
| 04 | [Suspicious LOLBin Execution](detection-rules/SPL-Rule-04-Suspicious-Process.md) | Windows Command Shell | T1059.003 | wineventlog:security | Likely Splunk's own scripts |
| 05 | [AWS Metadata Requests](detection-rules/SPL-Rule-05-AWS-Metadata-Abuse.md) | Cloud Instance Metadata API | T1552.005 | stream:http | Likely the AWS SSM agent |

### Rule Highlight

**Rule 02: Apache Struts RCE**  
Looks for OGNL expressions such as `OgnlContext` and `ProcessBuilder` in HTTP form data. The payload sits in the `name` form field of a Struts Showcase page, which fits CVE-2017-9791 (S2-048). No log names the CVE, so this is likely, not proven.

---

## Incident Reports

Each report shows the SPL used, the evidence returned and how that led to the conclusion.

| Report | Conclusion | Severity | MITRE |
|--------|------------|----------|-------|
| [IR-001](ir-reports/IR-001-Web-Reconnaissance.md) | Web scanning alert: no scanning found | Informational | T1595.002, not confirmed |
| [IR-002](ir-reports/IR-002-Apache-Struts-RCE.md) | Apache Struts break-in, followed to root | Critical | T1190 |
| [IR-003](ir-reports/IR-003-DNS-Exfiltration.md) | Random DNS names: very likely Chrome | Informational | T1048.003, not confirmed |
| [IR-004](ir-reports/IR-004-LOLBin-Execution.md) | WMIC and reg.exe: likely Splunk's own scripts | Informational | T1059.003, not confirmed |
| [IR-005](ir-reports/IR-005-AWS-IMDS-Credential-Theft.md) | AWS metadata requests: likely the SSM agent | Informational | T1552.005, not confirmed |

---

## MITRE ATT&CK Coverage

**Navigator layer:** [Splunk-SOC-Lab-MITRE-Layer.json](mitre-navigator/Splunk-SOC-Lab-MITRE-Layer.json)  
Load via [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) → Open Existing Layer → Upload from local.

**Seen in the attack (IR-002)**

| Tactic | Technique | ID |
|--------|-----------|-----|
| Initial Access | Exploit Public-Facing Application | T1190 |
| Execution | Unix Shell | T1059.004 |
| Persistence | Create Local Account | T1136.001 |
| Privilege Escalation | Exploitation for Privilege Escalation | T1068 |
| Command & Control | Ingress Tool Transfer | T1105 |
| Command & Control | Non-Application Layer Protocol | T1095 |

**Looked for by the other rules, not confirmed**

| Tactic | Technique | ID |
|--------|-----------|-----|
| Reconnaissance | Active Scanning: Vulnerability Scanning | T1595.002 |
| Exfiltration | Exfiltration Over Alternative Protocol: DNS | T1048.003 |
| Execution | Windows Command Shell | T1059.003 |
| Credential Access | Cloud Instance Metadata API | T1552.005 |

---

## What Happened

All times are UTC on 20 August 2018, as Splunk shows them.

```
09:48  Phishing emails sent to staff from 45.77.53.176
10:01  FYODOR-L (staff laptop) runs the malicious file and connects to 45.77.53.176
10:43  hdoor.exe on FYODOR-L scans the server network
11:05  FYODOR-L exploits Struts on the web server (192.168.9.30)
11:13  Reverse shell from the server to 45.77.53.176:8088
11:16  Privilege escalation exploit gives root
11:24  Backdoor account tomcat7 created with UID 0
11:44  A small archive is downloaded from the server to FYODOR-L
```

IR-002 has the full timeline and its limits. IR-001, IR-003, IR-004 and IR-005 are not part of this attack.

---

## What These Rules Missed

The recheck also showed activity in the dataset that none of the five rules looks for:

- The phishing emails and the malicious file that started the attack.
- A leaked AWS key (`web_admin`), public on GitHub, used for 576 failed attempts to start servers. A separate incident.
- A public S3 bucket where a stranger replaced the company's website file. The site was loading a crypto miner soon after. That the swap caused it is likely, not proven.

---

## Repository Structure

```
Splunk-SOC-Lab/
├── README.md
├── LICENSE
├── detection-rules/
│   ├── SPL-Rule-01-Web-Recon.md
│   ├── SPL-Rule-02-Struts-RCE.md
│   ├── SPL-Rule-03-DNS-Exfiltration.md
│   ├── SPL-Rule-04-Suspicious-Process.md
│   └── SPL-Rule-05-AWS-Metadata-Abuse.md
├── ir-reports/
│   ├── IR-001-Web-Reconnaissance.md
│   ├── IR-002-Apache-Struts-RCE.md
│   ├── IR-003-DNS-Exfiltration.md
│   ├── IR-004-LOLBin-Execution.md
│   └── IR-005-AWS-IMDS-Credential-Theft.md
├── mitre-navigator/
│   └── Splunk-SOC-Lab-MITRE-Layer.json
├── datasets/
│   └── botsv3_data_set.tgz (not tracked, too large for GitHub)
└── screenshots/
    ├── splunk-install-verified.png
    ├── botsv3-ingestion-verified.png
    ├── spl-detection-rules-verified.png
    └── Splunk-SOC-Lab-MITRE-Layer.png (first version, before the corrections)
```

---

## Related Projects

This lab is part of a portfolio of hands-on SOC analyst projects:

| Project | Focus | Link |
|---------|-------|------|
| AD SOC Detection Lab | Active Directory attacks, KQL, Elastic SIEM, 7 IR reports | [github.com/atharva-acharya/AD-SOC-Detection-Lab](https://github.com/atharva-acharya/AD-SOC-Detection-Lab) |
| Microsoft Sentinel Detection Lab | Azure SIEM, KQL analytics rules, Windows Security Events via AMA, 5 IR reports | [github.com/atharva-acharya/Sentinel-Detection-Lab](https://github.com/atharva-acharya/Sentinel-Detection-Lab) |
| Splunk SIEM Investigation Lab | Splunk SPL, BOTS v3, web attack investigation, false positive analysis | This repository |

---

*MSc Cyber Security Engineering, University of Warwick (Merit)*  
*CDSA, HackTheBox (June 2026)*  
*Microsoft SC-200, Security Operations Analyst Associate (2026)*
