# IR-003: Random DNS Names: Likely Chrome, Not Exfiltration

| Field | Detail |
|-------|--------|
| **Incident ID** | IR-003 |
| **Date** | 2018-08-20 |
| **Severity** | Informational |
| **Status** | Closed: benign (very likely) |
| **MITRE ATT&CK** | T1048.003 (looked for, not found) |
| **Analyst** | Atharva Acharya |
| **Dataset** | BOTS v3 (index=botsv3) |

> **Corrected December 2026.** The first version said internal hosts were exfiltrating data through random froth.ly DNS names. A recheck of the logs showed these are very likely Chrome testing the network when it starts.

---

## 1. Executive Summary

SPL Rule 03 flagged random-looking names under `froth.ly`. Chrome (Chromium) looks up three random names of 7 to 15 letters when the browser starts, and again when the IP address or DNS settings change. On two laptops, BSTOLL-L and MKRAEUS-L, 18 such names appeared in 6 groups of three, each 7 to 15 seconds after a fresh Chrome start. Nothing found supports exfiltration.

No log ties the DNS packet to chrome.exe, so this is very likely but not proven.

---

## 2. Detection

**Initial Alert:** SPL Rule 03, DNS Exfiltration Detection (T1048.003)

**Detection Query:**
```spl
index=botsv3 sourcetype="stream:dns"
| rex field=query "(?:[^.]+\.){1}(?P<domain>[^.]+\.[^.]+)$"
| stats count dc(query) as unique_subdomains by host, domain
| where unique_subdomains > 15
| sort -unique_subdomains
| table host, domain, unique_subdomains, count
```

`froth.ly`, the organisation's own domain, returned 6,034 queries with 60 unique subdomains. Counts for four hosts, grouped by `host` (BTUN-L is below the rule's threshold):

| Host | Total Queries | Unique Subdomains |
|------|--------------|------------------|
| BSTOLL-L | 553 | 21 |
| BTUN-L | 667 | 13 |
| FYODOR-L | 500 | 17 |
| ABUNGST-L | 373 | 16 |

`host` is the sensor that recorded the packet, not always the sender.

---

## 3. Investigation

### 3.1 Who Sent the Lookups

192.168.247.131 is BSTOLL-L and 192.168.247.129 is MKRAEUS-L, matched by Chrome start times. Each laptop's sensor recorded the other's traffic, so grouping by `host` blamed the wrong machine. Group by `src_ip`.

**Query: random-looking names by source address:**
```spl
index=botsv3 sourcetype=stream:dns src_ip=1* | eval q=mvindex('query{}',0) | regex q="^[a-z]{7,15}(\.froth\.ly|\.localdomain)?$" | search NOT q=sepmserver* NOT q=localdomain* NOT q=brewertalk* NOT q=autodiscover* | eval q=mvindex(split(q,"."),0), m=strftime(_time,"%H:%M") | stats min(_time) as first dc(q) as n values(q) by src_ip host m | where n>1 | sort first | convert ctime(first)
```

### 3.2 Chrome Starts

A fresh Chrome start launches a crashpad process and a gpu process.

**Query: Chrome process starts:**
```spl
index=botsv3 sourcetype=wineventlog* EventCode=4688 New_Process_Name=*chrome.exe | eval k=case(like(Process_Command_Line,"%crashpad%"),"crashpad",like(Process_Command_Line,"%gpu-process%"),"gpu",like(Process_Command_Line,"%--type=%"),"child",true(),"browser") | search k!=child | table _time host k | sort host _time
```

The four groups at 09:48, 09:49, 13:36 and 13:37 (12 names) were answered NXDomain. The answer code for the groups at 10:37 and 11:31 was not confirmed.

### 3.3 Exceptions

- **Starts with no lookups:** MKRAEUS-L 10:18 and 11:12, and BSTOLL-L 14:58. No gpu process launched, so Chrome was probably already open. BSTOLL-L 13:40:19 (Sysmon only) is unexplained.
- **Other laptops, groups with no start:** ABUNGST-L 09:09 to 09:12, FYODOR-L 10:23 and 10:28, BTUN-L 13:18. The 10:28 group matches FYODOR-L's VPN address first appearing in DNS, a network change. The others are unexplained but fit a network change.
- **BTUN-L:** started at 13:44:51 but looked up names at 13:47:40. Unexplained.
- **Sensor clock:** the MKRAEUS-L sensor stamps the two 13:00-hour groups about 10 minutes early (13:25:59 and 13:27:30).

---

## 4. Timeline

| Chrome start (UTC) | Laptop | Three random lookups | Delay |
|--------------------|--------|----------------------|-------|
| 09:48:21 | MKRAEUS-L | 09:48:30 | 9 s |
| 09:49:32 | BSTOLL-L | 09:49:40 | 8 s |
| 10:37:08 | BSTOLL-L | 10:37:15 | 7 s |
| 11:31:06 | BSTOLL-L | 11:31:13 | 7 s |
| 13:36:06 | MKRAEUS-L | 13:36:21 | 15 s |
| 13:37:26 | BSTOLL-L | 13:37:34 | 8 s |

---

## 5. Findings

- **Very likely benign:** the pattern matches Chrome's start-up network check
- **18 names in 6 groups of three** came from BSTOLL-L and MKRAEUS-L. The first version listed 11 names and missed `xqnnhtb`
- **The wrong machine was blamed** for some lookups because results were grouped by `host`
- **Not proven:** another program behaving in exactly this way cannot be ruled out
- The attacker later claimed by email to hold the company's data, but nothing ties these names to that claim

---

## 6. MITRE ATT&CK Mapping

| Technique | ID | Detail |
|-----------|----|--------|
| Exfiltration Over Unencrypted Non-C2 Protocol | T1048.003 | What the rule looks for. Not found |

---

## 7. Recommendations

Tuning ideas for Rule 03. None has been tested.

1. **Group by `src_ip`** instead of `host`
2. **Label bursts of three random names** that follow a fresh Chrome start
3. **Exclude known internal names** before counting unique subdomains
4. **Log the process that makes each DNS query**, for example with Sysmon DNS query events, so the sender can be proven

---

## 8. Artifacts

| Type | Value |
|------|-------|
| Source laptops | BSTOLL-L (192.168.247.131), MKRAEUS-L (192.168.247.129) |
| Domain | froth.ly |
| 09:48 names (MKRAEUS-L) | rvhogmx, xqnnhtb, bcemkuoyfkjb |
| 09:49 names (BSTOLL-L) | iphmhqxocixjs, zphaqhagqz, bhfcuibim |
| 13:36 names (MKRAEUS-L) | yffrqrjdlrvmvea, nknhobjv, cfegsjc |
| 13:37 names (BSTOLL-L) | cdonezmqixd, yiyieotucqytfkp, dqwwjitbcykm |
| 10:37 group (BSTOLL-L) | includes ckoujgvd |
| 11:31 group (BSTOLL-L) | includes lsjqilmqicm |
