# IR-001: Web Reconnaissance Alert: No Scanning Found

| Field | Detail |
|-------|--------|
| **Incident ID** | IR-001 |
| **Date** | 2018-08-20 |
| **Severity** | Informational |
| **Status** | Closed: false positive (likely) |
| **MITRE ATT&CK** | T1595.002 (looked for, not confirmed) |
| **Analyst** | Atharva Acharya |
| **Dataset** | BOTS v3 (index=botsv3) |

> **Corrected December 2026.** The first version said five addresses were running automated vulnerability scans that led to the web server attack. A recheck of the logs showed no web scanning from any of the five, and likely normal use for all of them.

---

## 1. Executive Summary

SPL Rule 01 fired on five source addresses. None is shown to be scanning. The likely explanation for all five is normal browsing and background traffic such as certificate checks and updates.

---

## 2. Detection

**Initial Alert:** SPL Rule 01, Web Reconnaissance/Scanning (T1595.002)

The rule lists source IPs with more than 100 HTTP requests and more than 10 unique URI paths across the whole dataset.

**Detection Query:**
```spl
index=botsv3 sourcetype="stream:http"
| stats count as request_count dc(uri_path) as unique_paths by src_ip
| where request_count > 100 AND unique_paths > 10
| sort -request_count
| table src_ip, request_count, unique_paths
```

**Results:**

| src_ip | request_count | unique_paths | What it is |
|--------|--------------|--------------|------------|
| 192.168.3.130 | 2,207 | 1,023 | BTUN-L laptop |
| 91.207.175.249 | 839 | 45 | Outside address, likely staff |
| 172.16.197.137 | 752 | 425 | PCERF-L laptop |
| 192.168.24.128 | 532 | 338 | ABUNGST-L laptop |
| 192.168.70.186 | 436 | 323 | FYODOR-L laptop |

---

## 3. Investigation

**Query: traffic profile for the five addresses:**
```spl
index=botsv3 sourcetype=stream:http (src_ip=192.168.3.130 OR src_ip=91.207.175.249 OR src_ip=172.16.197.137 OR src_ip=192.168.24.128 OR src_ip=192.168.70.186) | stats count dc(site) dc(uri_path) by src_ip host http_user_agent
```

**Query: who connected to the web server 192.168.9.30 (hoth):**
```spl
index=botsv3 sourcetype=stream:http dest_ip=192.168.9.30 | stats count min(_time) max(_time) by src_ip dest_port http_user_agent
```

| Address | Evidence | Assessment |
|---------|----------|------------|
| 192.168.3.130 | Chrome-style browsing across 248 sites, plus certificate checks and updates. 173 WordPress requests went to 5 unrelated public websites, all status 200 | Likely normal use |
| 172.16.197.137 | 88 sites, including Windows updates. No request to 192.168.9.30 at all | Likely normal use |
| 192.168.24.128 | 52 sites, certificate checks | Likely normal use. No web scanning seen |
| 192.168.70.186 | 47 sites, mostly browsing. 10 requests to 192.168.9.30, all GET /suitecrm/index.php in Chrome, likely an open CRM page | No web scanning seen. This laptop is infected |
| 91.207.175.249 | Only www.brewertalk.com, 44 pages, two 404s, starting minutes after Bud emailed everyone to look at it. The same address logged in to the server mars with an SSH key at 14:03:47 | Likely staff |

ABUNGST-L and FYODOR-L are victims of an attack seen elsewhere in this dataset. This finding covers web scanning only.

---

## 4. Timeline

| Time (UTC) | Event |
|------------|-------|
| 2018-08-20 09:46 | Browsing from 192.168.3.130 (BTUN-L) is already under way |
| 2018-08-20 10:23:43 to 10:28:30 | 192.168.70.186 (FYODOR-L) requests the CRM page on 192.168.9.30 |
| 2018-08-20 10:43:10 | hdoor.exe on FYODOR-L scans 192.168.9.1 to 192.168.9.50 (not found by this rule) |
| 2018-08-20 14:03:47 | 91.207.175.249 logs in to mars with an SSH key |

---

## 5. Findings

- **No web scanning** was seen from any of the five addresses
- **High request and path counts** likely came from ordinary use over a whole day, so the thresholds do not separate scanners from users
- **172.16.197.137** never contacted 192.168.9.30
- **Real reconnaissance did happen:** hdoor.exe ran from FYODOR-L at 10:43:10. The evidence is a Sysmon process event, which this rule does not read

---

## 6. MITRE ATT&CK Mapping

| Technique | ID | Detail |
|-----------|----|--------|
| Active Scanning: Vulnerability Scanning | T1595.002 | What the rule looks for. Not confirmed |

---

## 7. Recommendations

Tuning ideas for Rule 01. None has been tested.

1. **Group by destination** as well as source, so that browsing many sites is not counted as probing one
2. **Look at the 404 rate** per source and destination
3. **Check the user agent**, and separate certificate checks and update clients
4. **Add a time window** instead of counting across the whole dataset
5. **Add a separate detection for internal network scans** using process logs, to cover cases such as hdoor.exe

---

## 8. Artifacts

| Type | Value |
|------|-------|
| Alerted address (BTUN-L) | 192.168.3.130 |
| Alerted address (PCERF-L) | 172.16.197.137 |
| Alerted address (ABUNGST-L) | 192.168.24.128 |
| Alerted address (FYODOR-L) | 192.168.70.186 |
| Alerted address (external, likely staff) | 91.207.175.249 |
| Web server checked (hoth) | 192.168.9.30 |
