# SPL Rule 01 — Web Reconnaissance / Scanning
**MITRE ATT&CK:** T1595.002 — Active Scanning: Vulnerability Scanning  
**Severity:** Medium  
**Sourcetype:** stream:http  
**Index:** botsv3  

> **Corrected December 2026.** The first version treated the hits as scanners; a recheck of the logs showed none of the five is shown scanning, and all are likely normal use.

## Detection Logic
```spl
index=botsv3 sourcetype="stream:http"
| stats count as request_count dc(uri_path) as unique_paths by src_ip
| where request_count > 100 AND unique_paths > 10
| sort -request_count
| table src_ip, request_count, unique_paths
```

## Rule Rationale
Looks for possible web scanning: many requests across many URI paths from one
source. A hit is only a lead. Ordinary browsing over a day passes both thresholds.

## Threshold Justification
- request_count > 100: Removes low-volume sources, not normal browsing
- unique_paths > 10: Removes repeated requests for a few resources

## Key Indicators
| src_ip | request_count | unique_paths | Assessment |
|--------|--------------|--------------|------------|
| 192.168.3.130 | 2207 | 1023 | BTUN-L, likely normal browsing |
| 91.207.175.249 | 839 | 45 | Outside address, likely staff |
| 172.16.197.137 | 752 | 425 | PCERF-L, likely normal use |
| 192.168.24.128 | 532 | 338 | ABUNGST-L, no web scanning seen |
| 192.168.70.186 | 436 | 323 | FYODOR-L, no web scanning seen (infected laptop) |

## Known False Positives
- Users browsing many websites
- Certificate checks and software updates
- One user reading many pages of a single site

This rule did not detect the network scan by hdoor.exe from FYODOR-L at 10:43:10.

## Tuning Idea (not tested)
Group by source and destination, then look at the 404 rate and the user agent.

## Response Actions
1. Identify asset at src_ip
2. Check which destinations, status codes and user agents are involved
3. Correlate with firewall/IDS logs for same source
4. Block source IP only if confirmed malicious
