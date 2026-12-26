# SPL Rule 03 — DNS Exfiltration Detection
**MITRE ATT&CK:** T1048.003 — Exfiltration Over Alternative Protocol: DNS  
**Severity:** High  
**Sourcetype:** stream:dns  
**Index:** botsv3  

> **Corrected December 2026.** The first version called the random froth.ly names suspicious; a recheck of the logs showed they are very likely Chrome testing the network.

## Detection Logic
```spl
index=botsv3 sourcetype="stream:dns"
| rex field=query "(?:[^.]+\.){1}(?P<domain>[^.]+\.[^.]+)$"
| stats count dc(query) as unique_subdomains by host, domain
| where unique_subdomains > 15
| sort -unique_subdomains
| table host, domain, unique_subdomains, count
```

## Rule Rationale
Looks for possible DNS exfiltration: many unique subdomains under one parent
domain. A hit is only a lead. Internal names and browser network checks add to
the count. The query groups by `host`, which is the sensor, not always the sender.

## Threshold Justification
- unique_subdomains > 15: A starting point to shorten the list. Its false
  positive and miss rates have not been measured

## Key Indicators
| Query | Assessment |
|-------|-----------|
| splunk.froth.ly | Legitimate |
| wpad.froth.ly | Legitimate (WPAD autoconfiguration) |
| bcemkuoyfkjb.froth.ly | Very likely Chrome start-up check |
| yffrqrjdlrvmvea.froth.ly | Very likely Chrome start-up check |
| yiyieotucqytfkp.froth.ly | Very likely Chrome start-up check |

## Known False Positives
- Chrome looks up three random 7 to 15 letter names at start-up, and when the
  IP address or DNS settings change
- Laptop sensors that record each other's traffic, which puts names under the
  wrong `host`

## Tuning Idea (not tested)
Group by `src_ip`, and label bursts of three random names that follow a fresh
Chrome start.

## Response Actions
1. Find the sender by `src_ip`, not `host`
2. Check for a fresh Chrome start or a network change just before the lookups
3. Check reply codes, volume and timing of the queries
4. Escalate if the names do not fit these patterns
