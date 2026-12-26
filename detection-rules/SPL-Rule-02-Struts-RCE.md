# SPL Rule 02: Apache Struts RCE Detection (CVE-2017-9791, likely)
**MITRE ATT&CK:** T1190, Exploit Public-Facing Application  
**CVE:** CVE-2017-9791 (S2-048, Struts 1 plugin). Likely, not named in any log  
**Severity:** Critical  
**Sourcetype:** stream:http  
**Index:** botsv3  

> **Corrected December 2026.** The first version named CVE-2017-9805, listed times one hour late and called 192.168.8.103 the attacker's IP; it is the VPN address of a compromised staff laptop.

## Detection Logic
```spl
index=botsv3 sourcetype="stream:http"
| where match(form_data, "(?i)(ognl|OgnlContext|ProcessBuilder|Runtime\.exec|cmd=)")
| stats count by src_ip, dest_ip, uri_path
| sort -count
| table src_ip, dest_ip, uri_path, count
```

## Rule Rationale
Detects OGNL expression injection in HTTP POST form data sent to Apache Struts.
In this case the expression sat in the `name` form field, which fits
CVE-2017-9791. OgnlContext, ProcessBuilder or Runtime.exec in a POST body
should be investigated. The `cmd=` term is broad and may match normal traffic.

## Attack Chain Observed (from 192.168.8.103, FYODOR-L)
| Time (UTC) | Command Executed |
|------------|------------------|
| 11:05:43 | whoami |
| 11:06:02 | id |
| 11:06:20 | groups |
| 11:06:39 | cat /etc/passwd |
| 11:07:04 | useradd -ou 0 (likely failed, run as uid 111) |
| 11:07:28 | uname -a |
| 11:07:47 | lsb_release -a |
| 11:08:37 | echo base64 exploit source to /tmp/colonel |
| 11:09:50 | second base64 blob |
| 11:10:14 | ls -lf /tmp |
| 11:10:56 | base64 --decode /tmp/colonel > /tmp/colonel.c |
| 11:11:27 | cat /tmp/colonel.c |
| 11:11:47 | md5sum /tmp/colonel.c |
| 11:12:53 | mknod /tmp/backpipe |
| 11:13:57 | reverse shell to 45.77.53.176:8088 |
| 11:33:47 | mknod /tmp/backpipe |
| 11:34:01 | second reverse shell to 45.77.53.176:8088 |

## Indicators of Compromise
- Source of requests: 192.168.8.103 (compromised host FYODOR-L, not the attacker's own machine)
- C2: 45.77.53.176:8088
- Target: 192.168.9.30 (/frothlyinventory/integration/saveGangster.action)
- Account created: tomcat7 (UID 0), by root at 11:24:44
- Kernel exploit: /tmp/colonel.c, compiled to colonelnew (kernel CVE unknown)
- Root listener: TCP 1337
