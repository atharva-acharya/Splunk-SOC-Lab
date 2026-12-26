# SPL Rule 05: AWS Instance Metadata Service (IMDS) Abuse
**MITRE ATT&CK:** T1552.005 (Unsecured Credentials: Cloud Instance Metadata API)  
**Severity:** Low until tuned (first set as Critical)  
**Sourcetype:** stream:http  
**Index:** botsv3  

> **Corrected December 2026.** The first version treated successful credential requests as theft; a recheck of the logs showed they are likely the Amazon SSM agent, with no sign of theft.

## Detection Logic
```spl
index=botsv3 sourcetype="stream:http" dest_ip="169.254.169.254"
| where match(uri_path, "(?i)(iam/security-credentials|user-data|instance-id)")
| stats count by src_ip, uri_path, status
| where status=200
| sort -count
| table src_ip, uri_path, status, count
```

## Rule Rationale
Returns successful requests to the AWS Instance Metadata Service
(169.254.169.254) for IAM credentials or instance data. The address is reached
from inside the instance, so normal agents and SDKs use it often. An attacker
with code on the server, or an SSRF flaw in an application, could use it too.
A successful credential request returns temporary keys with the role's
permissions. A hit alone does not show theft.

## Key Indicators
- A new or unexpected client or source address asking for credentials
- Credential requests from a web application server with no known need
- The role appearing in CloudTrail from an address that is not the instance's own

## Known False Positives
- `aws-sdk-go/1.12.20` reading the `EC2InstanceRole` credentials on five server
  addresses (32, 17, 10, 10 and 3 reads). Likely the Amazon SSM agent.
- `curl` asking for `instance-id` only, on six servers.

## Tuning Idea (not tested)
Look at credential requests from other clients:
```spl
index=botsv3 sourcetype="stream:http" dest_ip="169.254.169.254" uri_path="*security-credentials*" status=200
| where NOT like(http_user_agent,"aws-sdk-go/%")
| stats count by src_ip, http_user_agent, uri_path
```
A client name can be faked and an attacker can use the same SDK, so pair this
with the CloudTrail check below.

## Response Actions
1. Identify the process and client that made the request
2. Check CloudTrail for the role being used, and from which address
3. Check applications on the instance for SSRF flaws
4. If misuse is found, revoke the role's sessions and review what they did
5. Require IMDSv2 as general hardening
