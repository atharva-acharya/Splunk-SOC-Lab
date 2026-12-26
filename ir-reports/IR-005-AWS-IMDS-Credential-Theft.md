# IR-005: AWS Metadata Requests: Likely the SSM Agent, Not Theft

| Field | Detail |
|-------|--------|
| **Incident ID** | IR-005 |
| **Date** | 2018-08-20 |
| **Severity** | Informational |
| **Status** | Closed: benign (likely) |
| **MITRE ATT&CK** | T1552.005: Unsecured Credentials: Cloud Instance Metadata API (what the rule watches; no theft found) |
| **Analyst** | Atharva Acharya |
| **Dataset** | BOTS v3 (index=botsv3) |

> **Corrected December 2026.** The first version said an attacker stole the EC2 role credentials after the Struts attack. A recheck of the logs showed steady requests that are likely the Amazon SSM agent, none from the hacked server, and no sign of theft.

---

## 1. Executive Summary

Five server addresses asked the AWS Instance Metadata Service (IMDS) at `169.254.169.254` for the credentials of the `EC2InstanceRole` IAM role. They used the client `aws-sdk-go/1.12.20` and asked steadily through the day.

The likely source is the normal Amazon SSM agent. The logs do not link the request to a process. No sign of theft was found. None of the requests came from `hoth`, the server hacked in IR-002.

---

## 2. Detection

**Initial Alert:** SPL Rule 05: AWS IMDS Abuse (T1552.005)

**Detection Query:**
```spl
index=botsv3 sourcetype="stream:http" dest_ip="169.254.169.254"
| where match(uri_path, "(?i)(iam/security-credentials|user-data|instance-id)")
| stats count by src_ip, uri_path, status
| where status=200
| sort -count
| table src_ip, uri_path, status, count
```

The rule returns successful requests for credentials and other metadata. A 200 response shows the request was answered. It does not show who used the result or why.

---

## 3. Investigation

### 3.1 Request Counts

**Query: all IMDS queries with response codes**
```spl
index=botsv3 sourcetype="stream:http" dest_ip="169.254.169.254"
| stats count by src_ip, uri_path, status
| sort -count
```

Selected rows:

| src_ip | uri_path | status | count |
|--------|----------|--------|-------|
| 172.31.12.76 | /latest/meta-data/instance-id | 200 | 121 |
| 172.16.0.178 | /latest/meta-data/instance-id | 200 | 73 |
| 172.31.12.76 | /latest/meta-data/iam/security-credentials | 301 | 32 |
| 172.31.12.76 | /latest/meta-data/iam/security-credentials/ | 200 | 32 |
| 172.31.12.76 | /latest/meta-data/iam/security-credentials/EC2InstanceRole | 200 | 32 |
| 172.16.0.178 | /latest/meta-data/iam/security-credentials/EC2InstanceRole | 200 | 17 |

### 3.2 Which Client Asked

**Query: requests by server and client**
```spl
index=botsv3 sourcetype=stream:http dest_ip=169.254.169.254
| eval cred=if(like(uri_path,"%security-credentials/EC2%"),1,0)
| stats count sum(cred) min(_time) max(_time) by host src_ip http_user_agent
```

| Server | IP | Role credential reads | First to last (all SDK metadata requests) |
|--------|----|-----------------------|-------------------------------------------|
| mars | 172.31.12.76 | 32 | 09:06 to 15:16 |
| gacrux | 172.16.0.178 | 17 | 09:45 to 15:17 |
| gacrux | 172.16.0.127 | 10 | 09:05 to 15:14 |
| gacrux | 172.16.0.13 | 10 | 09:07 to 15:14 |
| gacrux | 172.16.0.145 | 3 | 13:37 to 14:19 |

- All five used `aws-sdk-go/1.12.20`
- On mars the 32 credential reads run from 09:10 to 15:10, with a median gap of 10 minutes
- `amazon-ssm-agent`, a Go program, runs as root on five mars and gacrux servers
- `curl` also asked for `instance-id` only, on six servers

This steady pattern fits a background agent. Because no log ties a request to a process, this is likely, not proven.

### 3.3 Relationship to IR-002

No metadata request came from `hoth` (192.168.9.30). On 172.31.12.76 (mars), credential reads began at 09:10, about two hours before the Struts attack. The logs give no link between these requests and that attack.

### 3.4 CloudTrail Check

**Query: any use of the role in CloudTrail**
```spl
index=botsv3 sourcetype=aws:cloudtrail EC2InstanceRole
| eval used=if(like('userIdentity.arn',"%EC2InstanceRole%"),"CALLER","mentioned")
| stats count by used eventName sourceIPAddress
```

`EC2InstanceRole` never appears as the caller. Limit: CloudTrail does not normally record S3 object reads, so this does not rule out every use.

---

## 4. Timeline

| Time (UTC) | Event |
|------------|-------|
| 2018-08-20 09:05 | First SDK metadata requests (172.16.0.127) |
| 2018-08-20 09:10 to 15:10 | 172.31.12.76 reads the role credentials 32 times |
| 2018-08-20 about 11:05 | Struts attack on hoth begins (IR-002, separate server) |
| 2018-08-20 15:17 | Last SDK metadata request (172.16.0.178) |

---

## 5. Findings

- Five server addresses read the `EC2InstanceRole` credentials with the same SDK client (proven)
- The Amazon SSM agent is the likely source (not linked to a process in the logs)
- No sign of credential theft was found
- No request came from the server hacked in IR-002
- `EC2InstanceRole` never appears as a CloudTrail caller, within the limit above
- The permissions of `EC2InstanceRole` are unknown

---

## 6. MITRE ATT&CK Mapping

| Technique | ID | Detail |
|-----------|----|--------|
| Unsecured Credentials: Cloud Instance Metadata API | T1552.005 | What the rule watches. No theft found |

---

## 7. Recommendations

These are general hardening and tuning steps, not incident response.

1. **Require IMDSv2** (`HttpTokens: required`), after checking that the SDK and agent versions support it. It makes SSRF abuse of the metadata service much harder
2. **Apply least privilege** to `EC2InstanceRole`
3. **Alert on role use** in CloudTrail from an address that is not the instance's own (not tested)
4. **Record S3 data events** if object reads need to be checked
5. **Tune Rule 05** so that routine SDK requests do not raise an alert (not tested)

---

## 8. Artifacts

| Type | Value |
|------|-------|
| Source addresses | 172.31.12.76, 172.16.0.178, 172.16.0.127, 172.16.0.13, 172.16.0.145 |
| Client | aws-sdk-go/1.12.20 |
| Target | 169.254.169.254 (AWS IMDS) |
| Role | EC2InstanceRole |
| Credential endpoint | /latest/meta-data/iam/security-credentials/EC2InstanceRole |
| IMDS version | v1 |
| Verdict | Benign (likely) |

---

## 9. What This Rule Did Not Catch

A separate incident the same day involved the leaked access key of the IAM user `web_admin`. AWS emailed that the key was public on GitHub. It was used from several addresses, mostly 139.198.18.205 between 09:16 and 09:28. All 576 `RunInstances` attempts failed. The key was set to inactive at 09:36:12. This rule watches the metadata service, so it could not see this activity.
