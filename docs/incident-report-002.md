# Incident Report 002: Attempt to Stop CloudTrail Logging

| | |
|---|---|
| **Type** | Authorized attack simulation, run and investigated by hand |
| **Date** | December 10, 2026 |
| **Alert** | DET-003 CloudTrail logging changed |
| **Severity** | Critical |
| **MITRE ATT&CK** | T1685.002 Disable or Modify Cloud Log |
| **Verdict** | True positive, benign |
| **Status** | Closed |

## Summary

At 15:38 UTC, a session using `AccountFullAccessRole` tried to stop CloudTrail logging using the AWS CLI in CloudShell. The attempt failed with `TrailNotFoundException` because the trail doesn't exist. I ran it as an authorized test, so no containment was needed.

## Timeline (UTC)

| Time | Event |
|---|---|
| 15:38:05 | `StopLogging` called on `my-fake-trail` and failed |
| 15:39:40 | **DET-003 alert sent**, 1 min 35 sec later |

## Investigation

| Question | Finding | Evidence |
|---|---|---|
| Who? | A session using `AccountFullAccessRole` | `userIdentity.arn` |
| How? | AWS CLI 2.43.3 in CloudShell | `userAgent` |
| From where? | A CloudShell address, redacted here | `sourceIPAddress` |
| Did it work? | No | `errorCode`: `TrailNotFoundException` |

CloudTrail event ID: `497d6763-3968-4ab7-80a1-349d8aeae251`

## Analysis

- **Permissions didn't stop it.** The call failed only because the trail name was wrong. With the real name, it would probably have worked, so the failed attempt still deserved an alert.
- **The IP doesn't identify a person.** CloudShell runs on AWS servers, so attribution relied on the role and session.

## Verdict

My first assessment was malicious, because stopping logs is a common way to hide an attack. I changed it to benign because the activity was my own authorized test.

## Next steps in a real incident

1. Confirm that the real trail is still logging.
2. Review everything else the session did.
3. Revoke the session if nobody can explain the activity.
