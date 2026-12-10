# Incident Report 003: SSH Opened to the Internet

| | |
|---|---|
| **Type** | Authorized attack simulation, run and investigated by hand |
| **Date** | December 10, 2026 |
| **Alert** | DET-004 Security group opened to the internet |
| **Severity** | High |
| **MITRE ATT&CK** | T1686.001 Cloud Firewall |
| **Verdict** | True positive, benign |
| **Status** | Closed |

## Summary

At 16:03 UTC, a session using `AccountFullAccessRole` opened SSH (port 22) to the entire internet on a test security group. The change succeeded. I contained it by deleting the group, and the activity was my own authorized test.

## Timeline (UTC)

| Time | Event |
|---|---|
| 16:03:12 | Security group `my-test-sg` created |
| 16:03:18 | Port 22 opened to `0.0.0.0/0` |
| 16:05:24 | **DET-004 alert sent**, 2 min 6 sec later |
| 16:14:07 | **Contained:** security group deleted |

The rule was open for **10 min 49 sec**.

## Investigation

| Question | Finding | Evidence |
|---|---|---|
| Who? | A session using `AccountFullAccessRole` | `userIdentity.arn` |
| How? | AWS CLI 2.43.3 in CloudShell | `userAgent` |
| From where? | A CloudShell address, redacted here | `sourceIPAddress` |
| Did it work? | Yes | No `errorCode` |

| Event | CloudTrail event ID |
|---|---|
| Rule opened | `0518f450-f552-4e4a-b8a6-f1087e5ed979` |
| Group deleted | `e1dcf999-686f-4150-9e7b-1bfc9a50c475` |

## Impact

Port 22 is SSH, which is used to control servers remotely, and `0.0.0.0/0` means every IPv4 address. Anyone online could have tried to log in to a server using this group. No server was attached, so nothing was exposed.

## Containment and verification

1. Deleted the security group.
2. Confirmed that `DeleteSecurityGroup` succeeded. AWS won't delete a group that's in use, so nothing was attached by then.
3. Confirmed that the group is gone and CloudTrail is still logging.

## Next steps in a real incident

1. Review everything else the session did.
2. If a server had been attached, check its logs for SSH logins while the rule was open.
3. Revoke the session if nobody can explain the activity.
