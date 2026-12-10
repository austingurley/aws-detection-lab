# Incident Report 001: Suspected Cloud Account Compromise

| | |
|---|---|
| **Type** | Authorized attack simulation |
| **Date** | December 10, 2026 |
| **Severity** | Critical (treated as real for the exercise) |
| **Verdict** | True positive detections, authorized activity |
| **Status** | Closed |

## Summary

In under five seconds, one identity created an access key, tried to stop CloudTrail, opened SSH to the internet, and attached administrator permissions to a new role. Together, these suggest an attacker establishing persistence and trying to hide it.

All four actions triggered alerts. Logging was never interrupted, all test resources were removed, and the activity was confirmed as an authorized simulation.

## Timeline (UTC)

| Time | Event | Result |
|---|---|---|
| 15:02:39 | `CreateUser` | Test user created |
| 15:02:39 | `CreateAccessKey` | Key created for the test user |
| 15:02:40 | `DeleteAccessKey` | Key removed |
| 15:02:40 | `StopLogging` | **Failed:** `TrailNotFoundException` |
| 15:02:41 | `CreateSecurityGroup` | Test group created |
| 15:02:42 | `AuthorizeSecurityGroupIngress` | Port 22 opened to `0.0.0.0/0` |
| 15:02:42 | `CreateRole` | Test role created |
| 15:02:43 | `AttachRolePolicy` | `AdministratorAccess` attached |
| 15:02:43–44 | Cleanup | User, security group and role deleted |
| 15:03:20 | **DET-005 alert** | 37 seconds after the event |
| 15:04:52 | **DET-003 alert** | 2 min 12 sec after the event |
| 15:04:52 | **DET-004 alert** | 2 min 10 sec after the event |
| 15:05:09 | **DET-002 alert** | 2 min 30 sec after the event |

Average time to alert: **1 minute 52 seconds**.

## Analysis

| Alert | MITRE ATT&CK | Finding | Evidence (CloudTrail event ID) |
|---|---|---|---|
| DET-002 | T1098.001 | Key deleted about a second after creation, and never used | `9f586aa6-28b7-4566-aa50-cbcf210a9e32` |
| DET-003 | T1685.002 | Targeted a trail that doesn't exist, so logging was unaffected | `5263ee88-9344-427d-95cb-4e9631eabea7` |
| DET-004 | T1686.001 | Group was never attached to a resource, so nothing was exposed | `981df8e9-de14-4ad5-8498-dac6fbdb4b59` |
| DET-005 | T1098.003 | A deny-all permissions boundary made the role unusable | `5d531816-54f1-4523-8172-11b5a29efc60` |

**Who did it:** all four events share one assumed-role identity.

**Where it came from:** the source IP field shows `aws-mcp.amazonaws.com` instead of an address, because the calls were made through an AWS service. Attribution relied on `userIdentity.arn`.

**Why it looked malicious:** the speed suggests a script, and combining new credentials, higher privileges and log tampering is a common post-compromise pattern.

## Response

1. **Contained:** test key, user, security group and role deleted.
2. **Verified:** no test users, roles or security groups remained, and CloudTrail was still logging.
3. **Confirmed:** activity matched the authorized simulation.

In a real incident, I would also revoke the role's active sessions, review everything the identity did before and after, and preserve the logs as evidence.

## Lessons learned

| Finding | Recommendation |
|---|---|
| Four related alerts arrived separately | Correlate alerts from the same identity within a short window |
| The source IP was masked by an AWS service | Use `userIdentity.arn` first when attributing activity |
| Detections don't cover deletion of their own pipeline | Add a rule for changes to the log group, filter and Lambda function |
| Admin rights can be granted through custom policies | Extend DET-005 to inspect customer-managed policies |

## Limitations

A fifth test, DET-001 (root activity), used a synthetic event sent straight to Lambda. It confirmed the rule and email but not CloudTrail delivery, so it isn't in the timeline.
