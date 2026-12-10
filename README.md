# AWS Detection Lab

[![checks](https://github.com/austingurley/aws-detection-lab/actions/workflows/checks.yml/badge.svg)](https://github.com/austingurley/aws-detection-lab/actions/workflows/checks.yml)

A cloud SOC lab built with Terraform and Python. It detects suspicious AWS activity, maps it to MITRE ATT&CK, and emails an alert. I tested it with simulated attacks and wrote [incident reports](#incident-reports) on the results.

**Result:** all 5 detections fired. The 4 tested through the full pipeline alerted in 37 seconds to 2.5 minutes.

```mermaid
flowchart LR
  A[CloudTrail] --> B[CloudWatch Logs]
  B -->|subscription filter| C[Lambda detection rules]
  C --> D[SNS]
  D --> E[Email to analyst]
  C -.errors or throttling.-> F[CloudWatch alarms]
  F --> D
```

CloudTrail and its log group come from [`aws-security-foundation`](https://github.com/austingurley/aws-security-foundation).

## Detections

| ID | Detects | Severity | MITRE ATT&CK v20.1 | Time to alert |
|---|---|---|---|---|
| DET-001 | Root user activity | Critical | T1078.004 Cloud Accounts | Not measured* |
| DET-002 | Access key created | Medium | T1098.001 Additional Cloud Credentials | 2m 30s |
| DET-003 | CloudTrail changes, including failed attempts | Critical | T1685.002 Disable or Modify Cloud Log | 2m 12s |
| DET-004 | Security group opened to the internet | High | T1686.001 Cloud Firewall | 2m 10s |
| DET-005 | Administrator permissions granted | High | T1098.003 Additional Cloud Roles | 37s |

Times come from the scripted test in report 001 and measure the CloudTrail event time to Lambda sending the alert.

\* Tested with a synthetic event sent straight to Lambda, to avoid using the root login.

## Example alert

![Email alert for DET-003, CloudTrail logging changed](docs/screenshots/det-003-cloudtrail.png)

The caller is redacted. All five alerts are in [`docs/screenshots`](docs/screenshots).

## Incident reports

| Report | What happened | Outcome |
|---|---|---|
| [001](docs/incident-report-001.md) | Scripted multi-step attack: new credentials, log tampering, open firewall, admin access | All alerts fired |
| [002](docs/incident-report-002.md) | Manual attempt to stop CloudTrail logging | Attempt failed, investigated and closed |
| [003](docs/incident-report-003.md) | SSH manually opened to the internet | Contained in under 11 minutes |

## Design decisions

- **Custom rules instead of GuardDuty:** GuardDuty and Security Hub aren't available on this AWS plan, so I wrote the detections in Python.
- **CloudWatch Logs instead of EventBridge:** IAM events occur in `us-east-1`, so EventBridge rules in `us-east-2` wouldn't see them. The multi-Region trail collects everything in one log group.
- **Alert on failed tampering attempts:** trying to turn off logging is suspicious even when it doesn't work.
- **Monitor the monitor:** alarms fire if the Lambda function errors or is throttled.
- **Automated checks:** every push runs formatting, validation, unit tests and a Checkov security scan. [`.checkov.yaml`](.checkov.yaml) explains each skipped check.

## Known gaps

- Creating a customer-managed policy with admin rights and attaching it under another name
- Adding a user to a group that already has admin rights
- Deleting the log group, subscription filter or Lambda function that the detections rely on
- Events are lost if Lambda fails every retry, though an alarm reports it
- Related alerts arrive as separate emails, with no correlation

## Repository

| Path | Contents |
|---|---|
| `src/` | Detection rules and the Lambda handler |
| `tests/` | Unit tests, including cases that must not alert |
| `queries/` | CloudWatch Logs Insights queries for investigation |
| `docs/` | Incident reports, response playbooks and screenshots |
| `*.tf` | Infrastructure |

## Run it

```sh
python3 tests/test_detections.py

cp backend.hcl.example backend.hcl            # then fill in
cp terraform.tfvars.example terraform.tfvars  # then fill in
terraform init -backend-config=backend.hcl
terraform plan
terraform apply   # then confirm the subscription email
```
