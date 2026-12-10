"""Detection rules: pure functions over a CloudTrail event, with no AWS calls.

Technique IDs follow MITRE ATT&CK v20.1.
"""

import json
from dataclasses import dataclass
from typing import Callable
from urllib.parse import unquote

ANYWHERE = {"0.0.0.0/0", "::/0"}
ADMIN_POLICIES = {"AdministratorAccess", "IAMFullAccess"}


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    mitre: str
    response: str
    matches: Callable[[dict], bool]


def _params(event):
    return event.get("requestParameters") or {}


def _succeeded(event):
    return "errorCode" not in event


def _strings(value):
    """Yield every string nested anywhere inside value."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)


def _as_list(value):
    return value if isinstance(value, list) else [value]


def root_activity(event):
    identity = event.get("userIdentity") or {}
    return (
        identity.get("type") == "Root"
        and "invokedBy" not in identity
        and event.get("eventType") != "AwsServiceEvent"
    )


def access_key_created(event):
    return event.get("eventName") == "CreateAccessKey" and _succeeded(event)


def cloudtrail_tampering(event):
    # Denied attempts count too: trying to turn off logging is suspicious.
    return event.get("eventSource") == "cloudtrail.amazonaws.com" and event.get(
        "eventName"
    ) in {"StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors"}


def security_group_opened(event):
    return (
        event.get("eventName")
        in {"AuthorizeSecurityGroupIngress", "ModifySecurityGroupRules"}
        and _succeeded(event)
        and any(text in ANYWHERE for text in _strings(_params(event)))
    )


def _grants_full_admin(document):
    """True if an inline policy allows every action on every resource."""
    for text in (document, unquote(document)):
        try:
            policy = json.loads(text)
        except ValueError:
            continue
        for statement in _as_list(policy.get("Statement", [])):
            if (
                statement.get("Effect") == "Allow"
                and set(_as_list(statement.get("Action", []))) & {"*", "*:*"}
                and "*" in _as_list(statement.get("Resource", []))
            ):
                return True
        return False
    return False


def admin_policy_granted(event):
    if not _succeeded(event):
        return False
    name = event.get("eventName")
    if name in {"AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy"}:
        return _params(event).get("policyArn", "").split("/")[-1] in ADMIN_POLICIES
    if name in {"PutUserPolicy", "PutRolePolicy", "PutGroupPolicy"}:
        return _grants_full_admin(_params(event).get("policyDocument", ""))
    return False


RULES = [
    Rule(
        "DET-001",
        "Root user activity",
        "CRITICAL",
        "T1078.004 Valid Accounts: Cloud Accounts",
        "Confirm with the account owner. If unexpected, secure the root login and review all root events.",
        root_activity,
    ),
    Rule(
        "DET-002",
        "Access key created",
        "MEDIUM",
        "T1098.001 Account Manipulation: Additional Cloud Credentials",
        "Confirm who needed the key. If unexpected, deactivate it and review what it was used for.",
        access_key_created,
    ),
    Rule(
        "DET-003",
        "CloudTrail logging changed",
        "CRITICAL",
        "T1685.002 Disable or Modify Tools: Disable or Modify Cloud Log",
        "Confirm logging is on and restore it if not. Investigate the caller's recent activity.",
        cloudtrail_tampering,
    ),
    Rule(
        "DET-004",
        "Security group opened to the internet",
        "HIGH",
        "T1686.001 Disable or Modify System Firewall: Cloud Firewall",
        "Remove the rule if unneeded and check whether anything attached was reached.",
        security_group_opened,
    ),
    Rule(
        "DET-005",
        "Administrator permissions granted",
        "HIGH",
        "T1098.003 Account Manipulation: Additional Cloud Roles",
        "Confirm the change was approved. If not, remove the policy and review the identity's activity.",
        admin_policy_granted,
    ),
]


def evaluate(event):
    """Return every rule that the event matches."""
    return [rule for rule in RULES if rule.matches(event)]
