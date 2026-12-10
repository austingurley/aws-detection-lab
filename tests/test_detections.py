import base64
import gzip
import json
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).parents[1] / "src"))

from detections import RULES, evaluate  # noqa: E402
from handler import decode, format_alert, process  # noqa: E402

ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"
READ_ONLY = "arn:aws:iam::aws:policy/ReadOnlyAccess"


def event(name, source="iam.amazonaws.com", params=None, **extra):
    return {
        "eventName": name,
        "eventSource": source,
        "requestParameters": params,
        "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111111111111:assumed-role/test/me"},
        **extra,
    }


def ingress(**ranges):
    return event(
        "AuthorizeSecurityGroupIngress",
        "ec2.amazonaws.com",
        {"groupId": "sg-1", "ipPermissions": {"items": [ranges]}},
    )


def inline(**statement):
    document = json.dumps({"Statement": {"Effect": "Allow", **statement}})
    return event("PutRolePolicy", params={"policyDocument": document})


class DetectionTests(unittest.TestCase):
    def fires(self, rule_id, *events):
        for item in events:
            self.assertEqual([rule.id for rule in evaluate(item)], [rule_id], item)

    def quiet(self, *events):
        for item in events:
            self.assertEqual(evaluate(item), [], item)

    def test_root(self):
        self.fires("DET-001", event("ConsoleLogin", "signin.amazonaws.com", userIdentity={"type": "Root"}))
        self.quiet(
            event("ConsoleLogin", "signin.amazonaws.com"),
            event("Decrypt", userIdentity={"type": "Root", "invokedBy": "s3.amazonaws.com"}),
            event("Rotate", userIdentity={"type": "Root"}, eventType="AwsServiceEvent"),
        )

    def test_access_key(self):
        self.fires("DET-002", event("CreateAccessKey"))
        self.quiet(event("CreateAccessKey", errorCode="AccessDenied"), event("ListAccessKeys"))

    def test_cloudtrail(self):
        source = "cloudtrail.amazonaws.com"
        self.fires(
            "DET-003",
            event("StopLogging", source),
            event("DeleteTrail", source, errorCode="AccessDenied"),
        )
        self.quiet(event("DescribeTrails", source))

    def test_security_group(self):
        self.fires(
            "DET-004",
            ingress(ipRanges={"items": [{"cidrIp": "0.0.0.0/0"}]}),
            ingress(ipv6Ranges={"items": [{"cidrIpv6": "::/0"}]}),
        )
        denied = {**ingress(ipRanges={"items": [{"cidrIp": "0.0.0.0/0"}]}), "errorCode": "Denied"}
        self.quiet(ingress(ipRanges={"items": [{"cidrIp": "10.0.0.0/8"}]}), denied)

    def test_admin_policy(self):
        self.fires(
            "DET-005",
            event("AttachRolePolicy", params={"policyArn": ADMIN}),
            inline(Action="*", Resource="*"),
            inline(Action=["*"], Resource=["*"]),
        )
        self.quiet(
            event("AttachRolePolicy", params={"policyArn": READ_ONLY}),
            event("AttachRolePolicy", params={"policyArn": ADMIN}, errorCode="AccessDenied"),
            inline(Action="s3:GetObject", Resource="*"),
        )

    def test_missing_params(self):
        for name in ("AttachUserPolicy", "PutUserPolicy", "AuthorizeSecurityGroupIngress"):
            self.quiet(event(name))


class HandlerTests(unittest.TestCase):
    def test_round_trip(self):
        batch = {"logEvents": [{"id": "1", "message": json.dumps(event("CreateAccessKey"))}]}
        data = base64.b64encode(gzip.compress(json.dumps(batch).encode())).decode()
        sent = []
        result = process(decode({"awslogs": {"data": data}}), lambda *alert: sent.append(alert))
        self.assertEqual(result, {"alerts": 1})
        self.assertIn("DET-002", sent[0][0])

    def test_bad_record_does_not_hide_good_one(self):
        sent = []
        batch = {
            "logEvents": [
                {"id": "1", "message": "not json"},
                {"id": "2", "message": json.dumps(event("CreateAccessKey"))},
            ]
        }
        with self.assertRaises(RuntimeError):
            process(batch, lambda *alert: sent.append(alert))
        self.assertEqual(len(sent), 1)

    def test_subjects_are_valid_for_sns(self):
        for rule in RULES:
            subject, _ = format_alert(rule, event("Test"))
            self.assertTrue(subject.isascii() and len(subject) <= 100)


if __name__ == "__main__":
    unittest.main()
