"""Lambda entry point: CloudWatch Logs batch in, SNS email alerts out."""

import base64
import gzip
import json
import os

from detections import evaluate


def decode(payload):
    return json.loads(gzip.decompress(base64.b64decode(payload["awslogs"]["data"])))


def format_alert(rule, event):
    identity = event.get("userIdentity") or {}
    subject = f"[{rule.severity}] {rule.id} {rule.title}"[:100]
    body = "\n".join(
        [
            f"{rule.title} ({rule.id})",
            "",
            f"Severity:  {rule.severity}",
            f"MITRE:     {rule.mitre}",
            f"Time:      {event.get('eventTime')}",
            f"Action:    {event.get('eventSource')} {event.get('eventName')}",
            f"Result:    {event.get('errorCode', 'Success')}",
            f"Caller:    {identity.get('arn', identity.get('type'))}",
            f"Source IP: {event.get('sourceIPAddress')}",
            f"Region:    {event.get('awsRegion')}",
            f"Event ID:  {event.get('eventID')}",
            "",
            f"Next step: {rule.response}",
        ]
    )
    return subject, body


def process(batch, publish):
    alerts = 0
    failures = 0
    for record in batch.get("logEvents", []):
        # One bad record must not hide alerts for the others.
        try:
            event = json.loads(record["message"])
            for rule in evaluate(event):
                publish(*format_alert(rule, event))
                alerts += 1
                print(json.dumps({"rule": rule.id, "eventID": event.get("eventID")}))
        except Exception as error:
            failures += 1
            print(json.dumps({"error": repr(error), "logEventId": record.get("id")}))
    if failures:
        # Fail loudly so Lambda retries and the error alarm fires.
        raise RuntimeError(f"{failures} record(s) could not be processed")
    return {"alerts": alerts}


def lambda_handler(payload, _context):
    import boto3

    sns = boto3.client("sns")

    def publish(subject, body):
        sns.publish(TopicArn=os.environ["TOPIC_ARN"], Subject=subject, Message=body)

    return process(decode(payload), publish)
