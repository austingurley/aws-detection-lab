# Investigation Queries

Run in **CloudWatch > Logs Insights** against `/soc-lab/cloudtrail`.

## Everything an identity did

```
fields eventTime, eventName, awsRegion, errorCode, sourceIPAddress
| filter userIdentity.arn = "<ARN>"
| sort eventTime asc
```

## Everything an access key did

```
fields eventTime, eventName, awsRegion, errorCode, sourceIPAddress
| filter userIdentity.accessKeyId = "<ACCESS_KEY_ID>"
| sort eventTime asc
```

## High-risk changes

```
fields eventTime, eventName, errorCode, userIdentity.arn, sourceIPAddress
| filter eventName in ["CreateAccessKey", "StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors", "AuthorizeSecurityGroupIngress", "AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy"]
| sort eventTime asc
```

## Access denied by identity

Bursts can mean someone is probing for permissions.

```
filter errorCode like /AccessDenied|UnauthorizedOperation/
| stats count() as denials by userIdentity.arn, eventName
| sort denials desc
```

## Root activity

```
fields eventTime, eventName, sourceIPAddress, awsRegion
| filter userIdentity.type = "Root"
| sort eventTime desc
```
