# Response Playbooks

For every alert: record the event ID, find the caller in `userIdentity.arn`, and run the [investigation queries](../queries/investigation.md).

## DET-001: Root user activity (Critical)

1. **Triage:** ask the account owner whether they signed in, and why.
2. **Contain:** if unexpected, reset the root password, check MFA, and delete any root access keys.
3. **Investigate:** review every root event from the past 90 days.
4. **Close:** legitimate only if the task required root.

## DET-002: Access key created (Medium)

1. **Triage:** confirm who requested the key. Was it created for someone other than the caller?
2. **Contain:** if unexpected, deactivate the key. Keep it until the investigation ends.
3. **Investigate:** search for activity using that access key ID.
4. **Close:** legitimate only if the owner and purpose are documented.

## DET-003: CloudTrail logging changed (Critical)

1. **Triage:** check that the trail is still logging. A failed attempt still needs investigating.
2. **Contain:** restart logging if it stopped, and revoke the caller's sessions.
3. **Investigate:** check CloudTrail Event history for the gap. It works even when a trail is off.
4. **Close:** legitimate only if it matches an approved change.

## DET-004: Security group opened to the internet (High)

1. **Triage:** identify the port and what the group is attached to. SSH (22) and RDP (3389) are most urgent.
2. **Contain:** remove the rule if it isn't needed.
3. **Investigate:** if a resource was exposed, review its logs for connections.
4. **Close:** legitimate only for intentionally public services, such as HTTPS.

## DET-005: Administrator permissions granted (High)

1. **Triage:** confirm that the change was approved.
2. **Contain:** if not, remove the policy and revoke the identity's sessions.
3. **Investigate:** review what the identity did with its new permissions.
4. **Close:** legitimate only if approved and still needed.
