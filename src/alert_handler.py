"""Detection: turn suspicious API calls into enriched SNS alerts."""
from common import LOG, actor_fields, notify, parse_event, should_skip

# eventName -> (severity, what it means, runbook section)
DETECTIONS = {
    "PutBucketPolicy": ("HIGH", "S3 bucket policy changed", "runbook.md section 5 (S3 data exposure)"),
    "PutBucketAcl": ("HIGH", "S3 bucket ACL changed", "runbook.md section 5 (S3 data exposure)"),
    "PutBucketPublicAccessBlock": ("MEDIUM", "S3 Block Public Access modified", "runbook.md section 5"),
    "DeleteBucketPublicAccessBlock": ("HIGH", "S3 Block Public Access removed", "runbook.md section 5"),
    "AuthorizeSecurityGroupIngress": ("MEDIUM", "Security group ingress added", "runbook.md section 6 (open security group)"),
    "ModifySecurityGroupRules": ("MEDIUM", "Security group rules modified", "runbook.md section 6"),
    "StopLogging": ("CRITICAL", "CloudTrail logging stopped (defense evasion)", "manual-intervention.md section 4"),
    "DeleteTrail": ("CRITICAL", "CloudTrail trail deleted (defense evasion)", "manual-intervention.md section 4"),
}
AUTO_REMEDIATED = {"PutBucketPolicy", "PutBucketAcl", "PutBucketPublicAccessBlock",
                   "DeleteBucketPublicAccessBlock", "AuthorizeSecurityGroupIngress",
                   "ModifySecurityGroupRules"}


def resource_of(params: dict) -> str:
    return params.get("bucketName") or params.get("groupId") or params.get("name") or "unknown"


def handler(event, _context):
    ev = parse_event(event)
    reason = should_skip(ev)
    if reason:
        LOG.info("Skipping %s: %s", ev.name, reason)
        return {"status": "skipped", "reason": reason}

    severity, meaning, section = DETECTIONS.get(ev.name, ("LOW", "Monitored API call", "runbook.md"))
    resource = resource_of(ev.params)
    notify(f"[{severity}] {meaning}: {resource}",
           f"Suspicious API call detected: {ev.name}",
           {"Severity": severity, "Meaning": meaning, "Resource": resource,
            "Region": ev.region, **actor_fields(ev),
            "Automated playbook": "runs in parallel" if ev.name in AUTO_REMEDIATED else "none (manual response)",
            "Next step": section})
    LOG.info("Alert sent for %s on %s", ev.name, resource)
    return {"status": "alerted", "event": ev.name, "resource": resource}
