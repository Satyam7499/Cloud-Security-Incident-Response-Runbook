"""Playbook 1: re-enable S3 Block Public Access on exposed or weakened buckets.

Safe by design: nothing is deleted. The bucket policy is left in place for
investigation; Block Public Access neutralises it. Original state is saved
to the evidence bucket before any change.
"""
from botocore.exceptions import ClientError

from common import (EXEMPT_TAG, LOG, actor_fields, client, env_flag, notify,
                    parse_event, save_evidence, should_skip, utc_now)

PAB_ENABLED = {"BlockPublicAcls": True, "IgnorePublicAcls": True,
               "BlockPublicPolicy": True, "RestrictPublicBuckets": True}
PUBLIC_GROUP_URIS = ("http://acs.amazonaws.com/groups/global/AllUsers",
                     "http://acs.amazonaws.com/groups/global/AuthenticatedUsers")


def _optional(call, missing_codes, default):
    """Run an S3 getter; return `default` when the config simply does not exist."""
    try:
        return call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] in missing_codes:
            return default
        raise


def get_tags(bucket: str) -> dict[str, str]:
    resp = _optional(lambda: client("s3").get_bucket_tagging(Bucket=bucket), {"NoSuchTagSet"}, {"TagSet": []})
    return {t["Key"]: t["Value"] for t in resp["TagSet"]}


def assess(bucket: str) -> dict:
    """Collect everything needed to decide, and to document, the exposure."""
    s3 = client("s3")
    policy_status = _optional(lambda: s3.get_bucket_policy_status(Bucket=bucket),
                              {"NoSuchBucketPolicy"}, {"PolicyStatus": {"IsPublic": False}})
    policy = _optional(lambda: s3.get_bucket_policy(Bucket=bucket)["Policy"], {"NoSuchBucketPolicy"}, None)
    acl = s3.get_bucket_acl(Bucket=bucket)["Grants"]
    pab = _optional(lambda: s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"],
                    {"NoSuchPublicAccessBlockConfiguration"}, {})
    return {
        "policy_public": policy_status["PolicyStatus"]["IsPublic"],
        "acl_public": any(g["Grantee"].get("URI") in PUBLIC_GROUP_URIS for g in acl),
        "public_access_block": pab,
        "pab_fully_enabled": all(pab.get(k) for k in PAB_ENABLED),
        "bucket_policy": policy,
        "acl_grants": acl,
    }


def handler(event, _context):
    ev = parse_event(event)
    reason = should_skip(ev)
    bucket = ev.params.get("bucketName")
    if reason or not bucket:
        return {"status": "skipped", "reason": reason or "no bucket in event"}

    tags = get_tags(bucket)
    if tags.get(EXEMPT_TAG[0]) == EXEMPT_TAG[1]:
        LOG.info("Bucket %s is tagged public-allowed, skipping", bucket)
        return {"status": "exempt", "bucket": bucket}

    state = assess(bucket)
    exposed = state["policy_public"] or state["acl_public"]
    if state["pab_fully_enabled"]:
        status = "already-protected"
        if exposed:  # public config exists but is blocked: informational only
            notify(f"[LOW] Public config on {bucket} is blocked by BPA", "Public bucket config neutralised by Block Public Access",
                   {"Bucket": bucket, "Action": "none, review and clean up the policy/ACL", **actor_fields(ev)})
        return {"status": status, "bucket": bucket}

    evidence_key = save_evidence("s3-public-exposure", bucket, {"event": ev.name, "actor": ev.actor_arn,
                                                                "captured_at": utc_now(), "state": state})
    details = {"Bucket": bucket, "Trigger": ev.name, "Policy public": state["policy_public"],
               "ACL public": state["acl_public"], "Evidence": f"s3://{evidence_key}", **actor_fields(ev)}

    if not env_flag("AUTO_REMEDIATE"):
        notify(f"[HIGH] DETECT-ONLY: {bucket} lacks Block Public Access", "Remediation skipped (AutoRemediate=false)",
               {**details, "Manual step": "manual-intervention.md section 1"})
        return {"status": "detect-only", "bucket": bucket}

    s3 = client("s3")
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration=PAB_ENABLED)
    merged = {**tags, "ir:contained": "true", "ir:contained-at": utc_now(), "ir:playbook": "s3-public-exposure"}
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": k, "Value": v} for k, v in merged.items()]})

    verified = assess(bucket)["pab_fully_enabled"]
    notify(f"[{'HIGH' if exposed else 'MEDIUM'}] CONTAINED: Block Public Access enabled on {bucket}"
           if verified else f"[CRITICAL] REMEDIATION FAILED on {bucket}",
           "Playbook s3-public-exposure finished",
           {**details, "Action": "Block Public Access (all 4 settings) enabled", "Verified": verified,
            "Next step": "Analysis phase: runbook.md section 5.2" if verified else "manual-intervention.md section 1"})
    return {"status": "remediated" if verified else "failed", "bucket": bucket, "evidence": evidence_key}
