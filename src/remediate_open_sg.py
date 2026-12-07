"""Playbook 2: revoke world-open ingress rules on sensitive ports.

Only the offending 0.0.0.0/0 and ::/0 entries are revoked; other CIDRs in the
same rule and benign public ports (80/443) are left untouched.
"""
from common import (EXEMPT_TAG, LOG, actor_fields, client, env_flag, notify,
                    parse_event, save_evidence, should_skip, utc_now)

WORLD_V4, WORLD_V6 = "0.0.0.0/0", "::/0"
SENSITIVE_PORTS = {22, 23, 135, 139, 445, 1433, 1521, 2049, 3306, 3389, 5432, 5900, 6379, 9200, 11211, 27017}


def is_risky(permission: dict) -> bool:
    """All-traffic rules and tcp/udp ranges that include a sensitive port are risky."""
    protocol = permission["IpProtocol"]
    if protocol == "-1":
        return True
    if protocol not in ("tcp", "udp"):
        return False
    low, high = permission.get("FromPort", 0), permission.get("ToPort", 65535)
    return any(low <= port <= high for port in SENSITIVE_PORTS)


def offending_permissions(group: dict) -> list[dict]:
    """Build revoke-ready permissions containing only the world-open CIDRs."""
    offenders = []
    for perm in group["IpPermissions"]:
        v4 = [{"CidrIp": r["CidrIp"]} for r in perm.get("IpRanges", []) if r["CidrIp"] == WORLD_V4]
        v6 = [{"CidrIpv6": r["CidrIpv6"]} for r in perm.get("Ipv6Ranges", []) if r["CidrIpv6"] == WORLD_V6]
        if not (v4 or v6) or not is_risky(perm):
            continue
        item = {"IpProtocol": perm["IpProtocol"], "IpRanges": v4, "Ipv6Ranges": v6}
        if perm["IpProtocol"] != "-1":
            item.update(FromPort=perm["FromPort"], ToPort=perm["ToPort"])
        offenders.append(item)
    return offenders


def handler(event, _context):
    ev = parse_event(event)
    reason = should_skip(ev)
    group_id = ev.params.get("groupId")
    if reason or not group_id:
        return {"status": "skipped", "reason": reason or "no groupId in event"}

    ec2 = client("ec2")
    group = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"][0]
    if {"Key": EXEMPT_TAG[0], "Value": EXEMPT_TAG[1]} in group.get("Tags", []):
        LOG.info("Security group %s is tagged public-allowed, skipping", group_id)
        return {"status": "exempt", "group": group_id}

    offenders = offending_permissions(group)
    if not offenders:
        return {"status": "compliant", "group": group_id}

    evidence_key = save_evidence("open-security-group", group_id,
                                 {"event": ev.name, "actor": ev.actor_arn, "captured_at": utc_now(),
                                  "group": group, "offending_rules": offenders})
    details = {"Security group": group_id, "VPC": group["VpcId"], "Trigger": ev.name,
               "Offending rules": offenders, "Evidence": f"s3://{evidence_key}", **actor_fields(ev)}

    if not env_flag("AUTO_REMEDIATE"):
        notify(f"[HIGH] DETECT-ONLY: {group_id} open to the internet", "Remediation skipped (AutoRemediate=false)",
               {**details, "Manual step": "manual-intervention.md section 2"})
        return {"status": "detect-only", "group": group_id}

    ec2.revoke_security_group_ingress(GroupId=group_id, IpPermissions=offenders)
    remaining = offending_permissions(ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"][0])
    verified = not remaining
    notify(f"[HIGH] CONTAINED: world-open rules revoked on {group_id}" if verified
           else f"[CRITICAL] REMEDIATION FAILED on {group_id}",
           "Playbook open-security-group finished",
           {**details, "Action": "Revoked 0.0.0.0/0 and ::/0 ingress on sensitive ports", "Verified": verified,
            "Next step": "Analysis phase: runbook.md section 6.2" if verified else "manual-intervention.md section 2"})
    return {"status": "remediated" if verified else "failed", "group": group_id, "evidence": evidence_key}
