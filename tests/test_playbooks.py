import json

import boto3
import pytest

import alert_handler
import remediate_open_sg
import remediate_s3_public
from conftest import cloudtrail_event

PUBLIC_POLICY = json.dumps({"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::leaky/*"}]})


def evidence_keys():
    resp = boto3.client("s3").list_objects_v2(Bucket="evidence", Prefix="evidence/")
    return [o["Key"] for o in resp.get("Contents", [])]


# ------------------------------------------------------------------ S3 playbook
@pytest.fixture
def leaky_bucket(aws):
    s3 = boto3.client("s3")
    s3.create_bucket(Bucket="leaky")
    s3.put_bucket_policy(Bucket="leaky", Policy=PUBLIC_POLICY)
    return aws


def s3_event(**kw):
    return cloudtrail_event("PutBucketPolicy", {"bucketName": "leaky"}, **kw)


def test_s3_public_bucket_is_contained_and_evidence_saved(leaky_bucket):
    result = remediate_s3_public.handler(s3_event(), None)
    s3 = boto3.client("s3")
    pab = s3.get_public_access_block(Bucket="leaky")["PublicAccessBlockConfiguration"]
    tags = {t["Key"]: t["Value"] for t in s3.get_bucket_tagging(Bucket="leaky")["TagSet"]}
    assert result["status"] == "remediated"
    assert all(pab.values()) and len(pab) == 4
    assert tags["ir:contained"] == "true"
    assert len(evidence_keys()) == 1
    assert leaky_bucket[0][0].startswith("[HIGH] CONTAINED")
    s3.get_bucket_policy(Bucket="leaky")  # policy is preserved for the investigation


def test_s3_second_run_is_idempotent(leaky_bucket):
    remediate_s3_public.handler(s3_event(), None)
    assert remediate_s3_public.handler(s3_event(), None)["status"] == "already-protected"


def test_s3_detect_only_mode_changes_nothing(leaky_bucket, monkeypatch):
    monkeypatch.setenv("AUTO_REMEDIATE", "false")
    assert remediate_s3_public.handler(s3_event(), None)["status"] == "detect-only"
    with pytest.raises(Exception):
        boto3.client("s3").get_public_access_block(Bucket="leaky")
    assert "DETECT-ONLY" in leaky_bucket[0][0]


def test_s3_exempt_tag_is_respected(leaky_bucket):
    boto3.client("s3").put_bucket_tagging(
        Bucket="leaky", Tagging={"TagSet": [{"Key": "public-allowed", "Value": "true"}]})
    assert remediate_s3_public.handler(s3_event(), None)["status"] == "exempt"


def test_s3_existing_tags_are_preserved(leaky_bucket):
    boto3.client("s3").put_bucket_tagging(Bucket="leaky", Tagging={"TagSet": [{"Key": "owner", "Value": "team-a"}]})
    remediate_s3_public.handler(s3_event(), None)
    tags = {t["Key"]: t["Value"] for t in boto3.client("s3").get_bucket_tagging(Bucket="leaky")["TagSet"]}
    assert tags["owner"] == "team-a" and "ir:contained" in tags


@pytest.mark.parametrize("kwargs", [
    {"actor": "arn:aws:sts::111122223333:assumed-role/lab-playbook-s3/fn"},   # loop guard
    {"errorCode": "AccessDenied"},                                            # failed call
])
def test_s3_events_that_must_be_ignored(leaky_bucket, kwargs):
    assert remediate_s3_public.handler(s3_event(**kwargs), None)["status"] == "skipped"


# ------------------------------------------------------------------ security group playbook
@pytest.fixture
def lab_sg(aws):
    ec2 = boto3.client("ec2")
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    group = ec2.create_security_group(GroupName="lab", Description="lab", VpcId=vpc)["GroupId"]
    return group


def open_rules(group_id):
    sg = boto3.client("ec2").describe_security_groups(GroupIds=[group_id])["SecurityGroups"][0]
    return remediate_open_sg.offending_permissions(sg)


def authorize(group_id, port, cidr):
    boto3.client("ec2").authorize_security_group_ingress(
        GroupId=group_id, IpPermissions=[{"IpProtocol": "tcp", "FromPort": port, "ToPort": port,
                                          "IpRanges": [{"CidrIp": cidr}]}])


def sg_event(group_id, **kw):
    return cloudtrail_event("AuthorizeSecurityGroupIngress", {"groupId": group_id}, **kw)


def test_sg_world_open_ssh_is_revoked_but_https_and_private_ssh_remain(lab_sg, aws):
    authorize(lab_sg, 22, "0.0.0.0/0")
    authorize(lab_sg, 443, "0.0.0.0/0")
    boto3.client("ec2").authorize_security_group_ingress(
        GroupId=lab_sg, IpPermissions=[{"IpProtocol": "tcp", "FromPort": 3306, "ToPort": 3306,
                                        "IpRanges": [{"CidrIp": "10.0.0.0/8"}, {"CidrIp": "0.0.0.0/0"}]}])
    result = remediate_open_sg.handler(sg_event(lab_sg), None)
    remaining = boto3.client("ec2").describe_security_groups(GroupIds=[lab_sg])["SecurityGroups"][0]["IpPermissions"]
    summary = {(p["FromPort"], tuple(r["CidrIp"] for r in p["IpRanges"])) for p in remaining}
    assert result["status"] == "remediated"
    assert summary == {(443, ("0.0.0.0/0",)), (3306, ("10.0.0.0/8",))}
    assert len(evidence_keys()) == 1


def test_sg_all_traffic_rule_is_revoked(lab_sg):
    boto3.client("ec2").authorize_security_group_ingress(
        GroupId=lab_sg, IpPermissions=[{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    assert remediate_open_sg.handler(sg_event(lab_sg), None)["status"] == "remediated"
    assert open_rules(lab_sg) == []


def test_sg_compliant_group_is_untouched(lab_sg):
    authorize(lab_sg, 443, "0.0.0.0/0")
    assert remediate_open_sg.handler(sg_event(lab_sg), None)["status"] == "compliant"


def test_sg_detect_only_mode(lab_sg, monkeypatch):
    monkeypatch.setenv("AUTO_REMEDIATE", "false")
    authorize(lab_sg, 22, "0.0.0.0/0")
    assert remediate_open_sg.handler(sg_event(lab_sg), None)["status"] == "detect-only"
    assert len(open_rules(lab_sg)) == 1


def test_sg_exempt_tag(lab_sg):
    boto3.client("ec2").create_tags(Resources=[lab_sg], Tags=[{"Key": "public-allowed", "Value": "true"}])
    authorize(lab_sg, 22, "0.0.0.0/0")
    assert remediate_open_sg.handler(sg_event(lab_sg), None)["status"] == "exempt"


def test_sg_is_risky_port_ranges():
    risky = remediate_open_sg.is_risky
    assert risky({"IpProtocol": "tcp", "FromPort": 20, "ToPort": 30})       # range containing 22
    assert not risky({"IpProtocol": "tcp", "FromPort": 80, "ToPort": 80})
    assert not risky({"IpProtocol": "icmp", "FromPort": -1, "ToPort": -1})


# ------------------------------------------------------------------ alert handler
@pytest.mark.parametrize("name,params,severity", [
    ("PutBucketPolicy", {"bucketName": "b"}, "HIGH"),
    ("StopLogging", {"name": "trail"}, "CRITICAL"),
    ("AuthorizeSecurityGroupIngress", {"groupId": "sg-1"}, "MEDIUM"),
])
def test_alert_severity_and_resource(aws, name, params, severity):
    result = alert_handler.handler(cloudtrail_event(name, params), None)
    subject, fields = aws[0]
    assert result["status"] == "alerted"
    assert subject.startswith(f"[{severity}]")
    assert fields["Actor"].endswith("user/mallory") and fields["Source IP"] == "203.0.113.50"


def test_alert_ignores_playbook_actions(aws):
    event = cloudtrail_event("PutBucketPublicAccessBlock", {"bucketName": "b"},
                             actor="arn:aws:sts::111122223333:assumed-role/lab-playbook-s3/fn")
    assert alert_handler.handler(event, None)["status"] == "skipped"
    assert aws == []
