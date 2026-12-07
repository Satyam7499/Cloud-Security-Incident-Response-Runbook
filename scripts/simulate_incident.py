#!/usr/bin/env python3
"""Trigger the lab incidents and measure how fast the playbooks respond.

Usage: python scripts/simulate_incident.py --stack ir-lab [--scenario s3|sg|both] [--no-wait]
"""
import argparse
import time

import boto3
from botocore.exceptions import ClientError

FAKE_DATA = b"id,name,card\n1,Test User,4111-0000-0000-0000\n"   # synthetic, not real data
TIMEOUT_S = 120


def stack_outputs(stack: str) -> dict:
    out = boto3.client("cloudformation").describe_stacks(StackName=stack)["Stacks"][0]["Outputs"]
    return {o["OutputKey"]: o["OutputValue"] for o in out}


def wait_for(check, label: str, started: float) -> None:
    while time.time() - started < TIMEOUT_S:
        if check():
            print(f"  [OK] {label} contained after {time.time() - started:.0f}s")
            return
        time.sleep(5)
    print(f"  [!!] {label} NOT contained within {TIMEOUT_S}s: follow docs/manual-intervention.md")


def s3_scenario(bucket: str, wait: bool) -> None:
    import json
    s3 = boto3.client("s3")
    print(f"S3: making {bucket} publicly readable")
    s3.put_object(Bucket=bucket, Key="customers.csv", Body=FAKE_DATA)
    policy = {"Version": "2012-10-17", "Statement": [{"Sid": "PublicRead", "Effect": "Allow", "Principal": "*",
                                                      "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*"}]}
    started = time.time()
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))

    def contained():
        try:
            cfg = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
        except ClientError:
            return False
        return all(cfg.values())
    if wait:
        wait_for(contained, "S3 bucket", started)


def sg_scenario(group_id: str, wait: bool) -> None:
    ec2 = boto3.client("ec2")
    print(f"SG: opening SSH and MySQL to the world on {group_id}")
    started = time.time()
    ec2.authorize_security_group_ingress(GroupId=group_id, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": port, "ToPort": port, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
        for port in (22, 3306)])

    def contained():
        perms = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"][0]["IpPermissions"]
        return not perms
    if wait:
        wait_for(contained, "Security group", started)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stack", required=True)
    parser.add_argument("--scenario", choices=["s3", "sg", "both"], default="both")
    parser.add_argument("--no-wait", action="store_true", help="trigger only; do not poll for containment")
    args = parser.parse_args()

    outputs = stack_outputs(args.stack)
    wait = not args.no_wait
    if args.scenario in ("s3", "both"):
        s3_scenario(outputs["VulnerableBucketName"], wait)
    if args.scenario in ("sg", "both"):
        sg_scenario(outputs["LabSecurityGroupId"], wait)
    print("Check your inbox for the alert emails (CloudTrail to EventBridge delivery takes ~1-2 min).")


if __name__ == "__main__":
    main()
