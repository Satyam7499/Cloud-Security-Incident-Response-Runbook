#!/usr/bin/env python3
"""Empty the lab buckets (including versions) and delete the stack. Usage: cleanup.py --stack ir-lab"""
import argparse

import boto3


def empty_bucket(name: str) -> None:
    print(f"Emptying {name}")
    boto3.resource("s3").Bucket(name).object_versions.delete()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stack", required=True)
    parser.add_argument("--delete-evidence", action="store_true",
                        help="also empty and delete the retained evidence bucket")
    args = parser.parse_args()

    cfn = boto3.client("cloudformation")
    outputs = {o["OutputKey"]: o["OutputValue"]
               for o in cfn.describe_stacks(StackName=args.stack)["Stacks"][0]["Outputs"]}
    empty_bucket(outputs["VulnerableBucketName"])
    if args.delete_evidence:
        empty_bucket(outputs["EvidenceBucketName"])
    cfn.delete_stack(StackName=args.stack)
    cfn.get_waiter("stack_delete_complete").wait(StackName=args.stack)
    print("Stack deleted.")
    if args.delete_evidence:
        boto3.client("s3").delete_bucket(Bucket=outputs["EvidenceBucketName"])
    else:
        print(f"Evidence bucket {outputs['EvidenceBucketName']} was retained on purpose (use --delete-evidence).")


if __name__ == "__main__":
    main()
