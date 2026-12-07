#!/usr/bin/env bash
# Package the Lambda code and deploy the stack. Usage: scripts/deploy.sh <stack> <email> <vpc-id> <artifact-bucket>
set -euo pipefail
STACK=${1:?stack name}; EMAIL=${2:?alert email}; VPC=${3:?vpc id}; ARTIFACTS=${4:?existing S3 bucket for packaging}
cd "$(dirname "$0")/.."

aws cloudformation package --template-file template.yaml --s3-bucket "$ARTIFACTS" \
    --output-template-file packaged.yaml
aws cloudformation deploy --template-file packaged.yaml --stack-name "$STACK" \
    --capabilities CAPABILITY_NAMED_IAM \
    --parameter-overrides AlertEmail="$EMAIL" VpcId="$VPC" AutoRemediate="${AUTO_REMEDIATE:-true}"
aws cloudformation describe-stacks --stack-name "$STACK" --query 'Stacks[0].Outputs' --output table
echo "Confirm the SNS subscription email before running scripts/simulate_incident.py"
