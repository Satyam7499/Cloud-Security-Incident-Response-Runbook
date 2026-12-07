import sys
from pathlib import Path

import boto3
import pytest
from moto import mock_aws

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

import common  # noqa: E402


@pytest.fixture
def aws(monkeypatch):
    """Mocked AWS with an evidence bucket and SNS topic; notifications are captured."""
    for k, v in {"AWS_ACCESS_KEY_ID": "test", "AWS_SECRET_ACCESS_KEY": "test",
                 "AWS_DEFAULT_REGION": "us-east-1"}.items():
        monkeypatch.setenv(k, v)
    with mock_aws():
        common.client.cache_clear()
        boto3.client("s3").create_bucket(Bucket="evidence")
        topic = boto3.client("sns").create_topic(Name="alerts")["TopicArn"]
        monkeypatch.setenv("TOPIC_ARN", topic)
        monkeypatch.setenv("EVIDENCE_BUCKET", "evidence")
        monkeypatch.setenv("AUTO_REMEDIATE", "true")
        monkeypatch.setenv("IGNORE_ACTOR_FRAGMENT", "assumed-role/lab-playbook-")
        sent = []
        monkeypatch.setattr(common, "notify", lambda subject, title, fields: sent.append((subject, fields)))
        for module in ("alert_handler", "remediate_s3_public", "remediate_open_sg"):
            if module in sys.modules:
                monkeypatch.setattr(sys.modules[module], "notify", common.notify, raising=False)
        yield sent
        common.client.cache_clear()


def cloudtrail_event(name, params, actor="arn:aws:iam::111122223333:user/mallory", **detail):
    return {"detail-type": "AWS API Call via CloudTrail",
            "detail": {"eventName": name, "eventID": "evt-1", "eventTime": "2026-12-05T10:00:00Z",
                       "awsRegion": "us-east-1", "sourceIPAddress": "203.0.113.50", "userAgent": "aws-cli/2",
                       "userIdentity": {"arn": actor}, "requestParameters": params, **detail}}
