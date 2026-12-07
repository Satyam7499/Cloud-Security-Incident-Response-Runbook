"""Shared helpers for the alerting and remediation Lambda functions."""
from __future__ import annotations

import json
import logging
import os
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache
from typing import Any

import boto3

LOG = logging.getLogger()
LOG.setLevel(os.environ.get("LOG_LEVEL", "INFO"))

EXEMPT_TAG = ("public-allowed", "true")  # resources deliberately public (e.g. static website)


@lru_cache(maxsize=None)
def client(service: str):
    """One boto3 client per service, reused across warm invocations."""
    return boto3.client(service)


def env_flag(name: str, default: bool = False) -> bool:
    return os.environ.get(name, str(default)).strip().lower() == "true"


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True)
class CloudTrailEvent:
    """The subset of an 'AWS API Call via CloudTrail' event the playbooks need."""
    name: str
    event_id: str
    time: str
    region: str
    actor_arn: str
    source_ip: str
    user_agent: str
    error_code: str | None
    params: dict[str, Any] = field(default_factory=dict)


def parse_event(event: dict) -> CloudTrailEvent:
    d = event.get("detail", {})
    return CloudTrailEvent(
        name=d.get("eventName", "unknown"),
        event_id=d.get("eventID", str(uuid.uuid4())),
        time=d.get("eventTime", utc_now()),
        region=d.get("awsRegion", ""),
        actor_arn=d.get("userIdentity", {}).get("arn", "unknown"),
        source_ip=d.get("sourceIPAddress", "unknown"),
        user_agent=d.get("userAgent", "unknown"),
        error_code=d.get("errorCode"),
        params=d.get("requestParameters") or {},
    )


def should_skip(ev: CloudTrailEvent) -> str | None:
    """Reason to ignore an event: failed API call, or caused by our own playbooks (loop guard)."""
    if ev.error_code:
        return f"api call failed ({ev.error_code})"
    fragment = os.environ.get("IGNORE_ACTOR_FRAGMENT")
    if fragment and fragment in ev.actor_arn:
        return "triggered by a playbook role"
    return None


def format_message(title: str, fields: dict[str, Any]) -> str:
    width = max(len(k) for k in fields)
    body = "\n".join(f"{k:<{width}} : {v}" for k, v in fields.items())
    return f"{title}\n{'=' * len(title)}\n{body}\n"


def notify(subject: str, title: str, fields: dict[str, Any]) -> None:
    """Publish a human-readable alert to the SNS topic (subject is limited to 100 ASCII chars)."""
    client("sns").publish(TopicArn=os.environ["TOPIC_ARN"],
                          Subject=subject[:100],
                          Message=format_message(title, fields))


def save_evidence(playbook: str, resource: str, payload: dict) -> str:
    """Write a JSON snapshot of the pre-remediation state to the evidence bucket."""
    key = f"evidence/{playbook}/{utc_now()[:10]}/{resource}-{uuid.uuid4().hex[:8]}.json"
    client("s3").put_object(Bucket=os.environ["EVIDENCE_BUCKET"], Key=key,
                            Body=json.dumps(payload, indent=2, default=str).encode(),
                            ContentType="application/json")
    return key


def actor_fields(ev: CloudTrailEvent) -> dict[str, str]:
    return {"Actor": ev.actor_arn, "Source IP": ev.source_ip,
            "User agent": ev.user_agent, "Event time": ev.time, "Event ID": ev.event_id}
