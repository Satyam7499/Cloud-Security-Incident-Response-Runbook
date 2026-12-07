# Cloud Security Incident Response Runbook with Automated Alerting (AWS)

Runbook, CloudFormation stack and Lambda playbooks for **S3 data leaks** and **open security groups**,
mapped to the NIST SP 800-61 lifecycle. Detection takes seconds, containment is automatic,
and a manual guide covers every case where automation fails.

> **Lab warning:** the stack creates intentionally vulnerable resources. Deploy only in a sandbox account.

## Architecture
```
 API call (console/CLI/SDK)
        |
   CloudTrail management events ---> EventBridge (default bus)
                                        |-- DetectionRule ----> alert_handler Lambda ----+
                                        |-- S3PlaybookRule ---> remediate_s3_public -----+--> SNS topic (KMS) --> email/SOC
                                        '-- SgPlaybookRule ---> remediate_open_sg -------+
                                                        |                |
                                          evidence JSON to S3     CloudWatch alarms (Lambda Errors)
                                          (versioned, encrypted)  --> SNS: "automation failed, go manual"
```
| NIST phase | Where it lives |
|------------|----------------|
| Preparation | `template.yaml`, `scripts/`, tags/exemptions, drills |
| Detection & analysis | EventBridge + `alert_handler`, CloudTrail data events, `docs/runbook.md` sections 5.2 / 6.2 |
| Containment | `remediate_s3_public`, `remediate_open_sg`, `docs/manual-intervention.md` |
| Eradication / recovery | `docs/runbook.md` sections 5.4-5.5 / 6.4-6.5 |
| Lessons learned | `docs/runbook.md` section 8 |

## Repository layout
| Path | Purpose |
|------|---------|
| `template.yaml` | CloudFormation: vulnerable bucket and lab SG, SNS (KMS), 3 Lambdas, least-privilege roles, EventBridge rules, evidence bucket, optional CloudTrail, error alarms |
| `src/common.py` | Shared helpers: event parsing, loop guard, evidence, notifications |
| `src/alert_handler.py` | Severity-ranked alerting |
| `src/remediate_s3_public.py` | Playbook 1: enable Block Public Access, tag, evidence, verify |
| `src/remediate_open_sg.py` | Playbook 2: revoke world-open rules on sensitive ports only |
| `docs/runbook.md` | Full incident runbook (all five NIST phases) |
| `docs/manual-intervention.md` | Step-by-step manual procedures and escalation |
| `tests/` | 17 unit tests (moto) |
| `scripts/` | `deploy.sh`, `simulate_incident.py`, `cleanup.py` |

## Run the tests (no AWS account needed)
```bash
pip install boto3 "moto[s3,ec2,sns,sts]" pytest cfn-lint
pytest -q
cfn-lint template.yaml     # only W3002 'package' warnings are expected
```

## Deploy and demo
```bash
scripts/deploy.sh ir-lab you@example.com vpc-0123456789abcdef0 my-artifact-bucket
# confirm the subscription email from SNS, then:
python scripts/simulate_incident.py --stack ir-lab        # makes bucket public, opens SSH/MySQL
python scripts/cleanup.py --stack ir-lab                  # teardown (--delete-evidence to remove evidence too)
```
Expected: two alert emails per incident (detection + "CONTAINED"), Block Public Access on, world-open
rules revoked, evidence JSON under `evidence/` in the evidence bucket. Set `AUTO_REMEDIATE=false` before
`deploy.sh` to rehearse detect-only mode and the manual guide.

## Design decisions
* **Contain, do not destroy.** Playbooks only enable Block Public Access and revoke offending CIDRs. Policies are kept, and the original state is written to a versioned evidence bucket first.
* **Re-read state, do not trust the event.** Playbooks describe the actual resource, so they are idempotent and correct even if events arrive late or duplicated.
* **Precise revocation.** Only `0.0.0.0/0` and `::/0` on sensitive ports are removed; `80/443` and private CIDRs in the same rule survive.
* **Loop guard.** Playbook roles share the `<stack>-playbook-` prefix; events they cause are ignored so remediation never triggers itself or floods alerts.
* **Failure is visible.** Lambda error alarms publish to the same topic and point to the manual guide; a post-change verification marks failed fixes as CRITICAL.
* **Exemptions.** Resources tagged `public-allowed=true` are skipped (for example a deliberate static site).
* **Least privilege.** One role per function. Wildcards exist only where the API requires them (`ec2:DescribeSecurityGroups`, any-bucket containment) and are documented in the template.
* **Encrypted alerts.** SNS uses a customer-managed KMS key that also allows CloudWatch alarms.

## Known limits
* EventBridge sees CloudTrail management events in the region where they occur; deploy per region (IAM global events appear in us-east-1).
* Detection delay is typically 1-2 minutes (CloudTrail to EventBridge delivery).
* Object-level forensics need CloudTrail S3 data events (enabled for the lab bucket by `CreateTrail=true`; enable for production buckets).
* Only IPv4/IPv6 world-open CIDRs are handled; security-group-to-security-group trust and other services (RDS public access, IAM keys) are future playbooks.
