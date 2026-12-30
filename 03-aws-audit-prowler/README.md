# 03 AWS read-only audit role, Prowler scan, and CIS hardening

I built a least-privilege read-only audit path into my personal AWS lab account, ran a baseline CIS AWS Foundations Benchmark v4.0 scan with Prowler, hardened the account across seven phases (root lockdown, logging, alerting, preventive guardrails, detection testing, Config/Security Hub, and rescan), and documented the before-and-after results with risk-accepted exceptions.

All of this is defensive lab work in my own AWS account under a $1/month cost budget.

## Architecture

```mermaid
flowchart LR
  subgraph AuditPath["Read-Only Audit Path"]
    A[IAM user: prowler-auditor<br/>inline assume-role only] -->|sts:AssumeRole + ExternalId| B[IAM role: ProwlerAuditRole<br/>SecurityAudit + ViewOnlyAccess]
    B --> C[Prowler 5.55.0<br/>CIS 4.0 scan<br/>us-east-1 + us-east-2]
  end

  subgraph AdminPath["Hardened Admin & Guardrails"]
    D[IAM user: lab-admin<br/>MFA + AdministratorAccess<br/>+ explicit deny-cloudtrail-tamper]
    E[Preventive Controls<br/>14/24 password policy, S3 BPA,<br/>EBS default encryption, Access Analyzer]
  end

  subgraph Detection["Logging & Detection Pipeline (us-east-2 home)"]
    F[Multi-region CloudTrail<br/>lab-trail + log validation] --> G[Private S3 bucket<br/>SSE-S3, BPA, 30d lifecycle]
    F --> H[CloudWatch Logs<br/>/aws/cloudtrail/lab-trail<br/>7d retention]
    H --> I[6 CIS Metric Filters<br/>& CloudWatch Alarms]
    I --> J[SNS Topic<br/>lab-security-alarms]
    J --> K[Security Email Alert]
  end

  subgraph Posture["Posture Assessment (us-east-2)"]
    L[Security Hub<br/>CIS v5.0.0 - 30d trial]
    M[AWS Config<br/>temporary for rescan, then deleted]
  end
```

## Read-only audit setup and verification

1. **Audit caller (`prowler-auditor`):** IAM user with no console access and a single inline policy (`policies/assume-audit-role-only.json`) that only allows `sts:AssumeRole` against `ProwlerAuditRole`.
2. **Audit role (`ProwlerAuditRole`):** Trusts only `prowler-auditor` with a required `sts:ExternalId` (`policies/audit-role-trust-policy.json`) and attaches only AWS-managed `SecurityAudit` and `ViewOnlyAccess`.
3. **Read-only verification:** Before scanning, I ran eight access checks (`evidence/verify-read-only.txt`) confirming `prowler-auditor` cannot call AWS services directly, cannot assume the role without the external ID, can read IAM/S3/EC2/CloudTrail through the role, and is denied write actions (`iam:CreateUser`, `s3:CreateBucket`).

Because AWS CloudShell was still initializing on the new account, I created the console resources directly and ran the verification and Prowler scans from a local virtual environment (Prowler 5.55.0). The published Bash scripts in `scripts/` mirror the exact commands run and were tested against simulated AWS responses.

## Baseline Prowler scan (before hardening)

I ran Prowler 5.55.0 (`--compliance cis_4.0_aws --filter-region us-east-1 us-east-2`) through `ProwlerAuditRole`. The baseline scan returned **50 findings: 16 PASS, 31 FAIL, 3 MANUAL** (finding pass rate **34.0%**; CIS 4.0 requirement pass rate **22.9%** across 35 evaluated non-manual controls). Full baseline details are in `evidence/findings-summary.md` and `evidence/prowler-cis-findings-redacted.csv`.

The top baseline gaps were: no root MFA, no CloudTrail trail, no CloudWatch monitoring alarms, no IAM password policy, no IAM Access Analyzer, and no AWS Config or Security Hub.

## Hardening phases (Phases 1–6)

### Phase 1: Root lockdown and admin identity
- Enabled virtual authenticator app MFA on the root user (`AccountMFAEnabled: 1`, `AccountAccessKeysPresent: 0`).
- Created a dedicated admin IAM user (`lab-admin`) with console access, a virtual MFA device (`arn:aws:iam::<account-id>:mfa/lab-admin`), and `AdministratorAccess`, then stopped using the root user for day-to-day work.
- Populated account alternate contacts (`SECURITY`, `OPERATIONS`, `BILLING`) via `aws account put-alternate-contact`.

### Phase 2: Multi-region CloudTrail logging
- Created multi-region trail `lab-trail` (home region `us-east-2`, global service events included, log file validation enabled).
- Configured delivery to private S3 bucket `cortrae-lab-cloudtrail-cad5517f` with S3 Block Public Access, `BucketOwnerEnforced`, versioning, SSE-S3 (`AES256`), 30-day object expiration lifecycle, and a bucket policy enforcing TLS-only transport (`policies/cloudtrail-bucket-policy.json`).
- Streamed management events to CloudWatch Logs group `/aws/cloudtrail/lab-trail` with 7-day retention using dedicated role `CloudTrailToCloudWatchLogs-lab` (`policies/cloudtrail-cwlogs-trust.json`, `policies/cloudtrail-cwlogs-permissions.json`).

### Phase 3: CIS metric filters and CloudWatch alarms
- Created SNS topic `lab-security-alarms` in `us-east-2` with a confirmed email subscription.
- Configured six CIS metric filters on `/aws/cloudtrail/lab-trail` and six corresponding CloudWatch alarms (300-second period, threshold >= 1, `TreatMissingData: notBreaching`) to stay well within the 10-alarm free tier:
  - `cis-root-account-usage`
  - `cis-console-signin-failures`
  - `cis-console-signin-without-mfa`
  - `cis-unauthorized-api-calls`
  - `cis-iam-policy-changes`
  - `cis-cloudtrail-configuration-changes`

### Phase 4: Preventive guardrails and tamper-protection showcase
- **IAM password policy:** 14-character minimum, uppercase/lowercase/numbers/symbols required, reuse prevention for the last 24 passwords.
- **S3 & EBS defaults:** Enabled account-level S3 Block Public Access and EBS default encryption in both `us-east-1` and `us-east-2`.
- **IAM Access Analyzer:** Enabled account-level `lab-account-analyzer` in both `us-east-1` and `us-east-2`.
- **Showcase — Explicit Deny against CloudTrail tampering:** I attached customer-managed policy `deny-cloudtrail-tamper` (`policies/deny-cloudtrail-tamper.json`) to `lab-admin`, explicitly denying `cloudtrail:StopLogging`, `cloudtrail:DeleteTrail`, and `cloudtrail:UpdateTrail`. Testing `aws cloudtrail stop-logging --name lab-trail` as `lab-admin` was blocked as expected:

```text
An error occurred (AccessDeniedException) when calling the StopLogging operation:
User: arn:aws:iam::<account-id>:user/lab-admin is not authorized to perform:
cloudtrail:StopLogging on resource: arn:aws:cloudtrail:us-east-2:<account-id>:trail/lab-trail
with an explicit deny in an identity-based policy:
arn:aws:iam::<account-id>:policy/deny-cloudtrail-tamper
```

The trail remained active (`IsLogging: true`), and the denied API call also triggered the `cis-unauthorized-api-calls` alarm.

**Architectural limitation:** Because `lab-admin` has `AdministratorAccess` in a single standalone account, an admin with IAM permissions could still detach `deny-cloudtrail-tamper` before stopping the trail. In a multi-account environment, real tamper enforcement belongs in an **AWS Organizations Service Control Policy (SCP)** paired with a separate security/log-archive account.

### Phase 5: Detection testing (prevention and detection proven)
To verify the alerting pipeline end to end, I deliberately failed a console sign-in as `lab-admin` (wrong password and invalid MFA code `000000`) at 3:59:35 PM CST. AWS returned `Your authentication information is incorrect.`

- **CloudTrail event:** Recorded in `us-east-2` at `2026-12-30T21:59:36Z` (3:59:36 PM CST), event ID `b445584b-cd2c-40ae-b64c-4aae45feb196`, `errorMessage: "Failed authentication"` (`evidence/phase5-cloudtrail-console-login-failure.json`).
- **Alarm & email:** Delivered to `/aws/cloudtrail/lab-trail` at 4:01:33 PM CST; `cis-console-signin-failures` transitioned `OK -> ALARM` at 4:02:51 PM CST (3m 15s after the failed login) and emailed the SNS security topic (`evidence/phase5-alarm-history.json`).
- **Root usage alarm:** `cis-root-account-usage` also fired for real at 3:34:57 PM CST during Phase 1 root setup, then returned to `OK` once I switched to `lab-admin`.

The images below are redacted renderings of the actual alarm emails and the CloudTrail event record, with the account ID and email address removed.

![Failed console sign-in SNS alarm email](evidence/screenshots/alarm-email-console-signin-failures.png)

![CloudTrail ConsoleLogin failure event](evidence/screenshots/cloudtrail-console-login-failure.png)

![Root account usage SNS alarm email](evidence/screenshots/alarm-email-root-account-usage.png)

### Phase 6: AWS Config and Security Hub
- Enabled **AWS Security Hub** in `us-east-2` only with the **CIS AWS Foundations Benchmark v5.0.0** standard (30-day free trial; calendar reminder set to disable it before ~January 29, 2027). After re-enabling the standard once the Config recorder was active, its subscription status reached `READY`.
- Enabled an **AWS Config** recorder (`default`, continuous recording including global resource types) in `us-east-2` only so Prowler could evaluate Config during the rescan, then stopped and deleted the recorder, delivery channel, and Config S3 bucket immediately after the rescan to avoid ongoing charges.

## Phase 7: Rescan and before-and-after comparison

I re-ran Prowler 5.55.0 with the exact same scope (`cis_4.0_aws`, `us-east-1` + `us-east-2`, through `ProwlerAuditRole`) using a temporary `prowler-auditor` access key that I deleted immediately afterward. Full rescan details are in `evidence/findings-summary-after.md` and `evidence/prowler-cis-findings-after-redacted.csv`.

### Overall before vs. after

| Metric | Baseline (Before) | Hardened (After) | Change |
|---|---:|---:|---:|
| Total findings evaluated | 50 | 70 | +20 (new resources unlocked Storage & Logging checks) |
| Findings PASS | 16 | 40 | +24 |
| Findings FAIL | 31 | 27 | -4 |
| Findings MANUAL | 3 | 3 | 0 |
| **Finding pass rate** (excl. manual) | **34.0%** (16/47) | **59.7%** (40/67) | **+25.7 pp** |
| **CIS 4.0 requirement pass rate** (excl. manual) | **22.9%** (8/35) | **44.2%** (19/43) | **+21.3 pp** |

### CIS 4.0 requirement pass rate by section

| CIS Section | Before (Pass / Eval) | After (Pass / Eval) | Notes |
|---|---:|---:|---|
| 1 Identity and Access Management | 47.1% (8/17) | 58.8% (10/17) | Password policy & Access Analyzer fixed; 3 manual contacts remain |
| 2 Storage | N/A (0/0) | 66.7% (2/3) | S3 BPA & TLS-only pass; S3 MFA Delete accepted exception |
| 3 Logging | 0.0% (0/2) | 28.6% (2/7) | Multi-region trail & log validation pass; KMS/data-events/access-logging exceptions |
| 4 Monitoring | 0.0% (0/16) | 31.3% (5/16) | 5 CIS alarms pass Prowler check; 6th (`unauthorized-api-calls`) works live but uses shorter pattern |
| 5 Networking | N/A (0/0) | N/A (0/0) | No custom VPC resources in scope |
| **Total** | **22.9% (8/35)** | **44.2% (19/43)** | **+11 passing CIS requirements** |

### Failed findings by severity

| Severity | Before | After | What changed |
|---|---:|---:|---|
| Critical | 2 | 3 | Root virtual MFA is live (`AccountMFAEnabled=1`), but Prowler read AWS's 4-hour cached IAM credential report for `iam_root_mfa_enabled`; `iam_root_hardware_mfa_enabled` is an accepted exception; adding `lab-admin` (`AdministratorAccess`) introduced `iam_aws_attached_policy_no_administrative_privileges`. |
| High | 5 | 2 | Fixed multi-region CloudTrail (2) and `us-east-2` Security Hub (1). Remaining: `iam_avoid_root_usage` (root used same day for Phase 1 setup) and `us-east-1` Security Hub (intentionally off). |
| Medium | 19 | 15 | Fixed password policy (2), Access Analyzer (2), Config in `us-east-2` (1), and 5 CIS alarms (5); new buckets/trail added KMS, bucket access logging, and MFA Delete checks. |
| Low | 5 | 7 | Added CloudTrail S3 data-event checks (2, intentionally off) and direct policies on `lab-admin` (2). |

### Key controls that changed

| Control / Check | Before | After | How it was addressed |
|---|---|---|---|
| `cloudtrail_multi_region_enabled` (2 regions) | FAIL | PASS | Created multi-region `lab-trail` in `us-east-2` |
| `cloudtrail_log_file_validation_enabled` | N/A | PASS | Enabled log file validation on `lab-trail` |
| `accessanalyzer_enabled` (2 regions) | FAIL | PASS | Enabled `lab-account-analyzer` in `us-east-1` and `us-east-2` |
| `iam_password_policy_minimum_length_14` | FAIL | PASS | Set 14-character minimum password policy |
| `iam_password_policy_reuse_24` | FAIL | PASS | Set password reuse prevention to 24 |
| `s3_account_level_public_access_blocks` | N/A | PASS | Enabled account-level S3 Block Public Access |
| `s3_bucket_secure_transport_policy` | N/A | PASS | Added TLS-only bucket policy (`aws:SecureTransport: false` Deny) |
| 5 CIS CloudWatch alarm checks | FAIL | PASS | Created metric filters + SNS alarms on `/aws/cloudtrail/lab-trail` |
| `config_recorder_all_regions_enabled` (`us-east-2`) | FAIL | PASS | Enabled temporary Config recorder for rescan (deleted afterward) |
| `securityhub_enabled` (`us-east-2`) | FAIL | PASS | Enabled Security Hub with CIS v5.0.0 (30-day trial) |

## Exceptions and risk acceptance

Every remaining failure or design trade-off is documented here with a clear decision and rationale:

| Control | Finding | Decision | Reason |
|---|---|---|---|
| CIS 1.6 / `iam_root_hardware_mfa_enabled` | Root uses virtual MFA instead of hardware MFA | Accepted | Authenticator app MFA is sufficient for a single-user personal lab; hardware token cost is unnecessary here. |
| CIS 1.5 / `iam_root_mfa_enabled` | Prowler reported root MFA off during rescan | Verified fixed (cache lag) | Live `aws iam get-account-summary` confirms `AccountMFAEnabled=1`. Prowler reads AWS's IAM Credential Report, which AWS caches for up to 4 hours after the baseline scan. |
| CIS 1.7 / `iam_avoid_root_usage` | Root user accessed 0 days ago | Accepted (transient) | Root was used today only to create `lab-admin` and enable root MFA; all later work uses `lab-admin`. Clears automatically after 24 hours without root use. |
| CIS 1.15 & 1.16 / `iam_aws_attached_policy_no_administrative_privileges`, `iam_policy_attached_only_to_group_or_roles` | `lab-admin` has `AdministratorAccess` and `deny-cloudtrail-tamper` attached directly; `prowler-auditor` has inline policy | Accepted | Single-user lab without IAM Identity Center; moving off root requires an admin identity. In production I would use IAM Identity Center permission sets or IAM groups/roles. |
| CIS 3.7 / `cloudtrail_kms_encryption_enabled` | CloudTrail uses SSE-S3 instead of KMS CMK | Accepted (cost) | A customer-managed KMS key costs ~$1/month, which is the entire lab budget. SSE-S3 (`AES256`) encrypts logs at rest at no extra cost. |
| CIS 3.8 & 3.9 / `cloudtrail_s3_dataevents_read/write_enabled` | S3 object-level data events disabled | Accepted (cost) | Data events are billed per event and are not needed for management-plane CIS monitoring in this lab. |
| CIS 2.1.3 & 3.6 / `s3_bucket_no_mfa_delete`, `cloudtrail_logs_s3_bucket_access_logging_enabled` | No S3 MFA Delete or server access logging on log bucket | Accepted (cost/scope) | MFA Delete requires root API credentials (which I intentionally keep at 0 access keys); extra access-logging buckets add storage complexity for a short-lived lab. |
| CIS 4.1 / `cloudwatch_log_metric_filter_unauthorized_api_calls` | Prowler flagged filter syntax mismatch | Accepted (verified live) | My filter `{ ($.errorCode = "*UnauthorizedAccess") || ($.errorCode = "AccessDenied*") }` fired 3 real alarm emails (including the CloudTrail tamper test), though Prowler's regex checks for `*UnauthorizedOperation`. |
| CIS 4.x (9 remaining monitoring alarms) | Alarms for VPC, NACL, route table, SG, Config, KMS, Orgs, and S3 bucket policy changes not created | Accepted (cost/scope) | Kept total alarms to 6 (<= 10) to stay in the CloudWatch free tier; this lab has no custom VPCs, KMS CMKs, or AWS Organizations. |
| CIS 3.5 & Security Hub / `config_recorder_all_regions_enabled`, `securityhub_enabled` | Enabled in `us-east-2` only; Config deleted after rescan | Accepted (cost) | Single-region deployment and post-rescan Config removal keep monthly spend near $0 while proving both controls work. |
| CIS 1.18 & 1.22 / `iam_support_role_created`, `iam_check_saml_providers_sts` | No Support role or SAML provider | Not applicable | Personal lab on Basic Support with no external SAML IdP. |
| CloudTrail tamper protection | `deny-cloudtrail-tamper` attached to `lab-admin` | Accepted with limitation | An admin in a single account can detach identity policies; real enforcement requires an AWS Organizations SCP. |

## Cost and cleanup

- **Estimated ongoing monthly cost:** Near **$0/month** (under the `lab-1-dollar` $1/month AWS Budget). Multi-region CloudTrail's first management-events copy is free, SSE-S3 storage with 30-day expiration and CloudWatch Logs with 7-day retention stay in free-tier usage, 6 CloudWatch alarms stay within the 10-alarm free tier, IAM Access Analyzer is free, and Security Hub is within its 30-day free trial (reminder set to disable before ~Jan 29, 2027).
- **Cleanup completed:**
  - Deleted the temporary `prowler-auditor` access key immediately after the rescan and verified `prowler-auditor` has **0 active access keys**.
  - Stopped and deleted the `default` AWS Config recorder, deleted its delivery channel, and emptied and deleted the Config S3 bucket in `us-east-2`.
  - Left Security Hub ON (within its 30-day free trial), along with CloudTrail, CloudWatch Logs, alarms, SNS, password policy, S3 BPA, EBS encryption, Access Analyzer, and `deny-cloudtrail-tamper`.

## Lessons learned

- **Verify live API state when scanners lag:** Prowler's `iam_root_mfa_enabled` check still showed FAIL right after I enabled root MFA because AWS caches the IAM Credential Report for up to 4 hours. Checking `aws iam get-account-summary` directly caught the discrepancy immediately.
- **Order of operations matters for Security Hub:** Enabling Security Hub's CIS standard 48 seconds before starting the AWS Config recorder left the subscription stuck in `INCOMPLETE (NO_AVAILABLE_CONFIGURATION_RECORDER)`. Disabling and re-enabling the standard after Config was running moved it to `READY` right away.
- **Identity-based deny policies are guardrails, not hard boundaries:** Proving `deny-cloudtrail-tamper` blocked `StopLogging` was a great test, and noting that an account admin can detach it highlights why multi-account Organizations SCPs are standard in production.
- **Test detection, not just configuration:** Triggering a real failed console sign-in proved the full chain—CloudTrail capture, CloudWatch Logs delivery, metric filter match, alarm state change, and SNS email delivery—in just over three minutes.

## Scripts

Run from this project directory:

```bash
AWS_ACCOUNT_ID=<account-id> ./scripts/verify-read-only.sh
OUT_NAME=prowler-cis-2026-12-30 ./scripts/run-prowler.sh
```

Both scripts clear AWS credential environment variables so the selected profiles are used. Override `AUDITOR_PROFILE` or `AUDIT_ROLE_PROFILE` to use different profile names. By default, output goes to `prowler-output/`, which is git-ignored. Raw Prowler reports contain the account ID and must be redacted before sharing.
