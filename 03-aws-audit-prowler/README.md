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

Because AWS CloudShell was still initializing on the new account, I created the console resources directly and ran the verification and Prowler scans from a local virtual environment (Prowler 5.55.0). The actual verification and scans ran through local Python wrappers that issued these same AWS CLI and Prowler commands. The Bash scripts in `scripts/` run the same commands; I checked their logic with a stand-in `aws` command, not against AWS.

## Baseline Prowler scan (before hardening)

I ran Prowler 5.55.0 (`--compliance cis_4.0_aws --filter-region us-east-1 us-east-2`) through `ProwlerAuditRole`. The baseline scan returned **50 findings: 16 PASS, 31 FAIL, 3 MANUAL** (finding pass rate **34.0%**; CIS 4.0 requirement pass rate **22.9%** across 35 evaluated non-manual controls). Full baseline details are in `evidence/findings-summary.md` and `evidence/prowler-cis-findings-redacted.csv`.

The top baseline gaps were: no root MFA, no CloudTrail trail, no CloudWatch monitoring alarms, no IAM password policy, no IAM Access Analyzer, and no AWS Config or Security Hub.

## Hardening phases (Phases 1 to 6)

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


The original `cis-unauthorized-api-calls` filter used `*UnauthorizedAccess` as its error code match. On December 30 at 4:17 PM CST I corrected it to the CIS pattern, which matches `*UnauthorizedOperation` or `AccessDenied*` and excludes CloudTrail log delivery and `HeadBucket` calls:

```
{ (($.errorCode = "*UnauthorizedOperation") || ($.errorCode = "AccessDenied*")) && (($.sourceIPAddress != "delivery.logs.amazonaws.com") && ($.eventName != "HeadBucket")) }
```

I checked the corrected pattern with `aws logs test-metric-filter` before saving it, and both December 31 rescans report this check as PASS.

### Phase 4: Preventive guardrails and tamper-protection showcase
- **IAM password policy:** 14-character minimum, uppercase/lowercase/numbers/symbols required, reuse prevention for the last 24 passwords.
- **S3 & EBS defaults:** Enabled account-level S3 Block Public Access and EBS default encryption in both `us-east-1` and `us-east-2`.
- **IAM Access Analyzer:** Enabled account-level `lab-account-analyzer` in both `us-east-1` and `us-east-2`.
- **Showcase: explicit Deny against CloudTrail tampering.** I attached customer-managed policy `deny-cloudtrail-tamper` (`policies/deny-cloudtrail-tamper.json`) to `lab-admin`, explicitly denying `cloudtrail:StopLogging`, `cloudtrail:DeleteTrail`, and `cloudtrail:UpdateTrail`. Testing `aws cloudtrail stop-logging --name lab-trail` as `lab-admin` was blocked as expected:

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

The primary evidence is the raw records saved in `evidence/`:

- `evidence/phase5-cloudtrail-console-login-failure.json`: the CloudTrail `ConsoleLogin` failure event.
- `evidence/phase5-alarm-history.json`: the `cis-console-signin-failures` alarm state history.
- `evidence/phase5-alarm-email-console-signin-failures.txt` and `evidence/phase5-alarm-email-root-account-usage.txt`: the text of the two SNS alarm emails.

The three images below are re-rendered from those raw records, with the account ID and email address replaced. They are not console or inbox screenshots.

![Failed console sign-in alarm email. Re-rendered from the raw SNS email, redacted; not a screenshot.](evidence/screenshots/alarm-email-console-signin-failures.png)

*Failed console sign-in alarm email. Re-rendered from the raw SNS email (`evidence/phase5-alarm-email-console-signin-failures.txt`), redacted; not a screenshot.*

![CloudTrail ConsoleLogin failure event. Re-rendered from the raw CloudTrail event, redacted; not a console screenshot.](evidence/screenshots/cloudtrail-console-login-failure.png)

*CloudTrail `ConsoleLogin` failure event. Re-rendered from the raw CloudTrail event (`evidence/phase5-cloudtrail-console-login-failure.json`), redacted; not a console screenshot.*

![Root account usage alarm email. Re-rendered from the raw SNS email, redacted; not a screenshot.](evidence/screenshots/alarm-email-root-account-usage.png)

*Root account usage alarm email. Re-rendered from the raw SNS email (`evidence/phase5-alarm-email-root-account-usage.txt`), redacted; not a screenshot.*

### Phase 6: AWS Config and Security Hub
- Enabled **AWS Security Hub** in `us-east-2` only with the **CIS AWS Foundations Benchmark v5.0.0** standard (30-day free trial; calendar reminder set to disable it before ~January 29, 2027). After re-enabling the standard once the Config recorder was active, its subscription status reached `READY`.
- Enabled an **AWS Config** recorder (`default`, continuous recording including global resource types) in `us-east-2` only so Prowler could evaluate Config during the rescan, then stopped and deleted the recorder, delivery channel, and Config S3 bucket immediately after the rescan to avoid ongoing charges.

## Phase 7: Rescan and before-and-after comparison

I ran the final Prowler 5.55.0 scan on December 31, 2026 at 11:27 AM CST with the same scope as the baseline (`cis_4.0_aws`, `us-east-1` and `us-east-2`, through `ProwlerAuditRole`), using a temporary `prowler-auditor` access key that I deleted right after the scan. Before the scan I requested an IAM credential report at 11:27 AM CST. AWS returned its cached report from 9:03:58 AM CST, generated for my earlier scan that morning, because AWS reuses these reports for up to 4 hours. That report showed root `mfa_active` as `true` and root `password_last_used` as December 30, 2026 at 11:17:06 AM CST. Prowler calculates the time since that password use from the current time, so the age of this report did not change the root-usage result.

The earlier December 31 scan at 9:04 AM CST, which used that report when it was newly generated, returned 44 PASS, 25 FAIL, and 3 MANUAL. The final scan returned the same status for every finding.

An earlier rescan on December 30, 2026 at about 4:05 PM CST returned 40 PASS, 27 FAIL, and 3 MANUAL. That scan still reported root MFA as failing because it read a credential report cached from before MFA was enabled, and it ran before the unauthorized-API filter was corrected. The tables below compare the baseline with the final scan at 11:27 AM CST on December 31. Full final results are in `evidence/findings-summary-final.md` and `evidence/prowler-cis-findings-final-redacted.csv`.

Three findings were rechecked specifically:

| Check | December 30 rescan | December 31, 9:04 AM CST | December 31, 11:27 AM CST (final) | Notes |
|---|---|---|---|---|
| `cloudwatch_log_metric_filter_unauthorized_api_calls` | FAIL | PASS | PASS | The filter was corrected to the CIS `*UnauthorizedOperation` pattern on December 30 at 4:17 PM CST. |
| `iam_root_mfa_enabled` | FAIL | PASS | PASS | Root MFA was enabled on December 30 at about 3:45 PM CST. The credential report shows `mfa_active` as `true`. |
| `iam_avoid_root_usage` | FAIL | FAIL | FAIL | Prowler reported "Root user in the account was last accessed 1 days ago." It measures time since root `password_last_used` (December 30, 11:17:06 AM CST), about 24 hours 10 minutes before the final scan. Prowler 5.55.0 rounds this time down to whole days and fails the check while that value is 1 or less, so it cannot pass until 48 hours have passed. The last root API activity in CloudTrail was December 30 at 3:53 PM CST. The exception row stays. |

### Comparison across scans

| Metric | Baseline (December 30) | December 31, 9:04 AM CST | Final (December 31, 11:27 AM CST) |
|---|---:|---:|---:|
| PASS | 16 | 44 | 44 |
| FAIL | 31 | 25 | 25 |
| MANUAL | 3 | 3 | 3 |
| Finding pass rate | 34.0% (16/47) | 63.8% (44/69) | 63.8% (44/69) |
| CIS 4.0 requirement pass rate | 22.9% (8/35) | 48.8% (21/43) | 48.8% (21/43) |
| Failed findings by severity (critical / high / medium / low) | 2 / 5 / 19 / 5 | 2 / 2 / 14 / 7 | 2 / 2 / 14 / 7 |

The baseline had 50 findings, and both December 31 scans had 72. Between the two December 31 scans, no finding changed status.

### Overall before vs. after

| Metric | Baseline (December 30) | Final (December 31, 11:27 AM CST) | Change |
|---|---:|---:|---:|
| Total findings evaluated | 50 | 72 | +22 (new resources added Storage and Logging checks) |
| Findings PASS | 16 | 44 | +28 |
| Findings FAIL | 31 | 25 | -6 |
| Findings MANUAL | 3 | 3 | 0 |
| **Finding pass rate** (excluding manual) | **34.0%** (16/47) | **63.8%** (44/69) | **+29.7 pp** |
| **CIS 4.0 requirement pass rate** (excluding manual) | **22.9%** (8/35) | **48.8%** (21/43) | **+26.0 pp** |

### CIS 4.0 requirement pass rate by section

| CIS Section | Baseline (Pass / Eval) | Final (Pass / Eval) | Notes |
|---|---:|---:|---|
| 1 Identity and Access Management | 47.1% (8/17) | 64.7% (11/17) | Root MFA, password policy, and Access Analyzer pass; root usage still fails; 3 manual contact requirements remain |
| 2 Storage | N/A (0/0) | 66.7% (2/3) | S3 Block Public Access and TLS-only bucket policy pass; S3 MFA Delete is an accepted exception |
| 3 Logging | 0.0% (0/2) | 28.6% (2/7) | Multi-region trail and log validation pass; Config fails in both regions because the temporary recorder was deleted after the December 30 rescan |
| 4 Monitoring | 0.0% (0/16) | 37.5% (6/16) | All 6 CIS alarms I created pass, including the corrected unauthorized-API filter |
| 5 Networking | N/A (0/0) | N/A (0/0) | No custom VPC resources in scope |
| **Total** | **22.9% (8/35)** | **48.8% (21/43)** | **+13 passing CIS requirements** |

### Failed findings by severity

| Severity | Baseline | Final | What changed |
|---|---:|---:|---|
| Critical | 2 | 2 | `iam_root_mfa_enabled` now passes. Remaining: `iam_root_hardware_mfa_enabled` (accepted exception) and `iam_aws_attached_policy_no_administrative_privileges` (`lab-admin` has `AdministratorAccess`). |
| High | 5 | 2 | Multi-region CloudTrail (2 findings) and Security Hub in `us-east-2` now pass. Remaining: `iam_avoid_root_usage` (root password last used about 24 hours before the scan; Prowler requires 48 hours) and Security Hub in `us-east-1` (intentionally off). |
| Medium | 19 | 14 | Password policy, Access Analyzer, and the CIS alarms now pass, including the corrected unauthorized-API filter. `config_recorder_all_regions_enabled` in `us-east-2` fails again because the temporary Config recorder was deleted after the December 30 rescan. |
| Low | 5 | 7 | CloudTrail S3 data-event checks (2, intentionally off) and policies attached directly to `lab-admin` (2) were added by the hardening work. |

### Key controls that changed

| Control / Check | Baseline | Final | How it was addressed |
|---|---|---|---|
| `iam_root_mfa_enabled` | FAIL | PASS | Enabled virtual MFA on the root user |
| `cloudtrail_multi_region_enabled` (2 regions) | FAIL | PASS | Created multi-region `lab-trail` in `us-east-2` |
| `cloudtrail_log_file_validation_enabled` | N/A | PASS | Enabled log file validation on `lab-trail` |
| `accessanalyzer_enabled` (2 regions) | FAIL | PASS | Enabled `lab-account-analyzer` in `us-east-1` and `us-east-2` |
| `iam_password_policy_minimum_length_14` | FAIL | PASS | Set 14-character minimum password policy |
| `iam_password_policy_reuse_24` | FAIL | PASS | Set password reuse prevention to 24 |
| `s3_account_level_public_access_blocks` | N/A | PASS | Enabled account-level S3 Block Public Access |
| `s3_bucket_secure_transport_policy` | N/A | PASS | Added TLS-only bucket policy (`aws:SecureTransport: false` Deny) |
| 5 CIS CloudWatch alarm checks | FAIL | PASS | Created metric filters and SNS alarms on `/aws/cloudtrail/lab-trail` |
| `cloudwatch_log_metric_filter_unauthorized_api_calls` | FAIL | PASS | Created the filter, then corrected it to the CIS `*UnauthorizedOperation` pattern |
| `iam_user_mfa_enabled_console_access` (`lab-admin`) | N/A | PASS | Enabled console access and MFA on `lab-admin` |
| `securityhub_enabled` (`us-east-2`) | FAIL | PASS | Enabled Security Hub with CIS v5.0.0 (30-day trial) |
| `config_recorder_all_regions_enabled` (`us-east-2`) | FAIL | FAIL | Passed in the December 30 rescan while the temporary recorder was running; fails again after the recorder was deleted |

## Exceptions and risk acceptance

The final scan has 25 failed findings covering 22 distinct checks. Each failing check has one row below, and no row is for a check that passed.

| Control | Finding / check ID | Decision | Reason |
|---|---|---|---|
| CIS 1.6 | `iam_root_hardware_mfa_enabled` | Accepted | Root uses virtual authenticator app MFA. A hardware key adds cost and little benefit for a single-user personal lab. |
| CIS 1.7 | `iam_avoid_root_usage` | Open, expected to clear | Root `password_last_used` is December 30, 2026 at 11:17:06 AM CST, about 24 hours 10 minutes before the final December 31 scan at 11:27 AM CST. Prowler 5.55.0 rounds the elapsed time down to whole days and keeps failing this check until 48 hours have passed, so I expect it to pass after January 1, 2027 at 11:17 AM CST if root is not used again. Root was used only for Phase 1 setup and MFA registration, and later work uses `lab-admin`. |
| CIS 1.16 | `iam_aws_attached_policy_no_administrative_privileges` | Accepted | `lab-admin` holds `AdministratorAccess` so that root is not used for administration. In production I would use IAM Identity Center permission sets. |
| CIS 1.15 | `iam_policy_attached_only_to_group_or_roles` | Accepted | `AdministratorAccess` and `deny-cloudtrail-tamper` are attached directly to `lab-admin`, and `prowler-auditor` has a direct inline policy. A single-user lab does not need IAM groups. |
| CIS 1.17 | `iam_support_role_created` | Not applicable | Personal lab on AWS Basic Support with no separate support staff. |
| CIS 1.21 | `iam_check_saml_providers_sts` | Not applicable | No external SAML identity provider in this lab. |
| CIS 2.1.2 | `s3_bucket_no_mfa_delete` | Accepted | MFA Delete can only be changed by root, and I keep root access keys at zero and avoid root use. |
| CIS 3.3 | `config_recorder_all_regions_enabled` | Accepted (cost) | Config ran in `us-east-2` only for the December 30 rescan and was deleted afterward to avoid ongoing charges. It was never enabled in `us-east-1`. |
| CIS 3.4 | `cloudtrail_logs_s3_bucket_access_logging_enabled` | Accepted (cost/scope) | Server access logging needs another bucket and adds storage for a short-lived lab. CloudTrail management events still record bucket-level API calls. |
| CIS 3.5 | `cloudtrail_kms_encryption_enabled` | Accepted (cost) | A customer managed KMS key costs about $1/month, the entire lab budget. SSE-S3 (`AES256`) encrypts the log bucket at rest at no extra cost. |
| CIS 3.8 | `cloudtrail_s3_dataevents_write_enabled` | Accepted (cost) | S3 data events are billed per event and are not needed for the management-event monitoring in this lab. |
| CIS 3.9 | `cloudtrail_s3_dataevents_read_enabled` | Accepted (cost) | S3 data events are billed per event and are not needed for the management-event monitoring in this lab. |
| CIS 4.7 | `cloudwatch_log_metric_filter_disable_or_scheduled_deletion_of_kms_cmk` | Accepted (cost/scope) | Not created, to keep alarms within the 10-alarm free tier. The lab has no KMS customer managed keys. |
| CIS 4.8 | `cloudwatch_log_metric_filter_for_s3_bucket_policy_changes` | Accepted (cost/scope) | Not created, to keep alarms within the 10-alarm free tier. |
| CIS 4.9 | `cloudwatch_log_metric_filter_and_alarm_for_aws_config_configuration_changes_enabled` | Accepted (cost/scope) | Not created, to keep alarms within the 10-alarm free tier. Config is not running after the rescan. |
| CIS 4.10 | `cloudwatch_log_metric_filter_security_group_changes` | Accepted (cost/scope) | Not created, to keep alarms within the 10-alarm free tier. |
| CIS 4.11 | `cloudwatch_changes_to_network_acls_alarm_configured` | Accepted (cost/scope) | Not created, to keep alarms within the 10-alarm free tier. The lab uses only the default VPC. |
| CIS 4.12 | `cloudwatch_changes_to_network_gateways_alarm_configured` | Accepted (cost/scope) | Not created, to keep alarms within the 10-alarm free tier. The lab uses only the default VPC. |
| CIS 4.13 | `cloudwatch_changes_to_network_route_tables_alarm_configured` | Accepted (cost/scope) | Not created, to keep alarms within the 10-alarm free tier. The lab uses only the default VPC. |
| CIS 4.14 | `cloudwatch_changes_to_vpcs_alarm_configured` | Accepted (cost/scope) | Not created, to keep alarms within the 10-alarm free tier. The lab uses only the default VPC. |
| CIS 4.15 | `cloudwatch_log_metric_filter_aws_organizations_changes` | Accepted (cost/scope) | Not created, to keep alarms within the 10-alarm free tier. The account is not part of AWS Organizations. |
| CIS 4.16 | `securityhub_enabled` (`us-east-1`) | Accepted (cost) | Security Hub is enabled in `us-east-2` only, to limit cost after the 30-day trial. |

Design limitation, not a scan finding: `deny-cloudtrail-tamper` is attached to `lab-admin`, but an admin in a single account can detach it. Real enforcement requires an AWS Organizations SCP.

## Cost and cleanup

- **Estimated ongoing monthly cost:** Near **$0/month** (under the `lab-1-dollar` $1/month AWS Budget). Multi-region CloudTrail's first management-events copy is free, SSE-S3 storage with 30-day expiration and CloudWatch Logs with 7-day retention stay in free-tier usage, 6 CloudWatch alarms stay within the 10-alarm free tier, IAM Access Analyzer is free, and Security Hub is within its 30-day free trial (reminder set to disable before ~Jan 29, 2027).
- **Cleanup completed:**
  - Deleted the temporary `prowler-auditor` access key immediately after each rescan, including the December 31 final scan at 11:27 AM CST, and verified `prowler-auditor` has **0 active access keys**.
  - Stopped and deleted the `default` AWS Config recorder, deleted its delivery channel, and emptied and deleted the Config S3 bucket in `us-east-2`.
  - Left Security Hub ON (within its 30-day free trial), along with CloudTrail, CloudWatch Logs, alarms, SNS, password policy, S3 BPA, EBS encryption, Access Analyzer, and `deny-cloudtrail-tamper`.

## Lessons learned

- **Scanner results can lag behind the account state:** The December 30 rescan still showed `iam_root_mfa_enabled` as FAIL shortly after I enabled root MFA, because Prowler reads the IAM credential report and AWS caches that report for up to 4 hours. `aws iam get-account-summary` showed MFA enabled at the time, and both December 31 scans show the check passing, using the credential report generated at 9:03:58 AM CST.
- **Scanner thresholds need to be checked in the scanner itself:** I expected `iam_avoid_root_usage` to pass 24 hours after root's last password use. It still failed at about 24 hours 10 minutes, and the Prowler 5.55.0 source showed that the check actually requires 48 hours. I kept the exception open instead of recording an expected fix.
- **Order of operations matters for Security Hub:** Enabling Security Hub's CIS standard 48 seconds before starting the AWS Config recorder left the subscription stuck in `INCOMPLETE (NO_AVAILABLE_CONFIGURATION_RECORDER)`. Disabling and re-enabling the standard after Config was running moved it to `READY` right away.
- **Identity-based deny policies are guardrails, not hard boundaries:** The `StopLogging` test confirmed that `deny-cloudtrail-tamper` blocked the call, but an account admin can detach the policy, which is why production environments enforce this with multi-account Organizations SCPs.
- **Test detection, not just configuration:** Triggering a real failed console sign-in proved the full chain (CloudTrail capture, CloudWatch Logs delivery, metric filter match, alarm state change, and SNS email delivery) in just over three minutes.

## Scripts

Run from this project directory:

```bash
AWS_ACCOUNT_ID=<account-id> ./scripts/verify-read-only.sh
OUT_NAME=prowler-cis-2026-12-30 ./scripts/run-prowler.sh
```

Both scripts clear AWS credential environment variables so the selected profiles are used. Override `AUDITOR_PROFILE` or `AUDIT_ROLE_PROFILE` to use different profile names. By default, output goes to `prowler-output/`, which is git-ignored. Raw Prowler reports contain the account ID and must be redacted before sharing.
