# 03: AWS Read-only Audit Role and Prowler

Lab work. On December 30, 2026, I set up read-only audit access in my own new AWS account, tested that the access could read but not write, and scanned the account with Prowler 5.55.0 against the CIS Amazon Web Services Foundations Benchmark 4.0. I scanned us-east-1 and us-east-2.

The results are a baseline for a brand-new, mostly empty account. Most of the failures are services or alerts that were not enabled by default.

## Architecture

```mermaid
flowchart LR
    L[Local Linux workstation] --> U[IAM user: prowler-auditor<br/>no console access]
    U -->|sts:AssumeRole with external ID| R[IAM role: ProwlerAuditRole<br/>SecurityAudit and ViewOnlyAccess]
    R -->|short-lived STS credentials| P[Prowler 5.55.0<br/>CIS 4.0]
    P -->|read-only scan| A[us-east-1]
    P -->|read-only scan| B[us-east-2]
    P --> E[Scan reports<br/>redacted before publishing]
```

## Build

I created a new AWS account for this lab and went through identity verification. CloudShell was still unavailable while account verification continued, so I built the IAM user, role, and policies in the AWS console and ran Prowler locally.

| Component | Configuration |
|---|---|
| IAM user | `prowler-auditor`, no console access. Its only permission is the inline policy in [policies/assume-audit-role-only.json](policies/assume-audit-role-only.json), which allows `sts:AssumeRole` on `ProwlerAuditRole`. |
| IAM role | `ProwlerAuditRole`, with the AWS managed policies `SecurityAudit` and `ViewOnlyAccess`. Maximum session duration is one hour. |
| Role trust | Only `prowler-auditor` can assume the role, and it must supply the correct external ID. See [policies/audit-role-trust-policy.json](policies/audit-role-trust-policy.json). |
| Budget | $1 per month, with alerts at 85% and 100% of actual cost and at 100% of forecasted cost. The alerts notify me; they do not stop spending. |

I kept the credentials in a private local configuration separate from any other AWS configuration. Prowler used the role profile, so the scan itself ran with short-lived STS credentials. The template policies in this repo contain placeholders in place of my account ID and external ID.

Relevant profile settings:

```ini
[profile auditor]
region = us-east-2

[profile audit-role]
role_arn = arn:aws:iam::<account-id>:role/ProwlerAuditRole
source_profile = auditor
external_id = <external-id>
duration_seconds = 3600
region = us-east-2
```

During the scan, the auditor's access key was kept in a separate private credentials file with mode 600.

## Access verification

Before scanning, I ran eight checks. All eight gave the expected result.

| # | Identity | Check | Result |
|---|---|---|---|
| 1 | `prowler-auditor` | `sts get-caller-identity` | Allowed |
| 2 | `prowler-auditor` | `iam list-users` | AccessDenied |
| 3 | `ProwlerAuditRole` | Assume the role with the external ID, then `sts get-caller-identity` | Allowed |
| 4 | `ProwlerAuditRole` | `iam list-users` | Allowed |
| 5 | `ProwlerAuditRole` | `s3api list-buckets` | Allowed |
| 6 | `ProwlerAuditRole` | `iam create-user` for a throwaway user | AccessDenied |
| 7 | `ProwlerAuditRole` | `s3api create-bucket` for a throwaway bucket in us-east-2 | AccessDenied |
| 8 | `prowler-auditor` | `sts assume-role` without the external ID | AccessDenied |

The full redacted output is in [evidence/verify-read-only.txt](evidence/verify-read-only.txt). These tests cover specific read and write actions; they are not an exhaustive test of every AWS API.

## Prowler results

Prowler executed 71 checks and returned 50 findings. Some checks returned nothing because the account had no corresponding resources. Prowler recorded global IAM findings under us-east-2, my default region.

| Status | Findings |
|---|---:|
| PASS | 16 |
| FAIL | 31 |
| MANUAL | 3 |
| Total | 50 |

The 31 failures come from 27 distinct checks, because several checks failed in both regions.

| Severity | Failed findings |
|---|---:|
| Critical | 2 |
| High | 5 |
| Medium | 19 |
| Low | 5 |
| Informational | 0 |

### Top failing checks

| Check ID | Severity | What it means |
|---|---|---|
| `iam_root_mfa_enabled` | Critical | The root user has full control of the account and could sign in with only a password. |
| `iam_root_hardware_mfa_enabled` | Critical | The root user has no hardware MFA device. |
| `cloudtrail_multi_region_enabled` | High | No CloudTrail trail was recording API activity in either region. |
| `iam_avoid_root_usage` | High | I used the root user that day to set up and verify the account. |
| `securityhub_enabled` | High | Security Hub was off in both regions, so findings were not collected centrally. |
| `config_recorder_all_regions_enabled` | Medium | AWS Config was not recording resource configurations or changes. |
| `iam_password_policy_minimum_length_14` | Medium | There was no IAM password policy requiring at least 14 characters. |
| `iam_password_policy_reuse_24` | Medium | IAM users were not prevented from reusing their last 24 passwords. |
| `cloudwatch_log_metric_filter_authentication_failures` | Medium | Failed console sign-ins would not trigger an alarm. |
| `cloudwatch_log_metric_filter_and_alarm_for_cloudtrail_configuration_changes_enabled` | Medium | Changing or disabling CloudTrail logging would not trigger an alarm. |

### Results by CIS section

A requirement fails if any of its findings failed. Pass rates exclude manual requirements.

| Section | Passed | Failed | Manual | Pass rate |
|---|---:|---:|---:|---:|
| 1 Identity and Access Management | 8 | 9 | 3 | 47.1% |
| 2 Storage | 0 | 0 | 0 | N/A |
| 3 Logging | 0 | 2 | 0 | 0.0% |
| 4 Monitoring | 0 | 16 | 0 | 0.0% |
| 5 Networking | 0 | 0 | 0 | N/A |
| **Total** | **8** | **27** | **3** | **22.9%** |

Storage and Networking returned no findings; for example, the account had no S3 buckets. N/A means there was nothing to score, not that those sections passed.

Some controls were already in place: the root user had no access keys, and the AWS managed policies that Prowler checked did not grant full administrative privileges.

- [evidence/findings-summary.md](evidence/findings-summary.md)
- [evidence/prowler-cis-findings-redacted.csv](evidence/prowler-cis-findings-redacted.csv) (semicolon-separated, as Prowler wrote it)

## Planned remediation

None of these fixes had been applied at the time of this write-up. Before enabling paid monitoring services, I will check their cost against my $1 monthly budget.

1. **Enable MFA on the root user.** Root MFA is not enabled yet. AWS allowed me to postpone enrollment for 14 days, and this is my first priority. I plan to start with an authenticator app and consider a hardware key afterward.
2. **Create a multi-region CloudTrail trail** that delivers to a private S3 bucket and CloudWatch Logs, with log file validation enabled.
3. **Set up a separate administrative identity with MFA** for setup and maintenance, and use root only for tasks that require it.
4. **Add password and contact policies.** Set an IAM password policy with a 14-character minimum and prevention of reuse of the last 24 passwords, and add account and security contacts.
5. **Add CloudWatch alarms** for root usage, failed sign-ins, unauthorized API calls, and changes to IAM, CloudTrail, KMS, and networking. I will add the highest-risk alarms first.
6. **Evaluate AWS Config and Security Hub**, starting in one region or for a limited time to measure cost.
7. **Finish lower-risk IAM hygiene.** Move the auditor's inline policy to a group, and decide whether IAM Access Analyzer, a support role, and federated access make sense for a single-user lab. I will document any control I deliberately leave off.
8. **Rerun the same scan** after changes and compare the results with this baseline.

## Cleanup

After the scan, I removed the temporary configuration and the local copies of the auditor's credentials from my workstation. I then deactivated and deleted the auditor's access key in AWS, so the account has no long-term access keys. I am keeping the `prowler-auditor` user and the `ProwlerAuditRole` role so I can run future scans with a new key.

## Lessons learned

- I upgraded the account to the paid plan because CloudShell and IAM were restricted on the Free plan, while keeping the free Basic support tier and my remaining credits. Next time I will check which services a free plan includes before planning a lab around it, and I will create the budget alert before doing any other setup.
- Separating the user from the role gave me two places to enforce least privilege: the user's permission to assume the role, and the role's trust policy. Testing the denied operations showed that both were working for the actions I tried.
- A clean-looking result needs context. Several CIS sections had no findings simply because the account was empty.

## Scripts

I ran the original verification and scan through local Python wrappers. The Bash scripts below reproduce the same AWS CLI and Prowler commands and take profile and environment settings.

| Script | Purpose |
|---|---|
| [scripts/verify-read-only.sh](scripts/verify-read-only.sh) | Runs the eight access checks and writes redacted output. Needs AWS CLI and Python 3. |
| [scripts/run-prowler.sh](scripts/run-prowler.sh) | Runs the Prowler CIS 4.0 scan in us-east-1 and us-east-2 using the role profile. |

Run from this project directory:

```bash
AWS_ACCOUNT_ID=<account-id> ./scripts/verify-read-only.sh
OUT_NAME=prowler-cis-2026-12-30 ./scripts/run-prowler.sh
```

Both scripts clear AWS credential environment variables so the selected profiles are used. Override `AUDITOR_PROFILE` or `AUDIT_ROLE_PROFILE` to use different profile names. By default, output goes to `prowler-output/`, which is git-ignored. Raw Prowler reports still contain the account ID and need to be redacted before sharing.
