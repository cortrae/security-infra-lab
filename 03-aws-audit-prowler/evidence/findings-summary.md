# Prowler CIS 4.0 findings summary

I ran Prowler 5.55.0 on December 30, 2026 against my lab AWS account <account-id> in us-east-1 and us-east-2. I used the read-only ProwlerAuditRole and the CIS Amazon Web Services Foundations Benchmark v4.0.1 framework supplied by Prowler. The scan completed successfully and executed 71 checks. Some checks produced no findings because the account had no applicable resources. Global IAM findings are recorded under us-east-2, the default region.

## Totals

| Status | Findings |
|---|---:|
| PASS | 16 |
| FAIL | 31 |
| MANUAL | 3 |
| Total | 50 |

Excluding manual checks, 16 of 47 findings passed (34.0%). The 31 failures cover 27 distinct checks; several checks failed once in each region.

## Failures by severity

| Severity | Failed findings | Distinct failing checks |
|---|---:|---:|
| Critical | 2 | 2 |
| High | 5 | 3 |
| Medium | 19 | 18 |
| Low | 5 | 4 |
| Informational | 0 | 0 |

## Top 10 failing checks

Ordered mainly by severity, with logging and foundational controls prioritized among the medium-severity findings.

| # | Check ID | Title | Severity | Failed findings | What it means |
|---|---|---|---|---:|---|
| 1 | iam_root_mfa_enabled | Root account has MFA enabled | Critical | 1 | The root user, which has full control of the account, can sign in with only a password. |
| 2 | iam_root_hardware_mfa_enabled | Root account has a hardware MFA device enabled | Critical | 1 | The root user has no hardware MFA device; no MFA of any kind was enabled during the scan. |
| 3 | cloudtrail_multi_region_enabled | Region has at least one CloudTrail trail logging | High | 2 | No CloudTrail trail is recording activity, so there is no dedicated audit trail of API actions in either region. |
| 4 | iam_avoid_root_usage | AWS account root user has not been used in the last day | High | 1 | The root user was used today, during account setup and verification; day-to-day work should use a separate least-privilege identity. |
| 5 | securityhub_enabled | Security Hub is enabled with standards or integrations configured | High | 2 | Security Hub is off in both regions, so security findings are not centrally collected or monitored. |
| 6 | config_recorder_all_regions_enabled | AWS Config recorder is enabled and not in failure state or disabled | Medium | 2 | AWS Config is not recording resource configurations, leaving no configuration history to review for changes. |
| 7 | iam_password_policy_minimum_length_14 | IAM password policy requires passwords to be at least 14 characters long | Medium | 1 | The account has no IAM password policy requiring at least 14 characters. |
| 8 | iam_password_policy_reuse_24 | IAM password policy prevents reuse of the last 24 passwords | Medium | 1 | IAM users are not prevented from reusing their last 24 passwords. |
| 9 | cloudwatch_log_metric_filter_authentication_failures | Account has a CloudWatch Logs metric filter and alarm for AWS Management Console authentication failures | Medium | 1 | There is no alarm for failed AWS console sign-ins. |
| 10 | cloudwatch_log_metric_filter_and_alarm_for_cloudtrail_configuration_changes_enabled | CloudWatch Logs metric filter and alarm exist for CloudTrail configuration changes | Medium | 1 | There is no alarm if someone changes or disables CloudTrail logging. |

## CIS 4.0 pass rates by section

A CIS requirement counts as failed if any mapped finding failed, passed if at least one mapped finding passed and none failed, and manual if all its findings require manual review. Pass rate = passed / (passed + failed), excluding manual requirements. Requirements that produced no findings are not included.

| Section | Requirements passed | Requirements failed | Requirements manual | Requirement pass rate | Findings passed | Findings failed | Findings manual | Finding pass rate |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 Identity and Access Management | 8 | 9 | 3 | 47.1% | 16 | 10 | 3 | 61.5% |
| 2 Storage | 0 | 0 | 0 | N/A | 0 | 0 | 0 | N/A |
| 3 Logging | 0 | 2 | 0 | 0.0% | 0 | 4 | 0 | 0.0% |
| 4 Monitoring | 0 | 16 | 0 | 0.0% | 0 | 17 | 0 | 0.0% |
| 5 Networking | 0 | 0 | 0 | N/A | 0 | 0 | 0 | N/A |
| Total | 8 | 27 | 3 | 22.9% | 16 | 31 | 3 | 34.0% |

No findings were returned for section 2 Storage or section 5 Networking.

## Context for the lab

- The root user had no access keys, and the attached AWS-managed policies checked by Prowler did not grant full administrative privileges.
- iam_policy_attached_only_to_group_or_roles failed because prowler-auditor has a direct inline policy. That policy is intentional in this lab and only permits assuming the audit role; moving it to a group would align the setup with CIS.
- The three manual findings concern account contact details and deprecated root security questions.
- The first remediation I would make is enabling MFA on the root user, followed by a multi-region CloudTrail trail and monitoring alarms.
