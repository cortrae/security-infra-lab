# Prowler CIS 4.0 final rescan summary (December 31, 2026, 11:27 AM CST)

I ran the final Prowler 5.55.0 scan on December 31, 2026 at 11:27 AM CST against my lab AWS account `<account-id>` in `us-east-1` and `us-east-2`. I used the same read-only `ProwlerAuditRole` and the `cis_4.0_aws` benchmark (CIS Amazon Web Services Foundations Benchmark v4.0.1). Before the scan I requested an IAM credential report. AWS returned the cached report generated at 9:03:58 AM CST for my earlier scan, which showed root `mfa_active` as `true`. The redacted findings are in `prowler-cis-findings-final-redacted.csv`.

## Baseline vs. final totals

| Metric | Baseline (December 30) | Final (December 31, 11:27 AM CST) | Change |
|---|---:|---:|---:|
| PASS | 16 | 44 | +28 |
| FAIL | 31 | 25 | -6 |
| MANUAL | 3 | 3 | 0 |
| Total findings | 50 | 72 | +22 |
| Finding pass rate (excluding manual) | 34.0% (16/47) | 63.8% (44/69) | +29.7 pp |
| CIS 4.0 requirement pass rate (excluding manual) | 22.9% (8/35) | 48.8% (21/43) | +26.0 pp |

The December 30 rescan after hardening, run before the unauthorized-API filter was corrected and while the credential report still showed root MFA as off, returned 40 PASS, 27 FAIL, and 3 MANUAL (finding pass rate 59.7%, CIS requirement pass rate 44.2%).

## Comparison across scans

| Metric | Baseline (December 30) | December 31, 9:04 AM CST | Final (December 31, 11:27 AM CST) |
|---|---:|---:|---:|
| PASS | 16 | 44 | 44 |
| FAIL | 31 | 25 | 25 |
| MANUAL | 3 | 3 | 3 |
| Finding pass rate | 34.0% (16/47) | 63.8% (44/69) | 63.8% (44/69) |
| CIS 4.0 requirement pass rate | 22.9% (8/35) | 48.8% (21/43) | 48.8% (21/43) |
| Failed findings by severity (critical / high / medium / low) | 2 / 5 / 19 / 5 | 2 / 2 / 14 / 7 | 2 / 2 / 14 / 7 |

The final scan returned the same status for every finding as the 9:04 AM CST scan. The only message change was for `iam_avoid_root_usage`, which went from 0 days to 1 day since root's last password use and still failed.

## Failures by severity

| Severity | Baseline failed findings | Final failed findings |
|---|---:|---:|
| Critical | 2 | 2 |
| High | 5 | 2 |
| Medium | 19 | 14 |
| Low | 5 | 7 |
| Informational | 0 | 0 |

## CIS 4.0 pass rates by section (final scan)

A CIS requirement counts as failed if any mapped finding failed, passed if at least one mapped finding passed and none failed, and manual if all its findings require manual review. Pass rate = passed / (passed + failed), excluding manual requirements.

| Section | Req. passed | Req. failed | Req. manual | Req. pass rate | Findings passed | Findings failed | Findings manual | Finding pass rate |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 Identity and Access Management | 11 | 6 | 3 | 64.7% | 31 | 8 | 3 | 79.5% |
| 2 Storage | 2 | 1 | 0 | 66.7% | 3 | 1 | 0 | 75.0% |
| 3 Logging | 2 | 5 | 0 | 28.6% | 3 | 6 | 0 | 33.3% |
| 4 Monitoring | 6 | 10 | 0 | 37.5% | 7 | 10 | 0 | 41.2% |
| 5 Networking | 0 | 0 | 0 | N/A | 0 | 0 | 0 | N/A |
| **Total** | **21** | **22** | **3** | **48.8%** | **44** | **25** | **3** | **63.8%** |

## Changes since the December 30 rescan

- `cloudwatch_log_metric_filter_unauthorized_api_calls`: FAIL to PASS. The filter was corrected to the CIS pattern, which matches `*UnauthorizedOperation` or `AccessDenied*`.
- `iam_root_mfa_enabled`: FAIL to PASS. Root MFA is enabled, and the credential report generated on December 31 at 9:03:58 AM CST shows it. It passed in both December 31 scans.
- `iam_avoid_root_usage`: still FAIL. Prowler reported 'Root user in the account was last accessed 1 days ago.' Root `password_last_used` is December 30, 2026 at 11:17:06 AM CST, about 24 hours 10 minutes before this scan. Prowler 5.55.0 fails this check until 48 hours have passed, which is January 1, 2027 at 11:17 AM CST if root is not used again.
- `config_recorder_all_regions_enabled` in `us-east-2`: PASS to FAIL, because the temporary Config recorder was deleted after the December 30 rescan.
- New PASS findings for `lab-admin`: `iam_rotate_access_key_90_days`, `iam_user_accesskey_unused`, `iam_user_mfa_enabled_console_access`, `iam_user_no_setup_initial_access_key`, and `iam_user_two_active_access_key`.
- The deleted Config bucket no longer produces findings: `s3_bucket_level_public_access_block` (PASS), `s3_bucket_secure_transport_policy` (PASS), and `s3_bucket_no_mfa_delete` (FAIL).

## Remaining critical and high findings

- `iam_root_hardware_mfa_enabled` (Critical): accepted exception. Root uses virtual authenticator app MFA in this single-user lab.
- `iam_aws_attached_policy_no_administrative_privileges` (Critical): accepted exception. `lab-admin` holds `AdministratorAccess` so the root user is not used for administration.
- `iam_avoid_root_usage` (High): open. Root password was last used about 24 hours 10 minutes before the scan, and Prowler 5.55.0 fails this check until 48 hours have passed.
- `securityhub_enabled` in `us-east-1` (High): accepted exception. Security Hub is enabled in `us-east-2` only to limit cost.

The exceptions table in the project README lists every failing check in this scan.
