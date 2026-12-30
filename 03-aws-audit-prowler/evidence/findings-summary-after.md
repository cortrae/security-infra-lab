# Prowler CIS 4.0 rescan summary (after hardening)

I re-ran Prowler 5.55.0 on December 30, 2026 against my lab AWS account `<account-id>` in `us-east-1` and `us-east-2` after completing Phases 1–6 of the hardening plan. I used the same read-only `ProwlerAuditRole` and the `cis_4.0_aws` benchmark (71 checks executed).

## Before vs. after totals

| Metric | Baseline (Before) | Hardened (After) | Change |
|---|---:|---:|---:|
| PASS | 16 | 40 | +24 |
| FAIL | 31 | 27 | -4 |
| MANUAL | 3 | 3 | 0 |
| Total findings | 50 | 70 | +20 |
| Finding pass rate (excl. manual) | 34.0% (16/47) | 59.7% (40/67) | +25.7 pp |
| CIS 4.0 requirement pass rate (excl. manual) | 22.9% (8/35) | 44.2% (19/43) | +21.3 pp |

## Failures by severity

| Severity | Baseline failed findings | Hardened failed findings |
|---|---:|---:|
| Critical | 2 | 3 |
| High | 5 | 2 |
| Medium | 19 | 15 |
| Low | 5 | 7 |
| Informational | 0 | 0 |

## CIS 4.0 pass rates by section (after hardening)

| Section | Req. passed | Req. failed | Req. manual | Req. pass rate | Findings passed | Findings failed | Findings manual | Finding pass rate |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 Identity and Access Management | 10 | 7 | 3 | 58.8% | 25 | 9 | 3 | 73.5% |
| 2 Storage | 2 | 1 | 0 | 66.7% | 5 | 2 | 0 | 71.4% |
| 3 Logging | 2 | 5 | 0 | 28.6% | 4 | 5 | 0 | 44.4% |
| 4 Monitoring | 5 | 11 | 0 | 31.3% | 6 | 11 | 0 | 35.3% |
| 5 Networking | 0 | 0 | 0 | N/A | 0 | 0 | 0 | N/A |
| **Total** | **19** | **24** | **3** | **44.2%** | **40** | **27** | **3** | **59.7%** |

## Notes on remaining critical and high findings

- `iam_root_mfa_enabled` (Critical): Root virtual MFA is enabled (`AccountMFAEnabled=1`), but Prowler reads AWS's IAM Credential Report, which AWS caches for up to 4 hours after the baseline scan.
- `iam_root_hardware_mfa_enabled` (Critical): Accepted exception — authenticator app MFA is used in this single-user lab.
- `iam_aws_attached_policy_no_administrative_privileges` (Critical): Accepted exception — `lab-admin` holds `AdministratorAccess` so the root user is not used for administration.
- `iam_avoid_root_usage` (High): Transient — root was accessed today only during Phase 1 setup and MFA registration.
- `securityhub_enabled` in `us-east-1` (High): Accepted exception — Security Hub is enabled in `us-east-2` only to limit cost.
