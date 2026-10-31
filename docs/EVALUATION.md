# CloudSentry — Empirical Evaluation & Signature Scenario Analysis

## 1. Demonstration Scenario: "Operation Exposed Cloud"

CloudSentry was evaluated using the signature scenario **"Operation Exposed Cloud"**, representing a multi-vector cloud misconfiguration and privilege escalation compromise.

### Scenario Architecture

```mermaid
sequenceDiagram
    autonumber
    actor Attacker as Attacker (contractor-dev)
    participant TF as Terraform Config
    participant S3 as S3 (corp-financial-records-prod)
    participant SG as Security Group (corp-bastion-sg)
    participant IAM as AWS IAM Service
    participant CT as CloudTrail Audit Log

    Note over TF: Vulnerable Terraform deployed
    Attacker->>S3: PutBucketPolicy (Public Principal '*')
    S3-->>CT: Log event (c5a01bc1-1003)
    Attacker->>SG: AuthorizeSecurityGroupIngress (Port 22 from 0.0.0.0/0)
    SG-->>CT: Log event (c5a01bc1-1004)
    Attacker->>IAM: AttachUserPolicy (AdministratorAccess to contractor-dev)
    IAM-->>CT: Log event (c5a01bc1-1005)
    Note over Attacker,IAM: 12 minutes later (within 60m window)
    Attacker->>IAM: CreateAccessKey (For contractor-dev)
    IAM-->>CT: Log event (c5a01bc1-1006)
    Attacker->>CT: StopLogging (Impair Defense)
    CT-->>CT: Log event (c5a01bc1-1007)
```

---

## 2. Actual Findings Produced

### A. Preventative Infrastructure Analysis (Vulnerable Baseline)
The static evaluation of `scenario_vulnerable.tf` identified **9 distinct security weaknesses**:

| # | Rule ID | Severity | Affected Resource | Weakness Description |
| :--- | :--- | :--- | :--- | :--- |
| 1 | `CS-TF-NET-001` | **CRITICAL** | `aws_security_group.bastion_ingress_sg` | Port 22 (SSH) open to `0.0.0.0/0` |
| 2 | `CS-TF-IAM-003` | **CRITICAL** | `aws_iam_policy.developer_full_admin` | Action: "*" on Resource: "*" (Full Admin Access) |
| 3 | `CS-TF-LOG-001` | **CRITICAL** | `aws_cloudtrail.core_audit_trail` | `enable_logging` explicitly set to `false` |
| 4 | `CS-TF-S3-001` | **HIGH** | `aws_s3_bucket.financial_records` | `acl` attribute set to `public-read` |
| 5 | `CS-TF-S3-002` | **HIGH** | `aws_s3_bucket.financial_records` | Server-Side Encryption missing/disabled |
| 6 | `CS-TF-S3-004` | **HIGH** | `aws_s3_bucket.financial_records` | S3 Public Access Block missing |
| 7 | `CS-TF-LOG-003` | **HIGH** | `aws_cloudtrail.core_audit_trail` | `is_multi_region_trail = false` |
| 8 | `CS-TF-S3-003` | **MEDIUM** | `aws_s3_bucket.financial_records` | S3 Versioning disabled |
| 9 | `CS-TF-LOG-002` | **MEDIUM** | `aws_cloudtrail.core_audit_trail` | KMS Customer Managed Key missing |

---

### B. Detective Runtime Log Detections (`cloudtrail_events.json`)
The CloudTrail engine ingested **7 normalized audit records** and triggered **6 detection alerts**:

| Rule ID | Severity | Alert Title | Supporting Event IDs |
| :--- | :--- | :--- | :--- |
| `CS-CT-S3-001` | **CRITICAL** | Public S3 Bucket Policy Applied to 'corp-financial-records-prod' | `c5a01bc1-1003` |
| `CS-CT-NET-001` | **CRITICAL** | Security Group 'sg-0a89b76c12345678a' Opened to 0.0.0.0/0 | `c5a01bc1-1004` |
| `CS-CT-SEQ-001` | **CRITICAL** | Privilege Escalation & Persistence Sequence on User 'contractor-dev' | `c5a01bc1-1005`, `c5a01bc1-1006` |
| `CS-CT-IAM-001` | **HIGH** | High-Privilege Policy Attached to 'contractor-dev' | `c5a01bc1-1005` |
| `CS-CT-BASE-001` | **HIGH** | Baseline Deviation: StopLogging by 'contractor-dev' | `c5a01bc1-1007` |
| `CS-CT-IAM-002` | **MEDIUM** | Access Key Generated for 'contractor-dev' | `c5a01bc1-1006` |

---

### C. Remediation Verification Outcome
Running `RemediationVerifier` against `scenario_remediated.tf` using the **identical rule engine**:

- **Targeted Weaknesses**: 9
- **Findings Confirmed FIXED**: **9 / 9 (100%)**
- **Residual Findings Remaining**: 0
- **False Fixes Prevented**: 0 unverified assumptions allowed.

---

## 3. False-Positive and False-Negative Evaluation Cases

| Test Case | Type | Evaluated Condition | Expected Engine Behavior | Actual Result |
| :--- | :--- | :--- | :--- | :--- |
| Scoped SSH Ingress (`10.0.1.0/24`) | False Positive Test | Port 22 open only to corporate VPN | Engine must NOT flag as critical exposure | **PASSED** (0 findings) |
| Read-only API Actions | False Positive Test | `ListBuckets`, `DescribeInstances` | Normal calls must NOT trigger high alerts | **PASSED** (0 alerts) |
| Non-matching Sequence Users | False Positive Test | User A elevated, User B creates access key | Multi-event sequence must NOT trigger | **PASSED** (0 sequence alerts) |
| Sequence Exceeding Time Window | False Positive Test | User elevated, key created 3 hours later (>60m) | Must NOT link as active multi-stage attack | **PASSED** (0 sequence alerts) |
| Dynamic ACL Expression (`${var.x}`) | False Negative Test | Bucket ACL unresolved variable | Must NOT assume secure; mark `UNKNOWN` | **PASSED** (`status=UNKNOWN`) |
| Unterminated HCL String | Robustness Test | Invalid syntax in `.tf` file | Graceful failure via `TerraformParseError` | **PASSED** (Clear error) |

---

## 4. Empirical Performance Measurements
Measurements taken on local workstation (Python 3.14.8, Windows 11):

- **Full Pytest Suite (48 tests)**: `3.97 seconds`
- **Terraform Parsing & Evaluation (Operation Exposed Cloud)**: `0.048 seconds`
- **CloudTrail Normalization & Detection (7 events)**: `0.015 seconds`
- **Full CLI Demonstration Run (including report generation)**: `0.380 seconds`
- **Streamlit Headless Cold Launch**: `1.450 seconds`
