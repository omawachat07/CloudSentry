# CloudSentry Architecture Review & Technical Baseline (v1.0 -> v2.0)

**Date:** 2026-11-10  
**Target Version:** 2.0  
**Evaluator:** Senior Cloud Security Architect & Detection Engineer  

---

## 1. Executive Summary

CloudSentry is an offline, local-first cloud infrastructure security analysis and audit workbench designed to evaluate:
1. Preventative Infrastructure-as-Code (IaC) security risks in Terraform configurations (`.tf` / HCL).
2. Detective security anomalies and multi-stage attacker sequences in AWS CloudTrail audit logs.
3. Baseline deviation profiling against approved enterprise environments.
4. Independent before-and-after remediation verification without modifying real cloud infrastructure.

This review documents the state of the existing codebase prior to the Version 2.0 upgrade, identifies operational components versus demo-bound behaviors, and outlines the engineering roadmap.

---

## 2. Existing Architecture & Directory Layout

### 2.1 Repository Structure
```
Cloudsentary/
├── app/
│   └── streamlit_app.py            # Streamlit-based UI analyst workbench
├── cloudsentry/
│   ├── cli.py                      # Command-line interface with demo pipeline
│   ├── version.py                  # Semantic version (0.1.0)
│   ├── core/
│   │   ├── exceptions.py           # Domain exceptions (Terraform, CloudTrail, etc.)
│   │   └── models.py               # Pydantic v2 domain models
│   ├── terraform/
│   │   ├── parser.py               # HCL AST parser using python-hcl2 and regex locator
│   │   ├── engine.py               # Rule orchestration engine
│   │   └── rules/                  # Static security rules (Storage, Network, IAM, Logging)
│   ├── cloudtrail/
│   │   ├── parser.py               # JSON audit log parser
│   │   └── normalizer.py           # Field normalization & timestamp ISO 8601 UTC parser
│   ├── detection/
│   │   ├── engine.py               # Detective rule engine
│   │   ├── baseline.py             # Baseline deviation analyzer
│   │   └── rules/                  # Detection rules (S3, Network, IAM, Sequence, Baseline)
│   ├── correlation/
│   │   └── correlator.py           # Preventative & detective resource-based correlation
│   ├── remediation/
│   │   └── verifier.py             # Dual-engine remediation diff and status verifier
│   └── reporting/
│       ├── html_reporter.py        # Standalone HTML audit report generator (XSS-escaped)
│       └── json_reporter.py        # Machine-readable JSON deliverable generator
├── scenarios/
│   └── operation_exposed_cloud/    # Sample synthetic scenario files
│       ├── scenario_vulnerable.tf
│       ├── scenario_remediated.tf
│       ├── cloudtrail_events.json
│       └── baseline_profile.json
├── tests/                          # 48 pytest functional and unit tests
└── docs/                           # Documentation, design tokens, and screenshot records
```

### 2.2 Entry Points & Frontend Framework
- **Primary Web UI:** Python Streamlit (`app/streamlit_app.py`) running with a custom CSS design system inspired by Floating UI, Awesome Design MD, and UNSLOP principles.
- **CLI Entry Point:** `cloudsentry/cli.py` (`python -m cloudsentry.cli --demo` or `--hcl / --cloudtrail`).
- **Data Persistence:** Currently **NONE**. All application state is stored purely in ephemeral `st.session_state` and local files. No SQLite or local database exists.

---

## 3. Existing Features That Genuinely Work

1. **Deterministic HCL AST Parsing:**
   - Extracts resources (`aws_s3_bucket`, `aws_security_group`, `aws_iam_policy`, etc.) using `python-hcl2`.
   - Locates exact line numbers (`line_start`, `line_end`) using regex block-matching.
   - Detects unresolved variable expressions (`${var...}`, `${local...}`).
2. **Preventative Rule Engine:**
   - Evaluates parsed resources against 15 active static rules.
   - Accurately assigns `CONFIRMED` or `UNKNOWN` evaluation status.
3. **CloudTrail Parsing & UTC Normalization:**
   - Parses CloudTrail JSON event arrays and single event objects.
   - Normalizes timestamps across arbitrary timezones into UTC `datetime` objects.
   - Basic deduplication of identical `eventID` values within a single parsed string.
4. **Detective & Sequence Rules:**
   - Rule-based detection of dangerous API operations (`PutBucketPolicy`, `AuthorizeSecurityGroupIngress`, `AttachUserPolicy`, `CreateAccessKey`).
   - Sequence correlation identifying privilege elevation followed by access key creation within a sliding time window.
5. **Remediation Verifier:**
   - Runs original and remediated HCL through the rule engine.
   - Computes `unified_diff` and confirms resolved findings (`FIXED`) vs remaining findings (`STILL_PRESENT`).
6. **XSS-Safe Reporting:**
   - Generates JSON and standalone HTML reports with HTML-escaped dynamic text.

---

## 4. Existing Rules Catalog

### 4.1 Preventative Rules (Terraform / HCL) — 17 Rules
| Rule ID | Rule Name | Category | Severity |
|---|---|---|---|
| `CS-TF-S3-001` | S3 Bucket Public ACL Exposed | Storage | CRITICAL |
| `CS-TF-S3-002` | S3 Bucket Server-Side Encryption Disabled | Storage | HIGH |
| `CS-TF-S3-003` | S3 Bucket Versioning Disabled | Storage | MEDIUM |
| `CS-TF-S3-004` | S3 Bucket Public Access Block Missing | Storage | HIGH |
| `CS-TF-S3-005` | S3 Bucket Policy Grants Public Access | Storage | CRITICAL |
| `CS-TF-NET-001`| Security Group Allows Inbound SSH from Internet | Network | HIGH |
| `CS-TF-NET-002`| Security Group Allows Inbound RDP from Internet | Network | HIGH |
| `CS-TF-NET-003`| Security Group Ingress Allows All Traffic | Network | CRITICAL |
| `CS-TF-NET-004`| Security Group Allows Unrestricted Outbound Internet Access | Network | MEDIUM |
| `CS-TF-IAM-001`| IAM Policy Uses Wildcard Action | IAM | HIGH |
| `CS-TF-IAM-002`| IAM Policy Uses Wildcard Resource | IAM | HIGH |
| `CS-TF-IAM-003`| IAM Policy Grants Full Administrator Privileges | IAM | CRITICAL |
| `CS-TF-IAM-004`| IAM Policy Grants Potential Privilege Escalation Permissions | IAM | HIGH |
| `CS-TF-IAM-005`| IAM Role Trust Policy Allows Unrestricted Assumption (*) | IAM | CRITICAL |
| `CS-TF-LOG-001`| CloudTrail Logging Disabled | Logging | CRITICAL |
| `CS-TF-LOG-002`| CloudTrail Missing KMS Key Encryption | Logging | MEDIUM |
| `CS-TF-LOG-003`| CloudTrail Not Configured For Multi-Region | Logging | MEDIUM |

### 4.2 Detective Rules (CloudTrail) — 7 Rules
| Rule ID | Rule Name | Severity | Type | MITRE ATT&CK |
|---|---|---|---|---|
| `CS-CT-S3-001` | S3 Storage Public Exposure Modification | CRITICAL | Confirmed Exposure | T1530 |
| `CS-CT-NET-001`| Security Group Ingress Opened to Internet | CRITICAL | Confirmed Exposure | T1562.007 |
| `CS-CT-IAM-001`| High-Privilege Policy Attached | HIGH | Suspicious Activity | T1098 |
| `CS-CT-IAM-002`| Suspicious Access Key Generated | MEDIUM / HIGH | Suspicious Activity | T1098.001 |
| `CS-CT-SEQ-001`| High-Risk Sequence: IAM Policy Elevation Followed by Access Key Creation | CRITICAL | Confirmed Exposure | T1098 + T1078.004 |
| `CS-CT-BASE-001`| Activity Outside Documented Baseline | MEDIUM / HIGH | Baseline Deviation | T1562 / T1078 |
| `CS-CT-LOG-001`| CloudTrail Audit Logging Tampering / Defense Impairment | CRITICAL | Suspicious Activity | T1562.001 |

---

## 5. Current Demo-Only and Hardcoded Behaviors

1. **Hardcoded Assessment Scenario in UI:**
   - The UI automatically loads `scenarios/operation_exposed_cloud/scenario_vulnerable.tf` on startup if `tf_findings` is empty.
   - The UI sidebar features a single "Load 'Operation Exposed Cloud'" button which overwrites session state.
2. **Missing Workspace Isolation:**
   - All scans share one global session state. There are no workspaces (e.g. "Personal AWS Lab", "Production Environment").
3. **No Scan History:**
   - Scans are ephemeral. If the user refreshes or re-runs, previous results are overwritten and cannot be audited or compared.
4. **No Finding Lifecycle:**
   - Findings do not have fingerprints, persistent IDs, status tracking (`OPEN`, `IN_PROGRESS`, `ACCEPTED_RISK`, `FIXED_VERIFIED`), notes, or assignment.
5. **No Directory or ZIP Uploads in UI:**
   - UI only supports single text-area pasting or loading default demo files. It cannot handle multi-file `.tf` directories, `.zip` archives, or `.tf.json`.
6. **No JSONL or Malformed Event Recovery in CloudTrail Parser:**
   - CloudTrail parser aborts if the root JSON is malformed, failing the entire file rather than isolating invalid records.
7. **Baseline Deviation Default Assumption:**
   - If a baseline profile has an empty allowed principals list, all callers may be allowed or flagged arbitrarily depending on rule configuration, rather than showing "Baseline not configured — deviation analysis is limited."

---

## 6. Known Limitations & Missing Capabilities

1. **Persistence:** Lack of SQLite database to retain workspaces, scans, baselines, and finding status histories.
2. **Archive Handling:** Lack of safe ZIP archive extraction with path traversal guards and bounded size limits.
3. **CloudTrail Ingestion Formats:** Missing support for JSON Lines (`.jsonl`), streaming parsing, and robust error recovery on corrupt records.
4. **Terraform CLI Validation:** Optional local `terraform validate` wrapper is missing.
5. **Reporting Options:** No CSV export, no workspace-level summary report, no scan comparison diff report.
6. **Rule Catalog:** Centralized catalog with search, metadata inspection, and test mapping is missing from the UI.

---

## 7. Baseline Test Results

All existing unit and functional tests were executed prior to code modification:
- **Test Command:** `python -m pytest -v`
- **Total Tests Collected:** 48
- **Passed:** 48 (100%)
- **Failed:** 0
- **Execution Time:** 3.70s

---

## 8. Proposed Architectural Upgrades (v2.0)

1. **Local SQLite Persistence Layer (`cloudsentry/db/`):**
   - Workspaces table (`id`, `name`, `description`, `environment`, `account_alias`, `region`, `created_at`, `updated_at`).
   - Scans table (`id`, `workspace_id`, `scan_type`, `created_at`, `input_summary`, `ruleset_version`, `status`, `summary_counts`).
   - Findings table (`fingerprint`, `workspace_id`, `scan_id`, `rule_id`, `resource_address`, `severity`, `status`, `notes`, `owner`, `first_seen`, `last_seen`).
   - Finding history table (`id`, `finding_fingerprint`, `old_status`, `new_status`, `reason`, `updated_at`).
   - Baseline profiles table (`workspace_id`, `profile_data`, `updated_at`).
   - Verification records table (`id`, `workspace_id`, `orig_scan_id`, `rem_scan_id`, `results`).
2. **Safe Multi-Format Ingestion:**
   - Ingest `.tf`, `.tf.json`, directories, and `.zip` archives with zip-slip protection, file count limits (<=500), and uncompressed size limits (<=50MB).
   - Ingest standard JSON, single-record JSON, and JSONL CloudTrail files with per-line error recovery.
3. **Enhanced Rule Catalog & Detection Coverage:**
   - Add Terraform rules for unrestricted outbound access (`CS-TF-NET-004`) and overly permissive IAM trust policies (`CS-TF-IAM-005`).
   - Add CloudTrail detection rule for CloudTrail tampering / StopLogging (`CS-CT-LOG-001`).
   - Centralize rule registry with queryable metadata.
4. **Strict Baseline Configuration Guard:**
   - Graceful handling when no baseline is defined.
5. **Sample Test Pack (`samples/manual/operation_exposed_cloud/`):**
   - Reusable standalone files with clear manual test scripts (TEST A through TEST H) and verifiable `expected_results.json`.
6. **Multi-Report Generation:**
   - CSV export, Workspace summary report, Scan comparison report, and Lifecycle tracking report.
7. **Expanded Streamlit Navigation (10 Dedicated Views):**
   - Overview, Workspaces & Scans, Terraform Security, CloudTrail Investigation, Suspicious Activity, Baselines, Findings & Cases, Remediation & Verification, Reports, Settings.
