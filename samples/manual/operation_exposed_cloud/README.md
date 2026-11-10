# CloudSentry Manual Test Pack — Operation Exposed Cloud

**Scenario:** Operation Exposed Cloud (Synthetic Signature Test Suite)  
**Location:** `samples/manual/operation_exposed_cloud/`  
**Security Boundary:** 100% Offline Static & Audit Sandbox (zero AWS credentials or API calls)

This test pack provides verified synthetic configurations and audit logs designed to test each operational capability of CloudSentry v2.0.

---

## Pack Contents
- `vulnerable.tf`: Terraform HCL containing 9 deliberate security weaknesses across S3, Security Groups, IAM, and CloudTrail.
- `remediated.tf`: Remediated configuration demonstrating verified least-privilege, encryption, and logging hardening.
- `cloudtrail_events.json`: Standard CloudTrail JSON array with 7 chronologically sequenced events depicting an attacker lifecycle.
- `cloudtrail_events.jsonl`: Identical 7 events formatted as line-delimited JSON Lines (`.jsonl`).
- `duplicate_events.jsonl`: Validation fixture containing repeated eventIDs (`cs-dup-001`), a unique event (`cs-unique-002`), and a timezone offset event (`cs-tz-003`) to verify deduplication and UTC normalization.
- `malformed_cloudtrail.json`: Intentionally corrupt JSON structure to verify parser validation and safe error handling.
*(Note: `expected_checks.json` metadata has been moved to `docs/metadata/expected_checks.json` to prevent accidental ingestion as an audit log.)*

---

## Step-by-Step Manual Test Protocol

### TEST A: Terraform Vulnerability Discovery
1. Open the CloudSentry Workbench in your browser: `http://localhost:8505`.
2. Navigate to **Terraform Security**.
3. Upload `vulnerable.tf` (or select "Load Sample: vulnerable.tf").
4. Click **Run Terraform Security Scan**.
- **Expected Outcome:** Exactly 9 preventative security findings appear:
  - 1 Critical (Inbound SSH `CS-TF-NET-001`)
  - 1 Critical (IAM Full Administrator Privileges `CS-TF-IAM-003`)
  - 1 Critical (CloudTrail Disabled `CS-TF-LOG-001`)
  - 3 High (`CS-TF-S3-001`, `CS-TF-S3-002`, `CS-TF-S3-004`)
  - 1 High (`CS-TF-LOG-003`)
  - 2 Medium (`CS-TF-S3-003`, `CS-TF-LOG-002`)
- Source code snippets and exact line ranges are rendered for each finding.

### TEST B: Independent Remediation Verification
1. Navigate to **Remediation & Verification**.
2. Upload `remediated.tf` into the remediated configuration slot.
3. Click **Execute Independent Verification Engine**.
- **Expected Outcome:**
  - 9 of 9 targeted weaknesses are confirmed `FIXED_VERIFIED`.
  - A unified HCL diff is rendered illustrating the encryption, versioning, PAB, and VPN scoping fixes.
  - Zero false-positive regressions are reported.

### TEST C: CloudTrail Audit Log Ingestion & Normalization
1. Navigate to **CloudTrail Investigation**.
2. Upload `cloudtrail_events.json` (or `cloudtrail_events.jsonl`).
3. Click **Ingest & Parse Audit Events**.
- **Expected Outcome:**
  - 7 audit events are parsed and normalized into UTC timestamps.
  - Events are sorted chronologically:
    1. `ListBuckets` (14:00:15 UTC)
    2. `DescribeInstances` (14:05:22 UTC)
    3. `PutBucketPolicy` (14:15:30 UTC)
    4. `AuthorizeSecurityGroupIngress` (14:20:45 UTC)
    5. `AttachUserPolicy` (14:35:10 UTC)
    6. `CreateAccessKey` (14:37:05 UTC)
    7. `StopLogging` (14:45:00 UTC)
  - Raw JSON viewer displays complete request and response parameters.

### TEST D: Detective Alerts & Attack Sequence Correlation
1. Navigate to **Suspicious Activity**.
2. Review generated detective findings.
- **Expected Outcome:** Exactly 6 active detective alerts trigger:
  - `CS-CT-S3-001`: S3 Bucket Policy Modified to Grant Public Access
  - `CS-CT-NET-001`: Security Group Ingress Opened to Internet
  - `CS-CT-IAM-001`: IAM Policy Modified for Privilege Escalation
  - `CS-CT-IAM-002`: IAM Access Key Created
  - `CS-CT-SEQ-001`: Attacker Sequence: Privilege Escalation followed by Persistence Key Creation
  - `CS-CT-BASE-001`: Baseline Anomaly Detected
- Multi-stage sequence alert correctly links event `c5a01bc1-1005` (AttachUserPolicy) and event `c5a01bc1-1006` (CreateAccessKey).

### TEST E: Duplicate Event Deduplication & Timezone Normalization
1. Upload `duplicate_events.jsonl` into the CloudTrail investigator.
- **Expected Outcome:**
  - Duplicate event `cs-dup-001` is detected; deduplication reports exactly 1 duplicate skipped.
  - Exactly 3 unique records (`cs-dup-001`, `cs-unique-002`, `cs-tz-003`) are retained.
  - Event `cs-tz-003` with timestamp `19:45:00+05:30` is normalized to `14:15:00Z` UTC.
  - Zero duplicate alerts are created.

### TEST F: Malformed File Error Isolation
1. In **CloudTrail Investigation**, upload `malformed_cloudtrail.json`.
2. Click **Ingest & Parse Audit Events**.
- **Expected Outcome:**
  - A clear, structured validation banner appears: `Malformed JSON in 'malformed_cloudtrail.json' at line X`.
  - The application remains stable with zero unhandled stack traces or process crashes.

### TEST G: Baseline Profile Customization
1. Navigate to **Baselines**.
2. Select your active workspace (e.g., `Personal AWS Lab`).
3. Add region `eu-west-1` to the approved regions list and save.
4. Re-run baseline analysis.
- **Expected Outcome:**
  - The unapproved region alert for event `StopLogging` in `eu-west-1` clears.
  - Baseline deviations drop from 5 to 4.

### TEST H: Comprehensive Deliverables Export
1. Navigate to **Reports**.
2. Download both **JSON Security Audit Deliverable** and **HTML Standalone Report**.
- **Expected Outcome:**
  - JSON file contains complete structured finding schemas and timestamps.
  - Standalone HTML report opens offline in any browser, formats all findings cleanly, and properly escapes dynamic strings against script injection.
