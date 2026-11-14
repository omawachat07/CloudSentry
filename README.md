<p align="center">
  <img src="assets/brand/cloudsentry_logo.svg" alt="CloudSentry logo" width="220">
</p>

# CloudSentry — Cloud Security Assessment

**CloudSentry** — A cloud security workbench for assessing Terraform configurations and investigating AWS CloudTrail activity.

---

## 📌 Product Overview

**CloudSentry** is a focused, local-first Cloud Security Assessment and Investigation Workbench designed for security engineers, cloud architects, and auditors. It provides deterministic static analysis of Infrastructure-as-Code (IaC) alongside stateful runtime audit log investigation without requiring live cloud credentials or external network access.

CloudSentry is specifically built to answer two critical security questions:
1. **Pre-deployment (Preventative Posture):** Does our Terraform infrastructure declare insecure configurations, public attack surfaces, or excessive IAM privileges?
2. **Post-deployment (Detective Audit):** Do our AWS CloudTrail audit records reveal suspicious actions, multi-stage attack sequences, defense impairment, or baseline deviations?

---

## 🔑 Core Capabilities

| Capability | Engine & Methodology | Security Value |
| :--- | :--- | :--- |
| **Preventative Infrastructure Assessment** | Abstract Syntax Tree (AST) evaluation using 17 built-in preventative rules | Pinpoints S3 public access risks, unencrypted storage, unrestricted `0.0.0.0/0` ingress, and wildcard IAM policies with exact file names and line ranges. |
| **Detective Audit Investigation** | Fault-tolerant CloudTrail JSON/JSONL stream parser with UTC timestamp normalization | Unifies diverse audit log formats, standardizes event times to UTC, deduplicates events, and triggers 7 detective security rules. |
| **Behavioral Baseline Comparison** | Configurable workspace baseline profile for authorized regions and IAM principals | Flags anomalous activity originating from unapproved AWS regions, unknown users, and defense impairment API calls (`StopLogging`, `DeleteTrail`). |
| **Remediation & Independent Verification** | Same-engine re-evaluation with unified diff proof | Verifies that remediated configurations resolve previous findings without introducing regressions, generating unified diffs as evidence. |
| **Deliverable Generation** | Cryptographically signed and structured exports | Produces standalone styled HTML reports, structured JSON schemas, and CSV finding spreadsheets ready for stakeholder review. |

---

## 🧭 7-Tab Navigation Architecture

CloudSentry's user interface is organized into 7 customer-centric navigation tabs aligned with analyst workflows:

1. **Overview**  
   Executive security posture summary, key vulnerability metrics, quick-action assessment launch points, and recent assessment history.
2. **Terraform Security**  
   Upload, validate, and evaluate Terraform configurations (`.tf`, `.tf.json`, `.zip`) against 17 preventative AST rules with concrete line-level evidence and remediation guidance.
3. **CloudTrail Analysis**  
   Ingest exported AWS CloudTrail logs (`.json`, `.jsonl`), normalize audit records to UTC, correlate multi-event attack sequences, and inspect raw event payloads.
4. **Security Rules**  
   Browse and filter the central catalog of 24 built-in detection rules (17 preventative + 7 detective) with MITRE ATT&CK mappings, detection conditions, and remediation guidance.
5. **Baseline Policies**  
   Review and customize approved AWS regions, authorized IAM principals, and sensitive defense actions for behavioral anomaly detection.
6. **Remediation & Verification**  
   Upload hardened Terraform configurations to independently verify fixes against identical rule engines with unified diff proof.
7. **Assessment History & Reports**  
   Browse workspace scan records, triage findings with risk acceptance justifications and analyst notes, compare scans over time, and download JSON, HTML, and CSV deliverables.

---

## 🛠️ Operating Instructions

### 1. Conducting a Terraform Security Assessment
1. Navigate to the **Terraform Security** tab.
2. Review the assessment scope and guidelines in the contextual help expander.
3. Upload an authorized Terraform file (`.tf`, `.tf.json`) or a project module archive (`.zip`).
4. CloudSentry validates file integrity, evaluates the parsed AST hierarchy, records findings, and displays rule IDs, affected resource addresses, line numbers, and concrete code evidence.
5. Use the filter bar to isolate findings by severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`) or keyword.

### 2. Investigating AWS CloudTrail Audit Records
1. Navigate to the **CloudTrail Analysis** tab.
2. Upload an exported CloudTrail audit log (`.json` or `.jsonl`).
3. CloudSentry normalizes timestamps to UTC, removes duplicate event IDs, and analyzes the chronological stream for active detections (e.g. multi-event privilege escalation followed by access key creation).
4. Use the filter toolbar to filter by event name, IAM principal, or AWS region.
5. Expand individual events in the raw JSON inspector to inspect full API request parameters.

### 3. Verifying Remediations
1. After scanning an initial configuration in **Terraform Security**, fix the identified misconfigurations in your code.
2. Navigate to the **Remediation & Verification** tab.
3. Upload the remediated `.tf` file.
4. CloudSentry re-evaluates both configurations through identical rules and outputs verification statuses (`FIXED_VERIFIED`, `STILL_PRESENT`, `REGRESSION_DETECTED`) alongside a unified configuration diff.

---

## 🔒 Input Formats, Extensions & Upload Protections

| Input Type | Supported Formats | Local Mode Limit | Hosted Mode Limit | Content Validation & Safeguards |
| :--- | :--- | :--- | :--- | :--- |
| **Terraform Configurations** | `.tf`, `.tf.json` | 10 MB | 5 MB | Validated UTF-8 text; null bytes rejected; executable magic headers rejected. |
| **Terraform Modules** | `.zip` archives | 10 MB compressed / 25 MB uncompressed | 5 MB compressed / 25 MB uncompressed | Zip bomb protection (max 100 files, max 25 MB uncompressed); directory traversal (`../`) rejected; extracted to isolated temporary directory with guaranteed cleanup. |
| **CloudTrail Audit Logs** | `.json`, `.jsonl` | 10 MB | 5 MB | Validated JSON structure; line-by-line syntax validation for `.jsonl`; null bytes and binary headers rejected. |

> [!NOTE]  
> **Exclude State Files (`.tfstate`):** Do not upload `.tfstate` files to CloudSentry. Terraform state files contain runtime resources and sensitive secrets (passwords, private keys, connection strings) that are unnecessary for static AST analysis.

---

## 🛡️ Privacy & Deployment Architecture

CloudSentry supports two distinct deployment modes configured via environment variables:

### A. Local Desktop Mode (Default)
* **Local Persistence:** Assessment findings, workspaces, and audit records are persisted in a local SQLite database (`cloudsentry.db`).
* **100% Offline Analysis:** Zero outbound network traffic, zero external API calls, and zero telemetry. CloudSentry requires no AWS API keys or cloud credentials.
* **Persistent History:** Workspaces and assessment deliverables remain accessible across application restarts.

### B. Hosted Public Mode
* **Configuration:** Enabled by setting `CLOUDSENTRY_DEPLOYMENT_MODE=HOSTED_PUBLIC` or `CLOUDSENTRY_MODE=HOSTED`.
* **In-Memory Isolation:** Assessments utilize an ephemeral in-memory SQLite database (`:memory:`) isolated to each browser session.
* **Zero Permanent Storage:** Uploaded files and assessment findings are never written to permanent disk storage and cannot be viewed by other visitors.
* **Session Lifecycle:** When the browser tab closes or the session is cleared, all assessment state is permanently discarded.
* **Public Disclosure:** Displays a clear service disclosure banner alerting users regarding server-side temporary memory processing.

---

## ⚖️ Scope Boundaries & Distinctions

CloudSentry is an **offline cloud security assessment workbench**, not an enterprise SIEM or SOC ticketing suite:
* **No General SIEM Operations:** Does not ingest generic Linux syslog, Windows event logs, or network firewall dumps (reserved for enterprise SIEM tools).
* **No Cloud Mutation:** Never modifies, provisions, or alters cloud resources. Verification is performed through static re-evaluation.
* **No Administrative Bureaucracy:** Intentionally omits enterprise department hierarchies, approval ticketing queues, and shift rotation schedules to maximize engineering depth and usability.

---

## 💻 Local Installation & Quick Start

### Prerequisites
* Python 3.10 or higher
* `pip` or virtual environment manager

### Setup Instructions

1. **Clone the repository:**
   ```bash
   git clone <repository_url>
   cd Cloudsentary
   ```

2. **Create and activate a virtual environment:**
   ```bash
   python -m venv venv
   # Windows
   .\venv\Scripts\activate
   # Linux/macOS
   source venv/bin/activate
   ```

3. **Install dependencies:**
   ```bash
   pip install -e .
   pip install pytest pytest-cov ruff mypy
   ```

4. **Launch the CloudSentry Workbench:**
   ```bash
   # Launch in Local Desktop Mode
   streamlit run app/streamlit_app.py

   # Or launch in Hosted Public Mode
   $env:CLOUDSENTRY_DEPLOYMENT_MODE="HOSTED_PUBLIC"; streamlit run app/streamlit_app.py
   ```

5. **Run the Automated Test Suite:**
   ```bash
   pytest -q
   ```

## License

This project is proprietary. All rights are reserved by Om Awachat. Copying, redistribution, modification, reuse, commercial use, and creating or publishing derivative projects require prior express written permission from the copyright owner. Third-party components remain subject to their own licenses. See [LICENSE](LICENSE) for details.
