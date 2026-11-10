# 🛡️ CloudSentry v2.0

> **Local-First Cloud Security Assessment & Investigation Workbench**  
> *Cybersecurity Student Engineering Portfolio Project*  
> *Status: Fully Implemented & Production-Ready | 100% Offline & Local-First*

---

## 📌 Executive Summary

**CloudSentry** is an offline, local-first cloud security assessment and investigation workbench developed as an advanced cybersecurity engineering portfolio project. It bridges **preventative Infrastructure-as-Code analysis (Terraform HCL AST)** and **runtime detective audit log investigation (AWS CloudTrail)** into an authentic, evidence-backed workflow.

Unlike superficial dashboards or bloated pseudo-enterprise ticketing systems, CloudSentry focuses strictly on core cloud security engineering: deterministic Abstract Syntax Tree (AST) parsing, normalized UTC audit trail processing, stateful multi-event attack sequence correlation, baseline deviation detection, and independent rule-based before-and-after remediation verification.

---

## 🧭 Portfolio Scope Boundaries (Project 04 of 09)

CloudSentry is **Project 04** in a larger nine-project cybersecurity portfolio. It adheres strictly to focused cloud security responsibilities without overlapping other portfolio project domains:

| Portfolio Project | Core Domain & Reserved Responsibilities | Scope Status in CloudSentry |
| :--- | :--- | :--- |
| **Project 01 — TraceProof** | SOC operations, SIEM workflows, general log ingestion & detection pipelines. | 🚫 Out of Scope (Reserved for TraceProof) |
| **Project 02 — CaseTrace** | Digital forensics, evidence acquisition, disk forensics, incident reconstruction. | 🚫 Out of Scope (Reserved for CaseTrace) |
| **Project 03 — PhishLens** | Email analysis, phishing detection, SPF, DKIM, and DMARC investigation. | 🚫 Out of Scope (Reserved for PhishLens) |
| **Project 04 — CloudSentry** | **AWS Cloud Configuration, Terraform IaC AST Security & CloudTrail Investigation.** | ✅ **Active Project Core Scope** |
| **Project 05 — BinaryScope** | Reverse engineering, executable analysis, PE inspection, malware triage. | 🚫 Out of Scope (Reserved for BinaryScope) |
| **Project 06 — IntelGraph** | Threat intelligence enrichment, OSINT collection, indicator relationship graphs. | 🚫 Out of Scope (Reserved for IntelGraph) |
| **Project 07 — BountyPilot** | Web application penetration testing, DAST, API vulnerability assessment. | 🚫 Out of Scope (Reserved for BountyPilot) |
| **Project 08 — ModelGuard** | AI application security, prompt injection defense, LLM red teaming. | 🚫 Out of Scope (Reserved for ModelGuard) |
| **Project 09 — DroidSleuth** | Android application and APK static/dynamic security analysis. | 🚫 Out of Scope (Reserved for DroidSleuth) |

### 🎯 CloudSentry's Exclusive Core Scope:
1. **Terraform Infrastructure Security**: HCL AST syntax parsing and line-level misconfiguration detection.
2. **AWS Cloud Configuration**: Evaluating S3, EC2 Security Groups, EBS, and CloudTrail configurations.
3. **AWS CloudTrail Audit Investigation**: Fault-tolerant stream parsing, UTC normalization, and raw JSON payload inspection.
4. **Cloud-Specific Suspicious Activity Detection**: Multi-stage attack sequences (e.g. `CS-CT-SEQ-001` Privilege Escalation $\rightarrow$ Persistence).
5. **Cloud Identity & Access Analysis**: Identifying wildcard IAM policies and dangerous privilege escalation rights.
6. **Cloud Security Baseline Deviations**: Detecting unapproved AWS regions, unauthorized principals, and defense impairment calls (`StopLogging`, `DeleteTrail`).
7. **Cloud Security Remediation Guidance**: Actionable remediation recommendations mapped to CIS AWS benchmarks and MITRE ATT&CK for Cloud.
8. **Independent Terraform Remediation Verification**: Re-evaluating remediated configurations with the exact same rule engine to mathematically prove fixes.
9. **Cloud Assessment History & Reports**: Tamper-evident deliverables export (JSON, HTML, CSV) and workspace-isolated scan history.

### 🚫 Intentional Non-Goals:
- **No General-Purpose SIEM** (no generic syslog or firewall ingestion).
- **No Enterprise SOC Management** (no shift rotations, SLA clocks, or ticketing queues).
- **No General DFIR Case Management** (no evidence chain-of-custody or forensic disk image acquisition).
- **No Complex Enterprise Hierarchy** (no departmental trees or role-approval workflows).
- **Priority**: Keep CloudSentry smaller, technically deeper, reliable, testable, and demonstrable.

---

## 🚀 9-Tab Technical Architecture & Navigation

The workbench is organized into 9 focused technical modules:

| Tab | Module | Description & Engineering Focus |
| :--- | :--- | :--- |
| **1** | **Overview** | Posture health metrics, critical weaknesses, active detections, and clear distinction between User Assessment and Synthetic Demo data. |
| **2** | **Terraform Scanner** | AST inspection supporting `.tf`, `.tf.json`, and `.zip` archives with line-range code evidence and remediation guidance. |
| **3** | **CloudTrail Investigator** | Normalized UTC audit events, active CloudTrail security alerts, chronological event stream, and raw JSON payload inspector. |
| **4** | **Detection Rules** | Dedicated Central Rule Catalog indexing all **24 rules** (17 Preventative IaC, 7 Detective CloudTrail) with MITRE ATT&CK mappings and detection logic. |
| **5** | **Baseline Analysis** | Configurable baseline profile tracking approved regions, authorized principals, and sensitive defense impairment APIs. |
| **6** | **Remediation & Verification** | Independent verification engine that re-evaluates remediated configurations with identical rules, proving fixes with unified diffs. |
| **7** | **Scan History & Reports** | Tamper-evident deliverables export (JSON, standalone HTML, CSV), SQLite scan history records, and clean technical finding triage. |
| **8** | **Demo Lab** | Isolated synthetic scenario laboratory featuring `Operation Exposed Cloud` and `CS-CT-SEQ-001` multi-stage attack sequence visualizer. |
| **9** | **About & Diagnostics** | Architecture explanation, technical interview talking points, local diagnostics, SQLite database metrics, and offline boundary verification. |

---

## 🔑 Core Technical Capabilities

### 1. 🏗️ Preventative Infrastructure Security Analysis (Terraform / HCL)
* **Real HCL AST Parsing**: Built on `python-hcl2` with brace-depth line tracking to pinpoint exact line spans (`L12-L28`).
* **Storage Security**: Detects public S3 ACLs, missing default server-side encryption (AES256/KMS), disabled bucket versioning, and missing or permissive S3 Public Access Blocks (`CS-TF-S3-001` through `005`).
* **Network Exposure**: Identifies Security Group rules exposing port 22 (SSH), port 3389 (RDP), or all-traffic ranges (`-1`) to `0.0.0.0/0` or `::/0` (`CS-TF-NET-001` through `003`).
* **Identity & Access Management (IAM)**: Flags full administrator wildcards (`Action: "*"` and `Resource: "*"`), broad service wildcards (`s3:*`), and privilege escalation rights (`CS-TF-IAM-001` through `004`).
* **Logging & Defense Posture**: Detects disabled CloudTrail logging, missing KMS Customer Managed Keys, and single-region logging gaps (`CS-TF-LOG-001` through `003`).
* **Dynamic Expression Quarantine**: Unresolved variables (`${var.x}`) are flagged explicitly as `status = UNKNOWN` rather than producing false assumptions.

### 2. 📜 AWS CloudTrail Investigation & UTC Normalization
* **Schema-Aware JSON Ingestion**: Supports single event objects, `{ "Records": [...] }` envelopes, or multi-file directory scans.
* **Timestamp Normalization**: Converts non-UTC and arbitrary offset timestamps into timezone-aware UTC datetime objects while preserving `file_order_index` for forensic integrity.
* **Identity Attribution**: Normalizes IAM users, AssumedRole ARNs, Federated credentials, and Root activity.

### 3. 🔍 Suspicious Activity & Attack Sequence Detection
* **Storage & Network Changes**: Detects `PutBucketPolicy` with `*` principals, public ACL additions, and `AuthorizeSecurityGroupIngress` exposing admin ports.
* **Multi-Stage Attack Sequences (`CS-CT-SEQ-001`)**: Correlates privilege escalation events (e.g. `AttachUserPolicy` with `AdministratorAccess`) followed by persistence credential creation (`CreateAccessKey`) for the **exact same principal** within a 60-minute window.
* **Baseline Deviation Analysis (`CS-CT-BASE-001`)**: Compares audit records against approved organizational regions, authorized users, and flags defense impairment calls (`StopLogging`, `DeleteTrail`).

### 4. 🔄 Remediation & Independent Rule-Based Verification
* **Zero Silent Mutation**: The original Terraform input is permanently preserved.
* **Re-Evaluation Engine**: The remediated configuration is evaluated using the **exact same rule engine**.
* **Verification Statuses**: Classifies fixes into `FIXED_VERIFIED`, `STILL_PRESENT`, `REGRESSION_DETECTED`, or `UNKNOWN`.
* **Proof of Fix**: Computes unified diffs highlighting exact configuration hardening.

### 5. 📑 Evidence-Backed Assessment Reports
* **JSON Export**: Complete, structured machine-readable assessment schema.
* **XSS-Safe HTML Report**: Self-contained, responsive report with dark theme styling, severity badges, and strict HTML sanitization against script injection.
* **CSV Export**: Machine-parsable flat export of findings and metadata.

---

## 📦 Project Structure

```
CloudSentry/
├── cloudsentry/
│   ├── core/              # Models, Enums (Severity, VerificationStatus), Exceptions
│   ├── terraform/         # AST parser, line mapper, preventative rule engine
│   │   └── rules/         # S3, Network, IAM, Logging security rules (17 rules)
│   ├── cloudtrail/        # JSON parser, UTC normalizer, identity extractor
│   ├── detection/         # Detective rule engine, sequence correlation, baseline
│   │   └── rules/         # S3 exposure, SG ingress, IAM elevation, sequences (7 rules)
│   ├── correlation/       # Preventative-detective evidence link engine
│   ├── remediation/       # Before-and-after re-evaluation & diff engine
│   ├── reporting/         # Structured JSON, CSV & injection-safe HTML generators
│   ├── rules_catalog.py   # Central catalog indexing all 24 rules
│   ├── db/                # SQLite workspace & finding lifecycle manager
│   └── cli.py             # Full-featured terminal interface & demo runner
├── scenarios/
│   └── operation_exposed_cloud/  # Signature vulnerable & remediated fixtures
├── app/
│   └── streamlit_app.py   # 9-tab interactive security workbench interface
├── tests/                 # 103 automated pytest test cases (100% passing)
├── docs/                  # Architecture, Threat Model, Rules, Testing, Interview Guide
├── pyproject.toml
└── requirements.txt
```

---

## 🛠️ Installation & Setup

CloudSentry requires **Python 3.10+** (tested on Python 3.14).

```bash
# 1. Clone repository
git clone https://github.com/omawachat07/CloudSentry.git
cd CloudSentry

# 2. Install dependencies
pip install -r requirements.txt
```

---

## 💻 Local Launch Instructions

### Option A: Interactive Streamlit Web UI
Launch the local web dashboard:
```bash
python -m streamlit run app/streamlit_app.py
```
Then open your browser to `http://localhost:8501`.

### Option B: Command-Line Interface (CLI)
Run the signature demonstration or scan custom files:
```bash
# Execute signature scenario with automatic report generation
python -m cloudsentry.cli demo

# Scan custom Terraform file or directory
python -m cloudsentry.cli scan-tf path/to/infrastructure.tf

# Scan custom CloudTrail JSON log
python -m cloudsentry.cli scan-ct path/to/cloudtrail.json
```

### Option C: Automated Pytest Suite
Execute all 103 test cases:
```bash
python -m pytest -v
```

---

## 🎯 Demonstration Scenario: "Operation Exposed Cloud"

CloudSentry includes an isolated synthetic attack scenario demonstrating a complete cloud attack and remediation lifecycle:

1. **Initial Access**: Attacker compromises developer credentials.
2. **Preventative Scan**: Detects 15 security weaknesses in `scenario_vulnerable.tf` (public S3, open SSH/RDP, unencrypted EBS, wildcard IAM policies).
3. **Detective Audit**: Parses 32 CloudTrail events, identifying public S3 exposure, open SG ingress, high-privilege IAM policy attachment, and defense impairment (`StopLogging`).
4. **Attack Correlation (`CS-CT-SEQ-001`)**: Correlates the `AttachUserPolicy` (`AdministratorAccess`) and `CreateAccessKey` events on user `contractor-dev` within 12 minutes (CRITICAL).
5. **Remediation & Verification**: Evaluates `scenario_remediated.tf`, verifying that all targeted findings are **FIXED_VERIFIED** with zero regressions.
6. **Deliverables Export**: Outputs JSON, standalone HTML, and CSV assessment packages.

---

## 🔒 Security Scope & Boundaries

* **Offline Evaluation**: CloudSentry is intentionally designed as an offline tool. It makes zero live AWS API calls and does not require credentials.
* **Static Analysis Scope**: Evaluates static HCL AST syntax. Dynamic external data sources or remote modules require inspecting compiled plan JSON.
* **Deterministic Verification**: Never marks a finding resolved merely because an action occurred; requires independent re-evaluation of the hardened code.

---

## 📖 Engineering Documentation

Comprehensive engineering specifications are located in `docs/`:

- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md): Protected assets, trust boundaries, threat scenarios, and mitigations.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): Component diagrams, module responsibilities, and data flows.
- [docs/RULE_CATALOG.md](docs/RULE_CATALOG.md): Complete specifications for all 14 preventative and 6 detective rules.
- [docs/TESTING.md](docs/TESTING.md): Pytest test fixtures, edge cases, and coverage results.
- [docs/EVALUATION.md](docs/EVALUATION.md): Signature demo metrics, false-positive tests, and empirical performance.
- [docs/INTERVIEW_GUIDE.md](docs/INTERVIEW_GUIDE.md): Technical interview defense questions, trade-offs, and rationale.

---

## 🔒 Security Scope & Limitations

* **Offline Evaluation**: CloudSentry is intentionally designed as an offline tool. It makes zero live AWS API calls and does not require credentials.
* **Static Analysis Scope**: Evaluates static HCL AST syntax. Dynamic external data sources or remote modules require inspecting compiled plan JSON.
* **Deterministic Verification**: Never marks a finding resolved merely because an action occurred; requires independent re-evaluation of the hardened code.
