# 🛡️ CloudSentry

> **Cloud Security Posture & Detection Analysis Platform**  
> *Portfolio Position: Project 4 of 9 | Domain: Cloud Security & Incident Response*  
> *Status: Fully Implemented & Production-Ready | 100% Offline & Local-First*

---

## 📌 Executive Summary

**CloudSentry** is an offline, local-first cloud security analysis and detection application. It provides security teams with an integrated workflow bridging **preventative Infrastructure-as-Code analysis (Terraform HCL)** and **runtime detective audit log investigation (AWS CloudTrail)**.

Unlike superficial dashboards with hardcoded findings, CloudSentry features genuine HCL Abstract Syntax Tree (AST) parsing, normalized UTC audit trail processing, multi-event attack sequence correlation, and independent, rule-based before-and-after remediation verification.

![CloudSentry Floating Cloud Overview](docs/screenshots/01_overview.png)

### 📸 Floating Cloud Interface Showcase

| View | Screen Capture | Description |
| :--- | :--- | :--- |
| **Tab 1: Executive Overview** | ![Overview](docs/screenshots/01_overview.png) | Floating KPI cards, preventative posture vs detective grid, MITRE attack timeline |
| **Tab 2: Terraform AST Scanner** | ![Terraform Scanner](docs/screenshots/02_terraform_scanner.png) | Severity/search filters, finding cards, dark syntax code evidence with line numbers |
| **Tab 4: Attack Sequence Detection** | ![Suspicious Detections](docs/screenshots/04_suspicious_detections.png) | Multi-stage correlation (T1098 / T1078.004) and supporting CloudTrail event attribution |
| **Tab 6: Remediation Verification** | ![Remediation Verification](docs/screenshots/06_remediation_verification.png) | 100% verified status cards and unified HCL diff proof-of-fix |

---

## 🚀 Key Capabilities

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
* **Verification Statuses**: Classifies fixes into `FIXED`, `STILL_PRESENT`, `PARTIALLY_REMEDIATED`, or `UNKNOWN`.
* **Proof of Fix**: Computes unified diffs highlighting exact configuration hardening.

### 5. 📑 Comprehensive Audit Reporting
* **JSON Export**: Complete, structured machine-readable assessment schema.
* **XSS-Safe HTML Report**: Self-contained, responsive report with CSS styling, severity badges, and strict HTML sanitization against script injection.

---

## 📦 Project Structure

```
CloudSentry/
├── cloudsentry/
│   ├── core/              # Models, Enums (Severity, VerificationStatus), Exceptions
│   ├── terraform/         # AST parser, line mapper, preventative rule engine
│   │   └── rules/         # S3, Network, IAM, Logging security rules
│   ├── cloudtrail/        # JSON parser, UTC normalizer, identity extractor
│   ├── detection/         # Detective rule engine, sequence correlation, baseline
│   │   └── rules/         # S3 exposure, SG ingress, IAM elevation, sequences
│   ├── correlation/       # Preventative-detective evidence link engine
│   ├── remediation/       # Before-and-after re-evaluation & diff engine
│   ├── reporting/         # Structured JSON & injection-safe HTML generators
│   └── cli.py             # Full-featured terminal interface & demo runner
├── scenarios/
│   └── operation_exposed_cloud/  # Signature vulnerable & remediated fixtures
├── app/
│   └── streamlit_app.py   # 7-tab interactive SOC analyst web interface
├── tests/                 # 48 automated pytest test cases (89% coverage)
├── docs/                  # Architecture, Threat Model, Rules, Testing, Interview Guide
├── pyproject.toml
└── requirements.txt
```

---

## 🛠️ Installation & Setup

CloudSentry requires **Python 3.10+** (tested on Python 3.14.8).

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
Execute all 48 test cases:
```bash
python -m pytest -v
python -m pytest --cov=cloudsentry --cov-report=term-missing
```

---

## 🎯 Signature Demonstration: "Operation Exposed Cloud"

CloudSentry includes an end-to-end synthetic scenario demonstrating a complete cloud attack and remediation lifecycle:

1. **Preventative Scan**: Detects 9 security weaknesses in `scenario_vulnerable.tf` (open SSH, public S3 bucket, missing encryption, missing versioning, missing public access block, full admin IAM policy, disabled CloudTrail, missing KMS CMK, disabled multi-region logging).
2. **Detective Audit**: Parses 7 CloudTrail events, identifying public S3 exposure, open SG ingress, high-privilege IAM policy attachment, and defense impairment (`StopLogging`).
3. **Attack Correlation**: Correlates the `AttachUserPolicy` and `CreateAccessKey` events on user `contractor-dev` within 12 minutes, triggering `CS-CT-SEQ-001` (CRITICAL).
4. **Remediation & Verification**: Evaluates `scenario_remediated.tf`, verifying that all 9 original findings are **FIXED** (100% resolution).
5. **Report Export**: Outputs `operation_exposed_cloud_report.json` and `operation_exposed_cloud_report.html`.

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
