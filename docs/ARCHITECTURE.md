# CloudSentry — Technical Architecture & Component Design

## 1. High-Level Component Architecture

CloudSentry is designed around a modular, decoupled Python architecture where preventative static analysis and detective runtime audit analysis converge into a correlation and verification pipeline.

```mermaid
graph TD
    subgraph Inputs
        TF_Files["Terraform Files (*.tf)"]
        CT_Logs["CloudTrail JSON Logs"]
        Base_Prof["Baseline Profile (*.json)"]
    end

    subgraph "Preventative Pipeline"
        TF_Parser["HCL Parser (python-hcl2)<br/>Line Indexer & AST Normalizer"]
        TF_Engine["Terraform Rule Engine"]
        TF_Rules["Storage, Network, IAM, Logging Rules"]
        TF_Findings["Preventative Findings"]
    end

    subgraph "Detective Pipeline"
        CT_Parser["CloudTrail Parser<br/>UTC Normalizer & Deduplicator"]
        CT_Engine["Detection Engine"]
        CT_Rules["Behavioral & Sequence Rules"]
        Base_Analyzer["Baseline Analyzer"]
        CT_Alerts["Runtime Detection Alerts"]
    end

    subgraph "Convergence & Verification"
        Correlator["Evidence Correlator<br/>(Resource & Identity Alignment)"]
        Verifier["Remediation Verifier<br/>(Diff & Same-Rule Re-evaluation)"]
        Reports["Reporting Engine<br/>(JSON & XSS-Safe HTML)"]
    end

    TF_Files --> TF_Parser
    TF_Parser --> TF_Engine
    TF_Rules --> TF_Engine
    TF_Engine --> TF_Findings

    CT_Logs --> CT_Parser
    CT_Parser --> CT_Engine
    CT_Parser --> Base_Analyzer
    CT_Rules --> CT_Engine
    Base_Prof --> Base_Analyzer
    CT_Engine --> CT_Alerts

    TF_Findings --> Correlator
    CT_Alerts --> Correlator
    Correlator --> Reports

    TF_Findings --> Verifier
    Verifier --> Reports
```

---

## 2. Module Responsibilities

| Module Path | Primary Responsibility | Key Classes / Functions |
| :--- | :--- | :--- |
| `cloudsentry.core` | Domain entities, enums, data contracts, and custom exceptions. | `TerraformFinding`, `CloudTrailRecord`, `DetectionAlert`, `Severity`, `VerificationStatus` |
| `cloudsentry.terraform` | Ingests HCL, normalizes AST, tracks line numbers, and executes preventative rules. | `TerraformParser`, `TerraformEngine`, `TerraformRule` |
| `cloudsentry.cloudtrail` | Parses CloudTrail JSON, converts timestamps to timezone-aware UTC, deduplicates events. | `CloudTrailParser`, `CloudTrailNormalizer`, `parse_timestamp_to_utc` |
| `cloudsentry.detection` | Detects suspicious single events, multi-stage attack sequences, and baseline deviations. | `DetectionEngine`, `PrivilegeEscalationThenPersistenceSequenceRule`, `BaselineAnalyzer` |
| `cloudsentry.correlation` | Performs strict identifier-based correlation between preventative findings and runtime alerts. | `FindingCorrelator` |
| `cloudsentry.remediation` | Compares original vs remediated configurations by re-running the exact same rules. | `RemediationVerifier` |
| `cloudsentry.reporting` | Generates schema-compliant JSON and standalone XSS-safe HTML reports. | `JSONReporter`, `HTMLReporter` |
| `cloudsentry.db` | Local SQLite database manager for isolated workspace scans and finding history. | `DatabaseManager`, `get_db` |
| `cloudsentry.rules_catalog` | Central registry indexing all 24 preventative and detective cloud security rules. | `RuleCatalog`, `CatalogRuleEntry` |
| `cloudsentry.cli` | Standalone command-line interface for CI/CD and terminal execution. | `run_signature_demo`, `main` |
| `app.streamlit_app` | Interactive local cloud security workbench interface. | Streamlit 9-tab workbench |

---

## 3. Nine-Project Portfolio Scope Boundaries

CloudSentry is **Project 04** in a larger nine-project cybersecurity engineering portfolio. It adheres strictly to focused cloud security responsibilities without overlapping other portfolio project domains:

- **Project 01 — TraceProof**: SOC operations, SIEM workflows and general detection engineering.
- **Project 02 — CaseTrace**: Digital forensics, evidence acquisition and general incident reconstruction.
- **Project 03 — PhishLens**: Email analysis, phishing detection, SPF, DKIM and DMARC investigation.
- **Project 04 — CloudSentry (Active Project)**: Local-First Cloud Security Assessment & Investigation Workbench (exclusive scope: Terraform IaC AST analysis, AWS CloudTrail audit logs, cloud IAM risks, cloud baseline deviations, remediation verification).
- **Project 05 — BinaryScope**: Reverse engineering, executable analysis, PE inspection and malware triage.
- **Project 06 — IntelGraph**: Threat intelligence enrichment, OSINT and indicator relationship graphs.
- **Project 07 — BountyPilot**: Web application penetration testing and vulnerability assessment.
- **Project 08 — ModelGuard**: AI application security and LLM red teaming.
- **Project 09 — DroidSleuth**: Android application and APK security analysis.

**Intentional Non-Goals for CloudSentry**:
- No generic SIEM or SOC ticketing pipelines (handled by TraceProof).
- No disk forensics or general DFIR acquisition (handled by CaseTrace).
- No malware reverse-engineering or PE inspection (handled by BinaryScope).
- No OSINT or external threat intel graphs (handled by IntelGraph).
- No web application DAST or API vulnerability scanning (handled by BountyPilot).
- No AI prompt injection red teaming (handled by ModelGuard).
- No enterprise bureaucracy or multi-user administration.
- Priority: Make CloudSentry smaller, technically deeper, reliable, testable and demonstrable.

---

## 3. Detailed Data Paths

### A. Terraform Analysis Path
1. **File Ingestion**: Analyst supplies `.tf` files.
2. **AST Generation**: `hcl2.loads()` parses the HCL syntax. Line boundaries (`line_start`, `line_end`) are computed by scanning matching block braces.
3. **Quotation & Type Normalization**: `clean_hcl_value()` strips redundant AST quote wrappers.
4. **Dynamic Expression Quarantine**: Values matching `${var.x}` or dynamic expressions are identified. Rules mark findings as `UNKNOWN` if values cannot be statically determined.
5. **Rule Execution**: 14 preventative rules inspect storage, network, IAM, and logging blocks.

### B. CloudTrail Analysis Path
1. **Payload Ingestion**: Supports single event objects, `{ "Records": [...] }` files, or multi-file lists.
2. **Event Deduplication**: Deduplicates records matching identical `eventID` values.
3. **UTC Normalization**: Converts non-UTC and arbitrary offset timestamps into standard timezone-aware UTC datetimes. Preserves `file_order_index` for traceability.
4. **Detection Evaluation**:
   - Single-event heuristics (e.g. `PutBucketPolicy` with `*` principal, `AuthorizeSecurityGroupIngress` with `0.0.0.0/0` on port 22).
   - Sequence rules (Privilege escalation event followed by `CreateAccessKey` for the identical principal within 60 minutes).
   - Baseline deviations (unapproved regions or sensitive calls like `StopLogging`).

### C. Remediation Verification Path
1. The analyst provides the remediated configuration.
2. **Preservation**: The original configuration remains untouched.
3. **Independent Re-evaluation**: The remediated configuration is parsed and evaluated by the **exact same** `TerraformEngine`.
4. **Comparison**:
   - Cleared finding $\rightarrow$ `FIXED`.
   - Remaining finding $\rightarrow$ `STILL_PRESENT`.
   - Partial fixes on same resource $\rightarrow$ `PARTIALLY_REMEDIATED`.
   - Unresolved variables $\rightarrow$ `UNKNOWN`.
5. **Proof of Fix**: Computes unified diff showing exact remediated code lines.
