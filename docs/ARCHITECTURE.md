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
| `cloudsentry.cli` | Standalone command-line interface for CI/CD and terminal execution. | `run_signature_demo`, `main` |
| `app.streamlit_app` | Interactive local SOC analyst web interface. | Streamlit 7-tab dashboard |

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
