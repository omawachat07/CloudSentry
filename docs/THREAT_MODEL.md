# CloudSentry — Threat Model & Security Architecture

## 1. System Identity & Mission
CloudSentry is an offline, local-first cloud security posture and detection investigation engine. It bridges preventative Infrastructure-as-Code (Terraform/HCL) analysis with runtime audit log (AWS CloudTrail) behavioral detection, providing rigorous before-and-after remediation verification without requiring live cloud credentials or external network connectivity.

---

## 2. Protected Assets
The primary assets CloudSentry safeguards and processes include:
1. **Analyst Workstation Integrity**: Ensuring untrusted Terraform files and CloudTrail JSON payloads cannot execute arbitrary code or compromise the analyst machine.
2. **Infrastructure Configurations (HCL Source Code)**: Preserving the provenance, confidentiality, and integrity of ingested Terraform templates without accidental modification.
3. **Audit Trails & Evidence Provenance**: Maintaining raw event records and exact timestamps without hallucination, fabrication, or silent mutation.
4. **Assessment Reports (JSON & HTML)**: Preventing cross-site scripting (XSS) and injection attacks when rendering untrusted audit logs or user-supplied configuration values into reports.

---

## 3. Trust Boundaries

```
[ Untrusted External Inputs ]
  - Arbitrary .tf files
  - Untrusted CloudTrail JSON files
  - User-supplied baseline JSON
              |
              v (Input Validation & Schema Normalization Boundary)
[ CloudSentry Local Sandbox ]
  - Parser Isolation (python-hcl2, json)
  - AST Validation & Dynamic Expression Quarantine
  - UTC Normalization & Event Deduplication
              |
              v (Internal Analysis Boundary)
[ Detection & Verification Core ]
  - Terraform Rule Engine
  - CloudTrail Behavioral & Sequence Engine
  - Remediation Diff & Re-evaluation Engine
              |
              v (Output Rendering Boundary)
[ Analyst Presentation Layer ]
  - HTML Escaped Reports (Zero XSS)
  - Streamlit Local UI (No Public Exposure)
  - Deterministic JSON Export
```

---

## 4. Threat Scenarios & Mitigations

### Threat Scenario 1: Malicious Code Execution via Terraform HCL
* **Threat**: An attacker embeds malicious code, shell commands, or external provider plugins inside a submitted Terraform `.tf` file.
* **Mitigation**: CloudSentry strictly parses HCL into an Abstract Syntax Tree (AST) using `python-hcl2`. It **never** invokes `terraform init`, `terraform apply`, or any shell subprocess on untrusted files.

### Threat Scenario 2: Cross-Site Scripting (XSS) via CloudTrail Logs
* **Threat**: Malicious payloads placed inside CloudTrail `userAgent`, `userName`, or `requestParameters` (e.g. `<script>alert(1)</script>`) attempting to execute script in the analyst's browser during report inspection.
* **Mitigation**: All rendered outputs in `HTMLReporter` pass through `html.escape()`. Untrusted text is strictly sanitized, preventing script injection.

### Threat Scenario 3: Memory Exhaustion or Denial of Service via Malformed Logs
* **Threat**: Giant or circularly referenced JSON files designed to crash the parser or consume all host memory.
* **Mitigation**: CloudSentry streaming/chunked parsing with size checks, strict JSON schema validation, and immediate exception handling via `CloudTrailParseError`.

### Threat Scenario 4: Credential Theft / Accidental AWS Leakage
* **Threat**: Real AWS access keys or tokens leaking into analysis runs or uploaded configurations.
* **Mitigation**: CloudSentry is 100% offline. It makes zero AWS API requests, stores no AWS keys, and strips sensitive fields when generating logs.

---

## 5. Security Assumptions & Residual Risks

### Security Assumptions
- The analyst workstation is trusted and running a supported Python 3.10+ interpreter.
- File system access controls on `C:\CloudSentry Project` prevent unauthorized external tampering with baseline profiles or output reports.

### Residual Risks
- **Static HCL Visibility**: CloudSentry evaluates static AST configurations. If a resource uses unresolved variables (`${var.x}`) or remote dynamic data sources, CloudSentry marks the finding as `UNKNOWN` rather than guessing.
- **Sample Coverage**: Behavioral detections depend entirely on the events present in the supplied CloudTrail logs.
