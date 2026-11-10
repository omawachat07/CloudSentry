# CloudSentry — Technical Interview Guide & Defense Playbook

This guide prepares the author to defend the architectural, engineering, and security design choices in CloudSentry during rigorous technical and SOC/Cloud Security interviews.

---

## 1. Core Technical Concepts

### Why Bridge Preventative (IaC) and Detective (Logs)?
* **The Problem**: Static analysis tools (like tfsec, checkov) identify potential risk before deployment, but lack operational context on whether a misconfiguration is being actively targeted. Conversely, runtime SIEMs detect alerts after exposure, often disconnected from the underlying Terraform codebase responsible for it.
* **The Solution**: CloudSentry correlates preventative posture weaknesses with runtime audit evidence. An analyst can see: *"This S3 bucket was deployed with public ACL in Terraform (`CS-TF-S3-001`), and 15 minutes ago, `contractor-dev` called `PutBucketPolicy` with `*` (`CS-CT-S3-001`)."*

### Why Not Use Simple Regex Matching for Terraform?
* **Fragility**: Regex cannot reliably track nested blocks, brace depths, or understand comments.
* **Solution in CloudSentry**: We parse HCL into an Abstract Syntax Tree (AST) using `python-hcl2` and pair it with a line-tracking brace scanner. This preserves semantic meaning while tracking exact line spans (`line_start`, `line_end`).

---

## 2. Key Design Decisions

### 1. Handling Dynamic Expressions and Unknowns
* **Question**: How does CloudSentry handle unresolved variables, like `acl = "${var.bucket_acl}"`?
* **Answer**: We explicitly flag unresolved expressions and mark the finding with `status = EvaluationStatus.UNKNOWN`. We never assume that an unresolved variable is either secure or insecure. In the remediation verification engine, if a remediated resource relies on an unresolved dynamic value, its verification status remains `UNKNOWN`, never falsely marked `FIXED`.

### 2. CloudTrail Timestamp Normalization
* **Question**: Why can't CloudTrail event arrival order be trusted?
* **Answer**: CloudTrail files delivered to S3 can arrive out of order, across multiple regions, or spanning multiple API partitions. CloudSentry:
  1. Parses all timestamps into standard timezone-aware UTC datetime objects.
  2. Retains the original ingestion index (`file_order_index`) for complete audit traceability.
  3. Sorts records chronologically before feeding them into stateful detection engines.

### 3. Remediation Verification
* **Question**: How do you prove a finding was fixed without modifying original files?
* **Answer**: The analyst never alters the original configuration. The remediated configuration is processed by the **exact same rule engine and AST pipeline**. If the targeted `rule_id` is absent in the new evaluation, it is marked `FIXED`. If other findings remain on that resource, it is marked `PARTIALLY_REMEDIATED`.

---

## 3. Likely Technical Interview Questions & Defensible Answers

### Q1: "How does CloudSentry detect multi-stage attacks in CloudTrail?"
> **Answer**:  
> "We implement sequence detection rules like `CS-CT-SEQ-001`. A single `CreateAccessKey` event is not necessarily an incident—it is a routine administrative task. However, when an `AttachUserPolicy` or `PutUserPolicy` event grants elevated permissions to an identity, and that **exact same identity** generates a persistent access key within a 60-minute window, the correlation engine flags a critical multi-stage sequence (Privilege Escalation $\rightarrow$ Lateral Persistence). We require identity matching and strict chronological ordering to prevent false positives."

### Q2: "Why did you build an offline tool instead of using live AWS boto3 calls?"
> **Answer**:  
> "Offline, local-first analysis is critical for repeatable, deterministic testing, safe candidate evaluation, and sovereign security investigations where external cloud connectivity is restricted. It ensures zero risk of accidental infrastructure destruction (`terraform destroy`), zero risk of credential leakage, and guarantees 100% reproducible pytest suites without mocking network flakes or rate limits."

### Q3: "What prevents HTML injection or XSS in your generated reports?"
> **Answer**:  
> "Audit logs frequently contain attacker-controlled input—such as HTTP User-Agent strings, resource names, or policy statements with embedded scripts. In `HTMLReporter`, all text interpolation goes through `html.escape()`. Our test suite includes a dedicated test (`test_html_reporting_escapes_xss`) verifying that malicious payloads like `<script>alert(1)</script>` are escaped to `&lt;script&gt;`."

### Q4: "What are the known limitations of your Terraform parser?"
> **Answer**:  
> "Because CloudSentry operates statically without executing `terraform init`, it does not resolve remote Terraform modules, dynamic external data sources, or remote backend state. In production, this can be complemented by inspecting Terraform plan JSON (`terraform show -json`)."

### Q5: "Where does CloudSentry fit in your broader cybersecurity portfolio, and what are its boundaries?"
> **Answer**:  
> "CloudSentry is **Project 04** in a larger nine-project cybersecurity engineering portfolio. Each project has a strict, non-overlapping scope:
> - **Project 01 (TraceProof)** handles general SOC operations, SIEM workflows, and generic log pipelines.
> - **Project 02 (CaseTrace)** handles digital forensics, disk acquisition, and general DFIR case reconstruction.
> - **Project 03 (PhishLens)** handles email security, phishing detection, and SPF/DKIM/DMARC analysis.
> - **Project 04 (CloudSentry)** is strictly focused on **AWS Cloud Security Assessment and Investigation Workbench**—specifically Terraform IaC AST analysis, CloudTrail audit log investigation, IAM risk evaluation, and independent remediation verification.
> - **Projects 05–09** cover Binary Reverse Engineering (BinaryScope), OSINT/Threat Intel (IntelGraph), Web AppSec (BountyPilot), AI Security (ModelGuard), and Android APK Security (DroidSleuth).
> CloudSentry strictly respects these boundaries to maximize technical depth and avoid superficial feature creep."

### Q6: "Why doesn't CloudSentry include enterprise ticketing, team assignments, or complex approval workflows?"
> **Answer**:  
> "CloudSentry is an engineering assessment and investigation tool, not an administrative HR platform. Adding pseudo-enterprise features like ticket assignments, department trees, or multi-user approval queues adds cosmetic bulk without demonstrating cybersecurity engineering competence. Instead, CloudSentry prioritizes engineering depth: AST-level static parsing, fault-tolerant UTC audit normalization, sliding-window sequence correlation, and mathematically proving remediation fixes with automated regression testing."
