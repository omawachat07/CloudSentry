# CloudSentry — Public Hosting Security Review

**Document Version:** 1.0.0  
**Target Release:** CloudSentry Public Product UX & Security Release  
**Scope:** Architecture, Data Flow, Session Isolation, Upload Protection, and Hosting Risk Assessment  

---

## 1. Executive Summary

This security review evaluates the architecture, input validation, session isolation, and operational risks associated with deploying CloudSentry as a publicly accessible web service (e.g. Streamlit Community Cloud or containerized web hosting).

CloudSentry was originally designed as an air-gapped, offline security workbench for single-user desktop assessment. To enable public deployment while protecting user privacy and preventing cross-tenant data leakage, CloudSentry v2.0 introduces **Hosted Public Mode**, featuring session-isolated in-memory database processing, defensive upload validation, strict size limits, and guaranteed temporary file cleanup.

---

## 2. Data Flow & Processing Lifecycle (Hosted Public Mode)

When configured with `CLOUDSENTRY_DEPLOYMENT_MODE=HOSTED_PUBLIC` (or `CLOUDSENTRY_MODE=HOSTED`), the application executes according to the following lifecycle:

```mermaid
flowchart TD
    User["Client Browser"] -->|1. HTTPS Upload (.tf, .json, .zip)| StreamlitServer["Streamlit Application Server"]
    StreamlitServer -->|2. Upload Security Validation| Validation["UploadSecurity Validator"]
    
    subgraph MemorySandbox ["Isolated Session Memory"]
        Validation -->|3. Validated Bytes| SessionDB["In-Memory SQLite (:memory:)"]
        SessionDB -->|4. Parsing & AST Evaluation| Analysis["Terraform & Detection Engines"]
        Analysis -->|5. In-Memory Results| SessionState["st.session_state (Isolated)"]
    end
    
    subgraph EphemeralStorage ["Guaranteed Ephemeral Temp"]
        Validation -->|Zip Archive Extraction| TempDir["session_temp_dir (try/finally)"]
        TempDir -->|Immediate Deletion| Cleaned["Storage Unlinked"]
    end
    
    SessionState -->|6. Render Results in DOM| User
    User -->|7. Close Tab / Session End| Discard["All Memory Discarded"]
```

### Key Architectural Controls:
1. **No Disk Persistence Across Sessions:** In Hosted Public Mode, `cloudsentry.db` on disk is never accessed. The application initializes an ephemeral in-memory SQLite database (`:memory:`) bound to `st.session_state.session_db`.
2. **Per-Visitor Isolation:** Each connecting browser receives a distinct Streamlit session with its own isolated database instance and findings state. Visitors cannot query, inspect, or modify records created by other concurrent or previous visitors.
3. **Session Termination Cleanup:** When a visitor disconnects, closes their browser tab, or clicks "Clear Active Assessment", all assessment records, findings, and temporary objects are immediately discarded from server memory.

---

## 3. Upload Safeguards & Defensive Protections

Because the service accepts user-uploaded files, strict defensive controls are enforced before parsing:

### 3.1 Extension Allowlist
CloudSentry permits only necessary formats:
* **Infrastructure as Code:** `.tf`, `.tf.json`
* **Project Modules:** `.zip`
* **CloudTrail Logs:** `.json`, `.jsonl`

All other extensions (`.exe`, `.sh`, `.py`, `.bin`, `.tfstate`, etc.) are rejected with an explicit `UploadSecurityError`.

### 3.2 File Size Limits
* **Local Mode:** 10 MB per file.
* **Hosted Public Mode:** 5 MB per file.
* **Uncompressed ZIP Limit:** 25 MB total extracted volume.
* **Archive File Count:** Maximum 100 entries per ZIP archive.

### 3.3 Executable Magic Header Rejection
Uploaded files are inspected for binary executable magic signatures prior to decoding or evaluation:
* Windows Portable Executable (PE / DLL / EXE): `b"MZ"`
* Linux Executable & Linkable Format (ELF): `b"\x7fELF"`
* Mach-O Binary (macOS / Universal): `b"\xca\xfe\xba\xbe"`, `b"\xfe\xed\xfa\xce"`, `b"\xcf\xfa\xed\xfe"`
* Executable Shell Shebangs: `b"#!"`

Any upload containing these signatures is rejected immediately.

### 3.4 Content Validation & Format Verification
* **Terraform Configurations (`.tf`):** Validated as valid UTF-8 text; null bytes (`\x00`) are rejected.
* **JSON Files (`.json`, `.tf.json`):** Verified for valid JSON structure prior to AST parsing.
* **Line-Delimited JSON (`.jsonl`):** Verified line-by-line for valid JSON syntax.

### 3.5 Archive Protection (Zip Slip & Zip Bomb)
Archive extraction enforces two critical safeguards:
1. **Path Traversal Protection:** Every entry in a `.zip` archive is inspected. If any filename contains directory traversal tokens (`..`, absolute paths `/` or `\`), extraction is aborted immediately.
2. **Zip Bomb Mitigation:** Archives with compression ratios exceeding safe thresholds (>25 MB uncompressed or >100 entries) are rejected before extraction begins.

### 3.6 Filename Sanitization
Filenames are passed through `sanitize_filename()`, which strips path traversal sequences, directory separators, null bytes, and control characters to prevent filesystem injection.

---

## 4. Temporary Storage Handling & Cleanup Guarantees

When archive extraction is necessary to parse multi-file Terraform modules, extraction occurs inside `session_temp_dir()`:
* Utilizes `tempfile.mkdtemp(prefix="cloudsentry_session_")`.
* Enclosed in Python `try ... finally` blocks to ensure complete directory deletion (`shutil.rmtree`) upon analysis completion or exception.
* Periodic garbage collection: `cleanup_abandoned_temp_dirs()` clears stale temporary folders older than 1 hour if an abnormal process termination occurs.

---

## 5. Rate Limiting & Denial of Service Considerations

1. **In-Application Rate Limiting:** `UploadRateLimiter` implements a sliding-window algorithm (default: 15 uploads per 60-second window per client identifier).
2. **Memory Quota:** In-memory SQLite instances are limited in lifespan to the active session. Memory allocations for uncompressed files are bounded by the 25 MB archive limit and 5 MB file size limit.
3. **Regex Avoidance:** CloudSentry evaluates Abstract Syntax Trees rather than recursive regular expressions, eliminating vulnerability to Regular Expression Denial of Service (ReDoS).

---

## 6. Authentication & Access Control Assumptions

### Deployment Without Authentication (Default Public Model)
When deployed to Streamlit Community Cloud without an authentication layer:
* **Anonymous Access:** Any visitor can access the interface and perform assessments.
* **Session Confidentiality:** A user's uploaded data is accessible only within their active HTTP session. Another anonymous visitor connecting simultaneously receives a separate, clean session without access to other sessions.
* **No Secret Storage:** Because CloudSentry operates strictly offline without AWS IAM credentials or API keys, there are no cloud credentials stored on the server to compromise.

---

## 7. Known Limitations & Residual Risks

While CloudSentry's architecture provides robust isolation, operators deploying to public networks must acknowledge the following residual risks:

1. **Shared Hosting Process Memory:** On multi-tenant platforms (e.g. standard Streamlit Community Cloud), all concurrent sessions execute within a single Python runtime process. While `st.session_state` provides application-level separation, process-level isolation is not enforced by Python itself.
2. **Server-Side File Transmission:** Although files are processed in memory and never persisted to permanent disk, files are transmitted from the user's browser to the hosted application server over the network. Users assessing confidential enterprise infrastructure must be authorized to transmit configurations to the hosting environment.
3. **No Dynamic Sandboxing:** HCL AST evaluation is performed using Python AST walkers. Although the parser does not execute arbitrary code, memory exhaustion remains possible if the hosting server is under heavy concurrent load.

---

## 8. Prerequisites for Production-Grade Enterprise Public Hosting

For deployment outside of a personal portfolio or proof-of-concept environment, the following infrastructure prerequisites should be implemented:

1. **Reverse Proxy & TLS Termination:** Deploy behind NGINX, Cloudflare, or AWS ALB with TLS 1.3 encryption and HTTP Strict Transport Security (HSTS).
2. **Edge Rate Limiting & WAF:** Implement Cloudflare or AWS WAF rate limiting on the `/upload` endpoints to prevent volumetric HTTP floods.
3. **Authentication Gateway:** Place an OpenID Connect (OIDC) or OAuth 2.0 authentication proxy (e.g. OAuth2 Proxy, Cloudflare Access, or Auth0) in front of the application for restricted organizational assessments.
4. **Containerized Process Isolation:** Run each user assessment inside an isolated, short-lived Docker container or microVM (e.g. AWS Fargate, Google Cloud Run, or Fly.io Machines) to achieve kernel-level boundary isolation.

---

## 9. Security Release Readiness Assessment

| Security Requirement | Status | Verification Reference |
| :--- | :--- | :--- |
| **7-Tab Task-Focused Navigation** | ✅ PASSED | `tests/test_public_release.py::test_public_release_navigation_and_tab_structure` |
| **Complete Removal of Internal UI Content** | ✅ PASSED | `tests/test_public_release.py::test_public_release_complete_absence_of_internal_content` |
| **Clean First-Use State** | ✅ PASSED | `tests/test_public_release.py::test_public_release_clean_first_use_overview` |
| **Hosted Mode In-Memory Isolation** | ✅ PASSED | `tests/test_public_release.py::test_hosted_public_mode_isolation` |
| **Upload File Size Enforcement** | ✅ PASSED | `tests/test_public_release.py::test_upload_security_size_limits` |
| **Executable & Extension Allowlist** | ✅ PASSED | `tests/test_public_release.py::test_upload_security_extension_and_magic_bytes_allowlist` |
| **Path Traversal & Zip Bomb Defense** | ✅ PASSED | `tests/test_public_release.py::test_upload_security_zip_traversal_and_bomb` |
| **Safe Temp Directory Lifecycle** | ✅ PASSED | `tests/test_public_release.py::test_safe_temp_dir_lifecycle` |
| **Full Regression Suite (120 Tests)** | ✅ PASSED | `pytest -q` (120/120 passing) |
| **Static Type Verification** | ✅ PASSED | `mypy --strict cloudsentry` (0 errors) |
| **Code Formatting & Linting** | ✅ PASSED | `ruff check` (0 errors) & `ruff format --check` (0 errors) |

**Conclusion:** CloudSentry v2.0 successfully meets all public release security criteria, defensive upload requirements, and session isolation specifications.
