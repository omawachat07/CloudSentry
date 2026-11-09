# CloudSentry — Premium Dark Design System Specification

**Application:** CloudSentry | Cloud Security Workbench  
**Version:** 2.0.0  
**Design Foundations:** Informed by VoltAgent, OpenDesign, and Floating UI  
**Default Theme:** Graphite-Dark Enterprise Security Architecture  
**Canonical Specification:** [`docs/design/DESIGN.md`](file:///C:/Cloudsentary/docs/design/DESIGN.md)  
**Token Definitions:** [`assets/brand/tokens.css`](file:///C:/Cloudsentary/assets/brand/tokens.css)  

---

## 1. Brand Identity & Visual Philosophy

CloudSentry is an offline, local-first cloud security posture and investigation workbench. Its visual identity balances technical density, forensic clarity, and a modern dark aesthetic suited for intensive SOC and cloud architecture assessment workflows.

### Core Principles
1. **Calm Precision (VoltAgent Philosophy)**:
   - Near-black graphite canvas (`#101010`) avoids jarring pure blacks while minimizing visual fatigue.
   - Restrained single primary accent: electric mint-green (`#00D992`) reserved exclusively for primary user interactions and focus states.
   - Clean, thin borders (`#3D3A39`, `#303030`) define layout structure without heavy drop-shadows.
2. **Deterministic Token System (OpenDesign Principles)**:
   - Reusable, semantic tokens defined in `assets/brand/tokens.css` act as the single source of truth across CSS and Python view logic.
   - Separation of concerns between structural canvas colors and contextual severity tokens.
3. **Elevated Contextual Layering (Floating UI Principles)**:
   - Interactive popovers, select dropdowns, and expanders use explicit elevated surfaces (`#222222`), high-contrast boundaries, collision-aware padding, and visible 2px keyboard focus outlines (`#2FD6A1`).
   - Smooth, accessible scrolling containers with styled trackbars.
4. **Information Integrity**:
   - Zero synthetic flourishes, sparkles, or artificial marketing claims.
   - High-contrast monospace formatting for resource addresses, IAM ARNs, CloudTrail event IDs, and HCL code blocks.

---

## 2. Token Architecture & Color Roles

All tokens are defined in [`assets/brand/tokens.css`](file:///C:/Cloudsentary/assets/brand/tokens.css).

### 2.1 Core Surfaces & Canvas

| Semantic Token | Hex Value | Purpose / Usage |
| :--- | :---: | :--- |
| `--cs-canvas` | `#101010` | Root application background; deep graphite foundation |
| `--cs-surface` | `#1A1A1A` | Primary cards, content panels, sidebar navigation container |
| `--cs-surface-raised`| `#222222` | Elevated cards, metric cells, active tab indicators, hover states |
| `--cs-surface-input` | `#232323` | Form text fields, select dropdowns, filter bars |
| `--cs-surface-code`  | `#141414` | Code and evidence inspection blocks |
| `--cs-border`        | `#3D3A39` | Standard structural boundaries, card borders, tab containers |
| `--cs-border-soft`   | `#303030` | Subtle internal card dividers, table row separators |
| `--cs-border-subtle` | `#262626` | Deep interior row lines |

### 2.2 Typography & Text Roles

| Semantic Token | Hex Value | Contrast on `#1A1A1A` | Contrast on `#101010` | Role |
| :--- | :---: | :---: | :---: | :--- |
| `--cs-text-strong` | `#FFFFFF` | **15.14:1** | **17.89:1** | Major headings, stat numbers, active states |
| `--cs-text`        | `#F2F2F2` | **13.41:1** | **15.84:1** | Body prose, table values, finding summaries |
| `--cs-text-secondary` | `#BDBDBD` | **8.18:1** | **9.67:1** | Labels, column headers, metadata tags |
| `--cs-text-muted`  | `#8B949E` | **4.76:1** | **5.62:1** | Timestamps, line spans, helper captions |

### 2.3 Interactive Brand Accent (Electric Mint)

| Semantic Token | Hex Value | Role |
| :--- | :---: | :--- |
| `--cs-accent` | `#00D992` | Primary action button background, status active pips |
| `--cs-accent-hover` | `#2FD6A1` | Button hover state, focus indicator ring |
| `--cs-accent-deep` | `#10B981` | Button pressed state, secondary accents |
| `--cs-accent-text` | `#052217` | High-contrast dark text on electric mint buttons (**11.41:1**) |
| `--cs-link` | `#64C7E8` | Interactive hyperlink elements (**9.82:1** on canvas) |
| `--cs-focus` | `#2FD6A1` | 2px focus ring for keyboard accessibility |

### 2.4 Semantic Severity & Finding Lifecycle Tokens

| Severity / State | Text | Background | Border | Contrast Ratio | Semantics |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **CRITICAL** | `#FF8888` | `#35191D` | `#7F333C` | **6.52:1** | Immediate exposure (public SSH/RDP, wildcard IAM, disabled audit trail) |
| **HIGH** | `#FFB86B` | `#332316` | `#87542A` | **7.57:1** | Direct security risk (public S3 ACL, missing encryption, unapproved policy) |
| **MEDIUM** | `#F4D06F` | `#302A17` | `#77642A` | **9.53:1** | Hardening defect (disabled versioning, missing KMS CMK, access key generation) |
| **LOW** | `#7DB8FF` | `#17283D` | `#365D88` | **6.34:1** | Contextual note, baseline drift, informational advisory |
| **INFORMATIONAL** | `#AAB8C8` | `#202A36` | `#36485C` | **6.68:1** | Advisory notes, scan headers, metadata tags |
| **VERIFIED FIXED** | `#59D8A8` | `#132D26` | `#1F5444` | **8.12:1** | Confirmed remediation verified via identical rule re-evaluation |
| **ACCEPTED RISK** | `#C2ADFF` | `#29213A` | `#544177` | **7.15:1** | Documented business acceptance / compensating control |
| **REOPENED** | `#FF9B74` | `#36231D` | `#804332` | **6.64:1** | Regressed finding failing subsequent scan verification |
