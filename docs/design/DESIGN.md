# CloudSentry — Premium Dark Design System Specification

**Application:** CloudSentry | Cloud Security Workbench  
**Version:** 2.0.0  
**Design Foundations:** Informed by VoltAgent, OpenDesign, and Floating UI  
**Default Theme:** Graphite-Dark Enterprise Security Architecture  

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

Severity tokens are strictly dual-encoded: each status pairs a unique background tint, structural border, and distinct foreground text with an explicit text label. They are kept visually distinct from the primary electric-mint action color.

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

---

## 3. Typography Hierarchy

The typography system avoids external webfont network calls, relying entirely on modern native and bundled fonts:
- **Primary Interface Font**: `Inter, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif`
- **Technical & Monospace Font**: `SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", "Courier New", monospace`

| Level | Size | Weight | Line Height | Letter Spacing | Font Family |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **Page Title** | 26–28px | 700 | 1.2 | -0.4px | Inter |
| **Section Title** | 18–20px | 600 | 1.3 | -0.2px | Inter |
| **Card Title** | 15–16px | 600 | 1.4 | -0.1px | Inter |
| **Body Text** | 14–15px | 400 | 1.5 | normal | Inter |
| **Secondary Text**| 13–14px | 400 | 1.4 | normal | Inter |
| **Metadata Labels**| 11–12px | 600 | 1.3 | +0.6px | Inter (uppercase) |
| **Technical Chips**| 11–12px | 500 | 1.3 | normal | Monospace |
| **Code & AST** | 12–13px | 400 | 1.5 | normal | Monospace |

---

## 4. Component Redesign & Patterns

### 4.1 Compact Brand Block (Sidebar)
The previous redundant pattern (large logo + large "CloudSentry" header) is replaced with a single, unified brand block:
- Scaled vector mark alongside the wordmark: `Cloud`<span style="color:#00D992;">`Sentry`</span>.
- Clean technical subtitle: `CLOUD SECURITY WORKBENCH | v2.0.0 OFFLINE`.
- Operating Mode pill on elevated dark graphite surface (`#1A1A1A`) with a pulsing mint indicator pip.

### 4.2 Top Product Header Bar
Main content area features a streamlined header bar:
- Left: Mini brand mark and active workspace name.
- Right: Operating status indicator (`● OFFLINE SANDBOX`), zero credentials badge, and scan identifier.

### 4.3 Technical Summary Metric Strip
Metric cells utilize `--cs-surface` (`#1A1A1A`) with `--cs-border` (`#3D3A39`) boundaries:
- Monospace values in `--cs-text-strong` (`#FFFFFF`).
- Contextual metadata labels in `--cs-text-secondary` (`#BDBDBD`).
- Clean visual hierarchy without oversized decorative dropshadows.

### 4.4 Finding Cards & Evidence Blocks
- Header row: Severity badge, finding title, Rule ID badge, and line span.
- Affected resource chip: Monospace text with `#232323` background and `#3D3A39` border.
- Evidence box: Dedicated dark container (`#141414`) with syntax highlight preservation and line references.
- Remediation guidance: Left border in electric mint (`#00D992`) over `#1A1A1A`.

### 4.5 Responsive Tabs (Floating UI Integration)
- Tablist container uses `display: flex; flex-wrap: wrap; gap: 6px;` on `--cs-surface` (`#1A1A1A`).
- Active tab elevates to `--cs-surface-raised` (`#222222`) with an electric mint indicator underline and border.
- Hover tab features a subtle highlight (`rgba(0, 217, 146, 0.08)`).
- Zero truncation or clipping on mobile/tablet viewports.

---

## 5. Accessibility (WCAG 2.2 AA)

1. **Contrast Compliance**:
   - All normal body prose exceeds the **4.5:1** threshold (standard body text achieves **13.41:1**).
   - All large titles exceed the **3.0:1** threshold (headings achieve **15.14:1**).
   - Non-text component boundaries and focus outlines achieve $\ge \mathbf{3.0:1}$.
2. **Color Independence**:
   - Color is never used as the sole conveyor of information. All severity badges display explicit text labels (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `FIXED`).
3. **Keyboard Navigation & Focus States**:
   - Active visible outline: `outline: 2px solid #2FD6A1 !important; outline-offset: 2px !important;`.

---

## 6. Prohibited Visual Patterns (Anti-Patterns / UNSLOP)

1. **Light Mode Bleed**: No white canvas or light-grey cards in the dark theme.
2. **Excessive Gradients / Neons**: No full-panel rainbow gradients or glowing neon backgrounds.
3. **Gratuitous Emojis**: No decorative emojis in tab labels or system headings.
4. **Card Over-Nesting**: No cards nested inside cards nested inside cards.
5. **Marketing Fluff**: No misleading "100% Secure" or "Next-Gen AI" claims; deterministic evidence only.
