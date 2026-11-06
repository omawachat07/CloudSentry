# CloudSentry — Design System & Engineering UX Specification

## 1. Product Identity & Purpose

**CloudSentry** is a local-first cloud security posture and infrastructure assessment workbench. It enables security engineers and cloud architects to evaluate Infrastructure-as-Code (Terraform HCL) pre-deployment misconfigurations alongside observed runtime audit activity (AWS CloudTrail).

### Core Brand Attributes
- **Technical Rigor**: Information-dense, deterministic, evidence-backed evaluation without synthetic fluff or decorative AI clichés.
- **Calm Clarity**: Restrained palette, balanced visual hierarchy, structured tabular data, and high-contrast typography.
- **Defensive Engineering**: Clear distinction between static configuration risk (preventative) and observed account events (detective).
- **Zero Live Exposure**: 100% offline parsing sandbox making zero live AWS API calls.

---

## 2. Color System & Design Tokens

The CloudSentry design system uses a deliberate, calm palette tailored for extended SOC and security audit sessions. Bright neon accents, high-contrast saturated gradients, and AI sparkle effects are strictly prohibited.

### Surface & Typography Tokens

| Token | Hex Value | Role / Usage | Contrast Ratio (vs Canvas/Surface) |
| :--- | :--- | :--- | :--- |
| `--canvas` | `#F1F5F8` | Main application background canvas | Base surface |
| `--surface` | `#FFFFFF` | Primary cards, content panels, work surfaces | > 1.1:1 vs canvas |
| `--surface-secondary` | `#E9F0F4` | Inactive tabs, nested metadata rows, chips | 1.15:1 vs canvas |
| `--sidebar-bg` | `#142B40` | Persistent navigation and scope context | 12.8:1 vs `#FFFFFF` |
| `--sidebar-active` | `#23445B` | Active navigation items & scenario highlights | 8.9:1 vs `#FFFFFF` |
| `--sidebar-border` | `#1C3A54` | Sidebar section divider | Subtle separation |
| `--brand-primary` | `#167887` | Primary action buttons, active indicator lines | 4.8:1 (WCAG AA compliant) |
| `--brand-hover` | `#116472` | Button hover and pressed states | 6.2:1 (WCAG AA compliant) |
| `--text-main` | `#1C2B38` | Headings, primary labels, table records | 13.6:1 (WCAG AAA compliant) |
| `--text-secondary` | `#657786` | Explanations, descriptive subheadings | 5.1:1 (WCAG AA compliant) |
| `--text-muted` | `#8795A1` | Metadata, line ranges, secondary timestamps | 3.2:1 (large text / metadata) |
| `--border` | `#D9E2E8` | Panel borders, table borders, dividers | Structural boundary |
| `--border-subtle` | `#E2EBF0` | Internal list item borders | Subtle separation |

### Status & Severity Tokens (Dual-Encoded: Background, Border & Label)

| Severity / State | Foreground | Background | Border | Semantics |
| :--- | :--- | :--- | :--- | :--- |
| **CRITICAL** | `#A63838` | `#FDF2F2` | `#F0CDCD` | Immediate exposure (public SSH/RDP, wildcard IAM, disabled audit trail) |
| **HIGH** | `#B65C42` | `#FDF5F2` | `#F3D2C8` | Direct security risk (public S3 ACL, missing encryption, unapproved policy) |
| **MEDIUM** | `#A67A32` | `#FDF9F0` | `#ECDDBF` | Hardening defect (disabled versioning, missing KMS CMK, access key generation) |
| **INFORMATIONAL / LOW** | `#3E6E91` | `#F0F6FA` | `#C8DCE8` | Contextual note, baseline drift, informational advisory |
| **VERIFIED FIXED** | `#36745B` | `#F0F8F4` | `#C2E2D3` | Confirmed remediation verified via identical rule re-evaluation |

---

## 3. Typography & Technical Formatting

Typography is divided into functional reading layers: **prose** for explanations, and **monospace** for unambiguous technical identifiers.

### Font Families
- **Interface & Prose Text**: `"IBM Plex Sans"`, `"Source Sans 3"`, `-apple-system`, `BlinkMacSystemFont`, `"Segoe UI"`, `Roboto`, `sans-serif`.
- **Technical Identifiers & Code**: `"IBM Plex Mono"`, `ui-monospace`, `SFMono-Regular`, `"SF Mono"`, `Menlo`, `Consolas`, `monospace`.

### Technical Identifier Conventions
The following elements **must always** be rendered in `IBM Plex Mono` with distinct technical badge styling (`.tech-tag` or `<code>`):
- AWS Resource Types (`aws_s3_bucket`, `aws_security_group`, `aws_cloudtrail`)
- Resource Addresses (`aws_s3_bucket.financial_records`)
- Rule Identifiers (`CS-TF-NET-001`, `CS-CT-SEQ-001`, `CS-CT-BASE-001`)
- AWS Account IDs (`123456789012`) and Regions (`us-east-1`, `eu-west-1`)
- IAM ARNs (`arn:aws:iam::123456789012:user/contractor-dev`)
- CloudTrail Event Names (`AttachUserPolicy`, `CreateAccessKey`, `StopLogging`)
- Event IDs (`c5a01bc1-1005-44bb-9005-abcdef000005`)
- Exact Source File and Line Spans (`scenario_vulnerable.tf:L34-L52`)

---

## 4. Spacing & Layout Architecture

The layout employs an 8px grid system with restrained padding to optimize screen real estate for technical analysis:

- **Micro Spacing**: `4px`, `8px`, `12px` (badges, tag spacing, intra-card margins)
- **Component Spacing**: `16px`, `20px` (card internal padding, form rows)
- **Section Spacing**: `24px` (inter-panel gaps, tab gutters)
- **Corner Radii**: Minimal `3px`–`6px` borders. Rounded "bubble" shapes (`16px`–`24px`) are prohibited.

---

## 5. Component Patterns

### A. Technical Summary Metric Strip
Replaces flashy "KPI cards" with a dense, structured operational status strip:
- Displays exact counts alongside denominators (e.g. `3 of 9 total findings`).
- Monospace values for immediate numeric scanning.
- Muted contextual description clarifying the scope of each count.

### B. Finding Cards (Terraform & Posture)
- **Top Row**: Severity badge (`CRITICAL`, `HIGH`, etc.), finding title, Rule ID chip, and Line span chip.
- **Sub-header**: Monospace affected resource address and source file.
- **Policy Statement**: Plain text explanation of the security risk.
- **Evidence Block**: High-contrast syntax container (`#0F1722`) highlighting the exact offending configuration block.
- **Remediation Guidance**: Left-bordered guidance container detailing specific corrective actions.

### C. CloudTrail Audit Stream Table
- Chronological, UTC-normalized table.
- Monospace formatting for timestamps, event names, principals, and event IDs.
- Dedicated raw JSON payload inspector for forensic investigation.

### D. Attack Sequence Flow
- Numbered chronological stage indicators (`1`, `2`, `3`) mapped directly to MITRE ATT&CK techniques (`T1098`, `T1078.004`).
- Principal continuity indicators tying multiple events to a single compromised actor.

### E. Remediation Verification & Proof-of-Fix Diff
- Dual-run verification cards highlighting `[FIXED]`, `[STILL_PRESENT]`, or `[PARTIALLY_REMEDIATED]`.
- Unified configuration diff viewer contrasting original vulnerable HCL with hardened remediated HCL.

---

## 6. Prohibited Visual Patterns (Anti-Patterns / UNSLOP)

To maintain an authentic engineering identity, the following patterns are forbidden:
1. **Decorative Emojis**: No emojis in titles, headers, navigation tabs, or buttons (e.g., no 🛡️, 🚀, ⚡, 🔍, 🏗️, 📋).
2. **AI Tropes**: No sparkle, robot, magic-wand, or brain icons.
3. **Gratuitous Gradients**: No bright radial glows, neon cyan headers, or oversized decorative drop-shadows.
4. **Inflated Marketing Claims**: No slogans like "Next-Gen AI Autonomous Protection" or "100% Hacker-Proof Defense".
5. **Fabricated Metrics**: No placeholder charts, arbitrary health dials, or fake cloud cost estimates.
6. **Card Overuse**: Content is structured in functional work surfaces rather than nesting cards within cards.

---

## 7. Responsive Behavior

| Breakpoint | Target Viewport | Layout Adaptations |
| :--- | :--- | :--- |
| **Desktop** | `1400 × 900` | Full dual-column correlation grid; horizontal 5-cell metric strip; multi-column filters. |
| **Tablet** | `820 × 1080` | Two-column metric strip wrapping; full-width finding cards; horizontally scrollable tables. |
| **Mobile** | `390 × 844` | Collapsible sidebar; single-column stacked metric cells; touch-friendly 44px hit targets. |

---

## 8. Accessibility (WCAG 2.1 AA)

- **Color Independence**: Severity is never communicated by color alone; every status badge includes an explicit textual label (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `FIXED`).
- **Contrast**: All body text maintains $\ge 4.5:1$ contrast against surfaces; headings and large numeric indicators maintain $\ge 7:1$ contrast.
- **Focus States**: Visible outline indicators on interactive elements during keyboard navigation.
