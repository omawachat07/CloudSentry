# CloudSentry — Real Manual Test Findings & Detection Accuracy Fixes (Report 01)

**Project:** CloudSentry (Project 04 — Cloud Security Assessment & Investigation Workbench)  
**Date:** November 11, 2026  
**Status:** All Defects Remediated, Catalog Aligned, 148 Unit & Regression Tests Passing  
**Engine Compliance:** 17 Preventative IaC Rules, 7 Detective CloudTrail Rules (24 Rules Total)  
**Verification Suite:** `tests/test_accuracy_regressions.py` (25 Dedicated Regression Tests)

---

## Executive Summary

During hands-on manual assessment and UI testing with real-world and synthetic CloudTrail audit logs, several parsing, schema validation, rule attribution, and ID consistency defects were observed. These defects degraded assessment accuracy by silently replacing corrupt timestamps with the Unix epoch (`1970-01-01`), misidentifying metadata JSON as a CloudTrail event, dropping valid public S3 bucket policies formatted as strings or URL-encoded payloads, omitting dedicated `StopLogging` alerts from the default engine, fabricating misleading caller identifiers such as `Unknown:IAMUser`, and mismatching IAM rule numbering between documentation and code.

This document details the root cause, implemented fix, before/after behavior, and regression test validation for each of the 7 identified issues.

---

## 1. Issue 1 — Invalid CloudTrail Timestamps

### Observed Defect
When a CloudTrail event payload contained an invalid timestamp string (e.g. `"eventTime": "not-a-timestamp"`), the parser silently caught the exception and assigned:
```python
event_time = datetime.fromtimestamp(0, tz=timezone.utc)  # 1970-01-01 00:00:00 UTC
```
This fabricated arbitrary historic dates, corrupted chronological event ordering, and led to erroneous sequence correlation or baseline anomaly misclassifications.

### Root Cause
`cloudsentry/cloudtrail/parser.py` line 151 defaulted any timestamp parse failure to epoch 0 instead of treating timestamp availability as optional and recording validation warnings. Furthermore, `CloudTrailRecord.event_time` was typed strictly as non-null `datetime`.

### Implemented Fix
1. **Model Update (`cloudsentry/core/models.py`)**:
   - `event_time: Optional[datetime] = None`
   - `event_time_raw: Optional[str] = None` (preserves original raw string)
   - `timestamp_valid: bool = True` (explicit validity flag)
   - `timestamp_error: Optional[str] = None` (recorded parsing error)
2. **Parser Update (`cloudsentry/cloudtrail/parser.py`)**:
   - `parse_timestamp_to_utc()` raises `ValueError` on empty, missing, or malformed strings; never fabricates epoch.
   - `_normalize_records()` catches exceptions, sets `event_time=None`, `timestamp_valid=False`, increments `invalid_timestamp_count`, and appends an explicit warning to `last_parse_warnings`.
   - `sort_chronologically()` safely places records with `None` timestamps at the end of the timeline without throwing `TypeError`.
   - `filter_records()` safely skips records missing valid timestamps when time bounds (`time_start` / `time_end`) are specified.
3. **Sequence Exemption (`cloudsentry/detection/rules/sequence_rules.py`)**:
   - `PrivilegeEscalationThenPersistenceSequenceRule` strictly filters `r.timestamp_valid and r.event_time is not None`, preventing corrupted timestamps from erroneously correlating.

### Before vs. After Behavior
- **Before:** `"eventTime": "not-a-timestamp"` $\rightarrow$ normalized to `1970-01-01 00:00:00 UTC`.
- **After:** `"eventTime": "not-a-timestamp"` $\rightarrow$ `event_time = None`, `timestamp_valid = False`, `event_time_raw = "not-a-timestamp"`, warning recorded, event excluded from time-window correlations.

### Regression Tests
- `test_issue1_invalid_timestamp_string_never_converts_to_epoch`
- `test_issue1_missing_timestamp_attribute`
- `test_issue1_parse_timestamp_to_utc_exceptions`
- `test_issue1_valid_utc_and_offsets`
- `test_issue1_invalid_timestamp_excluded_from_sequence_correlation`

---

## 2. Issue 2 — CloudTrail JSON Schema Validation & Unsupported File Rejection

### Observed Defect
When `expected_results.json` (or any generic JSON file) was uploaded to the CloudTrail investigator, the parser treated it as a single CloudTrail record object, creating an event with `eventName="unknown"` and epoch timestamp `1970-01-01`.

### Root Cause
`CloudTrailParser.parse_string()` assumed any top-level JSON dict without a `"Records"` key was a single CloudTrail event object (`raw_records = [data]`) without validating standard CloudTrail markers.

### Implemented Fix
1. **Schema Validation Gate (`is_recognizable_cloudtrail_event`)**:
   Requires a valid, non-empty `eventName` string and at least one standard CloudTrail event marker:
   `{"eventSource", "eventVersion", "userIdentity", "awsRegion", "eventTime", "eventID", "requestParameters", "responseElements"}`.
2. **Explicit Rejection**:
   If a JSON object, JSON array, or JSON Lines file contains no recognizable CloudTrail event records, the parser immediately raises:
   ```
   CloudTrailParseError: "No valid CloudTrail event records found. Please upload a standard CloudTrail export or supported JSONL event file."
   ```
3. **File Relocation**:
   `samples/manual/operation_exposed_cloud/expected_results.json` was relocated to `docs/metadata/expected_checks.json` to prevent operator confusion during manual test walkthroughs.

### Before vs. After Behavior
- **Before:** Generic JSON parsed as `eventName="unknown"`, `eventTime=1970-01-01 00:00:00`.
- **After:** Immediately rejected with clear error: `"No valid CloudTrail event records found. Please upload a standard CloudTrail export or supported JSONL event file."`

### Regression Tests
- `test_issue2_reject_expected_checks_metadata_file`
- `test_issue2_reject_generic_json_object`
- `test_issue2_reject_generic_json_array`
- `test_issue2_reject_generic_jsonl`
- `test_issue2_accept_valid_cloudtrail_event`

---

## 3. Issue 3 — S3 Public Bucket Policy Detection (`CS-CT-S3-001`)

### Observed Defect
`CS-CT-S3-001` failed to detect public bucket policies when:
1. `requestParameters` used `policy`, `Policy`, `BucketPolicy`, or inline `Statement` instead of `bucketPolicy`.
2. The policy document was passed as a raw JSON string or a URL-encoded JSON string (standard in AWS CloudTrail exports).
3. The principal was formatted as `{"AWS": ["*"]}` or `["*"]`.
Additionally, the rule risked false-positive alerts on private policies if not strictly checking `Effect == "Allow"`.

### Root Cause
`S3PublicExposureActivityRule.evaluate()` only checked `params.get("bucketPolicy")`, did not unquote URL encoding, and only matched `p == "*"` or `p.get("AWS") == "*"`.

### Implemented Fix
1. **Multi-Representation Extraction (`_extract_policy_dict`)**:
   Inspects `bucketPolicy`, `policy`, `Policy`, `BucketPolicy`, or top-level `Statement`. Handles dicts, standard JSON strings, and URL-encoded strings via `urllib.parse.unquote()`.
2. **Comprehensive Wildcard Matcher (`_is_wildcard_principal`)**:
   Supports `*`, `["*"]`, `{"AWS": "*"}`, and `{"AWS": ["*"]}`.
3. **Strict Negative Conditions**:
   Requires `Effect == "Allow"`. Ignores policies with `Effect: "Deny"` or private ARNs (e.g. `arn:aws:iam::123456789012:root`). Does not trigger if policy data is missing or malformed.
4. **Evidence & Attribution**:
   Sets `supporting_event_ids=[r.event_id]`, `affected_resources=[bucket_name]`, and adapts confidence if principal identity is unavailable.

### Before vs. After Behavior
- **Before:** URL-encoded policy strings or `policy` key silently bypassed detection.
- **After:** Confirmed public permissions detected across all standard CloudTrail serialization formats; private policies produce zero false positives.

### Regression Tests
- `test_issue3_s3_public_exposure_dict_policy`
- `test_issue3_s3_public_exposure_json_string_and_aws_wildcard`
- `test_issue3_s3_public_exposure_url_encoded_policy`
- `test_issue3_s3_private_policy_negative`
- `test_issue3_s3_deny_effect_negative`
- `test_issue3_s3_missing_or_malformed_policy_negative`

---

## 4. Issue 4 — StopLogging Detection (`CS-CT-LOG-001`) & Redundant Baseline Alert Deduplication

### Observed Defect
1. `CloudTrailTamperingActivityRule` (`CS-CT-LOG-001`) was missing from `ALL_DETECTION_RULES` in `cloudsentry/detection/rules/__init__.py`. In standard assessment runs without extended rules, `StopLogging` was only caught by generic baseline deviation (`CS-CT-BASE-001`) if sensitive actions were configured.
2. When both rules evaluated `StopLogging`, two duplicate alerts describing the exact same event were generated without analytical distinction.

### Root Cause
`CloudTrailTamperingActivityRule` was only present in `EXTENDED_DETECTION_RULES`. `DetectionEngine.analyze()` lacked alert deduplication logic between dedicated tamper rules and generic baseline checks.

### Implemented Fix
1. **Catalog Registration**:
   `CloudTrailTamperingActivityRule()` was added directly to `ALL_DETECTION_RULES`. All 7 detective rules now execute in every assessment run.
2. **Intelligent Alert Deduplication (`DetectionEngine.analyze`)**:
   When `CS-CT-LOG-001` triggers on an event ID, any generic `CS-CT-BASE-001` alert on that same event ID is suppressed **unless** the baseline alert reflects a specific operational deviation (such as an unapproved AWS region or unauthorized principal).

### Before vs. After Behavior
- **Before:** `CS-CT-LOG-001` missing from default detection engine; duplicate generic baseline alert created when extended rules ran.
- **After:** `CS-CT-LOG-001` triggers independently with CRITICAL severity; redundant generic baseline alerts are cleanly deduplicated while preserving true multi-deviation context.

### Regression Tests
- `test_issue4_stoplogging_triggers_independently_in_engine`
- `test_issue4_suppress_redundant_generic_baseline_alert`
- `test_issue4_preserve_baseline_alert_when_genuine_deviation_exists`

---

## 5. Issue 5 — Terraform IAM Rule ID Mismatch & Central Rule Catalog Alignment

### Observed Defect
Documentation files (`docs/ARCHITECTURE_REVIEW.md`, `docs/SAMPLE_ASSESSMENT_GUIDE.md`) had inconsistent IAM rule IDs compared to the codebase (`cloudsentry/terraform/rules/iam.py` and `cloudsentry/rules_catalog.py`). For example, `CS-TF-IAM-001` was documented as Full Administrator Access, while in code it was Wildcard Action.

### Root Cause
Early architectural drafts used a different numbering scheme that was not synchronized when rules were formalized in v2.0.

### Implemented Fix
All 5 IAM rule definitions, catalog entries, tests, and documentation were strictly verified and synchronized:
- `CS-TF-IAM-001`: IAM Policy Uses Wildcard Action (`HIGH`)
- `CS-TF-IAM-002`: IAM Policy Uses Wildcard Resource (`HIGH`)
- `CS-TF-IAM-003`: IAM Policy Grants Full Administrator Privileges (`CRITICAL`)
- `CS-TF-IAM-004`: IAM Policy Grants Potential Privilege Escalation Permissions (`HIGH`)
- `CS-TF-IAM-005`: IAM Role Trust Policy Allows Unrestricted Assumption (*) (`CRITICAL`)

Updated documentation in `docs/ARCHITECTURE_REVIEW.md`, `docs/SAMPLE_ASSESSMENT_GUIDE.md`, and `docs/RULE_CATALOG.md` (which now correctly documents all 17 preventative rules and 7 detective rules, totalling 24 rules).

### Regression Tests
- `test_issue5_terraform_iam_rule_id_alignment`
- `test_issue5_every_generated_finding_matches_rule_catalog`

---

## 6. Issue 6 — Duplicate Event Detection & Timezone Offset Test Data

### Observed Defect
When duplicate CloudTrail events with identical `eventID`s were encountered, the parser deduplicated them internally but did not track duplicate counts, list duplicate IDs, or surface warnings to the analyst.

### Root Cause
`_normalize_records` simply executed `continue` on `event_id in seen_event_ids` without updating parser statistics.

### Implemented Fix
1. **Duplicate Tracking**:
   Added `duplicate_count: int` and `duplicate_event_ids: List[str]` to `CloudTrailParser`. Warnings are appended to `last_parse_warnings` (`"Duplicate eventID '...' detected and skipped"`).
2. **Validation Fixture**:
   Created `samples/manual/operation_exposed_cloud/duplicate_events.jsonl` containing:
   - Identical event ID `cs-dup-001` repeated twice (`DescribeInstances`).
   - One unique event `cs-unique-002` (`ListBuckets`).
   - One event `cs-tz-003` (`GetCallerIdentity`) with timezone offset `2026-10-31T19:45:00+05:30` (normalizing to `14:15:00Z` UTC).
3. **UI Reporting**:
   Streamlit upload panel reports deduplication and unavailable timestamp counts alongside normalized record counts.

### Before vs. After Behavior
- **Before:** Silent deduplication with zero operational metrics.
- **After:** Deduplication metrics recorded, unique events retained, timezone offsets converted to UTC, zero duplicate alerts created.

### Regression Tests
- `test_issue6_duplicate_events_fixture`

---

## 7. Issue 7 — Principal Attribution on Incomplete Audit Records

### Observed Defect
When a CloudTrail event contained an incomplete `userIdentity` block (e.g. `{"type": "IAMUser"}` with no `userName`, `arn`, or `principalId`), `CloudTrailNormalizer.get_effective_principal()` previously returned `f"Unknown:{u_type}"`. This led to misleading alert text such as:
`"Principal 'Unknown:IAMUser' generated a new IAM access key."`
This falsely implied that an entity literally named `Unknown:IAMUser` had executed the API call.

### Root Cause
Heuristic fallback fabricated an artificial identity identifier rather than explicitly acknowledging unavailable evidence.

### Implemented Fix
1. **Honest Attribution Normalizer (`cloudsentry/cloudtrail/normalizer.py`)**:
   - `get_effective_principal(record)` returns `"Unavailable"` when identity attributes are missing.
   - `get_identity_type(record)` extracts the identity type separately (`"IAMUser"`, `"AssumedRole"`, etc.).
   - `has_known_principal(record) -> bool` checks whether a verified username, ARN, or principalId exists.
2. **Rule Explanations & Confidence Downgrade**:
   Across all detective rules (`S3PublicExposureActivityRule`, `IAMPolicyElevationActivityRule`, `SuspiciousAccessKeyCreationRule`, `SecurityGroupOpenIngressActivityRule`, `CloudTrailTamperingActivityRule`, `BaselineDeviationRule`, `PrivilegeEscalationThenPersistenceSequenceRule`):
   - When principal is unavailable, alert explanation states:
     `"Caller (Identity Type: '...', identity details Unavailable) executed ..."`
   - Confidence is appropriately set to `Confidence.MEDIUM`.
   - Limitations explicitly notes:
     `"Caller identity could not be definitively attributed because userIdentity lacks userName, ARN, and principalId."`

### Before vs. After Behavior
- **Before:** Confidently claimed `"Principal 'Unknown:IAMUser' generated a new IAM access key."`
- **After:** Transparently reports `"Caller (Identity Type: 'IAMUser', identity details Unavailable) generated a new IAM access key for '...'"` with `Confidence.MEDIUM` and explicit evidence limitations.

### Regression Tests
- `test_issue7_incomplete_caller_identity_normalizes_to_unavailable`
- `test_issue7_honest_attribution_across_s3_rules`
- `test_issue7_honest_attribution_across_tampering_rule`

---

## Quality Gate Validation Results

All quality gates pass with zero warnings, zero deprecation errors, and full type safety:

| Quality Gate | Command | Result |
| :--- | :--- | :--- |
| **Regression Suite** | `python -m pytest tests/test_accuracy_regressions.py` | **25 Passed** (0.70s) |
| **Full Unit & Acceptance Suite** | `python -m pytest -q` | **148 Passed** (13.19s) |
| **Code Formatting** | `python -m ruff format --check cloudsentry app tests` | **67 files formatted** (100%) |
| **Linting & Import Hygiene** | `python -m ruff check cloudsentry app tests` | **All checks passed** |
| **Type Checking** | `python -m mypy --strict cloudsentry` | **Success: 0 issues in 44 files** |
| **Database Integrity** | `db.list_scans()` | **50 scans intact, 4 workspaces** |

---

## Conclusion & Remaining Limitations

CloudSentry's detection accuracy, parser schema boundaries, and attribution integrity have been hardened against real manual test findings.

**Documented Limitations:**
1. **Single-Event Static Scope:** Public bucket policy detection evaluates the policy syntax embedded in `requestParameters`. It does not cross-reference live AWS S3 service state or evaluate external SCPs (which requires live cloud connectivity outside CloudSentry's offline sandbox boundary).
2. **Partial Record Attribution:** CloudTrail events with missing `userIdentity` attributes can confirm the operation occurred but cannot attribute it to a specific person or role; CloudSentry flags these as `Confidence.MEDIUM` with clear limitations rather than hallucinating principal names.
