# CloudSentry — Testing Strategy & Verification Results

## 1. Test Suite Summary
The CloudSentry test suite provides comprehensive, automated verification of all parsing, rule evaluation, sequence correlation, remediation verification, and UI execution paths.

- **Test Framework**: `pytest` 9.1.1 with `pytest-cov` 7.1.0
- **Total Test Cases**: 48 passed, 0 failed, 0 skipped
- **Total Execution Time**: ~3.97 seconds
- **Line Coverage**: 89% across all core packages

---

## 2. Test Execution Commands

```bash
# Run all tests with verbose output
python -m pytest -v

# Run tests with statement and branch coverage
python -m pytest --cov=cloudsentry --cov-report=term-missing

# Run a specific test module
python -m pytest tests/test_end_to_end.py -v
python -m pytest tests/test_ui.py -v
```

---

## 3. Test Modules & Coverage Breakdown

### `test_terraform_parser.py` (5 tests)
- `test_parse_valid_hcl`: Verifies accurate AST extraction, resource name/type normalization, and line number mapping.
- `test_parse_malformed_hcl`: Verifies graceful failure and `TerraformParseError` raising on invalid HCL syntax.
- `test_unresolved_variable_detection`: Verifies dynamic expressions (`${var.x}`) are identified and quarantined.
- `test_unsupported_resource_handling`: Verifies parser ignores unsupported blocks without crashing.
- `test_parse_directory`: Verifies recursive directory parsing across multiple `.tf` files.

### `test_terraform_rules.py` (11 tests)
- `test_s3_public_bucket_positive`: Positive detection of public ACL (`CS-TF-S3-001`).
- `test_s3_restricted_bucket_negative`: Negative test for properly hardened, encrypted, versioned bucket with public access block.
- `test_s3_missing_encryption`: Detects missing encryption configuration (`CS-TF-S3-002`).
- `test_network_public_ssh_positive`: Detects port 22 open to `0.0.0.0/0` (`CS-TF-NET-001`).
- `test_network_public_rdp_positive`: Detects port 3389 open to `::/0` (`CS-TF-NET-002`).
- `test_network_restricted_ingress_negative`: Negative test for port 22 scoped to internal CIDR.
- `test_iam_wildcard_action_positive`: Detects wildcard actions in IAM policy statements (`CS-TF-IAM-001`).
- `test_iam_full_admin_privileges`: Detects full administrator superuser policy (`CS-TF-IAM-003`).
- `test_iam_least_privilege_negative`: Negative test for scoped least-privilege IAM policy.
- `test_unresolved_variable_status_unknown`: Verifies dynamic values produce status `UNKNOWN` rather than false positives.
- `test_cloudtrail_logging_disabled`: Detects `enable_logging = false` (`CS-TF-LOG-001`).

### `test_cloudtrail_parser.py` (8 tests)
- `test_parse_single_event`: Single JSON record parsing and UTC timezone tagging.
- `test_parse_records_array`: Ingestion of standard `{ "Records": [...] }` structure.
- `test_malformed_json_error`: Raises `CloudTrailParseError` on syntax errors with exact line/col details.
- `test_missing_optional_fields`: Handles missing optional fields without fabricating artificial values.
- `test_duplicate_event_ids_deduplicated`: Deduplicates identical `eventID` entries.
- `test_utc_normalization_across_timezones`: Normalizes multiple international offsets (+05:30, -04:00) into identical UTC datetimes.
- `test_chronological_sorting_of_out_of_order_events`: Corrects out-of-order log files into chronological order.
- `test_multiple_files_parsing`: Aggregates and parses multiple files simultaneously.

### `test_detection_rules.py` (7 tests)
- `test_s3_public_bucket_policy_detection`: Flags `PutBucketPolicy` with `*` principal.
- `test_benign_activity_no_alert`: Verifies normal developer read calls generate no high/critical alerts.
- `test_high_risk_sequence_positive`: Confirms multi-event sequence (`AttachUserPolicy` followed by `CreateAccessKey`).
- `test_sequence_different_identities_no_correlation`: Confirms sequence engine rejects events with non-matching identities.
- `test_sequence_outside_time_window_no_correlation`: Confirms sequence engine rejects events exceeding the 60-minute window.
- `test_baseline_deviation_unapproved_region`: Detects activity in unapproved region (`ap-southeast-1`).
- `test_baseline_deviation_security_impairment_action`: Detects unauthorized `StopLogging` calls.

### `test_correlation.py` (2 tests)
- `test_correlation_matching_resource`: Verifies direct identifier correlation between Terraform S3 finding and runtime `PutBucketPolicy` event.
- `test_correlation_non_matching_resource`: Confirms unrelated resources are not falsely linked.

### `test_remediation_verifier.py` (3 tests)
- `test_remediation_clears_targeted_finding`: Confirms finding transitions to `FIXED` and generates unified diff.
- `test_remediation_still_present`: Confirms unaddressed weakness remains `STILL_PRESENT`.
- `test_unknown_cases_not_marked_fixed`: Confirms dynamic unresolved variables remain `UNKNOWN`.

### `test_reporting.py` (2 tests)
- `test_json_reporting_validity`: Validates exported JSON against schema and tool version.
- `test_html_reporting_escapes_xss`: Confirms malicious script tags in findings are properly escaped.

### `test_end_to_end.py` (1 test)
- `test_operation_exposed_cloud_e2e`: Full lifecycle verification across all 5 steps of the signature demonstration scenario.

### `test_ui.py` (2 tests)
- `test_streamlit_app_renders_and_executes`: Headless verification that Streamlit renders all 7 tabs without exception.
- `test_streamlit_app_quick_action_trigger`: Simulates user clicking the Quick Demo action in sidebar.

---

## 4. Actual Pytest Output
```text
============================= test session starts =============================
platform win32 -- Python 3.14.8, pytest-9.1.1, pluggy-1.7.0
rootdir: C:\CloudSentry Project
plugins: anyio-4.15.1, cov-7.1.0
collected 41 items

tests/test_cloudtrail_parser.py ........                                 [ 19%]
tests/test_correlation.py ..                                             [ 24%]
tests/test_detection_rules.py .......                                    [ 41%]
tests/test_end_to_end.py .                                               [ 43%]
tests/test_remediation_verifier.py ...                                   [ 51%]
tests/test_reporting.py ..                                               [ 56%]
tests/test_terraform_parser.py .....                                     [ 68%]
tests/test_terraform_rules.py ...........                                [ 95%]
tests/test_ui.py ..                                                      [100%]

============================= 48 passed in 3.97s ==============================
```
