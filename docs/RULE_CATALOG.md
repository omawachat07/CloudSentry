# CloudSentry — Security Rule Catalog

This catalog documents all preventative (Terraform) and detective (CloudTrail) security rules implemented in CloudSentry v1.0.0.

---

## 1. Preventative Infrastructure Rules (Terraform / HCL)

### Storage Security

#### `CS-TF-S3-001`: S3 Bucket Has Public ACL
* **Category**: Storage
* **Severity**: `HIGH`
* **Detection Logic**: Checks `aws_s3_bucket` or `aws_s3_bucket_acl` for `acl` set to `public-read`, `public-read-write`, or `website`.
* **Required Fields**: `acl` attribute.
* **Evidence Requirements**: Exact value of `acl` attribute and line numbers.
* **Severity Rationale**: Exposes bucket contents to unauthenticated public internet requests.
* **Limitations**: If `acl` is an unresolved variable (`${var.x}`), marked as `UNKNOWN`.

#### `CS-TF-S3-002`: S3 Bucket Server-Side Encryption Missing or Disabled
* **Category**: Storage
* **Severity**: `HIGH`
* **Detection Logic**: Identifies `aws_s3_bucket` resources lacking an inline `server_side_encryption_configuration` block and lacking an associated `aws_s3_bucket_server_side_encryption_configuration` resource.
* **Required Fields**: `server_side_encryption_configuration` block or separate resource.
* **Evidence Requirements**: Boolean indicator of missing encryption configuration.
* **Severity Rationale**: Data at rest is vulnerable if storage drives or snapshot backups are exfiltrated.
* **Limitations**: Does not validate external KMS key policies.

#### `CS-TF-S3-003`: S3 Bucket Versioning Disabled or Missing
* **Category**: Storage
* **Severity**: `MEDIUM`
* **Detection Logic**: Checks whether versioning is enabled via inline `versioning { enabled = true }` or associated `aws_s3_bucket_versioning` resource.
* **Required Fields**: `versioning` block or `aws_s3_bucket_versioning`.
* **Evidence Requirements**: Versioning configuration status.
* **Severity Rationale**: Unversioned buckets cannot recover from accidental deletion or ransomware overwrites.
* **Limitations**: Does not inspect lifecycle rule expirations.

#### `CS-TF-S3-004`: S3 Public Access Block Missing or Permissive
* **Category**: Storage
* **Severity**: `HIGH`
* **Detection Logic**: Verifies that an associated `aws_s3_bucket_public_access_block` exists and has all 4 flags set to `true`: `block_public_acls`, `block_public_policy`, `ignore_public_acls`, `restrict_public_buckets`.
* **Required Fields**: Associated `aws_s3_bucket_public_access_block` resource.
* **Evidence Requirements**: Status of the 4 boolean flags.
* **Severity Rationale**: Without public access blocks, future policy changes can expose private data.
* **Limitations**: Static relationship lookup via bucket name or reference.

#### `CS-TF-S3-005`: S3 Bucket Policy Grants Public Access
* **Category**: Storage
* **Severity**: `CRITICAL`
* **Detection Logic**: Parses bucket policy JSON/HCL; detects statements with `Effect: Allow`, `Principal: *`, and no restrictive `Condition`.
* **Required Fields**: `policy` string or object.
* **Evidence Requirements**: Parsed statement payload.
* **Severity Rationale**: Direct unauthenticated read/write access to stored data.
* **Limitations**: Complex dynamic condition keys are evaluated statically.

---

### Network Security

#### `CS-TF-NET-001`: Security Group Ingress Exposes SSH (Port 22) to Internet
* **Category**: Network
* **Severity**: `CRITICAL`
* **Detection Logic**: Ingress rule on `aws_security_group` or `aws_security_group_rule` allows port 22 from CIDR `0.0.0.0/0` or `::/0`.
* **Required Fields**: `from_port`, `to_port`, `cidr_blocks` / `ipv6_cidr_blocks`.
* **Evidence Requirements**: Exposed port range and matching public CIDR.
* **Severity Rationale**: Exposes Linux hosts to brute-force attacks and remote exploits.
* **Limitations**: Evaluates explicit CIDRs; does not resolve external prefix lists.

#### `CS-TF-NET-002`: Security Group Ingress Exposes RDP (Port 3389) to Internet
* **Category**: Network
* **Severity**: `CRITICAL`
* **Detection Logic**: Ingress rule allows port 3389 from CIDR `0.0.0.0/0` or `::/0`.
* **Required Fields**: `from_port`, `to_port`, `cidr_blocks`.
* **Evidence Requirements**: Exposed port range and matching public CIDR.
* **Severity Rationale**: Exposes Windows hosts to BlueKeep exploits and credential stuffing.
* **Limitations**: Same as NET-001.

#### `CS-TF-NET-003`: Security Group Ingress Allows All Inbound Traffic
* **Category**: Network
* **Severity**: `HIGH`
* **Detection Logic**: Ingress rule allows all protocols (`-1`) or ports `0-65535` from `0.0.0.0/0`.
* **Required Fields**: `protocol`, `from_port`, `to_port`, `cidr_blocks`.
* **Evidence Requirements**: Ingress rule attributes.
* **Severity Rationale**: Allows unmonitored ingress traffic to any port.
* **Limitations**: Same as NET-001.

---

### Identity & Access Management (IAM)

#### `CS-TF-IAM-001`: IAM Policy Uses Wildcard Action
* **Category**: IAM
* **Severity**: `HIGH`
* **Detection Logic**: IAM policy statement grants `Action: "*"` or broad wildcards (`s3:*`, `iam:*`) with `Effect: Allow`.
* **Required Fields**: `policy` document.
* **Evidence Requirements**: Wildcard action string and statement context.
* **Severity Rationale**: Violates principle of least privilege.
* **Limitations**: Full admin (`*` on `*`) is escalated to `CS-TF-IAM-003`.

#### `CS-TF-IAM-002`: IAM Policy Uses Wildcard Resource
* **Category**: IAM
* **Severity**: `HIGH`
* **Detection Logic**: IAM policy applies write or modification actions to `Resource: "*"`.
* **Required Fields**: `policy` document.
* **Evidence Requirements**: Matched write actions and wildcard resource.
* **Severity Rationale**: Broadens blast radius across all resources in the account.
* **Limitations**: Read-only actions (Describe/Get/List) on `*` are excluded.

#### `CS-TF-IAM-003`: IAM Policy Grants Full Administrator Privileges
* **Category**: IAM
* **Severity**: `CRITICAL`
* **Detection Logic**: Policy grants `Action: "*"` AND `Resource: "*"` with `Effect: "Allow"`.
* **Required Fields**: `policy` document.
* **Evidence Requirements**: Matching statement payload.
* **Severity Rationale**: Superuser root-equivalent access across the entire AWS account.
* **Limitations**: Requires statement to be statically parsed.

#### `CS-TF-IAM-004`: IAM Policy Grants Potential Privilege Escalation Permissions
* **Category**: IAM
* **Severity**: `HIGH`
* **Detection Logic**: Detects self-elevation actions (`iam:CreateAccessKey`, `iam:AttachUserPolicy`, `iam:PutUserPolicy`, `iam:CreatePolicyVersion`, `iam:PassRole`).
* **Required Fields**: `Action` list in policy statement.
* **Evidence Requirements**: Matched escalation actions.
* **Severity Rationale**: Allows non-admin identities to elevate themselves to administrator.
* **Limitations**: Does not evaluate external permission boundaries.

#### `CS-TF-IAM-005`: IAM Role Trust Policy Allows Unrestricted Assumption (*)
* **Category**: IAM
* **Severity**: `CRITICAL`
* **Detection Logic**: IAM role `assume_role_policy` grants `sts:AssumeRole` to `Principal: "*"` or any AWS account without restrictive conditions.
* **Required Fields**: `assume_role_policy` in `aws_iam_role`.
* **Evidence Requirements**: Wildcard principal in assume role statement.
* **Severity Rationale**: Allows arbitrary external AWS principals or anonymous callers to assume the role and inherit permissions.
* **Limitations**: Statically evaluated from assume_role_policy document.

---

### Logging & Monitoring

#### `CS-TF-LOG-001`: CloudTrail Logging Disabled
* **Category**: Logging
* **Severity**: `CRITICAL`
* **Detection Logic**: `aws_cloudtrail` has `enable_logging = false`.
* **Required Fields**: `enable_logging` attribute.
* **Evidence Requirements**: Exact boolean attribute value.
* **Severity Rationale**: Disables all audit logging, creating blind spots for incident response.
* **Limitations**: Checks local HCL attribute.

#### `CS-TF-LOG-002`: CloudTrail Log Files Not Encrypted with KMS CMK
* **Category**: Logging
* **Severity**: `MEDIUM`
* **Detection Logic**: `aws_cloudtrail` missing `kms_key_id`.
* **Required Fields**: `kms_key_id` attribute.
* **Evidence Requirements**: Missing parameter check.
* **Severity Rationale**: Fails compliance requirements for dual-layer key management.
* **Limitations**: Does not verify KMS key rotation status.

#### `CS-TF-LOG-003`: CloudTrail Multi-Region Logging Disabled
* **Category**: Logging
* **Severity**: `HIGH`
* **Detection Logic**: `aws_cloudtrail` has `is_multi_region_trail = false`.
* **Required Fields**: `is_multi_region_trail` attribute.
* **Evidence Requirements**: Exact boolean attribute value.
* **Severity Rationale**: Leaves non-default AWS regions unmonitored.
* **Limitations**: Checks local HCL attribute.

---

## 2. Detective CloudTrail Audit Rules

| Rule ID | Rule Name | Severity | Alert Type | MITRE ATT&CK | Detection Criteria |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`CS-CT-S3-001`** | S3 Public Storage Exposure | `CRITICAL` | `CONFIRMED_EXPOSURE` | T1530 | `PutBucketPolicy` with `*` principal, or `PutBucketAcl` with public read grants, or `DeletePublicAccessBlock`. |
| **`CS-CT-NET-001`** | Security Group Ingress Opened to Internet | `CRITICAL` | `CONFIRMED_EXPOSURE` | T1562.007 | `AuthorizeSecurityGroupIngress` adding `0.0.0.0/0` or `::/0` for port 22 (SSH) or port 3389 (RDP). |
| **`CS-CT-IAM-001`** | High-Privilege Policy Attached | `HIGH` | `SUSPICIOUS_ACTIVITY` | T1098 | `AttachUserPolicy` or `AttachRolePolicy` attaching `AdministratorAccess`, or `PutUserPolicy` with `*` action/resource. |
| **`CS-CT-IAM-002`** | Suspicious Access Key Generated | `MEDIUM` / `HIGH` | `SUSPICIOUS_ACTIVITY` | T1098.001 | `CreateAccessKey` event; elevated to HIGH if created cross-user or by Root credentials. |
| **`CS-CT-SEQ-001`** | Privilege Escalation Then Persistence Sequence | `CRITICAL` | `CONFIRMED_EXPOSURE` | T1098 + T1078.004 | Multi-event correlation: Policy elevation event followed by `CreateAccessKey` for the exact same principal within $\le 60$ minutes. |
| **`CS-CT-BASE-001`** | Activity Outside Documented Baseline | `MEDIUM` / `HIGH` | `BASELINE_DEVIATION` | T1562 / T1078 | Audit event in an unapproved region, unauthorized principal, or sensitive defense impairment call (`StopLogging`, `DeleteTrail`). |
| **`CS-CT-LOG-001`** | CloudTrail Audit Logging Tampering / Defense Impairment | `CRITICAL` | `SUSPICIOUS_ACTIVITY` | T1562.001 | `StopLogging`, `DeleteTrail`, `UpdateTrail`, or `DeleteFlowLogs` impairing audit log delivery. |
