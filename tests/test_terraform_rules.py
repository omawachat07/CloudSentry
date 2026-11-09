"""Tests for Terraform static security rules."""

from cloudsentry.core.models import EvaluationStatus, Severity
from cloudsentry.terraform.engine import TerraformEngine


def test_s3_public_bucket_positive():
    engine = TerraformEngine()
    hcl = """
    resource "aws_s3_bucket" "exposed" {
      bucket = "public-bucket"
      acl    = "public-read"
    }
    """
    findings = engine.analyze_content(hcl)
    rule_ids = [f.rule_id for f in findings]
    assert "CS-TF-S3-001" in rule_ids
    f = next(f for f in findings if f.rule_id == "CS-TF-S3-001")
    assert f.severity == Severity.HIGH
    assert f.status == EvaluationStatus.CONFIRMED


def test_s3_restricted_bucket_negative():
    engine = TerraformEngine()
    hcl = """
    resource "aws_s3_bucket" "secure" {
      bucket = "secure-data-bucket"
      acl    = "private"
    }

    resource "aws_s3_bucket_server_side_encryption_configuration" "enc" {
      bucket = aws_s3_bucket.secure.id
      rule {
        apply_server_side_encryption_by_default {
          sse_algorithm = "AES256"
        }
      }
    }

    resource "aws_s3_bucket_versioning" "ver" {
      bucket = aws_s3_bucket.secure.id
      versioning_configuration {
        status = "Enabled"
      }
    }

    resource "aws_s3_bucket_public_access_block" "pab" {
      bucket = aws_s3_bucket.secure.id
      block_public_acls       = true
      block_public_policy     = true
      ignore_public_acls      = true
      restrict_public_buckets = true
    }
    """
    findings = engine.analyze_content(hcl)
    s3_findings = [f for f in findings if f.category.value == "STORAGE"]
    assert len(s3_findings) == 0


def test_s3_missing_encryption():
    engine = TerraformEngine()
    hcl = """
    resource "aws_s3_bucket" "unencrypted" {
      bucket = "unencrypted-data"
      acl    = "private"
    }
    """
    findings = engine.analyze_content(hcl)
    rule_ids = [f.rule_id for f in findings]
    assert "CS-TF-S3-002" in rule_ids


def test_network_public_ssh_positive():
    engine = TerraformEngine()
    hcl = """
    resource "aws_security_group" "ssh_exposed" {
      name = "ssh-open"
      ingress {
        from_port   = 22
        to_port     = 22
        protocol    = "tcp"
        cidr_blocks = ["0.0.0.0/0"]
      }
    }
    """
    findings = engine.analyze_content(hcl)
    rule_ids = [f.rule_id for f in findings]
    assert "CS-TF-NET-001" in rule_ids
    f = next(f for f in findings if f.rule_id == "CS-TF-NET-001")
    assert f.severity == Severity.CRITICAL


def test_network_public_rdp_positive():
    engine = TerraformEngine()
    hcl = """
    resource "aws_security_group" "rdp_exposed" {
      name = "rdp-open"
      ingress {
        from_port        = 3389
        to_port          = 3389
        protocol         = "tcp"
        ipv6_cidr_blocks = ["::/0"]
      }
    }
    """
    findings = engine.analyze_content(hcl)
    rule_ids = [f.rule_id for f in findings]
    assert "CS-TF-NET-002" in rule_ids


def test_network_restricted_ingress_negative():
    engine = TerraformEngine()
    hcl = """
    resource "aws_security_group" "internal_ssh" {
      name = "internal-ssh-only"
      ingress {
        from_port   = 22
        to_port     = 22
        protocol    = "tcp"
        cidr_blocks = ["10.0.1.0/24"]
      }
    }
    """
    findings = engine.analyze_content(hcl)
    net_findings = [f for f in findings if f.category.value == "NETWORK"]
    assert len(net_findings) == 0


def test_iam_wildcard_action_positive():
    engine = TerraformEngine()
    hcl = """
    resource "aws_iam_policy" "wildcard_policy" {
      name = "broad-policy"
      policy = jsonencode({
        Version = "2012-10-17"
        Statement = [
          {
            Effect   = "Allow"
            Action   = ["s3:*"]
            Resource = "arn:aws:s3:::my-bucket/*"
          }
        ]
      })
    }
    """
    findings = engine.analyze_content(hcl)
    rule_ids = [f.rule_id for f in findings]
    assert "CS-TF-IAM-001" in rule_ids


def test_iam_full_admin_privileges():
    engine = TerraformEngine()
    hcl = """
    resource "aws_iam_policy" "admin" {
      name = "admin-policy"
      policy = jsonencode({
        Version = "2012-10-17"
        Statement = [
          {
            Effect   = "Allow"
            Action   = "*"
            Resource = "*"
          }
        ]
      })
    }
    """
    findings = engine.analyze_content(hcl)
    rule_ids = [f.rule_id for f in findings]
    assert "CS-TF-IAM-003" in rule_ids
    f = next(f for f in findings if f.rule_id == "CS-TF-IAM-003")
    assert f.severity == Severity.CRITICAL


def test_iam_least_privilege_negative():
    engine = TerraformEngine()
    hcl = """
    resource "aws_iam_policy" "scoped" {
      name = "scoped-reader"
      policy = jsonencode({
        Version = "2012-10-17"
        Statement = [
          {
            Effect   = "Allow"
            Action   = ["s3:GetObject"]
            Resource = "arn:aws:s3:::my-bucket/*"
          }
        ]
      })
    }
    """
    findings = engine.analyze_content(hcl)
    iam_findings = [f for f in findings if f.category.value == "IAM"]
    assert len(iam_findings) == 0


def test_unresolved_variable_status_unknown():
    engine = TerraformEngine()
    hcl = """
    resource "aws_s3_bucket" "dynamic_acl" {
      bucket = "test-bucket"
      acl    = "${var.bucket_acl}"
    }
    """
    findings = engine.analyze_content(hcl)
    f = next((f for f in findings if f.rule_id == "CS-TF-S3-001"), None)
    assert f is not None
    assert f.status == EvaluationStatus.UNKNOWN


def test_cloudtrail_logging_disabled():
    engine = TerraformEngine()
    hcl = """
    resource "aws_cloudtrail" "trail" {
      name           = "test-trail"
      s3_bucket_name = "test-logs"
      enable_logging = false
    }
    """
    findings = engine.analyze_content(hcl)
    rule_ids = [f.rule_id for f in findings]
    assert "CS-TF-LOG-001" in rule_ids
    f = next(f for f in findings if f.rule_id == "CS-TF-LOG-001")
    assert f.severity == Severity.CRITICAL


def test_s3_canned_acl_website_not_public():
    """Confirms 'website' is not an AWS canned ACL and does not trigger S3PublicACLRule."""
    engine = TerraformEngine()
    hcl = """
    resource "aws_s3_bucket" "b" {
      bucket = "my-site"
      acl    = "website"
    }
    """
    findings = engine.analyze_content(hcl)
    assert not any(f.rule_id == "CS-TF-S3-001" for f in findings)


def test_s3_public_policy_positive():
    engine = TerraformEngine()
    hcl = """
    resource "aws_s3_bucket_policy" "pub_policy" {
      bucket = "public-data"
      policy = jsonencode({
        Version = "2012-10-17"
        Statement = [
          {
            Effect    = "Allow"
            Principal = "*"
            Action    = "s3:GetObject"
            Resource  = "arn:aws:s3:::public-data/*"
          }
        ]
      })
    }
    """
    findings = engine.analyze_content(hcl)
    assert any(f.rule_id == "CS-TF-S3-005" for f in findings)
    f = next(f for f in findings if f.rule_id == "CS-TF-S3-005")
    assert f.severity == Severity.CRITICAL


def test_network_all_traffic_positive():
    engine = TerraformEngine()
    hcl = """
    resource "aws_security_group" "open_all" {
      name = "all-open"
      ingress {
        from_port   = 0
        to_port     = 0
        protocol    = "-1"
        cidr_blocks = ["0.0.0.0/0"]
      }
    }
    """
    findings = engine.analyze_content(hcl)
    assert any(f.rule_id == "CS-TF-NET-003" for f in findings)


def test_iam_privilege_escalation_positive():
    engine = TerraformEngine()
    hcl = """
    resource "aws_iam_policy" "escalate" {
      name = "escalation-policy"
      policy = jsonencode({
        Version = "2012-10-17"
        Statement = [
          {
            Effect   = "Allow"
            Action   = ["iam:CreateAccessKey"]
            Resource = "arn:aws:iam::123456789012:user/*"
          }
        ]
      })
    }
    """
    findings = engine.analyze_content(hcl)
    assert any(f.rule_id == "CS-TF-IAM-004" for f in findings)
    f = next(f for f in findings if f.rule_id == "CS-TF-IAM-004")
    assert "iam:CreateAccessKey" in f.evidence_text


def test_cloudtrail_fully_hardened_negative():
    engine = TerraformEngine()
    hcl = """
    resource "aws_cloudtrail" "compliant_trail" {
      name                  = "secure-trail"
      s3_bucket_name        = "secure-audit-logs"
      kms_key_id            = "arn:aws:kms:us-east-1:123456789012:key/abc-123"
      enable_logging        = true
      is_multi_region_trail = true
    }
    """
    findings = engine.analyze_content(hcl)
    trail_findings = [f for f in findings if f.category.value == "LOGGING"]
    assert len(trail_findings) == 0
