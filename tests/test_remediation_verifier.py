"""Tests for remediation and verification workflow."""
import pytest
from cloudsentry.core.exceptions import TerraformParseError
from cloudsentry.core.models import VerificationStatus
from cloudsentry.remediation.verifier import RemediationVerifier
from cloudsentry.terraform.engine import TerraformEngine


def test_remediation_clears_targeted_finding():
    orig_tf = """
    resource "aws_security_group" "sg" {
      name = "ssh-sg"
      ingress {
        from_port   = 22
        to_port     = 22
        protocol    = "tcp"
        cidr_blocks = ["0.0.0.0/0"]
      }
    }
    """

    rem_tf = """
    resource "aws_security_group" "sg" {
      name = "ssh-sg"
      ingress {
        from_port   = 22
        to_port     = 22
        protocol    = "tcp"
        cidr_blocks = ["10.0.0.0/24"]
      }
    }
    """

    orig_copy = str(orig_tf)
    verifier = RemediationVerifier()
    verifications, new_findings, diff = verifier.verify_configurations(orig_tf, rem_tf)

    # 1. Original string must remain unchanged
    assert orig_tf == orig_copy

    # 2. Finding was present and is now FIXED
    assert len(verifications) == 1
    v = verifications[0]
    assert v.rule_id == "CS-TF-NET-001"
    assert v.remediation_status == VerificationStatus.FIXED
    assert len(new_findings) == 0
    assert "+        cidr_blocks = [\"10.0.0.0/24\"]" in diff


def test_remediation_still_present():
    orig_tf = """
    resource "aws_security_group" "sg" {
      name = "ssh-sg"
      ingress {
        from_port   = 22
        to_port     = 22
        protocol    = "tcp"
        cidr_blocks = ["0.0.0.0/0"]
      }
    }
    """

    # Remediated configuration changes description but leaves port 22 open to 0.0.0.0/0
    rem_tf = """
    resource "aws_security_group" "sg" {
      name        = "ssh-sg"
      description = "Attempted fix without changing CIDR"
      ingress {
        from_port   = 22
        to_port     = 22
        protocol    = "tcp"
        cidr_blocks = ["0.0.0.0/0"]
      }
    }
    """

    verifier = RemediationVerifier()
    verifications, new_findings, _ = verifier.verify_configurations(orig_tf, rem_tf)

    assert len(verifications) == 1
    assert verifications[0].remediation_status == VerificationStatus.STILL_PRESENT


def test_remediation_partially_remediated():
    orig_tf = """
    resource "aws_s3_bucket" "b" {
      bucket = "my-corp-bucket"
      acl    = "public-read"
    }
    """
    # Remediated fixes the ACL to private, but doesn't add encryption or public access block
    rem_tf = """
    resource "aws_s3_bucket" "b" {
      bucket = "my-corp-bucket"
      acl    = "private"
    }
    """
    verifier = RemediationVerifier()
    verifications, new_findings, _ = verifier.verify_configurations(orig_tf, rem_tf)

    # The S3PublicACLRule finding was resolved on aws_s3_bucket.b, but aws_s3_bucket.b still has missing encryption/PAB
    acl_verif = next(v for v in verifications if v.rule_id == "CS-TF-S3-001")
    assert acl_verif.remediation_status == VerificationStatus.PARTIALLY_REMEDIATED
    assert "still has active findings" in acl_verif.explanation


def test_unknown_cases_not_marked_fixed():
    orig_tf = """
    resource "aws_s3_bucket" "b" {
      bucket = "my-bucket"
      acl    = "public-read"
    }
    """
    # Remediated configuration replaces with unresolved dynamic variable
    rem_tf = """
    resource "aws_s3_bucket" "b" {
      bucket = "my-bucket"
      acl    = "${var.bucket_acl}"
    }
    """
    verifier = RemediationVerifier()
    verifications, new_findings, _ = verifier.verify_configurations(orig_tf, rem_tf)

    v = verifications[0]
    # Because acl is dynamic/unresolved, status must be UNKNOWN, not FIXED
    assert v.remediation_status == VerificationStatus.UNKNOWN


def test_malformed_remediation_input_raises_clear_error():
    orig_tf = """
    resource "aws_security_group" "sg" {
      name = "ssh-sg"
    }
    """
    malformed_rem = """
    resource "aws_security_group" "sg" {
      unterminated block
    """
    verifier = RemediationVerifier()
    with pytest.raises(TerraformParseError) as exc_info:
        verifier.verify_configurations(orig_tf, malformed_rem)
    assert "Failed to parse Terraform HCL" in str(exc_info.value)
