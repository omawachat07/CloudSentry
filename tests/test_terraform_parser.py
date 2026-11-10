"""Tests for Terraform HCL parser."""

import pytest

from cloudsentry.core.exceptions import TerraformParseError
from cloudsentry.terraform.parser import TerraformParser


def test_parse_valid_hcl(tmp_path):
    parser = TerraformParser()
    hcl = """
    resource "aws_s3_bucket" "test_bucket" {
      bucket = "my-secure-bucket"
      acl    = "private"
    }
    """
    parsed = parser.parse_string(hcl, source_file="test.tf")
    assert len(parsed.resources) == 1
    res = parsed.resources[0]
    assert res.resource_type == "aws_s3_bucket"
    assert res.resource_name == "test_bucket"
    assert res.address == "aws_s3_bucket.test_bucket"
    assert res.attributes["acl"] == "private"
    assert res.line_start is not None


def test_parse_malformed_hcl():
    parser = TerraformParser()
    malformed = """
    resource "aws_s3_bucket" "broken" {
      bucket = "unterminated string
    }
    """
    with pytest.raises(TerraformParseError) as exc_info:
        parser.parse_string(malformed, source_file="broken.tf")
    assert "Failed to parse Terraform HCL" in str(exc_info.value)


def test_unresolved_variable_detection():
    parser = TerraformParser()
    hcl = """
    resource "aws_security_group" "sg" {
      name        = "app-sg"
      description = "${var.sg_description}"
    }
    """
    parsed = parser.parse_string(hcl, source_file="vars.tf")
    res = parsed.resources[0]
    assert res.is_unresolved is True
    assert "var.sg_description" in res.unresolved_vars


def test_unsupported_resource_handling():
    parser = TerraformParser()
    hcl = """
    resource "aws_unsupported_custom_resource" "custom" {
      property_a = "val"
    }
    """
    parsed = parser.parse_string(hcl, source_file="unsupported.tf")
    assert len(parsed.resources) == 1
    assert parsed.resources[0].resource_type == "aws_unsupported_custom_resource"


def test_parse_directory(tmp_path):
    parser = TerraformParser()
    f1 = tmp_path / "main.tf"
    f1.write_text('resource "aws_s3_bucket" "b1" { bucket = "b1" }', encoding="utf-8")
    f2 = tmp_path / "network.tf"
    f2.write_text(
        'resource "aws_security_group" "sg1" { name = "sg1" }', encoding="utf-8"
    )

    parsed_files = parser.parse_directory(tmp_path)
    assert len(parsed_files) == 2
    addresses = [r.address for pf in parsed_files for r in pf.resources]
    assert "aws_s3_bucket.b1" in addresses
    assert "aws_security_group.sg1" in addresses
