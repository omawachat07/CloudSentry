"""Tests for extended security rules: Unrestricted Egress, IAM Trust Policy, and CloudTrail Tampering."""

from cloudsentry.cloudtrail.parser import CloudTrailParser
from cloudsentry.detection.rules.logging_rules import CloudTrailTamperingActivityRule
from cloudsentry.terraform.engine import TerraformEngine
from cloudsentry.terraform.rules.iam import IAMOverlyPermissiveTrustPolicyRule
from cloudsentry.terraform.rules.network import SecurityGroupUnrestrictedEgressRule


def test_security_group_unrestricted_egress_positive():
    hcl = """
    resource "aws_security_group" "wide_egress" {
      name = "wide-egress-sg"
      egress {
        from_port   = 0
        to_port     = 0
        protocol    = "-1"
        cidr_blocks = ["0.0.0.0/0"]
      }
    }
    """
    engine = TerraformEngine(rules=[SecurityGroupUnrestrictedEgressRule()])
    findings = engine.analyze_content(hcl)
    assert len(findings) == 1
    assert findings[0].rule_id == "CS-TF-NET-004"
    assert findings[0].severity.value == "MEDIUM"


def test_security_group_scoped_egress_negative():
    hcl = """
    resource "aws_security_group" "scoped_egress" {
      name = "scoped-egress-sg"
      egress {
        from_port   = 443
        to_port     = 443
        protocol    = "tcp"
        cidr_blocks = ["10.0.0.0/16"]
      }
    }
    """
    engine = TerraformEngine(rules=[SecurityGroupUnrestrictedEgressRule()])
    findings = engine.analyze_content(hcl)
    assert len(findings) == 0


def test_iam_overly_permissive_trust_policy_positive():
    hcl = """
    resource "aws_iam_role" "open_role" {
      name = "open-cross-account-role"
      assume_role_policy = jsonencode({
        Version = "2012-10-17"
        Statement = [
          {
            Effect = "Allow"
            Principal = "*"
            Action = "sts:AssumeRole"
          }
        ]
      })
    }
    """
    engine = TerraformEngine(rules=[IAMOverlyPermissiveTrustPolicyRule()])
    findings = engine.analyze_content(hcl)
    assert len(findings) == 1
    assert findings[0].rule_id == "CS-TF-IAM-005"
    assert findings[0].severity.value == "CRITICAL"


def test_iam_scoped_trust_policy_negative():
    hcl = """
    resource "aws_iam_role" "scoped_role" {
      name = "scoped-service-role"
      assume_role_policy = jsonencode({
        Version = "2012-10-17"
        Statement = [
          {
            Effect = "Allow"
            Principal = {
              Service = "ec2.amazonaws.com"
            }
            Action = "sts:AssumeRole"
          }
        ]
      })
    }
    """
    engine = TerraformEngine(rules=[IAMOverlyPermissiveTrustPolicyRule()])
    findings = engine.analyze_content(hcl)
    assert len(findings) == 0


def test_cloudtrail_tampering_activity_rule_positive():
    rule = CloudTrailTamperingActivityRule()
    parser = CloudTrailParser()
    json_str = """
    {
      "Records": [
        {
          "eventID": "tamper-01",
          "eventTime": "2026-10-31T15:00:00Z",
          "eventName": "StopLogging",
          "eventSource": "cloudtrail.amazonaws.com",
          "awsRegion": "us-east-1",
          "userIdentity": {"userName": "intruder"},
          "requestParameters": {"name": "main-audit-trail"}
        }
      ]
    }
    """
    records = parser.parse_string(json_str)
    alerts = rule.evaluate(records)
    assert len(alerts) == 1
    assert alerts[0].rule_id == "CS-CT-LOG-001"
    assert alerts[0].severity.value == "CRITICAL"
    assert "StopLogging" in alerts[0].title
