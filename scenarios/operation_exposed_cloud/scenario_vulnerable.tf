# ==============================================================================
# CloudSentry Signature Scenario: Operation Exposed Cloud (Vulnerable Baseline)
# WARNING: SYNTHETIC DEMONSTRATION FILE - DO NOT DEPLOY TO PRODUCTION
# ==============================================================================

terraform {
  required_version = ">= 1.0.0"
}

# ------------------------------------------------------------------------------
# 1. Storage Security Weakness: Exposed S3 Bucket
# Misconfigurations:
#  - Public-read ACL allows anonymous object listing/reading
#  - Server-side encryption missing
#  - Versioning disabled
#  - Public Access Block missing
# ------------------------------------------------------------------------------
resource "aws_s3_bucket" "financial_records" {
  bucket = "corp-financial-records-prod"
  acl    = "public-read"

  tags = {
    Environment = "Production"
    DataClass   = "Confidential"
    Project     = "Operation Exposed Cloud"
  }
}

# ------------------------------------------------------------------------------
# 2. Network Security Weakness: Overly Broad Administrative Ingress
# Misconfigurations:
#  - Port 22 (SSH) open to entire internet (0.0.0.0/0)
# ------------------------------------------------------------------------------
resource "aws_security_group" "bastion_ingress_sg" {
  name        = "corp-bastion-sg"
  description = "Production bastion ingress security group"

  ingress {
    description = "Unrestricted administrative SSH access"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# ------------------------------------------------------------------------------
# 3. Identity & Access Weakness: Overly Permissive IAM Policy
# Misconfigurations:
#  - Wildcard Action "*" and Wildcard Resource "*" (Superuser Admin Access)
#  - Privilege escalation capabilities
# ------------------------------------------------------------------------------
resource "aws_iam_policy" "developer_full_admin" {
  name        = "DeveloperElevatedAccessPolicy"
  description = "Excessive developer privileges"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "AllowAllActionsAcrossAccount"
        Effect   = "Allow"
        Action   = "*"
        Resource = "*"
      }
    ]
  })
}

# ------------------------------------------------------------------------------
# 4. Logging & Monitoring Weakness: Disabled CloudTrail & Missing CMK
# Misconfigurations:
#  - enable_logging = false
#  - Missing kms_key_id
#  - is_multi_region_trail = false
# ------------------------------------------------------------------------------
resource "aws_cloudtrail" "core_audit_trail" {
  name                          = "corp-main-audit-trail"
  s3_bucket_name                = "corp-audit-logs-archive"
  include_global_service_events = true
  is_multi_region_trail         = false
  enable_logging                = false
  enable_log_file_validation    = false
}
