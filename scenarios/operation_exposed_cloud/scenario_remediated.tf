# ==============================================================================
# CloudSentry Signature Scenario: Operation Exposed Cloud (Remediated Baseline)
# VERIFIED REMEDIATION CONFIGURATION - STRICT LEAST PRIVILEGE & DEFENSE-IN-DEPTH
# ==============================================================================

terraform {
  required_version = ">= 1.0.0"
}

# ------------------------------------------------------------------------------
# 1. Storage Security Hardened: Private, Encrypted, Versioned S3 Bucket
# Fixes Applied:
#  - acl = "private"
#  - Default server-side encryption enabled (AES256)
#  - Bucket versioning enabled
#  - Strict Public Access Block enforced
# ------------------------------------------------------------------------------
resource "aws_s3_bucket" "financial_records" {
  bucket = "corp-financial-records-prod"
  acl    = "private"

  tags = {
    Environment = "Production"
    DataClass   = "Confidential"
    Project     = "Operation Exposed Cloud"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "financial_records_enc" {
  bucket = aws_s3_bucket.financial_records.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_versioning" "financial_records_ver" {
  bucket = aws_s3_bucket.financial_records.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_public_access_block" "financial_records_pab" {
  bucket = aws_s3_bucket.financial_records.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# ------------------------------------------------------------------------------
# 2. Network Security Hardened: Scoped Bastion Ingress
# Fixes Applied:
#  - Restrict port 22 (SSH) strictly to internal corporate VPN CIDR (10.10.4.0/24)
#  - No exposure to 0.0.0.0/0
# ------------------------------------------------------------------------------
resource "aws_security_group" "bastion_ingress_sg" {
  name        = "corp-bastion-sg"
  description = "Production bastion ingress security group - Hardened"

  ingress {
    description = "Restricted administrative SSH access via Corporate VPN"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.10.4.0/24"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# ------------------------------------------------------------------------------
# 3. Identity & Access Hardened: Scoped Least-Privilege IAM Policy
# Fixes Applied:
#  - Specific actions (s3:GetObject, s3:PutObject)
#  - Specific resource ARN (arn:aws:s3:::corp-financial-records-prod/*)
#  - No wildcard actions or admin privileges
# ------------------------------------------------------------------------------
resource "aws_iam_policy" "developer_full_admin" {
  name        = "DeveloperScopedAccessPolicy"
  description = "Principle of least privilege application policy"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "AllowScopedStorageReadWrite"
        Effect   = "Allow"
        Action   = [
          "s3:GetObject",
          "s3:PutObject"
        ]
        Resource = "arn:aws:s3:::corp-financial-records-prod/*"
      }
    ]
  })
}

# ------------------------------------------------------------------------------
# 4. Logging & Monitoring Hardened: Fully Active Multi-Region KMS Trail
# Fixes Applied:
#  - enable_logging = true
#  - is_multi_region_trail = true
#  - kms_key_id configured
#  - Log file validation enabled
# ------------------------------------------------------------------------------
resource "aws_cloudtrail" "core_audit_trail" {
  name                          = "corp-main-audit-trail"
  s3_bucket_name                = "corp-audit-logs-archive"
  kms_key_id                    = "arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-123456789abc"
  include_global_service_events = true
  is_multi_region_trail         = true
  enable_logging                = true
  enable_log_file_validation    = true
}
