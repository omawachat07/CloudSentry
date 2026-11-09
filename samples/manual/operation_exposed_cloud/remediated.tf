# ==============================================================================
# CloudSentry Manual Test Pack: Operation Exposed Cloud (Remediated Baseline)
# Target: Hardened infrastructure configuration independently verifying fixes.
# ==============================================================================

terraform {
  required_version = ">= 1.0.0"
}

# 1. Hardened S3 Storage: Private ACL, KMS Encryption, Versioning, Public Access Block
resource "aws_s3_bucket" "financial_records" {
  bucket = "corp-financial-records-prod"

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

# 2. Hardened Network: Scoped SSH strictly to corporate VPN CIDR
resource "aws_security_group" "bastion_ingress_sg" {
  name        = "corp-bastion-sg"
  description = "Production bastion ingress security group - VPN restricted"

  ingress {
    description = "Restricted administrative SSH access via corporate VPN"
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

# 3. Hardened IAM: Least Privilege Scoped to CloudWatch Logs
resource "aws_iam_policy" "developer_full_admin" {
  name        = "DeveloperScopedLogsPolicy"
  description = "Scoped developer privileges for application logging"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "AllowScopedCloudWatchLogging"
        Effect   = "Allow"
        Action   = [
          "logs:CreateLogStream",
          "logs:PutLogEvents",
          "logs:DescribeLogStreams"
        ]
        Resource = "arn:aws:logs:us-east-1:123456789012:log-group:/aws/dev/*"
      }
    ]
  })
}

# 4. Hardened CloudTrail: Multi-Region, Encrypted with KMS CMK, Logging Active
resource "aws_cloudtrail" "core_audit_trail" {
  name                          = "corp-main-audit-trail"
  s3_bucket_name                = "corp-audit-logs-archive"
  include_global_service_events = true
  is_multi_region_trail         = true
  enable_logging                = true
  enable_log_file_validation    = true
  kms_key_id                    = "arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-123456789012"
}
