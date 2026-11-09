# ==============================================================================
# CloudSentry Manual Test Pack: Operation Exposed Cloud (Vulnerable Baseline)
# Target: Synthetic offline assessment of preventative IaC weaknesses.
# ==============================================================================

terraform {
  required_version = ">= 1.0.0"
}

# 1. Storage Weaknesses (Public ACL, Missing Encryption, Versioning, Public Access Block)
resource "aws_s3_bucket" "financial_records" {
  bucket = "corp-financial-records-prod"
  acl    = "public-read"

  tags = {
    Environment = "Production"
    DataClass   = "Confidential"
    Project     = "Operation Exposed Cloud"
  }
}

# 2. Network Weaknesses (Inbound SSH Port 22 open to 0.0.0.0/0)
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

# 3. Identity Weaknesses (Full Admin / Wildcard Resource)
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

# 4. Audit & Logging Weaknesses (Logging Disabled, Missing KMS CMK, Single-Region)
resource "aws_cloudtrail" "core_audit_trail" {
  name                          = "corp-main-audit-trail"
  s3_bucket_name                = "corp-audit-logs-archive"
  include_global_service_events = true
  is_multi_region_trail         = false
  enable_logging                = false
  enable_log_file_validation    = false
}
