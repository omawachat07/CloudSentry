# ==============================================================================
# CloudSentry Acceptance Test Scenario: Vulnerable Infrastructure Stack
# WARNING: SYNTHETIC TEST FIXTURE FOR ACCEPTANCE VALIDATION
# ==============================================================================

terraform {
  required_version = ">= 1.0.0"
}

# ------------------------------------------------------------------------------
# 1. S3 Storage Weakness: Publicly Accessible Data Bucket
# Triggers: CS-TF-S3-001 (Public ACL), CS-TF-S3-002 (Missing SSE),
#           CS-TF-S3-003 (Disabled Versioning), CS-TF-S3-004 (Missing PAB)
# ------------------------------------------------------------------------------
resource "aws_s3_bucket" "public_data_bucket" {
  bucket = "corp-customer-analytics-public"
  acl    = "public-read"

  tags = {
    Environment = "Staging"
    Project     = "AcceptanceValidation"
  }
}

# ------------------------------------------------------------------------------
# 2. Network Security Weakness: Ingress Exposing SSH (Port 22) to Internet
# Triggers: CS-TF-NET-001 (SSH Port 22 open to 0.0.0.0/0)
# ------------------------------------------------------------------------------
resource "aws_security_group" "ssh_bastion_sg" {
  name        = "corp-ssh-bastion-sg"
  description = "Bastion security group exposing administrative SSH"

  ingress {
    description = "Public SSH ingress"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# ------------------------------------------------------------------------------
# 3. IAM Policy Weakness: Wildcard Full Administrator Permissions
# Triggers: CS-TF-IAM-001 (Wildcard Action), CS-TF-IAM-002 (Wildcard Resource),
#           CS-TF-IAM-003 (Full Admin), CS-TF-IAM-004 (Privilege Escalation)
# ------------------------------------------------------------------------------
resource "aws_iam_policy" "wildcard_admin_policy" {
  name        = "ExcessiveAdminPolicy"
  description = "Overly permissive policy with wildcard privileges"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "FullSuperuserPrivileges"
        Effect   = "Allow"
        Action   = "*"
        Resource = "*"
      }
    ]
  })
}

# ------------------------------------------------------------------------------
# 4. Correctly Configured Secure Resource (Negative Control Test)
# Expected Result: 0 Security Findings
# ------------------------------------------------------------------------------
resource "aws_s3_bucket" "secure_vault_bucket" {
  bucket = "corp-immutable-audit-vault"
  acl    = "private"

  server_side_encryption_configuration {
    rule {
      apply_server_side_encryption_by_default {
        sse_algorithm = "AES256"
      }
    }
  }

  versioning {
    enabled = true
  }

  tags = {
    Environment = "Production"
    Classification = "Restricted"
  }
}

resource "aws_s3_bucket_public_access_block" "secure_vault_pab" {
  bucket                  = aws_s3_bucket.secure_vault_bucket.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
