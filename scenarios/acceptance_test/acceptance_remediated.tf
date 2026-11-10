# ==============================================================================
# CloudSentry Acceptance Test Scenario: Remediated Infrastructure Stack
# Hardened and verified configuration addressing all detected weaknesses.
# ==============================================================================

terraform {
  required_version = ">= 1.0.0"
}

# ------------------------------------------------------------------------------
# 1. Remediated S3 Storage: Private, Encrypted, Versioned, Block Public Access
# Remediates: CS-TF-S3-001, CS-TF-S3-002, CS-TF-S3-003, CS-TF-S3-004
# ------------------------------------------------------------------------------
resource "aws_s3_bucket" "public_data_bucket" {
  bucket = "corp-customer-analytics-public"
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
    Environment = "Staging"
    Project     = "AcceptanceValidation"
    Hardened    = "True"
  }
}

resource "aws_s3_bucket_public_access_block" "public_data_bucket_pab" {
  bucket                  = aws_s3_bucket.public_data_bucket.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# ------------------------------------------------------------------------------
# 2. Remediated Network: SSH Ingress Restricted to Internal CIDR
# Remediates: CS-TF-NET-001
# ------------------------------------------------------------------------------
resource "aws_security_group" "ssh_bastion_sg" {
  name        = "corp-ssh-bastion-sg"
  description = "Bastion security group with restricted administrative SSH"

  ingress {
    description = "Restricted internal SSH access"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/16"]
  }
}

# ------------------------------------------------------------------------------
# 3. Remediated IAM Policy: Scoped Least-Privilege Read Actions
# Remediates: CS-TF-IAM-003
# ------------------------------------------------------------------------------
resource "aws_iam_policy" "wildcard_admin_policy" {
  name        = "ScopedAnalyticsReadPolicy"
  description = "Least-privilege scoped read access for analytics service"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "AllowScopedBucketReadOnly"
        Effect   = "Allow"
        Action   = [
          "s3:GetObject",
          "s3:ListBucket"
        ]
        Resource = [
          "arn:aws:s3:::corp-customer-analytics-public",
          "arn:aws:s3:::corp-customer-analytics-public/*"
        ]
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
