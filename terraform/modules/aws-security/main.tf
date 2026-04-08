# IAM password policy
resource "aws_iam_account_password_policy" "strict" {
  minimum_password_length        = 14
  require_lowercase_characters   = true
  require_numbers                = true
  require_uppercase_characters   = true
  require_symbols                = true
  allow_users_to_change_password = true
  max_password_age               = 90
  password_reuse_prevention      = 24
}

# Permission boundary — prevents privilege escalation
resource "aws_iam_policy" "developer_boundary" {
  name        = "mattermost-developer-boundary-${var.environment}"
  description = "Permission boundary for developer IAM roles"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["ec2:Describe*", "s3:Get*", "s3:List*", "logs:*", "cloudwatch:*"]
        Resource = "*"
      },
      {
        Effect   = "Deny"
        Action   = ["iam:*", "organizations:*", "account:*"]
        Resource = "*"
      }
    ]
  })
}

# SCP — prevent disabling CloudTrail
resource "aws_organizations_policy" "prevent_cloudtrail_disable" {
  name        = "PreventCloudTrailDisable"
  description = "Prevents disabling or modifying CloudTrail"
  type        = "SERVICE_CONTROL_POLICY"
  content = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Deny"
      Action = [
        "cloudtrail:StopLogging",
        "cloudtrail:DeleteTrail",
        "cloudtrail:UpdateTrail",
      ]
      Resource = "*"
    }]
  })
}

# S3 block public access at account level
resource "aws_s3_account_public_access_block" "main" {
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# CloudTrail for audit logging
resource "aws_cloudtrail" "audit" {
  name                          = "mattermost-audit-${var.environment}"
  s3_bucket_name                = "mattermost-audit-logs-${var.account_id}"
  include_global_service_events = true
  is_multi_region_trail         = true
  enable_log_file_validation    = true
  cloud_watch_logs_group_arn    = "arn:aws:logs:eu-west-1:${var.account_id}:log-group:/mattermost/${var.environment}/security-audit:*"
}

variable "environment" { type = string }
variable "account_id" { type = string }
