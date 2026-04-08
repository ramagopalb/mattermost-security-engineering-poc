terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = "~> 2.0"
    }
  }
}

module "aws_security" {
  source      = "./modules/aws-security"
  environment = var.environment
  account_id  = var.account_id
}

module "kubernetes_security" {
  source      = "./modules/kubernetes-security"
  namespace   = var.namespace
  environment = var.environment
}

# Security audit log config
resource "aws_cloudwatch_log_group" "security_audit" {
  name              = "/mattermost/${var.environment}/security-audit"
  retention_in_days = 365
}

# GuardDuty enablement
resource "aws_guardduty_detector" "main" {
  enable = true
  datasources {
    s3_logs {
      enable = true
    }
    kubernetes {
      audit_logs {
        enable = true
      }
    }
  }
}

# SecurityHub standards
resource "aws_securityhub_account" "main" {}

variable "environment" {
  type    = string
  default = "poc"
}

variable "account_id" {
  type    = string
  default = "123456789012"
}

variable "namespace" {
  type    = string
  default = "security"
}
