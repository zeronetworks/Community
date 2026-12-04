# This file says which Terraform and provider versions this module needs.

terraform {
  # Modules need Terraform 1.5 or newer. The tests need 1.7 or newer.
  required_version = ">= 1.5.0"

  required_providers {
    # The AWS provider creates the S3 files, the SSM document and the SSM association.
    # Pinned below 6.0 on purpose. The module reads data.aws_region.current.name,
    # which is deprecated in AWS provider v6. Move to v6 only after updating that code.
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0, < 6.0"
    }
  }
}
