# Settings for this example. Put the values in terraform.tfvars (copy from terraform.tfvars.example).

variable "region" {
  description = "AWS region for the instance, for example us-east-1."
  type        = string
}

variable "instance_name" {
  description = "Name tag for the test instance."
  type        = string
}

variable "instance_type" {
  description = "EC2 instance type. t3.micro is small and low cost."
  type        = string
  default     = "t3.micro"
}

# The installer zip must be downloadable by the instance without a login.
# A pre-signed S3 URL works, but it expires, so set a long enough expiry for first boot.
variable "installer_url" {
  description = "https:// link to the installer zip that the instance can download at first boot."
  type        = string

  validation {
    condition     = can(regex("^https://", var.installer_url))
    error_message = "installer_url must start with https://."
  }
}

# Optional. The header value is the install token, so it ends up in the user data in plain text too.
variable "installer_url_token_header" {
  description = "Header the instance uses to send the install token when it downloads installer_url, for example Authorization. Empty sends no token. The token then lands in the user data in plain text, just like the token itself."
  type        = string
  default     = ""
}

variable "token" {
  description = "Installation token from the Zero Networks portal. Set it with TF_VAR_token, never in a tfvars file. It ends up in the user data."
  type        = string
  sensitive   = true
}

# Enrollment options. A new instance is not in the portal yet, so allow_create is usually true.
variable "allow_create" {
  description = "Let the portal create a new asset for this instance."
  type        = bool
  default     = true
}

variable "asset_name" {
  description = "Optional display name override for the new asset. Needs allow_create."
  type        = string
  default     = ""
}

variable "use_fqdn" {
  description = "Enroll by the VM's own FQDN, found on the VM (hostname -f). Needs allow_create."
  type        = bool
  default     = false
}

variable "use_static_ip" {
  description = "Enroll by static IP; the asset name is the VM's hostname. Needs allow_create."
  type        = bool
  default     = false
}

variable "run_as" {
  description = "Account the connector runs as: zn-user or root."
  type        = string
  default     = "zn-user"
}
