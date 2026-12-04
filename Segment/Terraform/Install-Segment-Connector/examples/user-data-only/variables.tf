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

# Install options. Uninstall is only useful with a path that runs the script again (see the README).
variable "action" {
  description = "\"install\" to install the connector, or \"uninstall\" to remove it. The token is still required for uninstall."
  type        = string
  default     = "install"

  validation {
    condition     = contains(["install", "uninstall"], var.action)
    error_message = "action must be \"install\" or \"uninstall\"."
  }
}

variable "force" {
  description = "Pass -force to the installer. Used to replace an existing asset ID, and on uninstall."
  type        = bool
  default     = false
}

variable "trace" {
  description = "Turn on installer trace logging."
  type        = bool
  default     = false
}

variable "download_timeout" {
  description = "How long the installer may take to download its package. A number is in seconds, such as \"600\". A Go duration such as \"10m\" also works. Empty uses the installer default."
  type        = string
  default     = ""
}

variable "reinstall" {
  description = "Run the installer again even when the connector is already installed."
  type        = bool
  default     = false
}
