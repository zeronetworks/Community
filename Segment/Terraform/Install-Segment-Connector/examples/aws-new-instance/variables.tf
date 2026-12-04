# Settings for this example. Put the values in terraform.tfvars (copy from terraform.tfvars.example).

variable "region" {
  description = "AWS region for the instance and the bucket, for example us-east-1."
  type        = string
}

# The test instance.
variable "instance_name" {
  description = "Name tag for the test instance. Also used for the IAM role and profile names."
  type        = string
}

variable "instance_type" {
  description = "EC2 instance type. t3.micro is small and low cost."
  type        = string
  default     = "t3.micro"
}

variable "subnet_id" {
  description = "Subnet for the instance. Null uses the default VPC's subnet."
  type        = string
  default     = null
}

# The S3 bucket for the installer files. The name must be unique in AWS.
variable "bucket_name" {
  description = "Name of the S3 bucket to create. Must be globally unique."
  type        = string
}

# The installer: set exactly one of installer_zip_local_path or installer_url.
variable "installer_zip_local_path" {
  description = "Path to the installer zip on your computer, for example ../../installer/segment-connector-linux-installer-X.Y.Z.W.zip. Set this or installer_url, not both. Terraform uploads the zip."
  type        = string
  default     = ""
}

variable "installer_url" {
  description = "https:// link the instance downloads the zip from, for example a pre-signed URL. Set this or installer_zip_local_path, not both. Nothing is uploaded."
  type        = string
  default     = ""
}

variable "token" {
  description = "Installation token from the Zero Networks portal. Set it with TF_VAR_token, never in a tfvars file."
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

# Install options. Uninstall needs the token too.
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

# Other options.
variable "run_as" {
  description = "Account the connector runs as: zn-user or root."
  type        = string
  default     = "zn-user"
}

variable "reinstall_trigger" {
  description = "Change this value to rerun the install. Leave empty for a normal install."
  type        = string
  default     = ""
}
