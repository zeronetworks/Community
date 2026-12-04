# Settings for this example. Put the values in terraform.tfvars (copy from terraform.tfvars.example).

# Where the test VM and its network go.
variable "resource_group_name" {
  description = "Name of the resource group to create."
  type        = string
}

variable "location" {
  description = "Azure region, for example eastus."
  type        = string
}

# The test VM.
variable "vm_name" {
  description = "Name of the test VM. It is also used for the network names."
  type        = string
}

variable "vm_size" {
  description = "VM size. Standard_B1s is small and low cost."
  type        = string
  default     = "Standard_B1s"
}

variable "admin_username" {
  description = "Login name on the VM."
  type        = string
  default     = "azureuser"
}

variable "ssh_public_key_path" {
  description = "Path to your SSH public key file, for example ~/.ssh/id_ed25519.pub."
  type        = string
}

# Storage for the installer files. The name must be unique in Azure, 3 to 24 lowercase letters and digits.
variable "storage_account_name" {
  description = "Name of the storage account to create. Must be globally unique."
  type        = string
}

variable "storage_container_name" {
  description = "Name of the blob container to create."
  type        = string
  default     = "segment-connector"
}

# The installer: set exactly one of installer_zip_local_path or installer_url.
variable "installer_zip_local_path" {
  description = "Path to the installer zip on your computer, for example ../../installer/segment-connector-linux-installer-X.Y.Z.W.zip. Set this or installer_url, not both. Terraform uploads the zip."
  type        = string
  default     = ""
}

variable "installer_url" {
  description = "https:// link the VM downloads the zip from, for example a pre-signed URL. Set this or installer_zip_local_path, not both. Nothing is uploaded."
  type        = string
  default     = ""
}

variable "token" {
  description = "Installation token from the Zero Networks portal. Set it with TF_VAR_token, never in a tfvars file."
  type        = string
  sensitive   = true
}

# Enrollment options. A new VM is not in the portal yet, so allow_create is usually true.
variable "allow_create" {
  description = "Let the portal create a new asset for this VM."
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
