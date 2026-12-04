# Settings for this example. Put the values in terraform.tfvars (copy from terraform.tfvars.example).

# Proxmox access. The API token is secret, so set it with TF_VAR_proxmox_api_token, never in a tfvars file.
variable "proxmox_endpoint" {
  description = "URL of the Proxmox VE web API, for example https://pve.example.com:8006/."
  type        = string

  validation {
    condition     = can(regex("^https://", var.proxmox_endpoint))
    error_message = "proxmox_endpoint must start with https://."
  }
}

variable "proxmox_api_token" {
  description = "Proxmox API token in the form user@realm!tokenid=secret. Set it with TF_VAR_proxmox_api_token, never in a tfvars file. The token needs permission to clone VMs, write to the snippets datastore and configure the VM."
  type        = string
  sensitive   = true
}

variable "proxmox_insecure" {
  description = "Skip TLS certificate checks for the Proxmox API. Use true only for a self-signed certificate on a test host."
  type        = bool
  default     = false
}

variable "proxmox_node" {
  description = "Name of the Proxmox node that runs the new VM, for example pve."
  type        = string
}

variable "proxmox_ssh_username" {
  description = "User the provider logs in as over SSH to the Proxmox node, to upload the snippet file. Uses your ssh-agent, or the key in proxmox_ssh_private_key_path when that is set."
  type        = string
  default     = "root"
}

# Optional. The provider does not read ~/.ssh/config, so use this when your agent holds no key the node accepts.
variable "proxmox_ssh_private_key_path" {
  description = "Path to a private key file the provider uses to log in over SSH to the Proxmox node, for example ~/.ssh/id_ed25519. The key must not have a passphrase. Empty uses your ssh-agent instead."
  type        = string
  default     = ""
}

# The template is a Linux cloud-init image that already has qemu-guest-agent installed.
variable "template_vm_id" {
  description = "Proxmox ID of the cloud-init template VM to clone, for example 9000."
  type        = number
}

variable "datastore_id" {
  description = "Datastore for the new VM's cloud-init drive, for example local-lvm. It must support Disk image content. The VM's own disk stays on the template's storage, because the clone sets no datastore."
  type        = string
}

# The snippets datastore must have the Snippets content type enabled. The default local datastore often has it.
variable "snippets_datastore_id" {
  description = "Datastore for the snippet file that holds the install script. It must have the Snippets content type enabled."
  type        = string
  default     = "local"
}

variable "vm_name" {
  description = "Name for the new test VM. The snippet file name is built from it."
  type        = string
}

variable "cores" {
  description = "Number of CPU cores for the new VM."
  type        = number
  default     = 2
}

variable "memory_mb" {
  description = "Memory for the new VM, in megabytes."
  type        = number
  default     = 2048
}

# Where the VM gets the installer zip. There are two ways:
#   1. Leave installer_url empty and set zn_api_url and zn_api_token. Terraform asks the Zero Networks
#      portal for a short-lived signed download link, the same way the portal's own download works.
#   2. Set installer_url to a link the VM can download without a login (for example a pre-signed URL).
variable "installer_url" {
  description = "Optional. https:// link to the installer zip that the VM can download at first boot. Leave empty to get a signed link from the Zero Networks portal with zn_api_url and zn_api_token."
  type        = string
  default     = ""

  validation {
    condition     = var.installer_url == "" || can(regex("^https://", var.installer_url))
    error_message = "installer_url must be empty or start with https://."
  }
}

variable "zn_api_url" {
  description = "Your Zero Networks portal domain, without https://, for example example-admin.zeronetworks.com. Used with zn_api_token to get a signed installer link. Ignored when installer_url is set."
  type        = string
  default     = ""

  validation {
    condition     = !can(regex("^https?://", var.zn_api_url))
    error_message = "zn_api_url is a domain name only. Remove the https:// prefix."
  }
}

variable "zn_api_token" {
  description = "Zero Networks portal API key (not the install token). Used only on your machine, to ask the portal for a signed installer link. It is never sent to the VM. Set it with TF_VAR_zn_api_token, never in a tfvars file."
  type        = string
  default     = ""
  sensitive   = true
}

variable "token" {
  description = "Installation token from the Zero Networks portal. Set it with TF_VAR_token, never in a tfvars file. It ends up in the snippet file."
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

variable "run_as" {
  description = "Account the connector runs as: zn-user or root."
  type        = string
  default     = "zn-user"
}

# Install options. Uninstall only takes effect with a path that runs the script again (see the README).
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
