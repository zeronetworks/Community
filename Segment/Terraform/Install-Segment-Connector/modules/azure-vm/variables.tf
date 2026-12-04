# Inputs for the Azure VM module.
# Most of the options below are passed straight through to the core
# module (../segment-connector-script). Those have the same names and
# defaults as in the core module.

# ---------------------------------------------------------------
# Which VMs to install on, and where the files are stored
# ---------------------------------------------------------------

variable "virtual_machine_ids" {
  description = "Full Azure resource IDs of the Linux VMs to install the connector on. One CustomScript extension is created per ID. Order matters: each extension is keyed by its index in this list (\"0\", \"1\", ...). Put new VMs at the END of the list. Changing the order replaces the extensions. A list (not a set) is used so that IDs of VMs created in the same configuration work at plan time."
  type        = list(string)
}

variable "storage_account_name" {
  description = "Name of the existing storage account that holds the installer zip and the script."
  type        = string
}

variable "storage_resource_group_name" {
  description = "Resource group of the existing storage account."
  type        = string
}

variable "storage_container_name" {
  description = "Name of the existing blob container in the storage account. Terraform does not create it."
  type        = string
}

variable "installer_zip_local_path" {
  description = "Path on this computer to the Segment Connector Linux installer zip. Terraform uploads it to the blob container. Set this OR installer_url, not both."
  type        = string
  default     = ""
}

variable "script_blob_name" {
  description = "Name of the install (or uninstall) script blob in the container. The VM downloads it under this name and runs it. Two module calls that share one container need different script_blob_name values, and different installer blob names too (the zip name is the file name of installer_zip_local_path). Must not be empty and must not contain a slash or a single quote."
  type        = string
  default     = "segment-connector.sh"

  validation {
    condition     = var.script_blob_name != "" && !can(regex("[/']", var.script_blob_name))
    error_message = "script_blob_name must not be empty and must not contain / or '."
  }
}

# ---------------------------------------------------------------
# How the VM gets the files and the token
# ---------------------------------------------------------------

variable "token_delivery" {
  description = "How the enrollment token reaches the VM. \"protected_settings\" puts it in the encrypted extension settings (set var.token). \"key_vault\" makes the VM read it from an Azure Key Vault secret, so it is never in Terraform state."
  type        = string
  default     = "protected_settings"

  validation {
    condition     = contains(["protected_settings", "key_vault"], var.token_delivery)
    error_message = "token_delivery must be \"protected_settings\" or \"key_vault\"."
  }
}

variable "blob_download" {
  description = "How the VM downloads the zip and script. \"sas\" puts a short-lived read-only link in the settings. \"managed_identity\" lets the VM's identity read the blobs, so no link is needed. Terraform still reads the storage account key in both modes (see the README)."
  type        = string
  default     = "sas"

  validation {
    condition     = contains(["sas", "managed_identity"], var.blob_download)
    error_message = "blob_download must be \"sas\" or \"managed_identity\"."
  }
}

variable "managed_identity_client_id" {
  description = "Client ID of the user-assigned identity the VM uses to DOWNLOAD the zip and script from storage. Only used when blob_download = \"managed_identity\"; ignored with \"sas\". Leave empty to use the VM's system-assigned identity. Not the same as azure_managed_identity_client_id, which is for reading the Key Vault secret."
  type        = string
  default     = ""
}

variable "sas_hours" {
  description = "How many hours the download link (SAS) stays valid. Only used when blob_download = \"sas\". The link is minted when the VM list or the trigger values change, so it must outlast the time a VM takes to download and run the installer."
  type        = number
  default     = 24

  validation {
    condition     = var.sas_hours >= 1
    error_message = "sas_hours must be at least 1."
  }
}

variable "token" {
  description = "Enrollment token. Only used when token_delivery = \"protected_settings\"; ignored with \"key_vault\", so it can be left empty then. It is kept in Terraform state. Never written to a file that is not encrypted by Azure."
  type        = string
  default     = ""
  sensitive   = true
}

variable "azure_key_vault_name" {
  description = "Key Vault name the VM reads the token from. Required when token_delivery = \"key_vault\"."
  type        = string
  default     = ""
}

variable "azure_key_vault_secret_name" {
  description = "Name of the Key Vault secret that holds the token. Required when token_delivery = \"key_vault\"."
  type        = string
  default     = ""
}

variable "azure_managed_identity_client_id" {
  description = "Client ID of the identity the VM uses to READ THE KEY VAULT SECRET (through IMDS). Empty means the system-assigned identity. Only used when token_delivery = \"key_vault\". Not the same as managed_identity_client_id, which is for downloading the blobs."
  type        = string
  default     = ""
}

# ---------------------------------------------------------------
# Extension settings
# ---------------------------------------------------------------

variable "extension_name" {
  description = "Name of the VM extension. Azure allows only one CustomScript extension per VM whatever its name, so a different name does not avoid a clash with an existing CustomScript extension. It only changes the name shown in Azure."
  type        = string
  default     = "zn-segment-connector"
}

variable "timeout_minutes" {
  description = "How long Terraform waits for the extension to finish creating. Applies to create only. Updates and re-runs use the provider's default timeout."
  type        = number
  default     = 30
}

variable "reinstall_trigger" {
  description = "Any text. Change it to run the install again on every VM. Empty means no forced reinstall."
  type        = string
  default     = ""
}

# ---------------------------------------------------------------
# Options passed to the core script module (same names as core)
# ---------------------------------------------------------------

variable "action" {
  description = "\"install\" or \"uninstall\"."
  type        = string
  default     = "install"

  validation {
    condition     = contains(["install", "uninstall"], var.action)
    error_message = "action must be \"install\" or \"uninstall\"."
  }
}

variable "installer_url" {
  description = "HTTPS URL the VM downloads the installer zip from. Set this OR installer_zip_local_path, not both."
  type        = string
  default     = ""

  validation {
    condition     = var.installer_url == "" || can(regex("^https://", var.installer_url))
    error_message = "installer_url must be empty or start with https://."
  }
}

variable "staging_dir" {
  description = "Folder on the VM where the installer is unpacked. Must be an absolute path (start with /)."
  type        = string
  default     = "/opt/zn-segment-connector-setup"

  validation {
    condition     = can(regex("^/", var.staging_dir))
    error_message = "staging_dir must be an absolute path that starts with /."
  }
}

variable "identity_file" {
  description = "File that shows the connector is already enrolled. If it exists, the script skips the install."
  type        = string
  default     = "/var/zeronetworks/.zn-internal/identity.json"
}

variable "run_as" {
  description = "Account the connector runs as: \"zn-user\" or \"root\"."
  type        = string
  default     = "zn-user"
}

variable "force" {
  description = "Pass -force to the installer."
  type        = bool
  default     = false
}

variable "asset_id" {
  description = "Existing asset ID to attach the connector to."
  type        = string
  default     = ""
}

variable "asset_name" {
  description = "Optional override for the new asset's display name. Needs allow_create."
  type        = string
  default     = ""
}

variable "allow_create" {
  description = "Let the installer create a new asset."
  type        = bool
  default     = false
}

variable "use_fqdn" {
  description = "Enroll the new asset by the VM's own FQDN, found on the VM at run time. Needs allow_create. See the segment-connector-script module."
  type        = bool
  default     = false
}

variable "use_static_ip" {
  description = "Enroll the new asset by static IP, named after the VM's hostname as configured on the VM. Needs allow_create. See the segment-connector-script module."
  type        = bool
  default     = false
}

variable "installer_env" {
  description = "Extra environment variables for the installer. Keys must be valid shell names."
  type        = map(string)
  default     = {}
}

variable "download_timeout" {
  description = "How long the installer may take to download. A number is in seconds. A Go duration such as \"5m\" also works. Empty means the default."
  type        = string
  default     = ""
}

variable "trace" {
  description = "Turn on installer tracing."
  type        = bool
  default     = false
}

variable "log_to_console" {
  description = "Print installer logs to the console as well."
  type        = bool
  default     = false
}

variable "report_version" {
  description = "Print the installer version before installing."
  type        = bool
  default     = true
}

variable "verify_connection" {
  description = "After install, wait for the connector to report it is connected."
  type        = bool
  default     = true
}

variable "verify_timeout" {
  description = "Seconds to wait for the connection check. Whole number, at least 10."
  type        = number
  default     = 180
}

variable "verify_strict" {
  description = "Fail the script (exit 2) if the connection check fails. If false, it only prints a warning."
  type        = bool
  default     = false
}

variable "log_file" {
  description = "Log file on the VM for the script."
  type        = string
  default     = "/var/log/zn-segment-connector-terraform.log"
}
