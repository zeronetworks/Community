# WARNING: NOT RECOMMENDED FOR PRODUCTION.
# This example puts the token into a snippet file on the Proxmox datastore, in plain text.
# The same token is also in the Terraform state. Anyone who can read the snippet file can read the token.
# The script runs only once, at first boot. A later reinstall needs another path (Azure or SSM).
# Use it only for short-lived test VMs, and rotate the token afterwards.
#
# user_data_file_id replaces the user data that Proxmox would generate for the VM.
# The SSH keys and users must come from the template, or be added inside the script.

terraform {
  required_version = ">= 1.5.0"

  required_providers {
    proxmox = {
      source  = "bpg/proxmox"
      version = ">= 0.66, < 1.0"
    }

    # The http provider asks the Zero Networks portal for a signed installer link.
    http = {
      source  = "hashicorp/http"
      version = ">= 3.4, < 4.0"
    }
  }
}

# Proxmox access. The API token is set with TF_VAR_proxmox_api_token, never in a tfvars file.
# The SSH settings let the provider log in to the Proxmox node to upload the snippet file.
# By default the provider uses your ssh-agent. When proxmox_ssh_private_key_path is set,
# it logs in with that key file instead.
provider "proxmox" {
  endpoint  = var.proxmox_endpoint
  api_token = var.proxmox_api_token
  insecure  = var.proxmox_insecure

  ssh {
    agent       = var.proxmox_ssh_private_key_path == ""
    username    = var.proxmox_ssh_username
    private_key = var.proxmox_ssh_private_key_path == "" ? null : file(pathexpand(var.proxmox_ssh_private_key_path))
  }
}

# Ask the Zero Networks portal for a signed link to the Linux installer zip.
# This runs on your machine, only when installer_url is empty. The API key never goes to the VM.
# The portal answers with JSON like {"url": "<signed link>"}. The link works without a login, but it
# expires after a short time, so the VM must boot soon after apply.
data "http" "installer" {
  count = var.installer_url == "" ? 1 : 0

  url = "https://${var.zn_api_url}/api/v1/download/segment-connector/installer?platform=LINUX_X64"

  request_headers = {
    Authorization = var.zn_api_token
    Origin        = "https://${var.zn_api_url}"
    Referer       = "https://${var.zn_api_url}/"
  }

  lifecycle {
    precondition {
      condition     = var.zn_api_url != "" && var.zn_api_token != ""
      error_message = "Set installer_url, or set both zn_api_url and zn_api_token so Terraform can get a signed installer link from the portal."
    }

    postcondition {
      condition     = self.status_code == 200
      error_message = "The Zero Networks portal did not return an installer link (HTTP status ${self.status_code}). Check zn_api_url and that zn_api_token is a portal API key."
    }
  }
}

locals {
  # The link the VM downloads from: your own installer_url, or the signed link from the portal.
  installer_url = var.installer_url != "" ? var.installer_url : sensitive(jsondecode(data.http.installer[0].response_body).url)
}

# Build the install script with the core module. It does not talk to Proxmox.
# The token is embedded in the script, and the script downloads the zip from the installer link.
module "script" {
  source = "../../modules/segment-connector-script"

  action        = "install"
  token_source  = "embedded"
  token         = var.token
  installer_url = local.installer_url

  # A signed portal link must not get an extra header, so the token header is used only with your own installer_url.
  installer_url_token_header = var.installer_url == "" ? "" : var.installer_url_token_header

  allow_create  = var.allow_create
  use_fqdn      = var.use_fqdn
  asset_name    = var.asset_name
  use_static_ip = var.use_static_ip
  run_as        = var.run_as
}

# Upload the script as a snippet file on the Proxmox datastore.
# The snippets datastore must have the "Snippets" content type enabled.
resource "proxmox_virtual_environment_file" "user_data" {
  # Snippets are cloud-init user data files.
  content_type = "snippets"
  datastore_id = var.snippets_datastore_id
  node_name    = var.proxmox_node

  # The script text. The file name ends in .sh because the script starts with #!/bin/bash.
  source_raw {
    data      = module.script.user_data
    file_name = "${var.vm_name}-segment-connector.sh"
  }

  # The signed installer link changes on every plan, and the script only runs at first boot anyway.
  # So a later plan ignores the script text. To apply a changed script, replace the snippet and the VM:
  #   terraform apply -replace=proxmox_virtual_environment_file.user_data -replace=proxmox_virtual_environment_vm.vm
  lifecycle {
    ignore_changes = [source_raw]
  }
}

# The test VM. It is cloned from a cloud-init template, then uses the snippet as its user data.
resource "proxmox_virtual_environment_vm" "vm" {
  name      = var.vm_name
  node_name = var.proxmox_node

  # Copy the VM from the template. The template must be a Linux cloud-init image.
  clone {
    vm_id = var.template_vm_id
  }

  # Enable the QEMU guest agent, so Proxmox can show the VM's IP address.
  agent {
    enabled = true
  }

  # Number of CPU cores for the new VM.
  cpu {
    cores = var.cores
  }

  # Memory for the new VM, in megabytes.
  memory {
    dedicated = var.memory_mb
  }

  # Cloud-init settings. The cloud-init drive goes on datastore_id.
  # user_data_file_id points at the snippet, so the script runs at first boot.
  initialization {
    datastore_id      = var.datastore_id
    user_data_file_id = proxmox_virtual_environment_file.user_data.id

    # Get the IP address from DHCP.
    ip_config {
      ipv4 {
        address = "dhcp"
      }
    }
  }
}

output "vm_id" {
  description = "Proxmox ID of the test VM."
  value       = proxmox_virtual_environment_vm.vm.vm_id
}

output "vm_name" {
  description = "Name of the test VM."
  value       = proxmox_virtual_environment_vm.vm.name
}
