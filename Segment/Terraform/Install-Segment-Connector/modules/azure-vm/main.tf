# Installs the Segment Connector on Azure Linux VMs.
#
# What this file does, in order:
#   1. Builds the install or uninstall script with the core module.
#   2. Uploads the script (and the installer zip, if a local zip is given)
#      to a blob container.
#   3. Makes a short-lived read-only link (SAS) to that container.
#   4. Adds a CustomScript extension to each VM. The VM downloads the
#      files and runs the script.
#
# The installer comes from exactly one of two places:
#   - installer_zip_local_path: Terraform uploads the zip to the container.
#   - installer_url: the VM downloads the zip from that HTTPS URL.

# ---------------------------------------------------------------
# Local values: names, the token setting, and the re-run number
# ---------------------------------------------------------------

locals {
  # True when the zip is uploaded from this computer. False when the VM
  # downloads it from installer_url instead.
  use_zip = var.installer_zip_local_path != ""

  # Name of the zip in the blob container. Empty when no zip is uploaded.
  zip_blob_name = local.use_zip ? basename(var.installer_zip_local_path) : ""

  # The core script reads the token from an environment variable
  # (token_source "env") or from Key Vault (token_source "azure_key_vault").
  token_source = var.token_delivery == "key_vault" ? "azure_key_vault" : "env"

  # Fingerprint of the zip file. Used to decide when to re-run. Only read
  # when a local zip is given, so URL mode never touches the file.
  zip_md5 = local.use_zip ? filemd5(var.installer_zip_local_path) : ""

  # Text of the script the VM runs. The core module's user_data follows
  # var.action: the install script, or the uninstall script when action is
  # "uninstall".
  script_content = module.script.user_data

  # Inputs that decide when the extension must run again. Both values
  # below are built from this same list.
  rerun_inputs = [
    sha1(local.script_content),
    local.zip_md5,
    var.installer_url,
    var.reinstall_trigger,
    var.action,
  ]

  # Number that changes when a re-run should happen. The extension sees
  # the change in its settings and runs the script again.
  # The number is taken from the first 7 hex digits of a SHA-1 hash, so it
  # always fits in a 32-bit integer.
  rerun_timestamp = parseint(substr(sha1(join("|", local.rerun_inputs)), 0, 7), 16)

  # SHA-256 of the same inputs. Not secret: it is only a fingerprint. Used
  # to renew the download link (time_static.sas) whenever a re-run is due.
  rerun_fingerprint = nonsensitive(sha256(join("|", local.rerun_inputs)))

  # Shell command the extension runs. The token goes in front as an
  # environment variable, but only when it is delivered this way.
  # Base64 keeps the token safe to put in a command line.
  token_prefix = var.token_delivery == "protected_settings" ? "ZN_SEGMENT_CONNECTOR_TOKEN_B64=${base64encode(var.token)} " : ""
  command      = "${local.token_prefix}/bin/bash ${var.script_blob_name}"

  # Managed identity settings for the extension. An empty client ID means
  # the VM's system-assigned identity is used.
  managed_identity = var.managed_identity_client_id == "" ? tomap({}) : tomap({
    clientId = var.managed_identity_client_id
  })

  # Read-only link suffix (starts with "?"). Empty in managed_identity mode,
  # where the VM reads the blobs with its own identity.
  sas_token = try(data.azurerm_storage_account_blob_container_sas.this[0].sas, "")

  # Download links the VM fetches. In SAS mode each link ends with the
  # suffix; in managed identity mode the suffix is empty. The zip link is
  # only present when the zip is uploaded (a for expression, so no index
  # into an empty count).
  script_file_uri = "${azurerm_storage_blob.script.url}${local.sas_token}"
  zip_file_uris   = [for blob in azurerm_storage_blob.installer : "${blob.url}${local.sas_token}"]
  file_uris       = concat([local.script_file_uri], local.zip_file_uris)
}

# ---------------------------------------------------------------
# Core module: builds the install script text
# ---------------------------------------------------------------

module "script" {
  source = "../segment-connector-script"

  action                           = var.action
  token_source                     = local.token_source
  azure_key_vault_name             = var.azure_key_vault_name
  azure_key_vault_secret_name      = var.azure_key_vault_secret_name
  azure_managed_identity_client_id = var.azure_managed_identity_client_id

  # The zip sits next to the script on the VM, so the script finds it
  # by its file name alone. In URL mode the core default name is used.
  installer_zip_path = local.use_zip ? local.zip_blob_name : "segment-connector-linux-installer.zip"
  installer_url      = var.installer_url

  staging_dir   = var.staging_dir
  identity_file = var.identity_file
  run_as        = var.run_as
  force         = var.force

  # Any non-empty reinstall_trigger forces the install to run again.
  reinstall = var.reinstall_trigger != ""

  asset_id      = var.asset_id
  asset_name    = var.asset_name
  allow_create  = var.allow_create
  use_fqdn      = var.use_fqdn
  use_static_ip = var.use_static_ip
  installer_env = var.installer_env

  download_timeout = var.download_timeout
  trace            = var.trace
  log_to_console   = var.log_to_console

  report_version    = var.report_version
  verify_connection = var.verify_connection
  verify_timeout    = var.verify_timeout
  verify_strict     = var.verify_strict
  log_file          = var.log_file
}

# ---------------------------------------------------------------
# Input checks: installer source and token
# ---------------------------------------------------------------

# A resource with no for_each, so the checks run on every plan, even when
# virtual_machine_ids is empty (the extension below has no instances then,
# so its own preconditions would never run).
resource "terraform_data" "inputs_check" {
  lifecycle {
    precondition {
      condition     = var.installer_zip_local_path != "" || var.installer_url != ""
      error_message = "Set installer_zip_local_path or installer_url."
    }

    precondition {
      condition     = !(var.installer_zip_local_path != "" && var.installer_url != "")
      error_message = "Set only one of installer_zip_local_path and installer_url."
    }

    # With token_delivery = "protected_settings", a token must be given.
    precondition {
      condition     = var.token_delivery != "protected_settings" || var.token != ""
      error_message = "token must be set when token_delivery is \"protected_settings\"."
    }
  }
}

# ---------------------------------------------------------------
# Storage: the zip and the script go into an existing container
# ---------------------------------------------------------------

# The storage account must already exist. This data source looks it up.
data "azurerm_storage_account" "this" {
  name                = var.storage_account_name
  resource_group_name = var.storage_resource_group_name
}

# The installer zip. Terraform uploads it from the local file. Only created
# when installer_zip_local_path is set (otherwise the VM uses installer_url).
resource "azurerm_storage_blob" "installer" {
  count = local.use_zip ? 1 : 0

  name                   = local.zip_blob_name
  storage_account_name   = var.storage_account_name
  storage_container_name = var.storage_container_name
  type                   = "Block"
  source                 = var.installer_zip_local_path

  # A checksum of the file, so Azure can check the upload.
  content_md5 = local.zip_md5
}

# The install or uninstall script. Terraform uploads the text from the core
# module.
resource "azurerm_storage_blob" "script" {
  name                   = var.script_blob_name
  storage_account_name   = var.storage_account_name
  storage_container_name = var.storage_container_name
  type                   = "Block"
  source_content         = local.script_content
}

# ---------------------------------------------------------------
# Download link (SAS): a time-limited, read-only key for the container
# ---------------------------------------------------------------

# A fixed time point. It is set when Terraform first creates it and is
# only renewed when one of the triggers changes. This keeps the plan steady
# between runs.
resource "time_static" "sas" {
  triggers = {
    reinstall_trigger = var.reinstall_trigger
    sas_hours         = tostring(var.sas_hours)

    # Hash of everything that makes the extension run again: the script,
    # the zip, the URL, reinstall_trigger and action. When any of them
    # changes, the extension re-runs, so it needs a fresh link. Without
    # this, the re-run could reuse a link that has already expired.
    # Not secret: it is a SHA-256 hash.
    rerun_fingerprint = local.rerun_fingerprint

    # Adding, removing or reordering VMs starts a new link window. Without
    # this, a VM added weeks later could get a link that expires before it
    # downloads. The hash keeps the list out of plain text here.
    # Unknown until apply when a VM is created in the same configuration.
    vm_ids = sha1(join(",", var.virtual_machine_ids))
  }
}

# The read-only link for the container. The "sas" value starts with "?".
# Only created when blob_download = "sas".
data "azurerm_storage_account_blob_container_sas" "this" {
  count = var.blob_download == "sas" ? 1 : 0

  connection_string = data.azurerm_storage_account.this.primary_connection_string
  container_name    = var.storage_container_name

  # Start 15 minutes early, so a VM whose clock is a little behind still
  # gets a valid link.
  start  = timeadd(time_static.sas.rfc3339, "-15m")
  expiry = timeadd(time_static.sas.rfc3339, "${var.sas_hours}h")

  # The provider needs every permission listed. Only read is allowed,
  # which is all the VM needs to download the files.
  permissions {
    read   = true
    add    = false
    create = false
    write  = false
    delete = false
    list   = false
  }
}

# ---------------------------------------------------------------
# VM extension: runs the script on each VM
# ---------------------------------------------------------------

resource "azurerm_virtual_machine_extension" "script" {
  # One extension per VM. The key is the VM's position in
  # virtual_machine_ids ("0", "1", ...). Keys by position let VM IDs that
  # are only known after apply be used. Put new VMs at the end of the list.
  for_each = { for i, id in var.virtual_machine_ids : tostring(i) => id }

  name               = var.extension_name
  virtual_machine_id = each.value

  # Make a bad installer input fail at plan time, even with no VMs.
  depends_on = [terraform_data.inputs_check]

  # Azure's own CustomScript extension for Linux, version 2.1.
  publisher            = "Microsoft.Azure.Extensions"
  type                 = "CustomScript"
  type_handler_version = "2.1"

  # Public settings. Only the re-run number goes here, because public
  # settings are not encrypted. The token must never go in this block.
  settings = jsonencode({
    timestamp = local.rerun_timestamp
  })

  # Protected settings are encrypted in transit and on the VM. The file
  # links, the command, and the managed identity go here.
  # Azure does not allow a managed identity together with a storage key or
  # link, so the two modes build different settings.
  protected_settings = var.blob_download == "managed_identity" ? jsonencode({
    fileUris         = local.file_uris
    commandToExecute = local.command
    managedIdentity  = local.managed_identity
    }) : jsonencode({
    fileUris         = local.file_uris
    commandToExecute = local.command
  })

  timeouts {
    create = "${var.timeout_minutes}m"
  }

  lifecycle {
    # Same installer checks as terraform_data.inputs_check, repeated here
    # so the error also shows on the extension itself.
    precondition {
      condition     = var.installer_zip_local_path != "" || var.installer_url != ""
      error_message = "Set installer_zip_local_path or installer_url."
    }

    precondition {
      condition     = !(var.installer_zip_local_path != "" && var.installer_url != "")
      error_message = "Set only one of installer_zip_local_path and installer_url."
    }
  }
}
