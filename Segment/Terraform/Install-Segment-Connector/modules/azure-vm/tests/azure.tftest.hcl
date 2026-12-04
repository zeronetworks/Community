# Tests for the Azure VM module.
#
# These tests use mock providers, so no Azure account is needed and nothing
# real is created. Run them from modules/azure-vm with:
#   terraform init -backend=false
#   terraform test
#
# Needs Terraform 1.7 or newer.

# Fake results for the Azure calls the plan makes.
mock_provider "azurerm" {
  mock_data "azurerm_storage_account" {
    defaults = {
      primary_connection_string = "DefaultEndpointsProtocol=https;AccountName=fakeacct;AccountKey=ZmFrZQ==;EndpointSuffix=core.windows.net"
    }
  }

  mock_data "azurerm_storage_account_blob_container_sas" {
    defaults = {
      sas = "?sv=2023-01-03&sr=c&sp=r&sig=fake"
    }
  }

  mock_resource "azurerm_storage_blob" {
    defaults = {
      url = "https://fakeacct.blob.core.windows.net/zn-installer/fake.blob"
    }
  }
}

# Fake fixed time, so the SAS window is the same on every run.
mock_provider "time" {
  mock_resource "time_static" {
    defaults = {
      rfc3339 = "2026-11-04T12:00:00Z"
    }
  }
}

variables {
  # Two VMs, so we can check there is one extension per VM.
  virtual_machine_ids = [
    "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-test/providers/Microsoft.Compute/virtualMachines/vm-one",
    "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-test/providers/Microsoft.Compute/virtualMachines/vm-two",
  ]
  storage_account_name        = "fakeacct"
  storage_resource_group_name = "rg-test"
  storage_container_name      = "zn-installer"

  # The file only needs to exist, because the plan reads its checksum.
  # versions.tf is always present in this module.
  installer_zip_local_path = "versions.tf"

  token = "test-token-value-123"
}

# Run with the default settings: protected settings delivery, SAS links.
# This uses "apply" rather than "plan", because the protected settings
# include blob URLs and a SAS value that are only known after apply. The
# mock providers create nothing real.
run "install_uses_protected_settings" {
  command = apply

  assert {
    condition     = length(azurerm_virtual_machine_extension.script) == length(var.virtual_machine_ids)
    error_message = "There must be exactly one extension per VM ID."
  }

  assert {
    condition     = alltrue([for ext in values(azurerm_virtual_machine_extension.script) : ext.publisher == "Microsoft.Azure.Extensions"])
    error_message = "Every extension must use publisher Microsoft.Azure.Extensions."
  }

  assert {
    condition     = alltrue([for ext in values(azurerm_virtual_machine_extension.script) : ext.type == "CustomScript"])
    error_message = "Every extension must use type CustomScript."
  }

  assert {
    condition     = alltrue([for ext in values(azurerm_virtual_machine_extension.script) : ext.type_handler_version == "2.1"])
    error_message = "Every extension must use type handler version 2.1."
  }

  # The token must be inside the encrypted protected settings, as the
  # base64-encoded value in the command.
  assert {
    condition     = alltrue([for ext in values(azurerm_virtual_machine_extension.script) : jsondecode(ext.protected_settings).commandToExecute == "ZN_SEGMENT_CONNECTOR_TOKEN_B64=${base64encode("test-token-value-123")} /bin/bash segment-connector.sh"])
    error_message = "commandToExecute must carry the base64 token and run the script."
  }

  # The plain token must not show up in the public settings.
  assert {
    condition     = alltrue([for ext in values(azurerm_virtual_machine_extension.script) : length(regexall("test-token-value-123", ext.settings)) == 0])
    error_message = "The plain token must not appear in the public settings."
  }

  # Public settings must hold only the timestamp.
  assert {
    condition     = alltrue([for ext in values(azurerm_virtual_machine_extension.script) : length(keys(jsondecode(ext.settings))) == 1])
    error_message = "Public settings must hold only the re-run timestamp."
  }

  assert {
    condition     = alltrue([for ext in values(azurerm_virtual_machine_extension.script) : length(jsondecode(ext.protected_settings).fileUris) == 2])
    error_message = "Protected settings must list the script and the installer zip."
  }

  # The uploaded script must be the install script (action defaults to install).
  assert {
    condition     = strcontains(azurerm_storage_blob.script.source_content, "ACTION='install'")
    error_message = "With action = \"install\" the uploaded script must contain ACTION='install'."
  }
}

# action = "uninstall" must upload the uninstall script, not the install one.
run "uninstall_action_uploads_uninstall_script" {
  command = apply

  variables {
    action = "uninstall"
  }

  assert {
    condition     = strcontains(azurerm_storage_blob.script.source_content, "ACTION='uninstall'")
    error_message = "With action = \"uninstall\" the uploaded script must contain ACTION='uninstall'."
  }

  assert {
    condition     = !strcontains(azurerm_storage_blob.script.source_content, "ACTION='install'")
    error_message = "With action = \"uninstall\" the uploaded script must not contain ACTION='install'."
  }
}

# Changing reinstall_trigger must change the timestamp in the settings.
run "reinstall_trigger_changes_timestamp" {
  command = apply

  variables {
    reinstall_trigger = "rotation-2"
  }

  assert {
    condition     = alltrue([for ext in values(azurerm_virtual_machine_extension.script) : jsondecode(ext.settings).timestamp != run.install_uses_protected_settings.settings_timestamp])
    error_message = "A new reinstall_trigger must change the settings timestamp."
  }

  assert {
    condition     = alltrue([for ext in values(azurerm_virtual_machine_extension.script) : jsondecode(ext.settings).timestamp == output.settings_timestamp])
    error_message = "The settings timestamp must match the module's timestamp output."
  }
}

# Changing the script (here an asset option) must renew the download link:
# the SAS time window fingerprint changes, so an expired link is not reused.
run "script_change_renews_sas_window" {
  command = apply

  variables {
    asset_id = "asset-123"
  }

  assert {
    condition     = output.sas_window_script_fingerprint != run.install_uses_protected_settings.sas_window_script_fingerprint
    error_message = "A changed script must change the SAS window script fingerprint."
  }

}

# A custom script blob name is used for the upload and for the command.
run "custom_script_blob_name" {
  command = apply

  variables {
    script_blob_name = "zn-alt-install.sh"
  }

  assert {
    condition     = azurerm_storage_blob.script.name == "zn-alt-install.sh"
    error_message = "The script blob must use script_blob_name."
  }

  assert {
    condition     = alltrue([for ext in values(azurerm_virtual_machine_extension.script) : jsondecode(ext.protected_settings).commandToExecute == "ZN_SEGMENT_CONNECTOR_TOKEN_B64=${base64encode("test-token-value-123")} /bin/bash zn-alt-install.sh"])
    error_message = "commandToExecute must run the script under script_blob_name."
  }

}

# Key Vault delivery: the VM reads the token itself, so no token is needed
# in Terraform and none may appear in the extension.
run "key_vault_delivery_has_no_token" {
  command = apply

  variables {
    token_delivery              = "key_vault"
    token                       = ""
    azure_key_vault_name        = "kv-test"
    azure_key_vault_secret_name = "zn-token"
  }

  assert {
    condition     = alltrue([for ext in values(azurerm_virtual_machine_extension.script) : jsondecode(ext.protected_settings).commandToExecute == "/bin/bash segment-connector.sh"])
    error_message = "With key_vault the command must run the script with no token in front of it."
  }

  assert {
    condition     = alltrue([for ext in values(azurerm_virtual_machine_extension.script) : !strcontains(ext.protected_settings, "ZN_SEGMENT_CONNECTOR_TOKEN_B64")])
    error_message = "With key_vault the protected settings must not carry the token variable."
  }

  assert {
    condition     = alltrue([for ext in values(azurerm_virtual_machine_extension.script) : !strcontains(ext.settings, "ZN_SEGMENT_CONNECTOR_TOKEN_B64")])
    error_message = "With key_vault the public settings must not carry a token."
  }

  assert {
    condition     = !strcontains(azurerm_storage_blob.script.source_content, "test-token-value-123")
    error_message = "With key_vault the uploaded script must not contain the token."
  }
}

# Managed identity download: no SAS link in the settings, and the managed
# identity block is passed to the extension with the given client ID.
run "managed_identity_download_settings" {
  command = apply

  variables {
    blob_download              = "managed_identity"
    managed_identity_client_id = "11111111-2222-3333-4444-555555555555"
  }

  assert {
    condition     = length(data.azurerm_storage_account_blob_container_sas.this) == 0
    error_message = "managed_identity must not create a container SAS."
  }

  assert {
    condition     = alltrue([for ext in values(azurerm_virtual_machine_extension.script) : jsondecode(ext.protected_settings).managedIdentity.clientId == "11111111-2222-3333-4444-555555555555"])
    error_message = "managed_identity must put the client ID in the managedIdentity block of the protected settings."
  }

  assert {
    condition     = alltrue([for ext in values(azurerm_virtual_machine_extension.script) : alltrue([for u in jsondecode(ext.protected_settings).fileUris : !strcontains(u, "?")])])
    error_message = "managed_identity file links must not carry a SAS suffix."
  }
}

# URL mode: the VM downloads the zip from installer_url, so nothing is
# uploaded for the zip and only the script link is passed to the VM.
run "url_only_mode" {
  command = apply

  variables {
    installer_zip_local_path = ""
    installer_url            = "https://example.com/installer.zip"
  }

  assert {
    condition     = length(azurerm_storage_blob.installer) == 0
    error_message = "URL mode must not upload the installer zip."
  }

  assert {
    condition     = alltrue([for ext in values(azurerm_virtual_machine_extension.script) : length(jsondecode(ext.protected_settings).fileUris) == 1])
    error_message = "URL mode must list only the script in fileUris."
  }
}

# Both a zip and a URL: the exactly-one check must fail at plan time.
run "rejects_both_zip_and_url" {
  command = plan

  variables {
    installer_url = "https://example.com/installer.zip"
  }

  # The extension depends on inputs_check, so it is not evaluated once the
  # check fails. Only the check is expected to fail.
  expect_failures = [terraform_data.inputs_check]
}

# Neither a zip nor a URL: the exactly-one check must fail at plan time.
run "rejects_neither_zip_nor_url" {
  command = plan

  variables {
    installer_zip_local_path = ""
    installer_url            = ""
  }

  # The extension depends on inputs_check, so it is not evaluated once the
  # check fails. Only the check is expected to fail.
  expect_failures = [terraform_data.inputs_check]
}

# The token check must run even with no VMs, because it sits on inputs_check
# and not on the per-VM extension.
run "rejects_missing_token_without_vms" {
  command = plan

  variables {
    virtual_machine_ids = []
    token               = ""
  }

  expect_failures = [terraform_data.inputs_check]
}

# A script_blob_name with a slash must be refused.
run "rejects_script_blob_name_with_slash" {
  command = plan

  variables {
    script_blob_name = "bad/name.sh"
  }

  expect_failures = [var.script_blob_name]
}

# A staging_dir that is not absolute must be refused.
run "rejects_relative_staging_dir" {
  command = plan

  variables {
    staging_dir = "opt/relative"
  }

  expect_failures = [var.staging_dir]
}

# Regression test for unknown VM IDs. The fixture creates its VM in the same
# configuration, so the ID is unknown at plan time. With the old set-based
# for_each this plan fails; with the list and index keys it must succeed.
run "unknown_vm_ids_plan" {
  command = plan

  module {
    source = "./tests/fixtures/unknown-ids"
  }
}

# A different VM list must mint a new SAS window (new fingerprint).
run "sas_window_changes_with_vm_list" {
  command = apply

  variables {
    virtual_machine_ids = [
      "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-test/providers/Microsoft.Compute/virtualMachines/vm-one",
      "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-test/providers/Microsoft.Compute/virtualMachines/vm-two",
      "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-test/providers/Microsoft.Compute/virtualMachines/vm-three",
    ]
  }

  assert {
    condition     = output.sas_window_fingerprint != run.install_uses_protected_settings.sas_window_fingerprint
    error_message = "Adding a VM must change the SAS window fingerprint."
  }

  assert {
    condition     = length(azurerm_virtual_machine_extension.script) == 3
    error_message = "There must be one extension per VM in the new list."
  }
}
