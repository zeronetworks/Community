# Plan-only tests for the Proxmox example.
#
# These tests use mock providers, so no Proxmox host and no Zero Networks portal
# are needed. Nothing real is called or created. Run them from examples/proxmox-new-vm with:
#   terraform init -backend=false
#   terraform test
#
# Needs Terraform 1.7 or newer.

mock_provider "proxmox" {}

# The http provider only asks the portal for a signed installer link.
mock_provider "http" {}

variables {
  proxmox_endpoint  = "https://pve.example.com:8006/"
  proxmox_api_token = "terraform@pve!test=00000000-0000-0000-0000-000000000000"
  proxmox_node      = "pve"
  template_vm_id    = 9000
  datastore_id      = "local-lvm"
  vm_name           = "test-vm"
  token             = "test-install-token-123"
}

# The portal path: installer_url is empty, so the example asks the portal for a signed link.
run "portal_link_path" {
  command = plan

  variables {
    installer_url = ""
    zn_api_url    = "example-admin.zeronetworks.com"
    zn_api_token  = "test-portal-api-key"
  }

  override_data {
    target = data.http.installer
    values = {
      status_code   = 200
      response_body = "{\"url\":\"https://example-admin.zeronetworks.com/signed/installer.zip?sig=test\"}"
    }
  }

  assert {
    condition     = length(data.http.installer) == 1
    error_message = "With installer_url empty, the portal link must be requested once."
  }

  assert {
    condition     = proxmox_virtual_environment_file.user_data.source_raw[0].file_name == "test-vm-segment-connector.sh"
    error_message = "The snippet file name must be built from vm_name."
  }

  assert {
    condition     = proxmox_virtual_environment_vm.vm.initialization[0].datastore_id == "local-lvm"
    error_message = "The cloud-init drive must go on datastore_id."
  }
}

# The own-link path: installer_url is set, so the portal is not called at all.
run "own_installer_url_path" {
  command = plan

  variables {
    installer_url = "https://files.example.com/segment-connector-linux-installer.zip"
    zn_api_url    = ""
    zn_api_token  = ""
  }

  assert {
    condition     = length(data.http.installer) == 0
    error_message = "With installer_url set, the portal must not be called."
  }

  assert {
    condition     = proxmox_virtual_environment_file.user_data.source_raw[0].file_name == "test-vm-segment-connector.sh"
    error_message = "The snippet file name must be built from vm_name."
  }
}

# No portal token and no installer_url: the data source precondition must stop the plan.
run "missing_portal_token_fails" {
  command = plan

  variables {
    installer_url = ""
    zn_api_url    = "example-admin.zeronetworks.com"
    zn_api_token  = ""
  }

  expect_failures = [
    data.http.installer[0],
  ]
}
