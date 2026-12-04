# Test fixture: a VM created in the same configuration as the module.
# Its ID is only known after apply, so the module must plan without it.
# Used by run "unknown_vm_ids_plan" in ../../azure.tftest.hcl.

terraform {
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = ">= 3.0, < 4.0"
    }
    time = {
      source = "hashicorp/time"
    }
  }
}

provider "azurerm" {
  features {}
}

variable "storage_account_name" {
  type = string
}

variable "storage_resource_group_name" {
  type = string
}

variable "storage_container_name" {
  type = string
}

variable "installer_zip_local_path" {
  type = string
}

variable "token" {
  type      = string
  sensitive = true
}

resource "azurerm_linux_virtual_machine" "vm" {
  name                            = "vm-unknown-id"
  resource_group_name             = "rg-test"
  location                        = "eastus"
  size                            = "Standard_B1s"
  admin_username                  = "azureuser"
  admin_password                  = "Zn-Fixture-Passw0rd!"
  disable_password_authentication = false
  network_interface_ids           = ["/subscriptions/0/resourceGroups/rg/providers/Microsoft.Network/networkInterfaces/nic"]

  os_disk {
    caching              = "ReadWrite"
    storage_account_type = "Standard_LRS"
  }

  source_image_reference {
    publisher = "Canonical"
    offer     = "x"
    sku       = "y"
    version   = "latest"
  }
}

module "azure_vm" {
  source = "../../.."

  # The VM ID is unknown at plan time here.
  virtual_machine_ids         = [azurerm_linux_virtual_machine.vm.id]
  storage_account_name        = var.storage_account_name
  storage_resource_group_name = var.storage_resource_group_name
  storage_container_name      = var.storage_container_name
  installer_zip_local_path    = var.installer_zip_local_path
  token                       = var.token
}
