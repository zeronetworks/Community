# Values this module hands back after an apply.

output "extension_ids" {
  description = "Map from the VM's index in virtual_machine_ids (as a string: \"0\", \"1\", ...) to the ID of its CustomScript extension."
  value       = { for idx, ext in azurerm_virtual_machine_extension.script : idx => ext.id }
}

output "how_to_view_output" {
  description = "Azure CLI commands that show what the script printed on each VM. Run one per VM."
  value = [
    for vm_id in var.virtual_machine_ids : format(
      "az vm extension show --resource-group %s --vm-name %s --name %s --instance-view",
      split("/", vm_id)[4],
      split("/", vm_id)[8],
      var.extension_name,
    )
  ]
}

output "settings_timestamp" {
  description = "The re-run number that goes into the extension settings. It changes when a re-run is needed. Marked sensitive because it is computed from the install script, which the core module marks sensitive."
  value       = local.rerun_timestamp
  sensitive   = true
}

output "sas_window_script_fingerprint" {
  description = "Hash of the inputs that make the extension re-run (script, zip, URL, reinstall_trigger, action). The download link is renewed when it changes. Not secret: it is a SHA-256 hash."
  value       = time_static.sas.triggers["rerun_fingerprint"]
}

output "sas_window_fingerprint" {
  description = "Hash of the VM list that the download link's time window is tied to. It changes when VMs are added, removed or reordered, which mints a new link. Not secret: it is a SHA-1 hash of the resource IDs."
  value       = time_static.sas.triggers["vm_ids"]
}
