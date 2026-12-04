# Example: install on an existing Azure VM

Installs the Segment Connector on a Linux VM that already exists in Azure. It looks up the VM by name and adds the install extension. It does not create or change the VM.

Read the [project README](../../README.md) first. It explains Terraform basics, the token handling and the security notes.

## What it creates

- One `CustomScript` VM extension on the existing VM (named `zn-segment-connector`).
- In the storage container you name: the script, as a blob. The installer zip is uploaded too if you set `installer_zip_local_path`. With `installer_url`, the zip is not uploaded.

## Steps

1. Choose where the VM gets the zip. Set exactly one of these in `terraform.tfvars`:
   - Option A: put the zip in the project's `installer/` folder and set `installer_zip_local_path`.
   - Option B: host the zip at an `https://` link and set `installer_url`. Nothing is uploaded. See the notes.
2. Copy the settings file and fill it in:

   ```sh
   cp terraform.tfvars.example terraform.tfvars
   ```

3. Set the token in your shell. Do not put it in `terraform.tfvars`:

   ```sh
   export TF_VAR_token='<paste token from the portal>'
   ```

4. Run the commands:

   ```sh
   terraform init
   terraform plan
   terraform apply
   ```

5. Check the output. The `how_to_view_output` value shows the command to run. Or run:

   ```sh
   az vm extension show --resource-group <vm-resource-group> --vm-name <vm-name> --name zn-segment-connector --instance-view
   ```

## Inputs

Set these in `terraform.tfvars`, copied from `terraform.tfvars.example`. Secrets are never in that file. Set them with the `TF_VAR_` variables named in the table, as in the steps above.

| Name | Required | Default | Description |
|---|---|---|---|
| `vm_name` | yes | none | Name of the existing Linux VM. |
| `vm_resource_group_name` | yes | none | Resource group that holds the VM. |
| `storage_account_name` | yes | none | Name of an existing storage account. |
| `storage_resource_group_name` | yes | none | Resource group of the storage account. |
| `storage_container_name` | yes | none | Name of an existing blob container in the storage account. |
| `installer_zip_local_path` | no | `""` | Path to the installer zip on your computer, for example ../../installer/segment-connector-linux-installer-X.Y.Z.W.zip. Set this or installer_url, not both. Terraform uploads the zip. |
| `installer_url` | no | `""` | https:// link the VM downloads the zip from, for example a pre-signed URL. Set this or installer_zip_local_path, not both. Nothing is uploaded. |
| `token` | yes | none | Installation token from the Zero Networks portal. Set it with TF_VAR_token, never in a tfvars file. |
| `allow_create` | no | `false` | Let the portal create a new asset for this VM if none matches. |
| `asset_name` | no | `""` | Optional display name override for the new asset. Needs allow_create. |
| `use_fqdn` | no | `false` | Enroll by the VM's own FQDN, found on the VM (hostname -f). Needs allow_create. |
| `use_static_ip` | no | `false` | Enroll by static IP; the asset name is the VM's hostname. Needs allow_create. |
| `action` | no | `"install"` | "install" to install the connector, or "uninstall" to remove it. The token is still required for uninstall. |
| `force` | no | `false` | Pass -force to the installer. Used to replace an existing asset ID, and on uninstall. |
| `trace` | no | `false` | Turn on installer trace logging. |
| `download_timeout` | no | `""` | How long the installer may take to download its package. A number is in seconds, such as "600". A Go duration such as "10m" also works. Empty uses the installer default. |
| `run_as` | no | `"zn-user"` | Account the connector runs as: zn-user or root. |
| `reinstall_trigger` | no | `""` | Change this value to rerun the install. Leave empty for a normal install. |

## Notes

- Azure allows only one `CustomScript` extension per VM. If the VM already has one, remove it or pick another VM.
- The storage account and container must already exist. This example does not create them.
- Your identity needs permission to read the VM and to write the extension, and to list keys on the storage account.
- Set exactly one of `installer_zip_local_path` and `installer_url`. Setting both, or neither, fails at plan.
- With `installer_url`, the VM needs outbound HTTPS to that host.
- To uninstall, set `action = "uninstall"` in `terraform.tfvars` and run `terraform apply`. The token is still required. Check the result with the `how_to_view_output` command, as for an install.
- The script is downloaded with a SAS link that lasts `sas_hours` (default 24). See the [project README](../../README.md#prerequisites) for when it is made.
- Nothing in this example has been run against a real Azure account yet. See the [caveats](../../README.md#caveats-and-testing-status).
