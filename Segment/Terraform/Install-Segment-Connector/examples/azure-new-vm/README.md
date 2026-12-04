# Example: create a test Azure VM and install the Segment Connector

Creates a small Ubuntu 22.04 VM in a new resource group, with a network, a storage account and a container. Then it installs the Segment Connector on that VM. Use it to try the Azure path on a test subscription.

Read the [project README](../../README.md) first. It explains Terraform basics, the token handling and the security notes.

## What it creates

- A resource group, a virtual network, a subnet and a network card.
- A Linux VM (`Standard_B1s` by default, with SSH key login only). It has a private IP only.
- A storage account and a private container for the script, and for the installer zip if you set `installer_zip_local_path`.
- The Segment Connector install on the VM, through a `CustomScript` extension.

## Steps

1. Choose where the VM gets the zip. Set exactly one of these in `terraform.tfvars`:
   - Option A: put the zip in the project's `installer/` folder and set `installer_zip_local_path`.
   - Option B: host the zip at an `https://` link and set `installer_url`. Nothing is uploaded. See the notes.
2. Copy the settings file and fill it in. Pick a storage account name that is unique in Azure:

   ```sh
   cp terraform.tfvars.example terraform.tfvars
   ```

3. Set the token in your shell. Do not put it in `terraform.tfvars`:

   ```sh
   export TF_VAR_token='<paste token from the portal>'
   ```

4. Run the commands. The install waits for the VM and the container to exist (`depends_on`):

   ```sh
   terraform init
   terraform plan
   terraform apply
   ```

5. Check the output with the `how_to_view_output` command, or:

   ```sh
   az vm extension show --resource-group <resource-group> --vm-name <vm-name> --name zn-segment-connector --instance-view
   ```

## Inputs

Set these in `terraform.tfvars`, copied from `terraform.tfvars.example`. Secrets are never in that file. Set them with the `TF_VAR_` variables named in the table, as in the steps above.

| Name | Required | Default | Description |
|---|---|---|---|
| `resource_group_name` | yes | none | Name of the resource group to create. |
| `location` | yes | none | Azure region, for example eastus. |
| `vm_name` | yes | none | Name of the test VM. It is also used for the network names. |
| `vm_size` | no | `"Standard_B1s"` | VM size. Standard_B1s is small and low cost. |
| `admin_username` | no | `"azureuser"` | Login name on the VM. |
| `ssh_public_key_path` | yes | none | Path to your SSH public key file, for example ~/.ssh/id_ed25519.pub. |
| `storage_account_name` | yes | none | Name of the storage account to create. Must be globally unique. |
| `storage_container_name` | no | `"segment-connector"` | Name of the blob container to create. |
| `installer_zip_local_path` | no | `""` | Path to the installer zip on your computer, for example ../../installer/segment-connector-linux-installer-X.Y.Z.W.zip. Set this or installer_url, not both. Terraform uploads the zip. |
| `installer_url` | no | `""` | https:// link the VM downloads the zip from, for example a pre-signed URL. Set this or installer_zip_local_path, not both. Nothing is uploaded. |
| `token` | yes | none | Installation token from the Zero Networks portal. Set it with TF_VAR_token, never in a tfvars file. |
| `allow_create` | no | `true` | Let the portal create a new asset for this VM. |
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

- The VM has a private IP only. To reach it for checks, use your own VPN, bastion or jump host.
- The test VM needs outbound access to the segment server (TCP 443) and to public DNS. Check that your network allows it.
- Remove the test resources when you finish: `terraform destroy` removes the VM, but it does **not** uninstall the agent first. Run the uninstall action before you destroy, if you want a clean removal from the portal too.
- To uninstall, set `action = "uninstall"` in `terraform.tfvars` and run `terraform apply`. The token is still required. Then run `terraform destroy` if you want the test resources gone.
- Set exactly one of `installer_zip_local_path` and `installer_url`. Setting both, or neither, fails at plan.
- With `installer_url`, the VM needs outbound HTTPS to that host.
- The script is downloaded with a SAS link that lasts `sas_hours` (default 24). See the [project README](../../README.md#prerequisites) for when it is made.
- Nothing in this example has been run against a real Azure account yet. See the [caveats](../../README.md#caveats-and-testing-status).
