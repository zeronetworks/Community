# Example: install through Proxmox cloud-init (not recommended)

Creates a Proxmox VM by cloning a cloud-init template. The VM's first-boot user data (a snippet file) runs a script that installs the Segment Connector. It uses the core module directly, with `token_source = "embedded"`. The script downloads the installer zip from a short-lived signed link that Terraform gets from the Zero Networks portal, or from an `installer_url` you give it.

> **Not recommended for production.** The token is written into a snippet file on the Proxmox datastore, in plain text.
> Anyone who can read that file can read it, and it is also in the Terraform state.
> The script runs once, at first boot. Changing the script later does not reinstall the agent, and this example has no reinstall path.
> Use it only for short-lived test VMs. Rotate the token afterwards. Prefer the Azure or SSM examples.

Read the [project README](../../README.md) first. It explains Terraform basics and the security notes.

## What it creates

- One VM on the Proxmox node, cloned from the template you name (`template_vm_id`), with the install script as its cloud-init user data.
- One snippet file on the snippets datastore that holds the script.

It creates no network bridge, no storage pool and no API user. It does not upload the zip. The VM downloads it at first boot.

It also does not assign the new asset to a segment server. See [After the install](#after-the-install).

## Before you start

- **A cloud-init template on `proxmox_node`.** A Linux VM template with cloud-init, with `qemu-guest-agent` installed and an SSH user and key baked in. The template must be on the same node as `proxmox_node`, because the clone sets no `node_name`. The example does not set SSH keys, because `user_data_file_id` replaces the user data that Proxmox would generate. Add the keys to the template, or add them in the script.
- **A snippets datastore.** A datastore with the **Snippets** content type enabled. The default `local` datastore usually has it, but check under Datacenter > Storage. Set it with `snippets_datastore_id`.
- **A datastore for the cloud-init drive.** `datastore_id` is where Proxmox creates the VM's small cloud-init disk. It must support **Disk image** content, for example `local-lvm`. The default `local` datastore is a directory store without disk images, so using it makes the VM fail to start with `storage 'local' does not support content-type 'vm-vol'`. `datastore_id` and `snippets_datastore_id` are usually two different datastores.
- **A Proxmox API token.** Create it under Datacenter > Permissions > API Tokens. The format is `user@realm!tokenid=secret`. With privilege separation on, the user and the token both need these privileges (checked against Proxmox VE 9; on VE 8 use `VM.Monitor` in place of `VM.GuestAgent.Audit`):
  - On `/vms`: `VM.Allocate`, `VM.Clone`, `VM.Audit`, `VM.PowerMgmt`, `VM.GuestAgent.Audit`, `VM.Config.CPU`, `VM.Config.Memory`, `VM.Config.Options`, `VM.Config.Network`, `VM.Config.Cloudinit`, `VM.Config.CDROM`, `VM.Config.Disk` and `VM.Config.HWType`. The cloud-init drive counts as a CD-ROM, so `VM.Config.CDROM` is required.
  - On the snippets datastore (for example `/storage/local`): `Datastore.Allocate`. Without it the first `apply` step fails with an HTTP 403.
  - On the cloud-init datastore (`datastore_id`) and on the template's disk storage: `Datastore.AllocateSpace` and `Datastore.Audit`. The clone puts the VM's disk on the template's storage, so that storage needs `Datastore.AllocateSpace` too.
  - On the VM's network bridge: `SDN.Use` (grant it on `/sdn/zones`).

  The built-in roles `PVEVMAdmin` (on `/vms`), `PVEDatastoreAdmin` (on the storage) and `PVESDNUser` (on `/sdn/zones`) together cover this. `PVEDatastoreUser` and `PVEVMUser` do not. The API token does not need `root@pam`. Any user with these privileges works.
- **SSH access to the node.** The provider logs in over SSH to upload the snippet file. By default it uses your ssh-agent, so load a key the node accepts first (`ssh-add -L` lists the loaded keys). The provider does not read `~/.ssh/config`. Or set `proxmox_ssh_private_key_path` to a private key file without a passphrase, and the provider uses that key instead. The SSH upload logs in as `proxmox_ssh_username` (default `root`), so that user needs SSH access to the node. The API token does not replace this.
- **A way to get the installer zip.** Either:
  - **The portal (default).** Set `zn_api_url` (your portal domain, no `https://`) and export `TF_VAR_zn_api_token` with a portal API key. This is the API key, not the install token. Terraform calls `GET /api/v1/download/segment-connector/installer?platform=LINUX_X64` on your machine and gets back a short-lived signed link. The VM downloads from that link. The API key never goes to the VM. The link expires quickly, so the VM must boot soon after `apply`.
  - **Your own link.** Set `installer_url` to an `https://` link the VM can download without a login. A pre-signed link works. Set its expiry long enough to cover the first boot.
- **An installation token.** Generate it in the Zero Networks portal (see the [project README](../../README.md#prerequisites)). This is a different credential from the portal API key and from the Proxmox API token.
- **DNS on the VM.** The connector finds its segment servers from DNS records for your environment, and it must be able to resolve the name of the segment server its asset is assigned to. See [After the install](#after-the-install).

## Steps

1. Copy the settings file and fill it in, including `proxmox_endpoint`, `proxmox_node`, `template_vm_id`, `datastore_id`, `snippets_datastore_id` and either `zn_api_url` or `installer_url`:

   ```sh
   cp terraform.tfvars.example terraform.tfvars
   ```

   Pick the enrollment mode in the same file: `use_fqdn = true` (the asset is created with the VM's own FQDN), `use_static_ip = true` (the asset is enrolled by static IP and named after the VM's hostname) or neither (the portal decides). Set at most one of the two. `asset_name`, when set, overrides the derived name. The VM's hostname and domain come from the template, so see the notes below before you use `use_fqdn`.

2. Set the secrets in your shell. Do not put them in `terraform.tfvars`:

   ```sh
   export TF_VAR_token='<paste token from the portal>'
   export TF_VAR_proxmox_api_token='<user@realm!tokenid=secret>'
   export TF_VAR_zn_api_token='<portal API key>'   # only when installer_url is empty
   ```

3. Run the commands:

   ```sh
   terraform init
   terraform plan
   terraform apply
   ```

4. Wait a few minutes for the first boot. `apply` finishes once the guest agent reports an IP address, which does not mean the install worked. Check the log on the VM, `/var/log/zn-segment-connector-terraform.log`, or the installer logs described in the [project README](../../README.md#troubleshooting). A good install log ends with `The Segment Connector was installed.`

5. Finish the setup in the portal and check DNS (see [After the install](#after-the-install)). Then confirm the connector log shows `connected successfully to segment server`.

6. When you are finished, remove the test VM and its snippet file:

   ```sh
   terraform destroy
   ```

   `destroy` does not uninstall the agent from the VM. It removes the VM and the snippet file. It also does not delete the asset in the portal, so delete that by hand. See the [project README](../../README.md#uninstall-lifecycle).

## After the install

Two things outside Terraform decide whether the connector connects:

- **Assign the asset to a segment server.** `allow_create` creates the asset in the portal, but it does not assign it to a segment server. Until it is assigned, the segment server rejects the connector with `asset is not known for this segment server`, and the connector retries every 10 seconds. Assign the asset to the segment server in the portal. The connector connects on its next retry. Terraform does not do this step.
- **Make the segment server's name resolvable on the VM.** The connector reads the list of segment servers from DNS TXT records for your environment, then tries each one. It needs to resolve at least the server its asset is assigned to. If the VM's DNS does not know that name (a common case for an internal domain), the script's connection check warns about it and the connector cannot connect. Fix it with a DNS forwarder or record for that name, or add a hosts entry in the template. Do not rely on a manual edit of `/etc/hosts` on one VM. A replaced VM loses it. Names it cannot resolve for other listed servers are harmless, as long as one works.

The install script's own connection check waits about three minutes and then reports `state=failing` when the connector has not connected. That only reports what the connector log shows (`verify_strict` is off by default). If `state=failing` appears, read `/var/zeronetworks/logs/zn-segment-connector.log` on the VM. It names the server and the error.

## Using this in your own Terraform

Keep your existing `proxmox_virtual_environment_vm` resource. Add the core module, then upload its output as a snippet and point the VM at it:

1. Add `module "script"` with `source = "../../modules/segment-connector-script"` (or the path to the module in your repo), `action = "install"` and `token_source = "embedded"`. Set the other inputs as in `main.tf`.
2. Add a `proxmox_virtual_environment_file` with `content_type = "snippets"` and `source_raw { data = module.script.user_data }`.
3. Set `initialization { user_data_file_id = <that file>.id }` on your VM.

`user_data_file_id` replaces the user data that Proxmox would generate for the VM. Any SSH keys or users that came from Proxmox must come from the template, or be added inside the script.

## Inputs

Set these in `terraform.tfvars`, copied from `terraform.tfvars.example`. Secrets are never in that file. Set them with the `TF_VAR_` variables named in the table, as in the steps above.

| Name | Required | Default | Description |
|---|---|---|---|
| `proxmox_endpoint` | yes | none | URL of the Proxmox VE web API, for example https://pve.example.com:8006/. |
| `proxmox_api_token` | yes | none | Proxmox API token in the form user@realm!tokenid=secret. Set it with TF_VAR_proxmox_api_token, never in a tfvars file. The token needs permission to clone VMs, write to the snippets datastore and configure the VM. |
| `proxmox_insecure` | no | `false` | Skip TLS certificate checks for the Proxmox API. Use true only for a self-signed certificate on a test host. |
| `proxmox_node` | yes | none | Name of the Proxmox node that runs the new VM, for example pve. |
| `proxmox_ssh_username` | no | `"root"` | User the provider logs in as over SSH to the Proxmox node, to upload the snippet file. Uses your ssh-agent, or the key in proxmox_ssh_private_key_path when that is set. |
| `proxmox_ssh_private_key_path` | no | `""` | Path to a private key file the provider uses to log in over SSH to the Proxmox node, for example ~/.ssh/id_ed25519. The key must not have a passphrase. Empty uses your ssh-agent instead. |
| `template_vm_id` | yes | none | Proxmox ID of the cloud-init template VM to clone, for example 9000. |
| `datastore_id` | yes | none | Datastore for the new VM's cloud-init drive, for example local-lvm. It must support Disk image content. The VM's own disk stays on the template's storage, because the clone sets no datastore. |
| `snippets_datastore_id` | no | `"local"` | Datastore for the snippet file that holds the install script. It must have the Snippets content type enabled. |
| `vm_name` | yes | none | Name for the new test VM. The snippet file name is built from it. |
| `cores` | no | `2` | Number of CPU cores for the new VM. |
| `memory_mb` | no | `2048` | Memory for the new VM, in megabytes. |
| `installer_url` | no | `""` | Optional. https:// link to the installer zip that the VM can download at first boot. Leave empty to get a signed link from the Zero Networks portal with zn_api_url and zn_api_token. |
| `zn_api_url` | no | `""` | Your Zero Networks portal domain, without https://, for example example-admin.zeronetworks.com. Used with zn_api_token to get a signed installer link. Ignored when installer_url is set. |
| `zn_api_token` | no | `""` | Zero Networks portal API key (not the install token). Used only on your machine, to ask the portal for a signed installer link. It is never sent to the VM. Set it with TF_VAR_zn_api_token, never in a tfvars file. |
| `token` | yes | none | Installation token from the Zero Networks portal. Set it with TF_VAR_token, never in a tfvars file. It ends up in the snippet file. |
| `allow_create` | no | `true` | Let the portal create a new asset for this VM. |
| `asset_name` | no | `""` | Optional display name override for the new asset. Needs allow_create. |
| `use_fqdn` | no | `false` | Enroll by the VM's own FQDN, found on the VM (hostname -f). Needs allow_create. |
| `use_static_ip` | no | `false` | Enroll by static IP; the asset name is the VM's hostname. Needs allow_create. |
| `run_as` | no | `"zn-user"` | Account the connector runs as: zn-user or root. |
| `action` | no | `"install"` | "install" to install the connector, or "uninstall" to remove it. The token is still required for uninstall. |
| `force` | no | `false` | Pass -force to the installer. Used to replace an existing asset ID, and on uninstall. |
| `trace` | no | `false` | Turn on installer trace logging. |
| `download_timeout` | no | `""` | How long the installer may take to download its package. A number is in seconds, such as "600". A Go duration such as "10m" also works. Empty uses the installer default. |
| `reinstall` | no | `false` | Run the installer again even when the connector is already installed. |

## Notes

- The script runs once, at first boot. If it fails, you cannot re-run it from Terraform. Connect to the VM and run the script again by hand, or replace the VM.
- Uninstall: setting `action = "uninstall"` and applying does not uninstall a running VM. The snippet ignores later changes to the script, and the script runs only at first boot. To remove the connector, run the uninstall script on the VM by hand, or use the Azure or SSM example, which can run the uninstall action. The token is still required in `terraform.tfvars` for this example.
- The installer link (the signed portal link or your own `installer_url`) is written into the snippet file too. A signed link is a live secret until it expires.
- With the portal link, the link changes on every plan. The snippet ignores later changes to the script text, because the script runs only at first boot. To apply a changed script, replace the snippet and the VM: `terraform apply -replace=proxmox_virtual_environment_file.user_data -replace=proxmox_virtual_environment_vm.vm`.
- The size limit for user data depends on cloud-init, not on Proxmox. If first boot fails with a size or parse error, check the snippet against your template's cloud-init version.
- `user_data_file_id` replaces Proxmox's generated cloud-init user data, so the VM keeps the template's hostname and gets a domain only from DHCP/DNS. So `use_fqdn` may fail (the script stops with a clear message), or it may pass with a made-up name. A template whose hostname is `debian-12` can report the FQDN `debian-12.local`. That name has a dot, so it passes the check, but it is not a real domain. `use_static_ip` may give cloned VMs the same name. Set `asset_name` per VM, or set the hostname in the template. Clones from one template also tend to share a hostname, so check the portal for duplicate assets.
- The SSH key for the provider does not log you in to the VM. This example's user data replaces the cloud-init users, so to get into the VM, use an account that already exists in the template.
- `destroy` and re-`apply` create a new asset in the portal each time. Delete the old assets by hand.
- Terraform stores the snippet content, including the token, in the state. Protect the state (see the [project README](../../README.md#security-notes)).

## Testing status

This example was run by hand against one Proxmox VE 9.2 host with a Debian 12 cloud-init template and the real Segment Connector installer (version 1.2.22.0). In both enrollment modes (`use_fqdn` and `use_static_ip`) it created the VM, uploaded the snippet, downloaded the installer through the signed portal link, installed the connector and created the asset in the portal. The connector connected to its segment server after the asset was assigned to that server and the VM could resolve the server's name.

That was one environment and a few runs. It was not tested on Proxmox VE 8, with other templates or distributions, with a non-root SSH user, or with `installer_url` pointing at your own server. The permission list above came from reading the Proxmox and provider source and from the errors seen in that run. See the [caveats](../../README.md#caveats-and-testing-status).
