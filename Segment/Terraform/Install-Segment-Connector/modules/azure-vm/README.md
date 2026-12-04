# Azure VM module

Installs the Zero Networks Segment Connector on existing Linux virtual machines
in Azure. The module uploads the installer and an install script to a blob
container, then adds one Azure **CustomScript** extension to each VM. The
extension downloads the two files and runs the script on the VM.

The install logic itself lives in the core module,
`../segment-connector-script`. This module only handles the Azure side.

## What you need before you start

- Terraform 1.5 or newer. Running the tests needs 1.7 or newer.
- An existing storage account and a blob container in it. The module does
  not create them.
- Shared key access enabled on that storage account. Terraform reads the
  account key to look it up and to upload blobs. This is needed even with
  `blob_download = "managed_identity"`.
- An existing Linux VM for each target. Each VM must be able to reach the
  storage account (or Key Vault) and the Zero Networks service.
- The installer zip on your computer, from the Zero Networks portal.
- The enrollment token from the Zero Networks portal. Keep it out of Git.
- Azure permissions to read the storage account keys and to write blobs.
- Azure allows only one CustomScript extension per VM, whatever its name. If
  a VM already has one, remove it first. A different `extension_name` does
  not avoid the clash; it only changes the name shown in Azure.

## How to use it

Write a root module that calls this module:

```hcl
module "segment_connector" {
  source = "./modules/azure-vm"

  virtual_machine_ids         = ["/subscriptions/.../virtualMachines/vm-one"]
  storage_account_name        = "mystorageaccount"
  storage_resource_group_name = "rg-storage"
  storage_container_name      = "zn-installer"
  installer_zip_local_path    = "segment-connector-linux-installer.zip"

  token = var.zn_token   # set this in a .tfvars file or environment variable
}
```

To have the VMs download the zip from a URL instead, set `installer_url` and
leave `installer_zip_local_path` empty (`""`). Set one of the two, not both.
Terraform checks this at plan time. With `installer_url`, nothing is uploaded
for the zip, and the VM fetches it over HTTPS.

Then run:

```sh
terraform init
terraform plan
terraform apply
```

Use `*.tfvars.example` as a template for your own `*.tfvars`. Do not commit a
real `*.tfvars` file, the installer zip, or the token.

## How the token is delivered

Two ways, set with `token_delivery`:

| Value | What happens | Where the token lives |
|---|---|---|
| `protected_settings` (default) | The token is part of the extension's protected settings. Azure encrypts them in transit and on the VM. `token` must be set. | In the Terraform state file, in plain text. Keep the state file private. |
| `key_vault` | The VM reads the token from an Azure Key Vault secret at install time, using its managed identity. `token` is ignored, so leave it empty. | Never in Terraform state. You create the secret yourself. |

For `key_vault`, set `azure_key_vault_name` and `azure_key_vault_secret_name`,
and give the VM's identity the "get secret" permission on the vault. Set
`azure_managed_identity_client_id` if the VM uses a user-assigned identity.
That identity is only for reading the secret. It is a different setting from
`managed_identity_client_id` below.

Rotating the token does not, by itself, run the extension again. The token
is not part of the re-run check. After you change the token, change
`reinstall_trigger` to any new text and apply. The VM then runs the script
with the new token.

## How the VM downloads the files

Set with `blob_download`:

- `sas` (default): Terraform creates a read-only link to the container that
  lasts `sas_hours` (default 24). The VM uses that link. The link is stored in
  the extension's protected settings.
- `managed_identity`: the VM reads the blobs with its own identity. Give that
  identity the "Storage Blob Data Reader" role on the container. Set
  `managed_identity_client_id` for a user-assigned identity, or leave it empty
  for the system-assigned one. The role must be on the container (or the
  storage account) before the install runs, or the download fails.
  Terraform still reads the storage account key in this mode, because the
  data source that looks up the account needs it. So shared key access must
  stay on.

`managed_identity_client_id` is the identity the VM uses to download from
storage. It is ignored when `blob_download = "sas"`. It is not the identity
used to read the Key Vault secret; that one is `azure_managed_identity_client_id`.

### When the download link is renewed

The link is minted from a time window. Terraform creates the window the first
time it plans, and renews it when one of these changes:

- the VM list (a VM is added, removed or reordered),
- the script, the zip, `installer_url` or `action` (anything that makes the
  extension run again),
- `reinstall_trigger`,
- `sas_hours`.

Adding a VM therefore gives every VM a fresh link, not only the new one.

A plain re-apply after `sas_hours` has passed does **not** renew the link,
because none of the triggers above changed. If you need the VMs to run again
after the link has expired, change `reinstall_trigger` to any new text. That
renews the link and runs the install again.

## Sharing one container between two module calls

Two module calls can use the same storage container, but they must not write
the same blob names. Give each call its own `script_blob_name` (default
`segment-connector.sh`). If both calls upload a zip, also give them different
zip file names (the zip name is the file name of `installer_zip_local_path`).
Otherwise one call overwrites the other's files.

## Choosing VMs

`virtual_machine_ids` is a list. Each VM gets its extension under its position
in the list (`"0"`, `"1"`, ...). Put new VMs at the **end** of the list. If you
insert or reorder VMs in the middle, the extensions after that point are
replaced. Keeping the list in order keeps the plan small.

VM IDs can come from VMs created in the same configuration, because the list
is read at plan time with a known length.

## Re-running the install

- The script runs when the extension is first created.
- It runs again when the script, the installer zip, the `installer_url`, or
  `action` changes.
- To force a re-run on every VM, change `reinstall_trigger` to any new text.
- The script does nothing if the connector is already enrolled, unless a
  re-run is forced. A forced re-run sets the installer's reinstall flag.
- A change to `reinstall_trigger` also renews the download link. A plain
  re-apply after `sas_hours` does not (see above).

## Uninstalling

Set `action = "uninstall"` and apply. The same extension is updated with the
uninstall script, which removes the connector from the VM. Removing the
extension with `terraform destroy` does not uninstall the connector.

## Checking the result

Terraform prints the commands in the `how_to_view_output` output. Run one to
see what the script printed on that VM:

```sh
az vm extension show --resource-group <rg> --vm-name <vm> --name zn-segment-connector --instance-view
```

Use your own `extension_name` if you changed it. The script also writes a log
file on the VM at `log_file` (default
`/var/log/zn-segment-connector-terraform.log`).

## Options

The main options are in `variables.tf`. Most of them are passed straight to the
core module with the same names. See `../segment-connector-script/README.md`
for what each one does. The inputs below go straight to the core module with the same names and defaults.
They are listed here so you can see every option of this module in one place.

| Name | Default | What it does |
|---|---|---|
| `identity_file` | `/var/zeronetworks/.zn-internal/identity.json` | File the installer writes on a successful install. If it exists, the install is skipped |
| `run_as` | `zn-user` | `zn-user` or `root` |
| `force` | `false` | Pass `-force` to the installer |
| `asset_id` | `""` | Existing portal asset ID to attach the VM to |
| `asset_name` | `""` | Display name for a new asset. Needs `allow_create` |
| `allow_create` | `false` | Create a new asset for the VM. Only for VMs not yet in the portal |
| `use_fqdn` | `false` | Enroll with the host's own FQDN, found on the VM at run time. Needs `allow_create` |
| `use_static_ip` | `false` | Enroll by static IP, named after the host's hostname. Needs `allow_create` |
| `installer_env` | `{}` | Extra environment variables for the installer. The core module refuses names the script uses itself |
| `download_timeout` | `""` | Installer download timeout: seconds or a Go duration such as `10m` |
| `trace` | `false` | Turn on installer trace logging |
| `log_to_console` | `false` | Print installer log lines to the console (visible in extension output) |
| `report_version` | `true` | Print the installer version before running |
| `verify_connection` | `true` | Check the connector log for a connection after install |
| `verify_timeout` | `180` | Seconds to wait for that check (whole number, at least 10) |
| `verify_strict` | `false` | Fail the run when the connector does not connect |

The ones specific to Azure are:

| Name | Default | What it does |
|---|---|---|
| `virtual_machine_ids` | (required) | List of full resource IDs of the VMs. Order matters; add new VMs at the end. |
| `storage_account_name` | (required) | Existing storage account. |
| `storage_resource_group_name` | (required) | Resource group of that storage account. |
| `storage_container_name` | (required) | Existing blob container. |
| `installer_zip_local_path` | `""` | Local path to the installer zip, uploaded to the container. Set this OR `installer_url`. |
| `installer_url` | `""` | HTTPS URL the VM downloads the zip from. Set this OR `installer_zip_local_path`. |
| `script_blob_name` | `segment-connector.sh` | Name of the script blob. Must not be empty or contain `/` or `'`. Use a different name per module call that shares a container. |
| `token` | `""` | Enrollment token. Required with `protected_settings`, ignored with `key_vault`. Sensitive. |
| `token_delivery` | `protected_settings` | `protected_settings` or `key_vault`. |
| `azure_key_vault_name` | `""` | Key Vault holding the token. Required with `key_vault`. |
| `azure_key_vault_secret_name` | `""` | Secret holding the token. Required with `key_vault`. |
| `azure_managed_identity_client_id` | `""` | Identity the VM uses to read the Key Vault secret. Only with `key_vault`. |
| `blob_download` | `sas` | `sas` or `managed_identity`. |
| `managed_identity_client_id` | `""` | Identity the VM uses to download the blobs. Only with `managed_identity`. |
| `sas_hours` | `24` | How long the download link works. Must be at least 1. Only with `sas`. |
| `staging_dir` | `/opt/zn-segment-connector-setup` | Folder on the VM for the installer. Must be an absolute path. |
| `extension_name` | `zn-segment-connector` | Name shown for the VM extension. It does not avoid a clash with another CustomScript extension. |
| `timeout_minutes` | `30` | How long to wait for each extension to finish creating. Create only; updates use the provider default. |
| `reinstall_trigger` | `""` | Change it to force a re-run and renew the download link. |

## Tests

```sh
cd modules/azure-vm
terraform init -backend=false
terraform test
```

The tests use mock providers, so they do not touch Azure. They check the
extension's publisher, type and version, that the token is only in the
protected settings, that each VM gets one extension, and that
`reinstall_trigger` changes the timestamp. They also check that the uploaded
script is the install or uninstall script (following `action`), that a script
change renews the download link, that `key_vault` delivery puts no token in
the extension, that `managed_identity` downloads carry no SAS and send the
managed identity block, that a missing token is refused even with no VMs, and
the input checks. They cover URL mode (no zip is uploaded), the rule that
exactly one installer source is set, and a VM list whose IDs are only known
after apply.

The tests cannot check what the VM does with the link or identity, or whether
Azure accepts the role assignment. Those need a real deployment.

## Things to know

- The token sits in the command line of the extension while the script runs.
  Anyone on the VM with access to the process list can see it during that
  short window. `key_vault` avoids this.
- The module does not create the storage container or the Key Vault.
- Terraform only uploads the installer zip if you pass `installer_zip_local_path`.
  With `installer_url`, the VM downloads the zip itself.
