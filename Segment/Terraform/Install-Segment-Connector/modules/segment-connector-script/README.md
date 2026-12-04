# segment-connector-script

This module builds a bash script that installs (or removes) the Zero Networks
Segment Connector on a Linux host. It is the shared core for the cloud modules.
The module itself creates nothing. It only produces text: a script, the installer
arguments, and a checksum. A cloud module (for example `azure-vm` or `aws-ec2`)
takes the script and runs it on the host.

It is a Terraform port of the Ansible role in `Segment/Ansible/Install-Segment-Connector`.
Each input is named after the Ansible setting it replaces (for example
`segment_connector_run_as` becomes `run_as`).

## What it needs

- Terraform 1.5 or newer. The tests need 1.7 or newer.
- No cloud provider. This module has no `provider` block.
- The installer zip from the Zero Networks portal (Settings > Segment > Segment Connector),
  either at a path you give (`installer_zip_path`) or at an HTTPS link (`installer_url`).
  The zip is never committed to git.
- An enrollment token from the portal. Keep it out of git.
- On the host: root, and Python 3.4 or newer (`python3`). Python is used for the
  connection check and as a fallback when `curl`, `wget` or `unzip` is missing.
  Python 2 is not used.
- For `token_source = "azure_key_vault"`: `curl` and `python3` on the host, and the
  Azure public cloud (the script reads `vault.azure.net` and the instance metadata service).

## Basic use

```hcl
module "script" {
  source = "./modules/segment-connector-script"

  token_source       = "env"
  installer_zip_path = "segment-connector-linux-installer.zip"
}

output "script_text" {
  value     = module.script.install_script
  sensitive = true
}
```

The cloud modules call this module for you, so you normally do not call it directly.

## Enrollment (new hosts only)

Most hosts need no enrollment settings. Use these only for a host that is not yet in the portal.

| You want to                                 | Set                                                   |
|---------------------------------------------|-------------------------------------------------------|
| Attach to an existing portal asset          | `asset_id` (no `allow_create`)                        |
| Create a new asset, name from the portal    | `allow_create = true`                                 |
| Create a new asset named by the host's FQDN | `allow_create = true` and `use_fqdn = true`           |
| Create a new asset with a display name      | `allow_create = true` and `asset_name`                |
| Create a new asset by static IP, named by the host's hostname | `allow_create = true` and `use_static_ip = true` |

Rules the module checks:

- `use_fqdn`, `use_static_ip` and `asset_name` all need `allow_create = true`.
- `use_fqdn` and `use_static_ip` cannot both be true.
- `use_static_ip` does not need `asset_name`. The name comes from the host's hostname.
- `asset_name`, when set, overrides the derived name in either mode.
- Terraform only picks the mode. The script finds the host's FQDN or hostname on the VM, at run time.
  See [How the host FQDN and hostname are found](../../README.md#how-the-host-fqdn-and-hostname-are-found).
- The FQDN found on the host must use only letters, digits, hyphens and dots, contain a dot,
  contain no underscore, not be an IP address and not be `localhost`. Otherwise the script
  stops before the installer runs.

## Token sources

`token_source` decides where the host gets the enrollment token from:

| Value             | How the token reaches the host                                              | Where the token is visible |
|-------------------|------------------------------------------------------------------------------|----------------------------|
| `env`             | The host reads the runtime environment variables described below            | Only in the cloud run command |
| `file`            | A file at `token_file_path` is read, then deleted                            | On the host, briefly. See the note below. |
| `azure_key_vault` | The host reads a secret from `azure_key_vault_name` / `azure_key_vault_secret_name` | Not in the script      |
| `embedded`        | The token is written into the install and uninstall scripts (base64 encoded) | In both scripts and in Terraform state. Use only for testing. |

`install_script`, `uninstall_script`, `user_data` and `script_sha256` are always marked
sensitive (Terraform does not allow this flag to depend on an input).

The install and uninstall scripts contain the token only when `token_source` is `embedded`.
The uninstall also needs the token, so with `embedded` both scripts carry it.

With `token_source = "file"`, the token file is deleted when the script reads it, and again on
every exit, including early exits (a skipped install, an invalid FQDN, a failed download).
Create the file again before you run the script a second time.

## Runtime environment variables

The script reads these variables on the host when it runs. Terraform does not set them.

| Variable | Meaning |
|----------|---------|
| `ZN_SEGMENT_CONNECTOR_INSTALLER_ZIP` | Path to the installer zip. When set, it is used instead of `installer_url` and `installer_zip_path` (nothing is downloaded). |
| `ZN_SEGMENT_CONNECTOR_TOKEN_B64` | Base64 token, read when `token_source` is `env`. When set, it is used. A value that is not valid base64 counts as no token. When it is not set, `ZN_SEGMENT_CONNECTOR_TOKEN` (plain text) is read instead. |

## Settings

Every setting has a description in `variables.tf`. The most used ones:

| Setting | Default | Meaning |
|---------|---------|---------|
| `action` | `install` | `install` or `uninstall`. Chooses which script the `user_data` output holds. |
| `token` | `""` | Token written into the scripts. Only with `token_source = "embedded"`. |
| `run_as` | `zn-user` | `zn-user` or `root` |
| `force` | `false` | Pass `-force` to the installer |
| `reinstall` | `false` | Run the installer even if the connector is already installed |
| `download_timeout` | `""` | `600` (seconds) or a Go duration such as `10m` |
| `installer_env` | `{}` | Extra environment variables for the installer. Names the script uses itself are refused (see `variables.tf`). |
| `trace`, `log_to_console` | `false` | Installer logging switches |
| `verify_connection` | `true` | Check the connector log for a connection after install |
| `verify_timeout` | `180` | Seconds to wait for that check (whole number, at least 10) |
| `verify_strict` | `false` | Fail the script if the connector does not connect (otherwise only warn) |
| `identity_file` | `/var/zeronetworks/.zn-internal/identity.json` | File the installer writes on a successful install. If it exists, the install is skipped (unless `reinstall` is true) |
| `report_version` | `true` | Print the installer version before running |
| `log_file` | `/var/log/zn-segment-connector-terraform.log` | File on the host where the script writes its own log lines |
| `staging_dir` | `/opt/zn-segment-connector-setup` | Folder on the host for the installer. Must be an absolute path with at least two parts, no `..` and no single quote. Deleted on uninstall. |

`download_timeout` and the trace and console switches set environment variables.
If a switch is on, it wins over the same name in `installer_env`.

## Inputs that are ignored or refused

- `verify_strict` and `verify_timeout` only apply when `verify_connection` is `true`.
- `token_file_path` only applies when `token_source` is `file`.
- `azure_key_vault_name`, `azure_key_vault_secret_name` and `azure_managed_identity_client_id`
  only apply when `token_source` is `azure_key_vault`.
- `token` is only used when `token_source` is `embedded`. With any other source the plan fails.
- `installer_zip_path` is ignored when `installer_url` is set.

## Exit codes

The script prints a last line that starts with `ZN_SEGMENT_CONNECTOR_RESULT`, with the action,
the state and the installer version.

| Exit code | Meaning |
|-----------|---------|
| `0` | Done. This includes a connector that did not connect when `verify_strict` is false (a warning is printed). |
| `1` | A required step failed, for example no token, no installer package or an unusable FQDN. |
| `2` | Either `verify_strict` is true and the connector is not connected, or the installer itself exited with 2. The installer's exit code passes through, so the two cannot be told apart by the code alone. Check the output and the state in the summary line. |
| other | The installer's own exit code when the installer fails. |
| `130` | The script was stopped with Ctrl-C or a kill signal. |

## Outputs

| Output | What it is |
|--------|------------|
| `install_script` | The full install script. Marked sensitive. Contains the token only when `token_source` is `embedded` |
| `uninstall_script` | The full uninstall script. Marked sensitive. Contains the token only when `token_source` is `embedded` |
| `user_data` | The script chosen by `action`: the install script by default, the uninstall script when `action` is `"uninstall"`. For cloud-init. Marked sensitive |
| `install_args` | The installer arguments, before quoting. Host values show as `<host-fqdn>` or `<host-hostname>`, because the script fills them in on the VM at run time. The flags never hold the token; the script passes the token with `-token` |
| `script_sha256` | Checksum of `install_script`. Changes when the script changes. Marked sensitive |

## Tests

The tests use `terraform test`. They only plan, so no cloud account or provider is needed.

```sh
cd modules/segment-connector-script
terraform init -backend=false
terraform validate
terraform test
```

The tests check: default arguments, each valid enrollment combination, each invalid
combination (which must fail), the download timeout, the order of environment
settings, the names refused in `installer_env`, the `staging_dir` rules, shell quoting of
values with a single quote, and that the token only appears where the token source allows it.

The host FQDN and hostname are not known to Terraform. The script resolves them at
run time, on install only. The Docker test (T6 in the project README) sets a fixed
hostname and a stubbed `hostname` command, so it can check the flags built from them.

## Security notes

- The `env` source is the simplest, but the cloud module puts the token in the command that
  starts the script. Anyone who can read that cloud command's settings can see the token.
  Prefer `azure_key_vault` (Azure) or the S3 token object (AWS) for production.
- The installer is started as `<installer> -install -token <token>` (and `-uninstall -token <token>`
  on uninstall). The token is therefore in the process list while the installer runs. Any local
  user who can list processes can see it for that time. The token is never written to the log.
- The `file` source removes the token file after the script reads it, and on every exit.
- Do not commit a real token, an installer zip, or Terraform state.
- The state file records every input, including `token` when `token_source` is `embedded`.
  Store state somewhere private.
