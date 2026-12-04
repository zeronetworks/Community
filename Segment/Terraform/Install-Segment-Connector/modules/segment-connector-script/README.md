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

## Token sources

`token_source` decides where the host gets the enrollment token from:

| Value             | How the token reaches the host                                              | Where the token is visible |
|-------------------|------------------------------------------------------------------------------|----------------------------|
| `env`             | The cloud module sets an environment variable when it runs the script         | Only in the cloud run command |
| `file`            | A file at `token_file_path` is read, then deleted                            | On the host, briefly       |
| `azure_key_vault` | The host reads a secret from `azure_key_vault_name` / `azure_key_vault_secret_name` | Not in the script      |
| `embedded`        | The token is written into the script (base64 encoded)                        | In the script and in Terraform state. Use only for testing. |

`install_script`, `user_data` and `script_sha256` are always marked sensitive (Terraform
does not allow this flag to depend on an input). The uninstall script never contains the token.

## Sending a token when downloading the installer

Some installer links need a token. Set `installer_url_token_header` to the name of the
HTTP header that carries it, and the host sends the install token as that header's value
when it downloads the zip from `installer_url`. For example, `"Authorization"` sends
`Authorization: <install token>`.

- Needs `installer_url`. Without it, the plan fails.
- `installer_url` must be `https://`. Plain `http://` is rejected.
- The token is sent to the host in `installer_url` only. Redirects are not followed when
  the header is set, so the header cannot be forwarded to another host. If the server
  redirects, the download fails. Check the URL and that the server accepts the token in
  that header.
- The name may contain only letters, digits and hyphens (no spaces or quotes).
- The token is never put in a command line on the host, and it is never logged. The
  header name is logged only in the failure message.
- Cloud modules use the same name (`installer_url_token_header`).

## Settings

Every setting has a description in `variables.tf`. The most used ones:

| Setting | Default | Meaning |
|---------|---------|---------|
| `action` | `install` | `install` or `uninstall`. Chooses which script the `user_data` output holds. |
| `run_as` | `zn-user` | `zn-user` or `root` |
| `force` | `false` | Pass `-force` to the installer |
| `reinstall` | `false` | Run the installer even if the connector is already installed |
| `download_timeout` | `""` | `600` (seconds) or a Go duration such as `10m` |
| `installer_env` | `{}` | Extra environment variables for the installer |
| `trace`, `log_to_console` | `false` | Installer logging switches |
| `verify_connection` | `true` | Check the connector log for a connection after install |
| `verify_timeout` | `180` | Seconds to wait for that check (whole number, at least 10) |
| `verify_strict` | `false` | Fail the script if the connector does not connect (otherwise only warn) |

`download_timeout` and the trace and console switches set environment variables.
If a switch is on, it wins over the same name in `installer_env`.

## Outputs

| Output | What it is |
|--------|------------|
| `install_script` | The full install script. Marked sensitive (see below) |
| `uninstall_script` | The full uninstall script. Never contains the token |
| `user_data` | The same text as `install_script`, for cloud-init. Marked sensitive |
| `install_args` | The installer arguments, before quoting. Host values show as `<host-fqdn>` or `<host-hostname>`, because the script fills them in on the VM at run time. Never contains the token |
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
settings, shell quoting of values with a single quote, and that the token only
appears where the token source allows it.

The host FQDN and hostname are not known to Terraform. The script resolves them at
run time, on install only. The Docker test (T6 in the project README) sets a fixed
hostname and a stubbed `hostname` command, so it can check the flags built from them.

## Security notes

- The `env` source is the simplest, but the cloud module puts the token in the command that
  starts the script. Anyone who can read that cloud command's settings can see the token.
  Prefer `azure_key_vault` (Azure) or the S3 token object (AWS) for production.
- The `file` source removes the token file after the script reads it.
- Do not commit a real token, an installer zip, or Terraform state.
- The state file records every input, including `token` when `token_source` is `embedded`.
  Store state somewhere private.
