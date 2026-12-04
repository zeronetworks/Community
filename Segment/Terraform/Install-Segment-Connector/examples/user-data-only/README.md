# Example: install through EC2 user data (not recommended)

Creates an EC2 instance whose first-boot script (user data) installs the Segment Connector. It uses the core module directly, with `token_source = "embedded"`. The script downloads the zip from `installer_url`.

> **Not recommended for production.** The token is written into the instance's user data in plain text.
> Anyone who can read the instance attributes can read it, and it is also in the Terraform state.
> The script runs once, at first boot. Changing the script later does not reinstall the agent, and this example has no reinstall path.
> Use it only for short-lived test machines. Rotate the token afterwards. Prefer the Azure or SSM examples.

Read the [project README](../../README.md) first. It explains Terraform basics and the security notes.

## What it creates

- One `t3.micro` Ubuntu 22.04 EC2 instance in the default VPC, with the install script as its user data.

It creates no IAM role and no S3 bucket. The zip is fetched from `installer_url` instead.

## Steps

1. Put the installer zip somewhere the instance can download it over `https://` without a login. A pre-signed S3 URL works. Set the expiry long enough to cover the first boot.
2. Copy the settings file and fill it in, including `installer_url`:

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

5. Wait a few minutes for the first boot. Then check the log on the instance, `/var/log/zn-segment-connector-terraform.log`, or the installer logs described in the [project README](../../README.md#troubleshooting).

## Inputs

Set these in `terraform.tfvars`, copied from `terraform.tfvars.example`. Secrets are never in that file. Set them with the `TF_VAR_` variables named in the table, as in the steps above.

| Name | Required | Default | Description |
|---|---|---|---|
| `region` | yes | none | AWS region for the instance, for example us-east-1. |
| `instance_name` | yes | none | Name tag for the test instance. |
| `instance_type` | no | `"t3.micro"` | EC2 instance type. t3.micro is small and low cost. |
| `installer_url` | yes | none | https:// link to the installer zip that the instance can download at first boot. |
| `token` | yes | none | Installation token from the Zero Networks portal. Set it with TF_VAR_token, never in a tfvars file. It ends up in the user data. |
| `allow_create` | no | `true` | Let the portal create a new asset for this instance. |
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

- `installer_url` is written into the user data too. A pre-signed URL is a live secret until it expires.
- Cloud-init runs the script once, at first boot. If it fails, you cannot re-run it from Terraform. Connect to the instance and run the script again by hand, or replace the instance.
- The rendered script is about 35 KB raw. EC2 user data is limited to 16 KB, so the example sends the script gzipped and base64 encoded (`user_data_base64 = base64gzip(...)`). That comes to about 15 KB, close to the limit. Cloud-init detects the gzip data. If the script grows past 16 KB gzipped, `apply` fails. Then use the SSM example instead.
- Uninstall: set `action = "uninstall"` and apply, as in the other examples. The token is still required. But this example runs the script only once, at first boot, so the change does not uninstall a running instance. The same applies to `reinstall`. To remove the connector here, run the uninstall script on the instance by hand, or use the Azure or SSM example, which can run the uninstall action.
- Terraform stores the user data, including the token, in the state. Protect the state (see the [project README](../../README.md#security-notes)).
- Nothing in this example has been run against a real AWS account yet. See the [caveats](../../README.md#caveats-and-testing-status).
