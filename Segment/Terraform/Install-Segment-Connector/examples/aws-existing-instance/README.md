# Example: install on an existing EC2 instance

Installs the Segment Connector on an EC2 instance that already exists. It uses AWS Systems Manager (SSM) to run the install script on the instance. It does not create or change the instance.

Read the [project README](../../README.md) first. It explains Terraform basics, the token handling and the security notes.

## What it creates

- An S3 object for the script, in the bucket you name. The installer zip is uploaded too if you set `installer_zip_local_path`. With `installer_url`, no zip is uploaded. The token is uploaded as its own encrypted object unless you set `token_s3_key` in the module.
- An SSM document that runs the script, and an SSM association that runs the document on the instance.
- An IAM policy that lets the instance read the S3 objects, attached to `instance_role_name` if you set it.

## Before you start

- The instance must be managed by SSM. It needs SSM Agent running, and an instance profile with the `AmazonSSMManagedInstanceCore` policy.
- The instance needs outbound access to SSM and S3 in its region.
- The bucket must already exist, in the same region as the instance.

## Steps

1. Choose where the instance gets the zip. Set exactly one of these in `terraform.tfvars`:
   - Option A: put the zip in the project's `installer/` folder and set `installer_zip_local_path`.
   - Option B: host the zip at an `https://` link the instance can reach and set `installer_url`. Nothing is uploaded. See the notes.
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
   aws ssm list-command-invocations --details --instance-id <instance-id>
   ```

   The status should be `Success`. The output includes the script's own output.

## Inputs

Set these in `terraform.tfvars`, copied from `terraform.tfvars.example`. Secrets are never in that file. Set them with the `TF_VAR_` variables named in the table, as in the steps above.

| Name | Required | Default | Description |
|---|---|---|---|
| `region` | yes | none | AWS region of the instance and the bucket, for example us-east-1. |
| `instance_id` | yes | none | ID of the existing EC2 instance, for example i-0123456789abcdef0. |
| `bucket_name` | yes | none | Name of an existing S3 bucket in the same region. |
| `kms_key_id` | no | `""` | Optional KMS key ARN to encrypt the objects. Empty uses the bucket's default encryption. |
| `instance_role_name` | no | `""` | Name of the IAM role of the instance. Empty means you attach the read policy yourself. |
| `installer_zip_local_path` | no | `""` | Path to the installer zip on your computer, for example ../../installer/segment-connector-linux-installer-X.Y.Z.W.zip. Set this or installer_url, not both. Terraform uploads the zip. |
| `installer_url` | no | `""` | https:// link the instance downloads the zip from, for example a pre-signed URL. Set this or installer_zip_local_path, not both. Nothing is uploaded. |
| `token` | yes | none | Installation token from the Zero Networks portal. Set it with TF_VAR_token, never in a tfvars file. |
| `allow_create` | no | `false` | Let the portal create a new asset for this instance if none matches. |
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

- If `instance_role_name` is empty, attach the `instance_read_policy_json` output to the instance's role yourself. Without it, the instance cannot read the files and the install fails.
- Changing the script or the zip and running `apply` again should rerun the SSM association. This has not been checked yet (see the [caveats](../../README.md#caveats-and-testing-status)).
- Set exactly one of `installer_zip_local_path` and `installer_url`. Setting both, or neither, fails at plan.
- With `installer_url`, the instance needs outbound HTTPS to that host.
- To uninstall, set `action = "uninstall"` in `terraform.tfvars` and run `terraform apply`. The token is still required. Check the result with the `how_to_view_output` command, as for an install.
- If `kms_key_id` is a customer-managed key, its key policy must also allow the instance role `kms:Decrypt`. `kms_key_id` must be a KMS key ARN.
- The AWS provider is pinned to `>= 5.0, < 6.0`.
- Nothing in this example has been run against a real AWS account yet.
