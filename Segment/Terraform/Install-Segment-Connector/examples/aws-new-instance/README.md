# Example: create a test EC2 instance and install the Segment Connector

Creates a small Ubuntu 22.04 EC2 instance, an IAM role for SSM, and an S3 bucket. Then it installs the Segment Connector on the instance through SSM. Use it to try the AWS path on a test account.

Read the [project README](../../README.md) first. It explains Terraform basics, the token handling and the security notes.

## What it creates

- An S3 bucket with public access blocked.
- An IAM role with the `AmazonSSMManagedInstanceCore` policy, and an instance profile for it.
- A `t3.micro` Ubuntu 22.04 instance in the default VPC (or the subnet you set).
- The S3 objects for the script, the SSM document and association, and the read policy on the role. The zip is uploaded too if you set `installer_zip_local_path`. With `installer_url`, it is not.

## Steps

1. Choose where the instance gets the zip. Set exactly one of these in `terraform.tfvars`:
   - Option A: put the zip in the project's `installer/` folder and set `installer_zip_local_path`.
   - Option B: host the zip at an `https://` link the instance can reach and set `installer_url`. Nothing is uploaded. See the notes.
2. Copy the settings file and fill it in. Pick a bucket name that is unique in AWS:

   ```sh
   cp terraform.tfvars.example terraform.tfvars
   ```

3. Set the token in your shell. Do not put it in `terraform.tfvars`:

   ```sh
   export TF_VAR_token='<paste token from the portal>'
   ```

4. Run the commands. The install waits for the instance, the role and the bucket settings (`depends_on`):

   ```sh
   terraform init
   terraform plan
   terraform apply
   ```

5. Check the output with the `how_to_view_output` command, or:

   ```sh
   aws ssm list-command-invocations --details --instance-id <instance-id>
   ```

## Inputs

Set these in `terraform.tfvars`, copied from `terraform.tfvars.example`. Secrets are never in that file. Set them with the `TF_VAR_` variables named in the table, as in the steps above.

| Name | Required | Default | Description |
|---|---|---|---|
| `region` | yes | none | AWS region for the instance and the bucket, for example us-east-1. |
| `instance_name` | yes | none | Name tag for the test instance. Also used for the IAM role and profile names. |
| `instance_type` | no | `"t3.micro"` | EC2 instance type. t3.micro is small and low cost. |
| `subnet_id` | no | `null` | Subnet for the instance. Null uses the default VPC's subnet. |
| `bucket_name` | yes | none | Name of the S3 bucket to create. Must be globally unique. |
| `installer_zip_local_path` | no | `""` | Path to the installer zip on your computer, for example ../../installer/segment-connector-linux-installer-X.Y.Z.W.zip. Set this or installer_url, not both. Terraform uploads the zip. |
| `installer_url` | no | `""` | https:// link the instance downloads the zip from, for example a pre-signed URL. Set this or installer_zip_local_path, not both. Nothing is uploaded. |
| `token` | yes | none | Installation token from the Zero Networks portal. Set it with TF_VAR_token, never in a tfvars file. |
| `allow_create` | no | `true` | Let the portal create a new asset for this instance. |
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

- The instance needs a few minutes to boot and register with SSM. The association may need a short wait before it runs. The timing on a first boot has not been checked.
- The default VPC must have outbound access to SSM and S3. If you use a custom subnet, check its routes.
- Remove the test resources when you finish. `terraform destroy` removes the instance, but it does **not** uninstall the agent first. Run the uninstall action before you destroy, if you want a clean removal from the portal too.
- To uninstall, set `action = "uninstall"` in `terraform.tfvars` and run `terraform apply`. The token is still required. Then run `terraform destroy` if you want the test resources gone.
- Set exactly one of `installer_zip_local_path` and `installer_url`. Setting both, or neither, fails at plan.
- With `installer_url`, the instance needs outbound HTTPS to that host.
- If `kms_key_id` is a customer-managed key, its key policy must also allow the instance role `kms:Decrypt`. This example does not set a KMS key.
- The AWS provider is pinned to `>= 5.0, < 6.0`.
- Nothing in this example has been run against a real AWS account yet. See the [caveats](../../README.md#caveats-and-testing-status).
