# Install the Zero Networks Segment Connector (Linux) with Terraform

Installs, reinstalls, and uninstalls the Zero Networks **Segment Connector** (the Linux lightweight agent) with Terraform.
It is a Terraform port of the [Ansible installer](../../Ansible/Install-Segment-Connector/README.md) in this repository.
It runs `segment-connector-linux-installer` from the installer zip you download from the Zero Networks portal.
Terraform does the work on each VM: it uploads a small bash script and, unless you set `installer_url`, the zip too. It then runs the script on the VM through Azure or AWS.
The two first-boot paths (EC2 user data and Proxmox cloud-init) attach the script to the instance or VM instead. It runs once, at first boot.

> **Read before you run.** This is a community example. Test it in a non-production environment first.
> Nothing in this project has run against a real Azure or AWS account yet. Only the Proxmox example has been run on real infrastructure, and only in a small manual test. See [Caveats and testing status](#caveats-and-testing-status).

## Contents

```
Install-Segment-Connector/
├── README.md                              This file
├── .gitignore                             Keeps tokens, state, tfvars and installer zips out of git
├── installer/                             Put the installer zip here (zip files are not committed)
│   └── .gitkeep                           Keeps the empty folder in git
├── modules/
│   ├── segment-connector-script/          Core module: builds the install and uninstall scripts (no cloud access)
│   │   ├── templates/
│   │   │   └── segment-connector.sh.tftpl The bash script that runs on the VM
│   │   └── tests/                         terraform test for the core module
│   ├── azure-vm/                          Runs the script on Azure VMs (Custom Script Extension)
│   └── aws-ec2/                           Runs the script on EC2 instances (AWS Systems Manager)
├── examples/
│   ├── azure-existing-vm/                 Install on a VM that already exists in Azure
│   ├── azure-new-vm/                      Create a test Azure VM, then install
│   ├── aws-existing-instance/             Install on an EC2 instance that already exists
│   ├── aws-new-instance/                  Create a test EC2 instance, then install
│   ├── user-data-only/                    Install at first boot through EC2 user data (not recommended)
│   └── proxmox-new-vm/                    Create a test Proxmox VM, then install through cloud-init (not recommended)
│       └── tests/                         terraform test for the Proxmox example
└── tests/
    ├── run-offline-tests.sh               Runs all the offline checks, T1 to T7 (Docker is required)
    ├── check-docs.sh                      T7: checks that the READMEs name every input
    ├── render/                            Terraform root that renders the core module into test scripts (T5)
    ├── docker/
    │   ├── run-docker-tests.sh            Host runner for the Linux container checks (T6)
    │   ├── in-container.sh                The checks that run inside each Linux container
    │   ├── fixtures/                      Connector log samples for the connection check
    │   └── fake-installer/                Fake installer used by the Docker test
    └── build/                             Test output (ignored by git)
```

**On this page**

- [Terraform in 5 minutes](#terraform-in-5-minutes)
- [Which path to choose](#which-path-to-choose)
- [Prerequisites](#prerequisites)
- [Quick start](#quick-start)
- [Adding it to existing Terraform](#adding-it-to-existing-terraform)
- [Common runs](#common-runs)
- [Variables](#variables)
- [Environment variables](#environment-variables)
- [How it works](#how-it-works)
- [Security notes](#security-notes)
- [Troubleshooting](#troubleshooting)
- [Testing it yourself](#testing-it-yourself)
- [Caveats and testing status](#caveats-and-testing-status)
- [License](#license)

## Terraform in 5 minutes

Terraform reads `.tf` files and makes your cloud match them. You do not run commands on the VM yourself.

**Modules.** A module is a folder of `.tf` files that you call from another configuration. This project has three modules in `modules/`. The core module builds the script. The Azure and AWS modules run that script on your VMs. The examples in `examples/` call them with `source = "../../modules/<name>"`.

**The four commands.** Run them from the example folder you are using:

| Command | What it does |
|---|---|
| `terraform init` | Downloads the cloud provider plugins. Run it once, and again after you change providers. |
| `terraform plan` | Shows what would change. It changes nothing. Read it before you apply. |
| `terraform apply` | Makes the change. It asks you to type `yes`. |
| `terraform destroy` | Removes what Terraform created. It does **not** uninstall the Segment Connector from the VM. See [How it works](#how-it-works). |

**State.** Terraform keeps a record of what it made in a file called `terraform.tfstate`. This file can contain secrets, including the token, so:

- Do not commit it. The `.gitignore` covers it.
- For anything beyond a test, store it in an **encrypted remote backend** with limited access, such as an Azure Storage account with encryption and RBAC, or an S3 bucket with encryption, versioning and a bucket policy. Add a `backend` block to the example's `main.tf` (see the Terraform backend documentation for your cloud).

**Variables and environment variables.** A variable can be set in three ways. The first one wins:

1. `-var "name=value"` on the command line.
2. A `terraform.tfvars` file in the example folder. Copy `terraform.tfvars.example` to `terraform.tfvars` and edit it.
3. An environment variable named `TF_VAR_<name>`. This is the way to pass the token.

```sh
export TF_VAR_token='<paste token from the portal>'
```

The token is marked sensitive, so Terraform hides it in the plan output. It is still stored in the state (see [Security notes](#security-notes)).

## Which path to choose

Pick one path per VM. Each example in `examples/` is one path.

| Path | Use it when | How the script reaches the VM | Example |
|---|---|---|---|
| **Azure Custom Script Extension** | The VM runs in Azure. | Azure runs the script as the VM's `CustomScript` extension. | `azure-existing-vm`, `azure-new-vm` |
| **AWS Systems Manager (SSM)** | The instance runs in EC2, or the VM is a non-AWS machine enrolled as an SSM hybrid node. | SSM runs the script with `AWS-RunShellScript`-style commands. | `aws-existing-instance`, `aws-new-instance` |
| **User data (cloud-init)** | You are creating a new EC2 instance and cannot use SSM. | Runs once, at first boot, from the instance's user data. | `user-data-only` (**not recommended**) |
| **Proxmox cloud-init** | You are creating a new Proxmox VM from a cloud-init template and cannot use Azure or SSM. | Runs once, at first boot, from a snippet file that the VM's cloud-init user data points at. | `proxmox-new-vm` (**not recommended**) |

**User data is not recommended.** The token is written into the instance's user data in plain text. Anyone who can read the instance's attributes can read the token. The script also runs only at first boot, so a later reinstall needs another path. Use it only for short-lived test machines. The `user-data-only` example sends the script gzipped, because EC2 user data is limited to 16 KB.

## Prerequisites

**Your computer (the Terraform controller)**

- Terraform **1.5 or later**. The module tests need 1.7 or later. The offline tests use the Terraform image in `TF_IMAGE` (see [Testing it yourself](#testing-it-yourself)).
- Azure CLI (`az`) signed in with `az login`, or the `ARM_*` environment variables for Azure. The Azure module and examples use the azurerm **3.x** provider (`>= 3.0, < 4.0`). Set `ARM_SUBSCRIPTION_ID` if the provider cannot find your subscription.
- AWS credentials for the account, for example through `aws configure`, `AWS_PROFILE`, or environment variables.
- Docker, to run the [offline tests](#testing-it-yourself). Every offline step runs in a container, so nothing else needs to be installed locally for them.

**Zero Networks portal**

1. Download the Segment Connector installer zip at **Settings > Segment > Segment Connector**. Put it in `installer/`.
2. Generate an installation token in the same place. Keep it in a password manager. You will paste it into `TF_VAR_token`.

**Cloud permissions**

- **Azure:** permission to read the VM, to create a VM extension on it, to read the storage account, and to upload blobs to the storage container. The default path creates a SAS token from the storage account key, so the signed-in identity needs to be able to list keys on that account.
- **Azure managed identity:** with `blob_download = "managed_identity"`, the VM's identity needs the **Storage Blob Data Reader** role on the container.
- **Azure SAS expiry:** the SAS link is minted when the VM list, `reinstall_trigger` or `sas_hours` changes. It stops working after `sas_hours` (default 24). If a later run needs the zip again after the link has expired, extend `sas_hours`, or change `reinstall_trigger` to mint a new link.
- **AWS:** permission to upload to the S3 bucket, to create SSM documents and associations, and to create IAM policies on the instance role. The instance needs an instance profile with the `AmazonSSMManagedInstanceCore` policy, plus outbound access to SSM and S3.
- **AWS KMS:** `kms_key_id` must be a KMS key ARN (`arn:aws:kms:region:account:key/key-id`). Alias ARNs are refused. With a customer-managed key, the key policy must also allow the instance role `kms:Decrypt`.
- **AWS provider:** the AWS module and examples pin the provider to `>= 5.0, < 6.0`.
- **AWS URL mode (`installer_url`):** the instance needs outbound HTTPS to the URL's host. Nothing is uploaded for the zip.

**VM requirements**

- Use a Linux distribution from the supported list. The list and the runtime packages the agent needs are in the Ansible README: see [Supported platforms](../../Ansible/Install-Segment-Connector/README.md#supported-platforms) and [Target host requirements](../../Ansible/Install-Segment-Connector/README.md#target-host-requirements). The Terraform project does not install those packages for you.
- The VM runs as root or with `sudo`. The script checks that it runs as root.
- For AWS, SSM Agent must be installed and running on the instance. Most current Amazon and Ubuntu images include it.

**Network**

- **Outbound TCP 443** from the VM to the Zero Networks segment server. The installer registers with it and downloads the connector package from it.
- **DNS** that works from the VM. The VM must resolve the segment server's name. The connector also does DNS **TXT** lookups, so public DNS must be reachable (UDP and TCP 53).
- **Cloud endpoints:** for Azure, the VM needs to reach the storage account and the Azure instance metadata address (`169.254.169.254`). For AWS, the VM needs to reach the SSM and S3 endpoints in its region.

## Quick start

These two quick starts use the **existing VM** examples. They change only the VM's extension or SSM association. They do not create a VM.

### Azure: existing VM

1. Go to the example folder:

   ```sh
   cd examples/azure-existing-vm
   ```

2. Copy the example settings and fill them in: the VM name, its resource group, the storage account and container, and the zip file name. In `terraform.tfvars`, uncomment exactly one of `installer_zip_local_path` or `installer_url`.

   ```sh
   cp terraform.tfvars.example terraform.tfvars
   ```

   Put the zip in the project's `installer/` folder, as described in [Prerequisites](#prerequisites).

3. Set the token. Do not put it in `terraform.tfvars`:

   ```sh
   export TF_VAR_token='<paste token from the portal>'
   ```

4. Run the four commands:

   ```sh
   terraform init
   terraform plan
   terraform apply
   ```

   Read the plan first. It should show a storage blob, a few storage and script resources, and one `azurerm_virtual_machine_extension` for the VM.

5. See the result. The `apply` output shows `how_to_view_output`. Run the command it shows, or:

   ```sh
   az vm extension show --resource-group <vm-rg> --vm-name <vm-name> --name zn-segment-connector --instance-view
   ```

   The extension's `substatus` and `statuses` show whether the script finished. The script's own output is in the log file on the VM (see [Troubleshooting](#troubleshooting)).

### AWS: existing instance

1. Go to the example folder:

   ```sh
   cd examples/aws-existing-instance
   ```

2. Copy and fill in `terraform.tfvars.example`: the instance ID, the S3 bucket to use for the zip and script, and the zip file name. In `terraform.tfvars`, uncomment exactly one of `installer_zip_local_path` or `installer_url`. If the instance's role is in this account, set `instance_role_name` to that role's name so Terraform can attach the read policy for you.

   ```sh
   cp terraform.tfvars.example terraform.tfvars
   ```

3. Set the token:

   ```sh
   export TF_VAR_token='<paste token from the portal>'
   ```

4. Run the commands:

   ```sh
   terraform init
   terraform plan
   terraform apply
   ```

5. See the result. The `apply` output shows `how_to_view_output`. Run it, or:

   ```sh
   aws ssm list-command-invocations --details --instance-id <instance-id>
   ```

   The command output includes the script's output. Check its status is `Success`.

## Adding it to existing Terraform

Do not copy the example folder into your project. Call the module from your own configuration. Pass the VM's ID, and the module handles the rest.

**Azure VM you already manage in Terraform:**

```hcl
module "segment_connector" {
  source = "<path or git URL to>/modules/azure-vm"

  virtual_machine_ids = [azurerm_linux_virtual_machine.x.id]

  storage_account_name        = "<your storage account>"
  storage_resource_group_name = "<its resource group>"
  storage_container_name      = "<its container>"

  # Set exactly one: a zip to upload, or an https:// link the VM downloads the zip from.
  installer_zip_local_path = "<path to the zip>"
  # installer_url          = "https://<your link>"
  token                    = var.segment_connector_token
}
```

**EC2 instance you already manage in Terraform:**

```hcl
module "segment_connector" {
  source = "<path or git URL to>/modules/aws-ec2"

  instance_ids = [aws_instance.x.id]
  bucket_name  = "<your S3 bucket>"

  # Set exactly one: a zip to upload, or an https:// link the instance downloads the zip from.
  installer_zip_local_path = "<path to the zip>"
  # installer_url          = "https://<your link>"
  token                    = var.segment_connector_token
}
```

Add `depends_on` if the instance is created in the same configuration and the module must wait for it. The module already depends on the instance ID, so Terraform usually orders the work correctly without it.

## Common runs

These are the same options as the Ansible runs. The Ansible equivalent is in the [Variables](#variables) table. Set each option in `terraform.tfvars`, or add it to the module call. Each example's `terraform.tfvars.example` has `action`, `force`, `trace`, `download_timeout` and the reinstall setting, so you can change them there.

`reinstall` is a **core module** input. The cloud modules and the cloud examples do not have it. They use `reinstall_trigger` instead. The user-data and Proxmox examples use `reinstall`.

| Task | Setting |
|---|---|
| Install | Nothing extra. |
| Auto-enroll a host that is not yet in the portal (the portal picks the FQDN) | `allow_create = true` |
| Enroll by the host's own FQDN | `allow_create = true`, `use_fqdn = true` |
| Enroll by static IP, named after the host | `allow_create = true`, `use_static_ip = true` |
| Slow download link (raise the package download timeout to 600 seconds) | `download_timeout = "600"` |
| Download the installer from your own server (no zip upload) | `installer_url = "https://..."` and `installer_zip_local_path = ""` (cloud modules). The download follows redirects. |
| Debugging (installer trace logging) | `trace = true` |
| Reinstall (the installer runs again), core module and the user-data and Proxmox examples | `reinstall = true` |
| Reinstall (the installer runs again), cloud modules and the cloud examples | Change `reinstall_trigger` to a new non-empty value |
| Reinstall and force (replace a conflicting assetId) | The reinstall setting above, and `force = true` |
| Run the connector as root instead of zn-user | `run_as = "root"` |
| Uninstall, cloud modules and cloud examples | Set `action = "uninstall"` and apply. The token is still required. |
| Uninstall, `user-data-only` and `proxmox-new-vm` | Setting `action = "uninstall"` does not uninstall a running instance or VM. See [Uninstall](#uninstall) below. |
| Uninstall with force (if unregistration fails) | `action = "uninstall"` and `force = true` |

**Host name and domain.** `use_fqdn` and `use_static_ip` use the name the host reports on the VM, not a name you type. Proxmox templates and other cloned VMs may share one hostname, or have no domain. Set `asset_name` to a unique name for each host. For `use_fqdn`, the host also needs a real domain, because the script stops when the FQDN has no dot.

**Reinstall with `reinstall_trigger`.** On the cloud modules, `reinstall_trigger` is a string. When you change its value, Terraform reruns the install. It is the easiest way to force a reinstall without remembering the other settings. Use a new value each time, such as `"2026-11-04-a"`.

### Uninstall

**Cloud modules and cloud examples** (`azure-existing-vm`, `azure-new-vm`, `aws-existing-instance`, `aws-new-instance`). Set `action = "uninstall"` and run `terraform apply`. The token is still required, because the uninstall script passes it to the installer. The uninstall reuses the installer that the install left in the staging directory on the VM. If that directory is gone, the script downloads the zip again, so `installer_zip_local_path` or `installer_url` must still work.

**Core module, `user-data-only` and `proxmox-new-vm`.** These examples run the script once, at first boot. Setting `action = "uninstall"` and applying does not uninstall a running instance or VM. The token is still required in `terraform.tfvars`. To remove the connector, run the uninstall script on the host by hand, or use a cloud example. The example READMEs have the steps: [user-data-only](examples/user-data-only/README.md) and [proxmox-new-vm](examples/proxmox-new-vm/README.md).

## Variables

Set these in `terraform.tfvars`, in the module call, or with `TF_VAR_<name>`. The first table is the core module (`modules/segment-connector-script`), which has all of them. The Azure and AWS modules take the same names and defaults for the options in the first table, except the rows marked **Core only**. They also take the extra inputs in the second table.

"Ansible name" is the matching Ansible variable, `segment_connector_<name>`. "Terraform only" means there is no Ansible equivalent.

| Variable | Required | Default | Ansible name | Description |
|---|---|---|---|---|
| **Token** | | | | |
| `token` | Conditional | `""` (sensitive) | `segment_connector_token` | The installation token from the portal. Set it with `TF_VAR_token`. Never commit it. The installer receives it as `-token`. **Required** when `token_source = "embedded"` (core), when `token_delivery = "protected_settings"` (azure-vm, the default), and when `token_s3_key` is empty (aws-ec2). **Not needed** with `token_source` `"env"`, `"file"` or `"azure_key_vault"`, with `token_delivery = "key_vault"` (azure-vm), or with `token_s3_key` set (aws-ec2). Setting `token` with any other core `token_source` fails at plan. |
| `token_source` | No | `"env"` | Terraform only | **Core only.** Where the script gets the token on the host. `"env"` reads `ZN_SEGMENT_CONNECTOR_TOKEN_B64` or `ZN_SEGMENT_CONNECTOR_TOKEN` from the environment. `"file"` reads `token_file_path` and deletes the file. `"azure_key_vault"` reads a Key Vault secret. `"embedded"` writes the token into the script (see [Security notes](#security-notes)). |
| `token_file_path` | No | `"/opt/zn-segment-connector-setup/.token"` | Terraform only | **Core only.** The token file for `token_source = "file"`. The script deletes it after reading it. |
| `azure_key_vault_name` | No, but required with `token_source = "azure_key_vault"` | `""` | Terraform only | **Core only.** Name of the Key Vault that holds the token. The azure-vm module has its own input with the same name, for `token_delivery = "key_vault"`. |
| `azure_key_vault_secret_name` | No, but required with `token_source = "azure_key_vault"` | `""` | Terraform only | **Core only.** Name of the Key Vault secret that holds the token. The azure-vm module has its own input with the same name. |
| `azure_managed_identity_client_id` | No | `""` | Terraform only | **Core only.** Client ID of the identity the host uses to read the Key Vault secret. Empty uses the host's default identity. The azure-vm module has its own input with the same name. |
| **What to run** | | | | |
| `action` | No | `"install"` | Playbook choice | `"install"` or `"uninstall"`. |
| `run_as` | No | `"zn-user"` | `segment_connector_run_as` | `zn-user` or `root`. Passed to the installer as `-run-as`. |
| `force` | No | `false` | `segment_connector_force` | Pass `-force` to the installer. On install, it replaces a conflicting assetId. On uninstall, it is used when unregistration fails. |
| `reinstall` | No | `false` | `segment_connector_reinstall` | **Core only.** Run the installer even when the connector is already installed. The cloud modules use `reinstall_trigger` instead. |
| **Package and paths** | | | | |
| `installer_zip_path` | No | `"segment-connector-linux-installer.zip"` | Terraform only | **Core only.** Path of the installer zip on the host, used when `installer_url` is empty. A relative path is read from the folder that holds the script. The cloud modules use `installer_zip_local_path` instead. |
| `installer_url` | No, but set exactly one of this or the zip input | `""` | Terraform only | An `https://` link to the zip, for example a pre-signed URL. The host downloads the zip from here, and it follows redirects. Setting both this and the zip input, or neither, fails at plan. |
| `staging_dir` | No | `"/opt/zn-segment-connector-setup"` | `segment_connector_staging_dir` | Folder on the host where the zip and installer are extracted. Must be an absolute path with at least two parts (for example `/opt/zn-segment-connector-setup`), with no `..` part and no single quote. The script deletes this folder on uninstall, so do not point it at a shared folder. The cloud modules pass the value through, so the same rule applies there. |
| `identity_file` | No | `"/var/zeronetworks/.zn-internal/identity.json"` | `segment_connector_identity_file` | File the installer writes on success. If it exists, the install is skipped unless `reinstall = true`. |
| `log_file` | No | `"/var/log/zn-segment-connector-terraform.log"` | Terraform only | Log file on the host that the script writes to. |
| **Enrollment** | | | | |
| `asset_id` | No | `""` | `segment_connector_asset_id` | Existing asset ID to attach to (installer flag `-assetId`). Takes precedence over matching by FQDN. |
| `allow_create` | No | `false` | `segment_connector_allow_create` | Let the portal create a new asset when none matches (installer flag `-allow-create`). |
| `use_fqdn` | No | `false` | Terraform only (replaces the old FQDN setting) | Enroll with the host's own FQDN, found on the host at run time (installer flags `-allow-create -asset-fqdn <host-fqdn> -name <host-fqdn>`). Requires `allow_create`. Cannot be combined with `use_static_ip`. |
| `use_static_ip` | No | `false` | Terraform only (replaces the old static IP setting) | Enroll by the source IP the portal sees, named after the host's hostname found on the host at run time (installer flags `-allow-create -with-static-ip -name <host-hostname>`). Requires `allow_create`. Cannot be combined with `use_fqdn`. |
| `asset_name` | No | `""` | `segment_connector_asset_name` | Optional; overrides the derived name. Display name for the new asset (installer flag `-name`). When set, it replaces the `-name` value in either mode. Requires `allow_create`. |
| **Installer environment** | | | | |
| `installer_env` | No | `{}` | `segment_connector_installer_env` | Extra environment variables for every installer call, as a map of name to value. Names must look like shell names (letters, digits, underscores). Null or empty values are dropped. The plan fails for a name the script uses itself: its own variables (for example `ACTION`, `STAGING_DIR`, `TOKEN`, `VERSION`), `PATH`, `IFS`, `ENV`, `SHELL`, any name that starts with `LD_` or `BASH_`, and `ZN_SEGMENT_CONNECTOR_INSTALLER_ZIP`, `ZN_SEGMENT_CONNECTOR_RESULT`, `ZN_SEGMENT_CONNECTOR_TOKEN` and `ZN_SEGMENT_CONNECTOR_TOKEN_B64`. Other `ZN_SEGMENT_CONNECTOR_` names are passed to the installer. Use the named inputs for `download_timeout`, `trace` and `log_to_console`. |
| `download_timeout` | No | `""` | `segment_connector_download_timeout` | Package download timeout. A bare number such as `"600"` is seconds. Go durations such as `"10m"` also work. Empty uses the installer default. |
| `trace` | No | `false` | `segment_connector_trace` | Turn on installer trace logging. For debugging. |
| `log_to_console` | No | `false` | `segment_connector_log_to_console` | Print installer log lines in the Terraform or cloud output. The lines are not redacted. Leave it off unless you are debugging. |
| **Checks** | | | | |
| `report_version` | No | `true` | `segment_connector_report_version` | Run `<installer> -version` on the host before install or uninstall, and print the result. Never fails the run. |
| `verify_connection` | No | `true` | `segment_connector_verify_connection` | Run the connection check after an install. Also runs as a health check when the install is skipped. |
| `verify_timeout` | No | `180` | `segment_connector_verify_timeout` | Seconds to wait for the connection after an install. Whole number, at least 10. |
| `verify_strict` | No | `false` | `segment_connector_verify_strict` | Fail the run instead of warning when the connector does not connect. |

### Extra inputs on the cloud modules

These apply to `modules/azure-vm` and `modules/aws-ec2`. The shared inputs above keep their core names and defaults. The cloud modules do not take `token_source`, `token_file_path`, `installer_zip_path` or `reinstall`. Use the inputs below instead.

**Azure (`modules/azure-vm`)**

| Variable | Required | Default | Description |
|---|---|---|---|
| `virtual_machine_ids` | Yes | | Full Azure resource IDs of the Linux VMs to install on. One extension is created per ID. Order matters, so add new VMs at the end. Changing the order replaces the extensions. |
| `storage_account_name` | Yes | | Existing storage account that holds the zip and the script. |
| `storage_resource_group_name` | Yes | | Resource group of the storage account. |
| `storage_container_name` | Yes | | Existing blob container. Terraform does not create it. |
| `installer_zip_local_path` | No, but set exactly one of this or `installer_url` | `""` | Path on your computer to the zip. Terraform uploads it to the container. Setting both this and `installer_url`, or neither, fails at plan. |
| `script_blob_name` | No | `"segment-connector.sh"` | Name of the script blob in the container. Two module calls that share one container need different names, and different installer blob names too. Must not be empty and must not contain `/` or `'`. |
| `token_delivery` | No | `"protected_settings"` | How the token reaches the VM. `"protected_settings"` puts it in the encrypted extension settings. `"key_vault"` reads it from Azure Key Vault on the VM. |
| `azure_key_vault_name` | Yes, with `token_delivery = "key_vault"` | `""` | Key Vault the VM reads the token from. |
| `azure_key_vault_secret_name` | Yes, with `token_delivery = "key_vault"` | `""` | Key Vault secret that holds the token. |
| `azure_managed_identity_client_id` | No | `""` | Client ID of the identity the VM uses to read the Key Vault secret. Empty uses the system-assigned identity. Only used with `token_delivery = "key_vault"`. |
| `blob_download` | No | `"sas"` | How the VM downloads from the container. `"sas"` uses a short-lived SAS token. `"managed_identity"` uses the VM's identity. |
| `managed_identity_client_id` | No | `""` | Client ID of the identity the VM uses to download the blobs. Only used with `blob_download = "managed_identity"`. Empty uses the system-assigned identity. Not the same as `azure_managed_identity_client_id`. |
| `sas_hours` | No | `24` | How long the SAS token is valid. The link is minted when the VM list, `reinstall_trigger` or `sas_hours` changes. |
| `extension_name` | No | `"zn-segment-connector"` | Name of the VM extension. |
| `timeout_minutes` | No | `30` | How long Terraform waits for the extension to finish creating. Applies to create only. |
| `reinstall_trigger` | No | `""` | Any non-empty text turns on `reinstall` for every VM. Changing the value reruns the install. |

**AWS (`modules/aws-ec2`)**

| Variable | Required | Default | Description |
|---|---|---|---|
| `instance_ids` | Yes | | EC2 instance IDs to install on. Each needs SSM Agent and an instance profile that allows SSM. |
| `bucket_name` | Yes | | S3 bucket that holds the zip, the script and the token for the instances to download. |
| `installer_zip_local_path` | No, but set exactly one of this or `installer_url` | `""` | Path on your computer to the zip. Terraform uploads it to S3. |
| `key_prefix` | No | `"zn-segment-connector/"` | Folder-style prefix for the S3 files. Must end with a slash. Only letters, numbers, dot, dash, underscore and slash are allowed. |
| `token_s3_key` | No | `""` | Stronger option: the S3 key of a token file that you upload outside Terraform. If set, Terraform does not create or store the token. |
| `kms_key_id` | No | `""` | KMS key ARN to encrypt the S3 files. Must be a key ARN (`:key/`), not an alias ARN. The instance role then needs `kms:Decrypt` on it. Empty uses S3 default encryption (AES256). |
| `instance_role_name` | No | `""` | IAM role of the instance. Terraform adds a read policy for the connector files to it. If empty, attach the `instance_read_policy_json` output yourself. |
| `document_name` | No | `"zn-segment-connector-install"` | Name of the SSM document. Must be unique per account and region. 1 to 122 characters: letters, numbers, dot, dash and underscore. The IAM read policy is named `<document_name>-read`. |
| `reinstall_trigger` | No | `""` | Any non-empty text turns on `reinstall` for every instance. Changing the value runs the installer again. |
| `output_s3_key_prefix` | No | `""` | Optional S3 folder where SSM stores the command output. |
| `execution_timeout_seconds` | No | `1800` | How long each step of the SSM document may run before SSM stops it. |
| `wait_for_success_timeout_seconds` | No | `1200` | How long Terraform waits for the SSM association to report success. If it does not, the apply fails. |

### Enrollment rules

The core module checks these rules when you run `plan`. The installer checks them again on the host.

- `use_fqdn`, `use_static_ip` and `asset_name` need `allow_create = true`. The plan fails otherwise.
- `use_fqdn` and `use_static_ip` cannot both be true.
- `use_static_ip` does not need `asset_name`. The name comes from the host's hostname.
- Terraform only picks the mode. The script finds the host's FQDN or hostname on the host, at run time.
- The old FQDN and static IP inputs are gone. Use `use_fqdn` and `use_static_ip` instead.
- `token_source = "azure_key_vault"` needs a Key Vault name and secret name. `token_source = "embedded"` needs a non-empty `token`.

### How the host FQDN and hostname are found

Terraform does not know the host's name. The script finds it on the host. This happens only on install. It does not run on uninstall, or when the connector is already installed (the skip path).

**FQDN (`use_fqdn`).** The script tries these sources in order:

1. `hostname -f`, if the command is available
2. Python `socket.getfqdn()`
3. The kernel hostname in `/proc/sys/kernel/hostname`
4. `uname -n`

**Hostname (`use_static_ip`).** The script tries `hostname`, then the kernel hostname, then `uname -n`.

In both lists, the first source that gives a non-empty answer wins. The script checks that value and does not try the next source. Trailing dots and whitespace are removed. Case is kept.

The values must pass these checks:

- **FQDN:** it contains a dot, it is not an IP address, and it is not `localhost`, `localhost.*` or `*.localdomain`.
- **Hostname:** it is not empty, and it is not `localhost`, `localhost.localdomain` or `(none)`.

If a value fails, the script stops with a clear message. It stops before the token is read, and before any download or extraction. The installer does not run. The script never falls back to another mode. Uninstall does not do this check.

With `token_source = "file"`, an early stop still deletes the token file, as it always did.

## Environment variables

Set Terraform variables with `export TF_VAR_<name>`, never in a tfvars file. The script's runtime variables are read on the host, when the script runs.

**Terraform inputs (set on your computer)**

| Variable | Required when | What it is |
|---|---|---|
| `TF_VAR_token` | The install uses the token: core module with `token_source = "embedded"`, `azure-vm` with `token_delivery = "protected_settings"` (default), `aws-ec2` without `token_s3_key`, and all the cloud examples and `user-data-only`. | The installation token from the portal. Not needed for the other token sources or `token_delivery = "key_vault"`. |
| `TF_VAR_proxmox_api_token` | `proxmox-new-vm`, always. | Proxmox API token in the form `user@realm!tokenid=secret`. |
| `TF_VAR_zn_api_token` | `proxmox-new-vm`, only when `installer_url` is empty. | Portal API key (not the install token). Used on your computer to ask the portal for a signed installer link. It is never sent to the VM. |

**Provider variables (set on your computer)**

| Variable | Required when | What it is |
|---|---|---|
| `ARM_SUBSCRIPTION_ID` | Optional, for Azure. | Your Azure subscription, if the provider cannot find it after `az login`. |
| `AWS_PROFILE`, or `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` | One of them, for AWS. | AWS credentials, if you do not use `aws configure`. |

**Script runtime variables (read on the host)**

| Variable | Required when | What it is |
|---|---|---|
| `ZN_SEGMENT_CONNECTOR_TOKEN_B64` | `token_source = "env"` (core module), and the script's token is not set in another way. | The token, base64 encoded. Read first. The azure-vm module sets it for you with `protected_settings`, so you do not set it there. |
| `ZN_SEGMENT_CONNECTOR_TOKEN` | `token_source = "env"`, when `ZN_SEGMENT_CONNECTOR_TOKEN_B64` is not set. | The plain token. |
| `ZN_SEGMENT_CONNECTOR_INSTALLER_ZIP` | Optional. | Path to an installer zip on the host. It wins over `installer_url` and `installer_zip_path`. |

**Test runner variables (for `tests/run-offline-tests.sh`)**

| Variable | Default | What it is |
|---|---|---|
| `TF_IMAGE` | `hashicorp/terraform:1.9` | Terraform image for T1, T3, T4 and the render step in T5. |
| `TFLINT_IMAGE` | `ghcr.io/terraform-linters/tflint:v0.53.0` | tflint image for T2. |
| `SHELLCHECK_IMAGE` | `koalaman/shellcheck:stable` | shellcheck image for T5. |
| `SKIP_DOCKER_TESTS` | `0` | Set to `1` to skip T6, the Linux container checks. T1 to T5 and T7 still run. |

## How it works

### Install, skip, or reinstall

The script on the host first checks the identity file (`identity_file`, default `/var/zeronetworks/.zn-internal/identity.json`).

- **File exists, `reinstall` is false:** the connector is already installed. The script skips the installer and runs one health check. Re-running `apply` is therefore a quick check.
- **File missing, or `reinstall` is true:** the script gets the zip, extracts the installer, runs it with the token, and then checks the connection.

The host is matched to a portal asset in the same way as the Ansible installer. See the Ansible README for the full order: [How the host is matched to a portal asset](../../Ansible/Install-Segment-Connector/README.md#how-the-host-is-matched-to-a-portal-asset).

### Connection check

After an install, the script reads the connector's log on the host and reports whether it reached the segment server. The states and the wait loop match the Ansible connection check. Full details: [Connection check](../../Ansible/Install-Segment-Connector/README.md#connection-check).

| State | Meaning |
|---|---|
| `operational` | Connected, and the segment server has told it to start collecting. |
| `connected` | Connected to the segment server. The collector can take about a minute to start. |
| `failing` | The last thing in the log is a connection error. |
| `not_started` | No new connector start and no connection result since the install began. |
| `unknown` | The log has no usable connection information. |

A warning with the state and the last error is printed if the connector is not connected in time. The run still succeeds unless `verify_strict = true`. The final line of the script is `ZN_SEGMENT_CONNECTOR_RESULT action=<action> state=<state> version=<version>`.

### Uninstall lifecycle

- **Uninstall is an action, not a destroy.** Set `action = "uninstall"` and apply. The script unregisters the agent and removes the staging folder. The `user-data-only` and `proxmox-new-vm` examples run only at first boot, so they cannot uninstall a running host this way. See [Uninstall](#uninstall).
- **Removing the module does not uninstall the agent.** If you delete the module from your configuration, or run `terraform destroy`, Terraform removes its own resources (the extension, the SSM association, the uploaded files). The Segment Connector stays installed and running on the VM. Run the uninstall action first if you want it removed.
- **`terraform destroy` on the VM** removes the VM itself, which also removes the agent from that machine. The portal asset may still need to be removed in the portal.

## Security notes

- **The token is stored in the Terraform state in plain text.** Terraform stores every input it used, including the token, in the state file. Encrypt the state and limit who can read it. Use an encrypted remote backend with access control (see [Terraform in 5 minutes](#terraform-in-5-minutes)).
- **Embedded tokens.** With `token_source = "embedded"`, the install script and the uninstall script both contain the token, because the uninstall also passes `-token` to the installer. The outputs `install_script` and `uninstall_script` are marked sensitive, so plan output hides them. They are still in the state, and in any file you copy them to. Do not copy the rendered scripts to a shared place.
- **Azure `protected_settings`.** The token is sent in the VM extension's protected settings. Azure encrypts these settings at rest, and they are not shown in the normal extension output.
- **AWS encrypted S3 object.** The token file is uploaded to S3 with server-side encryption. The instance reads it with a policy that allows only the exact objects it downloads (the script, the token and, in zip mode, the installer zip). Set `kms_key_id` to use your own KMS key.
- **The AWS token object stays in S3.** The script deletes only the local copy of the token file, and only when the run reaches that step. The S3 object stays readable by the instance role until you delete it. Add a bucket lifecycle rule that expires the token object, delete it yourself after the install, or keep the token in your own object with `token_s3_key` and manage that object yourself. The [aws-ec2 README](modules/aws-ec2/README.md) explains the details.
- **The token is briefly visible on the host.** The installer takes the token as a command-line argument (`-token`). For the length of the run, other users on the host can see it with `ps`. This is how the installer works. The Ansible installer has the same behavior.
- **Stronger options.** Upload the token yourself to the bucket, outside Terraform, and set `token_s3_key`. Then Terraform never stores the token. For Azure, use `token_delivery = "key_vault"` and keep the token in Key Vault. The VM reads it with its managed identity.
- **User data is weak.** The user-data path puts the token in plain text in the instance's user data. Do not use it for production. See [Which path to choose](#which-path-to-choose).
- **Never commit `terraform.tfvars` or the token.** Commit only `*.tfvars.example`. Before each commit, run `git status` and check that no `.zip`, `.tfstate`, `.tfvars` or token file is listed. The `.gitignore` covers these, but it does not check for you.
- **`installer_url` is written into the uploaded script.** The URL goes into the script that Terraform uploads, and into the state. A pre-signed URL is a live secret until it expires, so keep its expiry short.
- The script never turns on shell tracing (`set -x`), so the token is not printed to the log.

## Troubleshooting

The script writes its own log on the VM, and the installer writes its logs in `/var/zeronetworks/logs/`.

| Where | What it holds |
|---|---|
| `/var/log/zn-segment-connector-terraform.log` | The script's own log. Start here. It is the `log_file` variable. |
| `/var/zeronetworks/logs/installer.log` | The installer's log. When the installer fails, the script prints the last 50 lines and some hints. |
| `/var/zeronetworks/logs/install-script.log` | Written by the installer itself. Check it when `installer.log` does not explain the failure. |
| `/var/zeronetworks/logs/zn-segment-connector.log` | The connector's log. The connection check reads this file. |
| Azure: `/var/lib/waagent/custom-script/download/N/` | Where the Custom Script Extension keeps its stdout and stderr files (`N` is a number, and the highest one is the newest run). |
| AWS: SSM command output | `aws ssm list-command-invocations --details --instance-id <id>`, or the output location set by `output_s3_key_prefix`. |

Check the service on the VM with `systemctl status zn-segment-connector`.

**The connector is installed, but it does not connect.** The script ends with `state=failing` and the connector log (`/var/zeronetworks/logs/zn-segment-connector.log`) repeats a line for each segment server it tries. Read the error:

| Connector log error | Meaning | Fix |
|---|---|---|
| `FailedPrecondition ... asset is not known for this segment server` | The server answered, but the portal has not pushed this asset to it. The asset was created, but it is not assigned to that segment server. | Assign the asset to that segment server in the portal. The connector connects on its next retry, which is every 10 seconds. Terraform does not do this step. |
| `name resolver error: produced zero addresses` | The VM's DNS cannot resolve that segment server's name. | Add a DNS forwarder or record for the name, or a hosts entry in the image. The connector learns its servers from DNS TXT records for your environment. It needs to resolve the one its asset is assigned to. |

The connector tries every listed server in turn and stops at the first one that accepts it. An error for one server is harmless if another connects. The script's warning at the end of the install names the last error it saw, which may be the harmless one. Read the connector log for the full picture.

For the hint text and the symptom table, see [Troubleshooting](../../Ansible/Install-Segment-Connector/README.md#troubleshooting). The script prints the same hints, using the Terraform variable names.

**Terraform errors** (these happen during `plan` or before the VM is touched). The text is the exact message from the code.

| Message | Fix |
|---|---|
| `use_fqdn and use_static_ip cannot both be true. Use one or the other.` | Set only one of them. |
| `use_fqdn, use_static_ip and asset_name need allow_create = true. Enrollment options are only for hosts not yet in the portal.` | Set `allow_create = true`, or remove the enrollment options. See [Enrollment rules](#enrollment-rules). |
| `token_source "embedded" needs a non-empty token.` (core module) | Set `TF_VAR_token`, or choose another `token_source`. |
| `token is only used when token_source is "embedded". Remove token, or set token_source = "embedded".` (core module) | Remove `token`, or set `token_source = "embedded"`. |
| `token_source "azure_key_vault" needs azure_key_vault_name and azure_key_vault_secret_name.` (core module) | Set both Key Vault inputs. |
| `token must be set when token_delivery is "protected_settings".` (azure-vm) | Set `TF_VAR_token`, or set `token_delivery = "key_vault"`. |
| `Set the token variable, or set token_s3_key to a token file you uploaded yourself.` (aws-ec2) | Set `TF_VAR_token`, or set `token_s3_key`. |
| `staging_dir must be an absolute path with at least two parts (for example /opt/zn-segment-connector-setup), with no ".." part and no single quote (').` | Use a path such as `/opt/zn-segment-connector-setup`. |
| `installer_env cannot use a name the script uses itself: ...` | Pick another name. Use the named inputs (`download_timeout`, `trace`, `log_to_console`) instead. |
| `Set installer_zip_local_path or installer_url.` and `Set only one of installer_zip_local_path and installer_url.` (azure-vm) | Set exactly one of them. |
| `Set installer_zip_local_path (upload the zip from this computer) or installer_url (the instances download it), one of them.` (aws-ec2) | Set exactly one of them. |
| `installer_zip_local_path` file not found | The zip is not in the path you gave. Check the path is relative to the folder you run Terraform from. |
| Provider or authentication errors | Check `az login`, `ARM_SUBSCRIPTION_ID`, or your AWS credentials. |

## Testing it yourself

The project has its own test script. It runs seven offline steps (T1 to T7), and every one of them runs in Docker. Docker is the only thing you need installed for them. Terraform, tflint and shellcheck come from container images. None of these steps needs a cloud account. The last steps need a real VM or account.

| Step | What it checks | Needs |
|---|---|---|
| T1 | `terraform fmt -check` and `terraform validate` for every module and example, and the render root in `tests/render` | Docker |
| T2 | `tflint` for common mistakes | Docker |
| T3 | Core module tests with `terraform test` | Docker |
| T4 | Cloud module and example tests with mock providers (no cloud account) | Docker |
| T5 | Renders the core module into test scripts, then runs `shellcheck` on them and on the test harness | Docker |
| T6 | A fake installer run in Docker. Checks the install, skip, reinstall and uninstall paths, the connection-check states, and the enrollment flags built from the host FQDN and hostname. | Docker |
| T7 | Checks that the READMEs name every input in each module and example variables file, and that removed inputs are no longer named. See [T7](#t7-docs-check). | Docker (runs in the same script) |
| T9 | Run the rendered script on an existing Linux VM you control. It uses the real installer. | A Linux test VM |
| T10 | Enroll a VM outside AWS as an SSM hybrid node, then run the AWS path on it. | A non-AWS test VM and an SSM hybrid activation |
| T11 | A real smoke test on a `t3.micro` or `B1s` VM. Costs under $1. | An AWS or Azure account |

Run the offline checks (T1 to T7) with:

```sh
tests/run-offline-tests.sh
```

To skip the Linux container checks (T6), and keep the rest, use:

```sh
SKIP_DOCKER_TESTS=1 tests/run-offline-tests.sh
```

The script builds a fake installer zip in `tests/build/`, which is ignored by git. It never commits or copies a real installer. Full output for each step is saved in `tests/build/step-output/`. The environment variables that change the images are in [Environment variables](#environment-variables).

The Docker test (T6) runs the script against the fake installer in a container. It records what the fake installer was called with, so you can check that the token and flags were passed correctly.

### T7 docs check

`tests/check-docs.sh` runs offline and does not test behavior. For each folder under `modules/` and `examples/` that has a `variables.tf`, it checks that every `variable "name"` appears in backticks in that folder's `README.md`. For a module, it also checks the top-level README. It also fails when a README still names an input that was removed in an earlier version (the old header input, and the old FQDN and static IP names). Run it on its own with `sh tests/check-docs.sh`. It prints `OK` when it is clean.

## Caveats and testing status

### Tested

- **Offline checks.** The T1 to T7 steps above, run locally in Docker against the fake installer.
- **Proxmox example, by hand.** `examples/proxmox-new-vm` was applied to one Proxmox VE 9.2 host, with a Debian 12 cloud-init template and the real Segment Connector installer (version 1.2.22.0). It ran in both `use_fqdn` and `use_static_ip` mode. In each run Terraform created the VM and snippet, the VM downloaded the installer through a signed link from the portal, installed the connector and created the asset. The connector then connected to its segment server, after the asset was assigned to that server in the portal and the VM could resolve the server's name. That is one environment and a few runs.

### Not tested

- **Nothing has run against a real cloud yet.** No example has been applied to Azure or AWS. The Azure Custom Script Extension, the SSM document and association, and the S3 flow are all unverified in a live account.
- **Azure CSE `fileUris` with SAS and managed identity.** The download with a SAS token, and with the VM's managed identity, has not been run.
- **One extension per VM.** Azure allows only one `CustomScript` extension on a VM. If the VM already has one, the install fails. Remove the other extension first, or use a different VM.
- **SSM `downloadContent`.** The download of the zip from S3 through `aws:downloadContent` has not been run.
- **Proxmox example, beyond the manual test.** Not tested: Proxmox VE 8, other templates or distributions, a non-root SSH user, and `installer_url` pointing at your own server. The privilege list in the example README comes from the Proxmox and provider source plus the errors seen in the one test. Treat it as a starting point.
- **Segment server assignment.** Terraform creates the asset with `allow_create` but does not assign it to a segment server. In the Proxmox test the connector connected only after the asset was assigned in the portal. Whether other setups assign it automatically was not checked.
- **Association re-run.** Changing the script and running `apply` again should rerun the SSM association. This has not been checked.
- **Instance profile and KMS.** The instance role setup, and the `kms_key_id` option, have not been checked.
- **Key Vault and IMDS flow.** The `key_vault` token path, which reads the token on the VM with the managed identity, has not been run.
- **Proxies and private endpoints.** Not tested. A proxy or private endpoint between the VM and the segment server, SSM, S3 or Azure Storage may need extra setup.
- **The real installer, beyond one run.** The offline tests use a fake installer. The real `segment-connector-linux-installer` ran only in the Proxmox test, on Debian 12, and was not run on any other distribution. The connection check reads the connector's log. It reported the connector's DNS and "asset is not known" errors correctly in that test, but the messages for other failures were not seen.
- **Other distributions.** The script ran against the fake installer in Rocky 9, Ubuntu 24.04, Debian 12 and Amazon Linux 2023 containers, without systemd. The examples use Ubuntu 22.04. See the supported list in the Ansible README.
- **Azure storage account settings.** The SAS link is built from the storage account connection string, so shared key access must be enabled on the storage account. This has not been checked against an account that has it disabled. The Azure module also needs the azurerm 3.x provider.
- **SSM document details.** The `destinationPath` of `aws:downloadContent` is treated as a folder, and `sourceInfo` is passed as a JSON string. The AWS docs are not explicit about either, and neither has been run. The document fails loudly if the downloaded file is missing.
- **The token in process arguments.** The installer receives the token as a command-line argument, so it is visible in the process list for the length of the run. The Ansible role behaves the same way. On Azure, `commandToExecute` also carries the token briefly.
- **Connector reaching the segment server from the cloud.** The VM's route to the segment server, and its DNS (including TXT lookups), have not been checked from a cloud network.
- **Destroy behaviour.** Removing the module or running `terraform destroy` does not uninstall the agent. The exact behaviour of each destroy step is not yet tested end to end.
- **Installer versions.** Only installer 1.2.22.0 has been tested, in the Proxmox test. The Ansible project verified its connection check with 1.2.22.0 only.
- **Azure extension keys.** Azure extension keys are list indexes, so reordering `virtual_machine_ids` replaces extensions.

## License

See the LICENSE file at the root of this repository.
