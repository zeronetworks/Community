# Zero Networks Cloud Connector: install on an existing Azure VM

This ARM template installs the Zero Networks Cloud Connector on a **Windows VM that already exists**. It creates one managed Run Command on the VM, which runs [`install-CloudConnectorAPI.ps1`](../../Cloud%20Connector%20%28Agent%29/install-CloudConnectorAPI.ps1). The installer detects the asset source (Active Directory, Microsoft Entra ID or Azure).

This is not the Azure Connector VM. To create that VM, refer to [`Connector-VM`](../Connector-VM/README.md).

## Deploy

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fzeronetworks%2FCommunity%2Fmaster%2FSegment%2FAzure-Cloud-Segmentation%2FCloud-Connector-Install%2Fazuredeploy.json)

Choose the subscription and the resource group of the VM.

## Prerequisites and permissions

- The VM runs Windows, is started, and has a working Azure VM agent.
- The VM is not segmented or in learning in Zero Networks, and no Cloud Connector or Segment server manages it.
- **Virtual Machine Contributor** on the VM, plus permission to create deployments in its resource group.
- Outbound HTTPS (TCP 443) from the VM to `raw.githubusercontent.com` and to the Zero Networks cloud service.
- A Cloud Connector installation token. An Admin generates it in the Zero Networks portal, in **Settings ⇒ Segment ⇒ Cloud connector**.

## Parameters

| Parameter | Default | Description |
|-----------|---------|-------------|
| `vmName` | Required | Azure resource name of the VM |
| `location` | Resource group region | Region of the VM. Set it when the VM is in a different region from its resource group |
| `installationToken` | Required | Installation token (`securestring`), passed as a protected parameter |
| `scriptUri` | Script in this repository | URL of the install script |
| `tags` | `{}` | Tags for the Run Command resource |

## Azure CLI

```bash
az deployment group create \
  --subscription <subscription-id> \
  --resource-group <resource-group> \
  --template-uri https://raw.githubusercontent.com/zeronetworks/Community/master/Segment/Azure-Cloud-Segmentation/Cloud-Connector-Install/azuredeploy.json \
  --parameters vmName=<vm-name> location=<region>
```

The CLI prompts for `installationToken`.

## Check the result

The deployment fails when the install fails. To see the script output:

```bash
az vm run-command show \
  --subscription <subscription-id> \
  --resource-group <resource-group> \
  --vm-name <vm-name> \
  --run-command-name InstallZeroCloudConnector \
  --instance-view
```

On the VM, the script logs to `CloudConnector.log` in the `%TEMP%` folder of the account that ran it.

## Clean up

The Run Command resource stays on the VM after the install, and a VM holds up to 25 of them. Deleting it does not uninstall the Cloud Connector:

```bash
az vm run-command delete --resource-group <resource-group> --vm-name <vm-name> --run-command-name InstallZeroCloudConnector
```
