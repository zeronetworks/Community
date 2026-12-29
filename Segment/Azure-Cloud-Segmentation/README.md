# Zero Networks Azure Cloud Segmentation: Deploy to Azure

ARM templates that automate the Azure side of the Zero Networks **Azure Connector**: the connector VM and the Azure logs it reads. Each folder has its own README with a **Deploy to Azure** button, parameters, and Azure CLI / PowerShell commands.

| Folder | Deploys | Scope |
|--------|---------|-------|
| [`Connector-VM`](Connector-VM/README.md) | Windows Server VM with a managed identity and no public IP, optional new virtual network with a NAT gateway, Storage Blob Data Reader on the log storage accounts, and optional connector installation | Resource group |
| [`Cloud-Connector-Install`](Cloud-Connector-Install/README.md) | The Cloud Connector on an existing Windows VM, through a managed Run Command. Independent of the Azure Connector and of the order below | Resource group |
| [`Logging-Policy`](Logging-Policy/README.md) | Azure Policy assignments that route resource logs and blob logs to a log storage account, with remediation | Subscription or management group |

## Order

1. Create the log storage accounts (one per region, dedicated to these logs).
2. Deploy **Logging-Policy** for each region, so resources write their logs to those accounts.
3. In the Zero Networks portal (cloud environment, **Clusters** section), generate an installation token and copy the package download link. **Both are temporary.**
4. Deploy **Connector-VM** with the token, the download link, and the storage account IDs.
5. In the Zero Networks portal, add each storage account as a log source and confirm the connector shows as **Connected**.

## Prerequisites

- A Zero Networks tenant with cloud network segmentation enabled, and the Azure tenant connected with synced subscriptions.
- A Zero Networks Admin user, to generate the installation token. API keys cannot generate it.
- Azure permissions listed in each folder's README.

These templates are examples to adapt to your environment. Review them and test them outside production first.

## Usage attribution

The Connector-VM template uses Azure customer usage attribution. When you deploy this template, Microsoft can identify the installation of Zero Networks software with the deployed Azure resources. Microsoft can correlate these resources used to support the software. Microsoft collects this information to provide the best experiences with their products and to operate their business. The data is collected and governed by Microsoft's privacy policies, located at https://www.microsoft.com/trustcenter. The template sends no data to Zero Networks, and Microsoft does not share the usage data with partners ([Microsoft FAQ](https://learn.microsoft.com/partner-center/marketplace-offers/azure-partner-customer-usage-attribution#does-microsoft-share-customer-usage-attribution-data-with-partners)). To opt out, set the template's `enableUsageAttribution` parameter to `false`, refer to [Connector-VM](Connector-VM/README.md#usage-attribution).
