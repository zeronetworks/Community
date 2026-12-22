# MFA Push: Azure MFA credential

`getSecretMicrosoftAuth.ps1` creates the credential Zero Networks uses to send Microsoft Authenticator push notifications for MFA on RDP, SSH and WinRM.

## Why this service principal

Microsoft has no public API for sending an Authenticator push from a custom app. The MFA service only accepts requests from the Microsoft first-party **Azure Multi-Factor Auth Client** application (AppId `981f26a1-7f43-403b-a875-f8b09b8cd720`). The [NPS Extension for Azure MFA](https://learn.microsoft.com/entra/identity/authentication/howto-mfa-nps-extension) uses the same application the same way. The script adds a credential to that application's service principal in your tenant, and you give the credential to Zero Networks.

Before it changes anything, the script checks that the service principal is owned by Microsoft. If the service principal doesn't exist in your tenant yet, the script creates it.

## Modes

| Mode | Command | What you give Zero Networks |
|------|---------|-----------------------------|
| Client secret (default) | `./getSecretMicrosoftAuth.ps1 <tenant-id>` | The secret the script prints. Valid for 2 years. |
| Generate a certificate (**preview**) | `-TenantId <id> -GenerateCertificate -PfxPath <file>` | The PFX the script writes, and its password |
| Bring your own certificate (**preview**) | `-TenantId <id> -PublicCertificatePath <file>` | A PFX exported from your PKI, and its password |

With either certificate mode, you hold the private key and give Zero Networks a copy as a password-protected PFX. Send the PFX and its password over separate channels.

> **Preview:** the Zero Networks portal doesn't accept a certificate for this integration yet. Use the default client secret mode unless Zero Networks tells you otherwise.

### Client secret (default)

Same behavior as earlier versions: no confirmation prompt, and the Graph modules are installed for the current user if they're missing. `-TenantId` can be a GUID or a domain such as `contoso.onmicrosoft.com`. When it's a GUID, the script stops if you sign in to a different tenant.

The script prints the tenant ID, client ID and secret key ID along with the secret. The secret is shown only once. If PowerShell transcription is turned on for your organization, the secret is also written to the transcript.

### Generate a certificate (preview)

Use this if you don't have a PKI, or don't want to involve it. The script builds an RSA-3072, SHA-256 self-signed certificate in memory. It's never written to a certificate store. The public key is uploaded to the service principal, and the private key is written once to a PFX file:

- **Encryption:** the private key is encrypted with AES-256-CBC, using a key derived with PBKDF2-HMAC-SHA256 at 200,000 iterations. The SHA-256 integrity MAC uses the same iteration count, so the MAC doesn't give attackers a cheaper way to guess the password. .NET 9 and later refuse PFX files above 300,000 iterations by default.
- **Password:** at least 16 characters. Let the script prompt for it. Building it with `ConvertTo-SecureString -AsPlainText` puts the password in script-block logs.
- **File:** readable only by you (mode 600 on macOS and Linux, an owner-only ACL on Windows). Existing files are never overwritten. The script warns if the path is in a OneDrive, iCloud or network folder.
- **Validity:** `-ValidityMonths`, 1 to 24 months. The default is 12.

Give Zero Networks this PFX and its password, then delete the PFX.

### Bring your own certificate (preview)

Use this to issue the certificate from your own CA, for example Active Directory Certificate Services. Request a certificate that is used **only** for Zero Networks MFA push: anyone who holds its private key can act as the MFA client in your tenant, so don't reuse a web server, user or device certificate.

Recommended request:

- RSA, 2048 bits or more (3072 recommended), with an exportable private key
- Enhanced key usage: Client Authentication (`1.3.6.1.5.5.7.3.2`) only
- Key usage: Digital Signature
- Validity: 24 months or less

Then:

1. Export the **public** certificate (`.cer`, DER or Base-64) and run the script with `-PublicCertificatePath`. The script only ever sees the public part. To catch a swapped file, pass the SHA-256 thumbprint your PKI team recorded with `-ExpectedThumbprintSHA256`.
2. Export the certificate **with its private key** as a password-protected PFX, and give it to Zero Networks. On Windows, choose AES-256 encryption when you export.

The script rejects these files:

- files that contain a private key (PFX, or a PEM file with a key). Export the public certificate only.
- files with more than one certificate
- CA certificates
- certificates whose key usage doesn't allow digital signatures
- non-RSA keys, and RSA keys under 2048 bits
- expired certificates
- certificates valid for more than 24 months
- files over 64 KB

It warns, but continues, if the certificate's enhanced key usage includes Server Authentication or lacks Client Authentication, because that suggests a certificate issued for another purpose.

### How certificate modes keep existing certificates

Microsoft Graph replaces the whole certificate list on update. To keep every certificate already on the service principal, including the NPS Extension's, the script:

1. Reads the current certificates. If any comes back without its key data, it stops.
2. Asks for confirmation. The prompt shows the new certificate's subject, issuer, SHA-256 thumbprint and expiry date in UTC.
3. Reads the list again. If it changed while the prompt was open, the script stops without changing anything.
4. Saves the list to `AzureMfaSp-<id>-keyCredentials-<timestamp>.json` in `-BackupDirectory`. The file holds public keys only.
5. Sends the existing certificates plus the new one.
6. Reads the list again. If any earlier certificate is missing, it stops with an error. If a certificate it didn't add appears, it warns.

The script also warns if the service principal is disabled or holds app role assignments. Anyone who holds the new credential inherits those roles.

## Requirements

- **Client secret mode:** Windows PowerShell 5.1 or PowerShell 7.
- **Certificate modes:** PowerShell 7.4 or later, with the Graph modules already installed:

  ```powershell
  Install-Module Microsoft.Graph.Applications -Repository PSGallery -Scope CurrentUser
  ```

  The script loads the `Microsoft.Graph.Authentication` version that `Microsoft.Graph.Applications` requires. On Windows, it refuses module files that aren't Authenticode-signed by Microsoft.
- **Role:** an Entra role that can manage enterprise applications, either Application Administrator or Cloud Application Administrator. Activate it just in time through Privileged Identity Management. You don't need Global Administrator.
- **Consent:** you'll be asked to consent to the delegated `Application.ReadWrite.All` scope. Consent for yourself only. Don't select **Consent on behalf of your organization**.

## Usage

Client secret (unchanged):

```powershell
./getSecretMicrosoftAuth.ps1 <tenant-id>
```

Generate a certificate:

```powershell
./getSecretMicrosoftAuth.ps1 -TenantId <tenant-id> -GenerateCertificate -PfxPath ./zn-azure-mfa.pfx
```

Bring your own certificate from your CA:

```powershell
./getSecretMicrosoftAuth.ps1 -TenantId <tenant-id> -PublicCertificatePath ./zn-azure-mfa.cer -ExpectedThumbprintSHA256 <sha256>
```

Add `-WhatIf` to any mode to see what would change without changing anything. Certificate modes ask for confirmation; add `-Confirm:$false` to skip the prompt. `Get-Help ./getSecretMicrosoftAuth.ps1 -Full` lists every parameter.

## Rotation and cleanup

To move from a client secret to a certificate:

1. Add the certificate.
2. Give it to Zero Networks and confirm MFA push works.
3. Remove the old client secret in the Entra admin center: **Enterprise applications > Azure Multi-Factor Auth Client > Certificates & secrets**. Secrets this script created are named `ClientSecret-yyyy-MM-dd`. Leave the NPS Extension's certificates alone.

Before a secret or certificate expires, add a new one the same way, switch Zero Networks to it, then remove the old one.

If a certificate update goes wrong, put the backup back. This replaces the service principal's certificate list with the backed-up one:

```powershell
Connect-MgGraph -TenantId <tenant-id> -Scopes Application.ReadWrite.All -ContextScope Process
$keys = Get-Content ./AzureMfaSp-<id>-keyCredentials-<timestamp>.json -Raw | ConvertFrom-Json
Invoke-MgGraphRequest -Method PATCH -Uri "v1.0/servicePrincipals/<id>" -ContentType 'application/json' `
    -Body (ConvertTo-Json -InputObject @{ keyCredentials = @($keys) } -Depth 5)
```

## Security notes

- **Who can use the credential:** anyone holding it can request tokens as the Azure Multi-Factor Auth Client in your tenant and trigger MFA prompts to your users. Conditional Access for workload identities doesn't apply to Microsoft first-party apps, so you can't restrict where it's used from. Treat it like any other privileged credential.
- **PFX handling:** give Zero Networks the PFX and its password over separate channels, then delete your working copy of the PFX. With your own CA, keep the key in your PKI's normal protection and export it only for this handoff.
- **Dedicated certificate:** use a certificate issued only for this integration, never one whose key is also used elsewhere.
- **Audit alerts:** alert on credential changes to this service principal. In the Entra audit logs, watch **Update service principal** and **Add service principal credentials** where the target is `Azure Multi-Factor Auth Client`.
- **Sign-in monitoring:** in the service principal sign-in logs, filter on AppId `981f26a1-7f43-403b-a875-f8b09b8cd720`. Alert when a credential key ID you don't recognize is used.
- **NPS Extension coexistence:** the NPS Extension uses the same service principal. Don't run this script while the NPS Extension setup is running, and don't remove certificates you didn't add.

## Tests

`getSecretMicrosoftAuth.Tests.ps1` covers all three modes with Microsoft Graph mocked, and makes no network calls. It needs Pester 5.5 or later and PowerShell 7.4 or later:

```powershell
pwsh -NonInteractive -c 'Invoke-Pester ./getSecretMicrosoftAuth.Tests.ps1 -Output Detailed'
```

## Status and open items (for Zero Networks developers)

The certificate modes are a preview, pending product support. Zero Networks will not generate keys; the customer either generates the certificate with this script or issues one from their own CA, and gives Zero Networks a PFX. Before the certificate modes leave preview:

1. **Accept a certificate:** the Zero Networks backend has to take a customer-supplied PFX and password, and authenticate to Entra as `981f26a1-7f43-403b-a875-f8b09b8cd720` with a certificate client assertion instead of a client secret.
2. **Import PFX formats:** the backend has to import:
   - the PFX this script writes: PBES2 (AES-256-CBC, PBKDF2-HMAC-SHA256) with a SHA-256 MAC, at 200,000 iterations. Go's `x/crypto/pkcs12` can't read it, and neither can Windows Server 2016 or earlier.
   - PFX files exported from customer PKIs, which may use AES-256 or legacy TripleDES/RC2 encryption depending on the tool. Decide which you accept and say so in the portal.
3. **Validate the uploaded PFX:** reject a PFX without a private key, with a non-RSA or sub-2048-bit key, or whose certificate isn't on the tenant's MFA service principal. Show its SHA-256 thumbprint and expiry so the customer can match it with the script's output.
4. **Expiry:** track the certificate's expiry and warn the customer before it lapses, since rotation is manual (add new, switch, remove old).
5. **Test in a dev tenant:** run a real PATCH on the Microsoft-owned service principal, with and without an NPS Extension certificate present. Also check whether re-running the NPS Extension setup script replaces the whole certificate list. If it does, it would remove the Zero Networks certificate.
6. **Test on Windows:** none of these have been run on Windows yet:
   - the owner-only ACL on the PFX (check with `icacls`, both elevated and not)
   - the Authenticode check of the Graph modules (embedded or catalog signatures)
   - client secret mode on Windows PowerShell 5.1 and on PowerShell 7
7. **Hide the tests from the generated index:** the root README is generated from every `*.ps1` by `.github/workflows/manual_pwsh_update_readme.yml`, so the tests file is listed for customers. Exclude `*.Tests.ps1` there.
