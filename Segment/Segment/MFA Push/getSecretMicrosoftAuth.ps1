<#
.SYNOPSIS
    Creates a credential on the Microsoft "Azure Multi-Factor Auth Client" service principal so that
    Zero Networks can send Microsoft Authenticator push MFA (RDP/SSH/WinRM).

.DESCRIPTION
    Zero Networks sends out-of-band Authenticator push notifications through the Microsoft
    first-party "Azure Multi-Factor Auth Client" application (AppId 981f26a1-7f43-403b-a875-f8b09b8cd720),
    the same pattern the NPS Extension for Azure MFA uses. The MFA service only accepts this client, so the
    credential has to be added to its service principal in your tenant.

    Three modes:

      Secret (default)    Adds a 2-year client secret and prints it once. Same behavior as earlier versions:
                          no confirmation prompt, Graph modules installed for the current user if missing.

      -GenerateCertificate     (PREVIEW)
                          Generates an RSA-3072 key and self-signed certificate in memory (never written to a
                          certificate store), uploads the public key, and writes the private key once to a
                          password-protected PFX that only the current user can read.

      -PublicCertificatePath   (PREVIEW)
                          Bring your own certificate, issued by your own CA. Uploads its public part
                          (.cer/.crt/.pem); the private key stays in your PKI until you export it for
                          Zero Networks. Use a certificate issued only for this purpose.

    With either certificate mode you give Zero Networks the certificate's PFX (with its private key) and the
    PFX password, over separate channels.

    PREVIEW: the Zero Networks portal does not accept a certificate for this integration yet. Use the
    certificate modes only when Zero Networks tells you to.

    Certificate modes require PowerShell 7.4 or later and ask for confirmation. They never remove existing
    certificates (for example the NPS Extension's): the current keyCredentials are read again just before the
    update, backed up to JSON, merged with the new one, and verified afterwards.

.PARAMETER TenantId
    Entra tenant ID. In Secret mode a GUID or a domain (contoso.onmicrosoft.com); in certificate modes a GUID.
    When it is a GUID, the signed-in Graph context must match it or the script stops before changing anything.

.PARAMETER GenerateCertificate
    PREVIEW. Generate a key pair and certificate, upload the public key, and export the private key to -PfxPath.

.PARAMETER PfxPath
    Where to write the PFX. The file must not already exist. Avoid folders synced to OneDrive, iCloud or
    other cloud storage.

.PARAMETER PfxPassword
    PFX password (SecureString, at least 16 characters). Leave it out and let the script prompt: building it
    with ConvertTo-SecureString -AsPlainText puts the password in script-block logs.

.PARAMETER ValidityMonths
    Validity of a generated certificate, 1-24 months (default 12).

.PARAMETER PublicCertificatePath
    PREVIEW. Path to the public part of a certificate issued by your own CA, for this purpose only. Files
    with a private key, CA certificates, bundles of several certificates, non-RSA keys, RSA keys under
    2048 bits, expired certificates and validity over 24 months are rejected. Export only the public
    certificate here; the PFX with the private key goes to Zero Networks, not to this script.

.PARAMETER ExpectedThumbprintSHA256
    Optional SHA-256 thumbprint (hex) the certificate must have, for example as recorded by your PKI team,
    so a swapped file is caught.

.PARAMETER BackupDirectory
    Directory for the keyCredentials backup JSON. Defaults to the current directory.

.EXAMPLE
    ./getSecretMicrosoftAuth.ps1 00000000-0000-0000-0000-000000000000
    Adds a client secret (unchanged behavior).

.EXAMPLE
    ./getSecretMicrosoftAuth.ps1 -TenantId 00000000-0000-0000-0000-000000000000 -GenerateCertificate -PfxPath ./zn-mfa.pfx
    Generates a certificate and writes the private key to ./zn-mfa.pfx.

.EXAMPLE
    ./getSecretMicrosoftAuth.ps1 -TenantId 00000000-0000-0000-0000-000000000000 -PublicCertificatePath ./zn-mfa.cer
    Uploads the public part of a certificate issued by your own CA.

.NOTES
    Run with the least privilege that works: Application Administrator or Cloud Application Administrator,
    activated just in time through PIM. The script requests the delegated Application.ReadWrite.All scope;
    consent for yourself only, not on behalf of the organization.
#>
[CmdletBinding(DefaultParameterSetName = 'Secret', SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(ParameterSetName = 'Secret', Position = 0)]
    [Parameter(ParameterSetName = 'GenerateCertificate', Mandatory = $true, Position = 0)]
    [Parameter(ParameterSetName = 'PublicCertificate', Mandatory = $true, Position = 0)]
    [ValidatePattern('^([0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}|[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+)$')]
    [string]$TenantId,

    [Parameter(ParameterSetName = 'GenerateCertificate', Mandatory = $true)]
    [switch]$GenerateCertificate,

    [Parameter(ParameterSetName = 'GenerateCertificate', Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$PfxPath,

    [Parameter(ParameterSetName = 'GenerateCertificate')]
    [securestring]$PfxPassword,

    [Parameter(ParameterSetName = 'GenerateCertificate')]
    [ValidateRange(1, 24)]
    [int]$ValidityMonths = 12,

    [Parameter(ParameterSetName = 'PublicCertificate', Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$PublicCertificatePath,

    [Parameter(ParameterSetName = 'PublicCertificate')]
    [ValidatePattern('^[0-9a-fA-F:\s]{64,95}$')]
    [string]$ExpectedThumbprintSHA256,

    [Parameter(ParameterSetName = 'GenerateCertificate')]
    [Parameter(ParameterSetName = 'PublicCertificate')]
    [string]$BackupDirectory = (Get-Location).Path
)

$ErrorActionPreference = 'Stop'

# Microsoft first-party "Azure Multi-Factor Auth Client" and the Microsoft tenants that own first-party apps.
$AzureMFAAppID = '981f26a1-7f43-403b-a875-f8b09b8cd720'
$MicrosoftOwnerTenantIds = @(
    'f8cdef31-a31e-4b4a-93e4-5f571e91255a' # Microsoft Services (owner of this app)
    '72f988bf-86f1-41af-91ab-2d7cd011db47' # Microsoft
)
$GuidPattern = '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$'
$MinPfxPasswordLength = 16
$MaxPublicCertBytes = 64KB
# PBKDF2-SHA256 for the key bag and the same count for the SHA-256 MAC (a weaker MAC would be a cheap
# password-guessing oracle). .NET 9+ refuses PFX files above 300,000 iterations per KDF by default
# (Pkcs12LoaderLimits), so this stays below that.
$PfxKdfIterations = 200000
$IsGenerate = $PSCmdlet.ParameterSetName -eq 'GenerateCertificate'
$IsPublicCert = $PSCmdlet.ParameterSetName -eq 'PublicCertificate'
$IsCertMode = $IsGenerate -or $IsPublicCert
$OnWindows = ($PSVersionTable.PSEdition -eq 'Desktop') -or [bool](Get-Variable -Name IsWindows -ValueOnly -ErrorAction SilentlyContinue)
$ExplicitConfirm = $PSBoundParameters.ContainsKey('Confirm')
if ($IsCertMode) { Set-StrictMode -Version 3.0 }

#region Helpers

# Secret mode keeps its earlier behavior and does not prompt, unless -WhatIf or -Confirm is given.
# Certificate modes always go through ShouldProcess (ConfirmImpact High).
function Confirm-Change {
    param([string]$Target, [string]$Action)
    if ($IsCertMode -or $WhatIfPreference -or $ExplicitConfirm) {
        return $PSCmdlet.ShouldProcess($Target, $Action)
    }
    return $true
}

function Import-LegacyGraphModules {
    foreach ($module in 'Microsoft.Graph.Authentication', 'Microsoft.Graph.Applications') {
        if (-not (Get-Module -ListAvailable -Name $module)) {
            Write-Host "Installing $module..." -ForegroundColor Yellow
            Install-Module -Name $module -Repository PSGallery -Scope CurrentUser -Force -AllowClobber
        }
        Import-Module $module
    }
}

function Assert-MicrosoftSigned {
    # Defense in depth only: Status 'Valid' also trusts roots in the user's own store, and anyone who can
    # write to the user's module path can usually also change their profile.
    param([string]$ModuleBase)
    $files = @(Get-ChildItem -LiteralPath $ModuleBase -Recurse -File -Include '*.ps1', '*.psm1', '*.psd1', '*.dll')
    foreach ($f in $files) {
        $sig = Get-AuthenticodeSignature -FilePath $f.FullName
        $subject = if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { '' }
        if ($sig.Status -ne 'Valid' -or $subject -notmatch '(^|,\s*)O=Microsoft Corporation(,|$)') {
            throw "$($f.FullName) is not validly signed by Microsoft (status: $($sig.Status), signer: '$subject'). Refusing to load the Graph modules."
        }
    }
}

function Import-PinnedGraphModules {
    # Load the Authentication version that Applications was built against, so mismatched side-by-side
    # installs cannot fail at import or load an unchecked Authentication module.
    $app = Get-Module -ListAvailable -Name 'Microsoft.Graph.Applications' | Sort-Object Version -Descending | Select-Object -First 1
    if (-not $app) {
        throw 'Microsoft.Graph.Applications is not installed. Install it first: Install-Module Microsoft.Graph.Applications -Repository PSGallery -Scope CurrentUser'
    }
    $required = @($app.RequiredModules | Where-Object { $_.Name -eq 'Microsoft.Graph.Authentication' }) | Select-Object -First 1
    $auth = Get-Module -ListAvailable -Name 'Microsoft.Graph.Authentication' |
        Where-Object { -not $required -or -not $required.Version -or $_.Version -eq $required.Version } |
        Sort-Object Version -Descending | Select-Object -First 1
    if (-not $auth) {
        $want = if ($required -and $required.Version) { " version $($required.Version)" } else { '' }
        throw "Microsoft.Graph.Authentication$want is not installed (required by Microsoft.Graph.Applications $($app.Version))."
    }
    if ($OnWindows) {
        Assert-MicrosoftSigned -ModuleBase $auth.ModuleBase
        Assert-MicrosoftSigned -ModuleBase $app.ModuleBase
    }
    Import-Module $auth.Path -ErrorAction Stop
    Import-Module $app.Path -ErrorAction Stop
}

function ConvertTo-PlainText {
    param([securestring]$Secure)
    return [System.Net.NetworkCredential]::new('', $Secure).Password
}

function Get-MfaServicePrincipal {
    $sp = @(Get-MgServicePrincipal -Filter "appId eq '$AzureMFAAppID'" -Property 'id,appId,displayName,appOwnerOrganizationId,accountEnabled')
    if ($sp.Count -gt 1) { throw "Found $($sp.Count) service principals for AppId $AzureMFAAppID; expected one." }
    if ($sp.Count -eq 0) { return $null }
    return $sp[0]
}

function Assert-MicrosoftOwned {
    param($ServicePrincipal)
    if ($ServicePrincipal.AppId -ne $AzureMFAAppID) {
        throw "Service principal AppId $($ServicePrincipal.AppId) does not match $AzureMFAAppID."
    }
    if ($MicrosoftOwnerTenantIds -notcontains "$($ServicePrincipal.AppOwnerOrganizationId)") {
        throw "Service principal $($ServicePrincipal.Id) is not owned by Microsoft (appOwnerOrganizationId '$($ServicePrincipal.AppOwnerOrganizationId)'). Refusing to add a credential."
    }
}

function Get-KeyCredentials {
    param([string]$ServicePrincipalId)
    # keyCredentials only include the key bytes when explicitly selected.
    $resp = Invoke-MgGraphRequest -Method GET -Uri "v1.0/servicePrincipals/$($ServicePrincipalId)?`$select=keyCredentials" -OutputType Hashtable
    return @($resp['keyCredentials'] | Where-Object { $null -ne $_ })
}

function Assert-KeyBytesPresent {
    param([object[]]$KeyCredentials)
    foreach ($kc in $KeyCredentials) {
        if ([string]::IsNullOrEmpty([string]$kc['key'])) {
            throw "Existing key credential $($kc['keyId']) was returned without key bytes. Updating would delete it, so no changes were made."
        }
    }
}

function Get-KeyIdSet {
    param([object[]]$KeyCredentials)
    return @($KeyCredentials | ForEach-Object { ([string]$_['keyId']).ToLowerInvariant() } | Sort-Object)
}

function Test-CloudSyncedPath {
    param([string]$Path)
    $roots = @($env:OneDrive, $env:OneDriveCommercial, $env:OneDriveConsumer) + @(
        if ($HOME) { Join-Path $HOME 'Library/Mobile Documents'; Join-Path $HOME 'Library/CloudStorage' })
    foreach ($r in $roots | Where-Object { $_ }) {
        if ($Path.StartsWith($r.TrimEnd('\', '/'), [System.StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $Path.StartsWith('\\')
}

function ConvertTo-PublicCertificate {
    param([byte[]]$Bytes)
    # X509CertificateLoader exists from .NET 9 (PowerShell 7.5); PowerShell 7.4 runs on .NET 8.
    $loader = 'System.Security.Cryptography.X509Certificates.X509CertificateLoader' -as [type]
    if ($loader) { return $loader::LoadCertificate($Bytes) }
    return [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($Bytes)
}

function Read-PublicCertificate {
    param([string]$Path, [string]$ExpectedSha256)
    $item = Get-Item -LiteralPath $Path
    if ($item -isnot [System.IO.FileInfo]) { throw "$Path is not a file." }
    if ($item.Length -gt $MaxPublicCertBytes) { throw "$Path is $($item.Length) bytes; a single certificate is far smaller." }
    $bytes = [System.IO.File]::ReadAllBytes($item.FullName)
    $text = [System.Text.Encoding]::ASCII.GetString($bytes)
    if ($text -match 'PRIVATE KEY-----') { throw "$Path contains a private key. Supply only the public certificate." }
    if (([regex]::Matches($text, '-----BEGIN CERTIFICATE-----')).Count -gt 1) {
        throw "$Path contains more than one certificate. Supply only the certificate to upload."
    }
    try {
        $contentType = [System.Security.Cryptography.X509Certificates.X509Certificate2]::GetCertContentType($bytes)
    }
    catch {
        throw "$Path is not a readable certificate (DER or ASCII PEM). Save it as DER (.cer) or PEM without UTF-16 encoding."
    }
    if ($contentType -ne 'Cert') { throw "$Path is a $contentType file, not a single public certificate." }

    $cert = ConvertTo-PublicCertificate $bytes
    if ($cert.HasPrivateKey) { throw "$Path contains a private key. Supply only the public certificate." }

    $bc = $cert.Extensions | Where-Object { $_ -is [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension] }
    if ($bc -and $bc.CertificateAuthority) {
        throw "$Path is a CA certificate. Entra would trust its key directly; supply a client certificate issued for this purpose instead."
    }
    $ku = $cert.Extensions | Where-Object { $_ -is [System.Security.Cryptography.X509Certificates.X509KeyUsageExtension] }
    if ($ku -and -not ($ku.KeyUsages -band [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature)) {
        throw 'Certificate key usage does not allow digital signatures, which client authentication needs.'
    }
    $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($cert)
    if ($null -eq $rsa) { throw 'Only RSA certificates are supported.' }
    if ($rsa.KeySize -lt 2048) { throw "RSA key size $($rsa.KeySize) is below the 2048-bit minimum." }
    $now = [datetime]::Now
    if ($cert.NotAfter -le $now) { throw "Certificate expired on $($cert.NotAfter.ToUniversalTime().ToString('u'))." }
    if ($cert.NotBefore -gt $now.AddDays(1)) { throw "Certificate is not valid until $($cert.NotBefore.ToUniversalTime().ToString('u'))." }
    if ($cert.NotAfter -gt $cert.NotBefore.AddMonths(24).AddDays(1)) { throw 'Certificate validity is longer than 24 months.' }

    if ($ExpectedSha256) {
        $want = ($ExpectedSha256 -replace '[:\s]', '').ToUpperInvariant()
        $have = [System.Convert]::ToHexString($cert.GetCertHash([System.Security.Cryptography.HashAlgorithmName]::SHA256))
        if ($want -ne $have) { throw "Certificate SHA-256 thumbprint $have does not match the expected $want." }
    }
    return $cert
}

function New-MfaCertificate {
    param([int]$Months, [string]$Tenant)
    $rsa = [System.Security.Cryptography.RSA]::Create(3072)
    $req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
        "CN=ZeroNetworks-AzureMFA-$Tenant", $rsa,
        [System.Security.Cryptography.HashAlgorithmName]::SHA256,
        [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $req.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($false, $false, 0, $true))
    $req.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new(
            [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature, $true))
    $eku = [System.Security.Cryptography.OidCollection]::new()
    [void]$eku.Add([System.Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.2')) # clientAuth
    $req.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($eku, $false))
    $req.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509SubjectKeyIdentifierExtension]::new($req.PublicKey, $false))
    $notBefore = [DateTimeOffset]::UtcNow.AddMinutes(-5)
    $withKey = $req.CreateSelfSigned($notBefore, $notBefore.AddMonths($Months))
    try {
        # Keep only a public copy; the private key lives in $rsa until it is exported and disposed.
        $public = ConvertTo-PublicCertificate $withKey.RawData
    }
    finally {
        $withKey.Dispose()
    }
    return [pscustomobject]@{ Certificate = $public; Key = $rsa }
}

function New-PfxBytes {
    param($Certificate, $Key, [securestring]$Password)
    # String overloads, because PowerShell cannot build ReadOnlySpan<char>. The plaintext string cannot be
    # wiped from managed memory; it is dropped as soon as the PFX is built.
    $pw = ConvertTo-PlainText $Password
    try {
        $pbe = [System.Security.Cryptography.PbeParameters]::new(
            [System.Security.Cryptography.PbeEncryptionAlgorithm]::Aes256Cbc,
            [System.Security.Cryptography.HashAlgorithmName]::SHA256, $PfxKdfIterations)
        $localKeyId = [System.Security.Cryptography.Pkcs.Pkcs9LocalKeyId]::new($Certificate.GetCertHash())
        # The certificate is public, so its bag is not encrypted; the private key is in a PBES2-shrouded bag.
        $certContents = [System.Security.Cryptography.Pkcs.Pkcs12SafeContents]::new()
        [void]$certContents.AddCertificate($Certificate).Attributes.Add($localKeyId)
        $keyContents = [System.Security.Cryptography.Pkcs.Pkcs12SafeContents]::new()
        [void]$keyContents.AddShroudedKey($Key, $pw, $pbe).Attributes.Add($localKeyId)
        $builder = [System.Security.Cryptography.Pkcs.Pkcs12Builder]::new()
        $builder.AddSafeContentsUnencrypted($certContents)
        $builder.AddSafeContentsUnencrypted($keyContents)
        $builder.SealWithMac($pw, [System.Security.Cryptography.HashAlgorithmName]::SHA256, $PfxKdfIterations)
        return , $builder.Encode()
    }
    finally {
        $pw = $null
    }
}

function Write-OwnerOnlyFile {
    param([string]$Path, [byte[]]$Bytes)
    # CreateNew: never overwrite. Permissions are set at creation, so the file is never readable by others.
    if ($OnWindows) {
        $sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
        $acl = [System.Security.AccessControl.FileSecurity]::new()
        $acl.SetAccessRuleProtection($true, $false)
        $acl.SetOwner($sid)
        $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
                $sid, [System.Security.AccessControl.FileSystemRights]::FullControl,
                [System.Security.AccessControl.AccessControlType]::Allow))
        $stream = [System.IO.FileSystemAclExtensions]::Create(
            [System.IO.FileInfo]::new($Path), [System.IO.FileMode]::CreateNew,
            [System.Security.AccessControl.FileSystemRights]::Write, [System.IO.FileShare]::None,
            4096, [System.IO.FileOptions]::None, $acl)
    }
    else {
        $opts = [System.IO.FileStreamOptions]::new()
        $opts.Mode = [System.IO.FileMode]::CreateNew
        $opts.Access = [System.IO.FileAccess]::Write
        $opts.Share = [System.IO.FileShare]::None
        $opts.UnixCreateMode = [System.IO.UnixFileMode]'UserRead, UserWrite'
        $stream = [System.IO.FileStream]::new($Path, $opts)
    }
    try { $stream.Write($Bytes, 0, $Bytes.Length) } finally { $stream.Dispose() }
}

function Get-FullPath {
    param([string]$Path)
    return $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
}

#endregion

#region Pre-flight checks (no tenant access, no changes)

if ($IsCertMode) {
    if ($PSVersionTable.PSVersion -lt [version]'7.4') {
        throw "Certificate modes require PowerShell 7.4 or later (running $($PSVersionTable.PSVersion))."
    }
    if ($TenantId -notmatch $GuidPattern) {
        throw 'Certificate modes need -TenantId as a GUID, so the signed-in tenant can be checked.'
    }
    $BackupDirectory = Get-FullPath $BackupDirectory
    if (-not (Test-Path -LiteralPath $BackupDirectory -PathType Container)) { throw "Backup directory $BackupDirectory does not exist." }
}
if ($IsGenerate) {
    $PfxPath = Get-FullPath $PfxPath
    if (Test-Path -LiteralPath $PfxPath) { throw "$PfxPath already exists. Choose a new path; existing files are never overwritten." }
    if (-not (Test-Path -LiteralPath (Split-Path -Parent $PfxPath) -PathType Container)) { throw "Directory for $PfxPath does not exist." }
    if (Test-CloudSyncedPath $PfxPath) {
        Write-Warning "$PfxPath looks like a cloud-synced or network folder. The private key would be copied there. Prefer a local folder."
    }
    if (-not $PfxPassword -and -not $WhatIfPreference) {
        $PfxPassword = Read-Host -AsSecureString -Prompt "PFX password (at least $MinPfxPasswordLength characters)"
        $confirm = Read-Host -AsSecureString -Prompt 'Confirm PFX password'
        if ((ConvertTo-PlainText $PfxPassword) -cne (ConvertTo-PlainText $confirm)) { throw 'Passwords do not match.' }
    }
    if ($PfxPassword -and $PfxPassword.Length -lt $MinPfxPasswordLength) { throw "PFX password must be at least $MinPfxPasswordLength characters." }
}
if ($IsPublicCert) {
    $publicCert = Read-PublicCertificate -Path $PublicCertificatePath -ExpectedSha256 $ExpectedThumbprintSHA256
    # A key that is also used elsewhere (a web server, a user) would let whoever holds it act as the MFA client.
    $ekuExt = $publicCert.Extensions | Where-Object { $_ -is [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension] }
    $ekuOids = @($ekuExt | ForEach-Object { $_.EnhancedKeyUsages } | ForEach-Object { $_.Value })
    if ($ekuOids.Count -gt 0 -and ($ekuOids -notcontains '1.3.6.1.5.5.7.3.2' -or $ekuOids -contains '1.3.6.1.5.5.7.3.1')) {
        Write-Warning "The certificate's enhanced key usage ($($ekuOids -join ', ')) suggests it was issued for another purpose. Use a certificate issued only for Zero Networks MFA push, with Client Authentication (1.3.6.1.5.5.7.3.2)."
    }
}

#endregion

if ($IsCertMode) { Import-PinnedGraphModules } else { Import-LegacyGraphModules }

$connectParams = @{
    Scopes       = 'Application.ReadWrite.All'
    NoWelcome    = $true
    ContextScope = 'Process'
}
if ($TenantId) { $connectParams.TenantId = $TenantId }

$generated = $null
try {
    try {
        Connect-MgGraph @connectParams -ErrorAction Stop
    }
    catch {
        throw "Failed to connect to Microsoft Graph: $($_.Exception.Message)"
    }

    $context = Get-MgContext
    $effectiveTenant = "$($context.TenantId)"
    if ($TenantId -match $GuidPattern -and $effectiveTenant -ne $TenantId) {
        throw "Signed in to tenant '$effectiveTenant', expected '$TenantId'. No changes were made."
    }

    $sp = Get-MfaServicePrincipal
    if ($null -eq $sp) {
        if (-not (Confirm-Change "AppId $AzureMFAAppID in tenant $effectiveTenant" 'Create service principal for Azure Multi-Factor Auth Client')) { return }
        Write-Verbose 'Service principal not found, creating.'
        $created = New-MgServicePrincipal -AppId $AzureMFAAppID
        # A new service principal can take a few seconds to show up in queries.
        for ($i = 0; $i -lt 6 -and $null -eq $sp; $i++) {
            if ($i -gt 0) { Start-Sleep -Seconds 5 }
            $sp = Get-MfaServicePrincipal
        }
        if ($null -eq $sp) { $sp = $created }
        if ($null -eq $sp -or -not $sp.Id) { throw 'Service principal not found and could not be created.' }
    }
    Assert-MicrosoftOwned -ServicePrincipal $sp
    $spId = $sp.Id
    if ($sp.PSObject.Properties['AccountEnabled'] -and $sp.AccountEnabled -eq $false) {
        Write-Warning "Service principal $spId is disabled (accountEnabled = false). MFA push will not work until it is enabled."
    }

    if (-not $IsCertMode) {
        #region Secret mode (legacy behavior)
        if (-not (Confirm-Change "$($sp.DisplayName) ($spId) in tenant $effectiveTenant" 'Add a 2-year client secret')) { return }
        $passwordCredential = @{
            displayName = "ClientSecret-$(Get-Date -Format 'yyyy-MM-dd')"
            endDateTime = (Get-Date).AddYears(2)
        }
        $newPassword = Add-MgServicePrincipalPassword -ServicePrincipalId $spId -PasswordCredential $passwordCredential
        Write-Host "TenantId: $effectiveTenant"
        Write-Host "ClientId: $AzureMFAAppID"
        Write-Host "Secret KeyId: $($newPassword.KeyId)"
        # The secret value is only available immediately after creation.
        Write-Host "ClientSecret: $($newPassword.SecretText)"
        Write-Warning 'The secret is shown only once. If PowerShell transcription is enabled, it is also in the transcript; clear the console and protect or purge the transcript.'
        return
        #endregion
    }

    #region Certificate modes
    if ($IsGenerate) {
        $generated = New-MfaCertificate -Months $ValidityMonths -Tenant $effectiveTenant
        $cert = $generated.Certificate
    }
    else {
        $cert = $publicCert
    }
    $thumbprint = $cert.Thumbprint
    $sha256Thumbprint = [System.Convert]::ToHexString($cert.GetCertHash([System.Security.Cryptography.HashAlgorithmName]::SHA256))
    $newKeyBase64 = [System.Convert]::ToBase64String($cert.RawData)

    $existing = @(Get-KeyCredentials -ServicePrincipalId $spId)
    Assert-KeyBytesPresent -KeyCredentials $existing
    foreach ($kc in $existing) {
        if ([string]$kc['key'] -ceq $newKeyBase64) {
            throw "Certificate $thumbprint is already on the service principal (keyId $($kc['keyId']))."
        }
    }

    # A credential inherits whatever app roles this service principal holds. By default it has none.
    try {
        $roles = Invoke-MgGraphRequest -Method GET -Uri "v1.0/servicePrincipals/$spId/appRoleAssignments" -OutputType Hashtable
        $roleCount = @($roles['value'] | Where-Object { $null -ne $_ }).Count
        if ($roleCount -gt 0) {
            Write-Warning "Service principal $spId has $roleCount app role assignment(s). Anyone holding the new credential gets them too. Review them in Entra (Enterprise applications > Azure Multi-Factor Auth Client > Permissions)."
        }
    }
    catch {
        Write-Warning "Could not check app role assignments on $spId`: $($_.Exception.Message)"
    }

    $newKeyId = [guid]::NewGuid().ToString()
    $newKey = [ordered]@{
        keyId         = $newKeyId
        type          = 'AsymmetricX509Cert'
        usage         = 'Verify'
        key           = $newKeyBase64
        displayName   = "ZeroNetworks-MFA-$(Get-Date -Format 'yyyy-MM-dd')"
        startDateTime = $cert.NotBefore.ToUniversalTime().ToString('o')
        endDateTime   = $cert.NotAfter.ToUniversalTime().ToString('o')
    }

    $action = "Add certificate '$($cert.Subject)' (issuer '$($cert.Issuer)', SHA-256 $sha256Thumbprint, expires $($cert.NotAfter.ToUniversalTime().ToString('u'))) to $($sp.DisplayName) ($spId); keep the $($existing.Count) existing key credential(s)"
    if (-not $PSCmdlet.ShouldProcess("tenant $effectiveTenant", $action)) { return }

    # Graph has no ETag on keyCredentials. Re-read right before the update so a credential added while the
    # prompt was open (NPS Extension setup, another admin) is not silently dropped.
    $current = @(Get-KeyCredentials -ServicePrincipalId $spId)
    Assert-KeyBytesPresent -KeyCredentials $current
    if (((Get-KeyIdSet $current) -join ',') -ne ((Get-KeyIdSet $existing) -join ',')) {
        throw 'The key credentials on the service principal changed while waiting for confirmation. No changes were made; run the script again.'
    }

    # Back up before any change. Contains public keys only.
    $timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $backupPath = Join-Path $BackupDirectory "AzureMfaSp-$spId-keyCredentials-$timestamp.json"
    ConvertTo-Json -InputObject $current -Depth 5 -AsArray | Set-Content -LiteralPath $backupPath -Encoding utf8NoBOM

    # Write the PFX before touching the tenant, so a write failure leaves the tenant unchanged.
    if ($IsGenerate) {
        $pfxBytes = New-PfxBytes -Certificate $cert -Key $generated.Key -Password $PfxPassword
        try {
            Write-OwnerOnlyFile -Path $PfxPath -Bytes $pfxBytes
        }
        finally {
            [System.Array]::Clear($pfxBytes, 0, $pfxBytes.Length)
            $generated.Key.Dispose()
        }
    }

    # PATCH replaces the whole collection, so send the existing credentials plus the new one.
    $body = @{ keyCredentials = @($current) + @($newKey) }
    try {
        Invoke-MgGraphRequest -Method PATCH -Uri "v1.0/servicePrincipals/$spId" -Body (ConvertTo-Json -InputObject $body -Depth 5) -ContentType 'application/json' | Out-Null
    }
    catch {
        if ($IsGenerate) {
            Write-Warning "Graph update failed. The PFX at $PfxPath holds an unused key; delete it."
        }
        throw
    }

    $after = @(Get-KeyCredentials -ServicePrincipalId $spId)
    $afterIds = Get-KeyIdSet $after
    $missing = @(Get-KeyIdSet $current | Where-Object { $afterIds -notcontains $_ })
    if ($missing.Count -gt 0) {
        throw "Verification failed: key credential(s) $($missing -join ', ') are missing after the update. Restore them from $backupPath (see README)."
    }
    if ($afterIds -notcontains $newKeyId.ToLowerInvariant()) {
        throw "Verification failed: new key credential $newKeyId is not on the service principal."
    }
    $expectedIds = @(Get-KeyIdSet $current) + $newKeyId.ToLowerInvariant()
    $extra = @($afterIds | Where-Object { $expectedIds -notcontains $_ })
    if ($extra.Count -gt 0) {
        Write-Warning "Unexpected key credential(s) appeared during the update: $($extra -join ', '). Check who added them."
    }

    if ($IsGenerate) {
        Write-Host "Next: give Zero Networks the PFX and its password over separate channels, then delete $PfxPath."
    }
    else {
        Write-Host "Next: export this certificate with its private key as a PFX from your PKI and give Zero Networks the PFX and its password over separate channels (SHA-256 thumbprint $sha256Thumbprint)."
    }
    Write-Host 'Remove old client secrets only after MFA push works with the certificate (see README).'

    [pscustomobject]@{
        TenantId         = $effectiveTenant
        ClientId         = $AzureMFAAppID
        Thumbprint       = $thumbprint
        ThumbprintSHA256 = $sha256Thumbprint
        KeyId            = $newKeyId
        NotAfterUtc      = $cert.NotAfter.ToUniversalTime()
        PfxPath          = if ($IsGenerate) { $PfxPath } else { $null }
        BackupPath       = $backupPath
    }
    #endregion
}
finally {
    if ($generated) {
        $generated.Key.Dispose()
        $generated.Certificate.Dispose()
    }
    if (Get-Command Disconnect-MgGraph -ErrorAction SilentlyContinue) {
        Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null
    }
}
