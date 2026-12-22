#Requires -Version 7.4
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5' }
<#
.SYNOPSIS
    Pester tests for getSecretMicrosoftAuth.ps1 (Microsoft Graph mocked; no network access).

.DESCRIPTION
    Microsoft Graph is replaced by a small stateful fake tenant, so no Graph modules or network access are
    needed. Mock bodies run inside the target script's scope, so shared fake-tenant state lives in
    $global:Zn* variables.

    Run with -NonInteractive so any unexpected confirmation prompt fails the test instead of waiting:
      pwsh -NonInteractive -c 'Invoke-Pester ./getSecretMicrosoftAuth.Tests.ps1 -Output Detailed'
#>

BeforeAll {
    $script:ScriptPath = Join-Path $PSScriptRoot 'getSecretMicrosoftAuth.ps1'
    $global:ZnTenant = '11111111-2222-3333-4444-555555555555'
    $global:ZnMfaAppId = '981f26a1-7f43-403b-a875-f8b09b8cd720'
    $global:ZnMsOwner = 'f8cdef31-a31e-4b4a-93e4-5f571e91255a'
    $script:Password = ConvertTo-SecureString 'Correct-Horse-Battery-Staple-42' -AsPlainText -Force

    # Stubs so the commands exist for Mock; the real Graph modules are never loaded.
    function global:Connect-MgGraph { param($Scopes, $TenantId, [switch]$NoWelcome, $ContextScope) }
    function global:Disconnect-MgGraph { }
    function global:Get-MgContext { }
    function global:Get-MgServicePrincipal { param($Filter, $ServicePrincipalId, $Property) }
    function global:New-MgServicePrincipal { param($AppId) }
    function global:Add-MgServicePrincipalPassword { param($ServicePrincipalId, $PasswordCredential) }
    function global:Invoke-MgGraphRequest { param($Method, $Uri, $Body, $ContentType, $OutputType) }
    if (-not (Get-Command Install-Module -ErrorAction SilentlyContinue)) {
        function global:Install-Module { param($Name, $Repository, $Scope, [switch]$Force, [switch]$AllowClobber) }
        $script:StubbedInstallModule = $true
    }

    function script:New-TestCert {
        param([int]$KeySize = 2048, [int]$StartDays = -1, [int]$Months = 12, [switch]$Ecdsa, [switch]$CA,
            [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]$KeyUsage = 'None', [string]$Subject = 'CN=test')
        $key = if ($Ecdsa) { [System.Security.Cryptography.ECDsa]::Create() } else { [System.Security.Cryptography.RSA]::Create($KeySize) }
        $req = if ($Ecdsa) {
            [System.Security.Cryptography.X509Certificates.CertificateRequest]::new($Subject, $key, 'SHA256')
        }
        else {
            [System.Security.Cryptography.X509Certificates.CertificateRequest]::new($Subject, $key, 'SHA256', [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
        }
        if ($CA) { $req.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $false, 0, $true)) }
        if ($KeyUsage -ne 'None') { $req.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new($KeyUsage, $true)) }
        $nb = [DateTimeOffset]::UtcNow.AddDays($StartDays)
        return $req.CreateSelfSigned($nb, $nb.AddMonths($Months))
    }

    function script:New-IssuedCert {
        # An end-entity certificate issued by a separate CA, like an enterprise PKI would issue.
        param([string[]]$Eku = @('1.3.6.1.5.5.7.3.2'))
        $caKey = [System.Security.Cryptography.RSA]::Create(3072)
        $caReq = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=Contoso Issuing CA', $caKey, 'SHA256', [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $caReq.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $false, 0, $true))
        $caReq.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new('KeyCertSign, CrlSign', $true))
        $ca = $caReq.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-30), [DateTimeOffset]::UtcNow.AddYears(5))
        $leafKey = [System.Security.Cryptography.RSA]::Create(2048)
        $req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=zn-mfa.contoso.com', $leafKey, 'SHA256', [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $req.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($false, $false, 0, $true))
        $req.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new('DigitalSignature, KeyEncipherment', $true))
        $oids = [System.Security.Cryptography.OidCollection]::new()
        foreach ($o in $Eku) { [void]$oids.Add([System.Security.Cryptography.Oid]::new($o)) }
        $req.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($oids, $false))
        $serial = [byte[]]::new(16); [System.Security.Cryptography.RandomNumberGenerator]::Fill($serial)
        return $req.Create($ca, [DateTimeOffset]::UtcNow.AddDays(-1), [DateTimeOffset]::UtcNow.AddMonths(12), $serial)
    }

    function script:New-KeyCredential {
        param([string]$Name = 'CN=NPS Extension', [switch]$NoKeyBytes)
        $c = New-TestCert -Subject "CN=$([guid]::NewGuid())"
        @{
            keyId = [guid]::NewGuid().ToString(); type = 'AsymmetricX509Cert'; usage = 'Verify'
            key = if ($NoKeyBytes) { $null } else { [Convert]::ToBase64String($c.RawData) }
            displayName = $Name; customKeyIdentifier = $c.Thumbprint
            startDateTime = $c.NotBefore.ToUniversalTime().ToString('o'); endDateTime = $c.NotAfter.ToUniversalTime().ToString('o')
        }
    }

    function script:Reset-FakeTenant {
        param([switch]$NoServicePrincipal, [string]$Owner = $global:ZnMsOwner, [switch]$NoExistingKeys, [switch]$StripKeyBytes)
        $global:ZnFake = @{
            ContextTenant  = $global:ZnTenant
            SpExists       = -not $NoServicePrincipal
            SpHiddenReads  = 0      # lookups that miss a freshly created SP (replication delay)
            Owner          = $Owner
            AccountEnabled = $true
            KeyCredentials = [System.Collections.Generic.List[hashtable]]::new()
            AppRoles       = @()
            Gets           = 0
            InjectOnGet    = 0      # on this keyCredentials GET, another writer adds a key
            DropOnPatch    = $false
            FailPatch      = $false
            Patches        = 0
        }
        if (-not $NoExistingKeys) {
            $nps = New-KeyCredential -NoKeyBytes:$StripKeyBytes
            $global:ZnNpsKeyId = $nps.keyId
            $global:ZnFake.KeyCredentials.Add($nps)
        }
    }

    function script:Invoke-Target {
        param([hashtable]$Params)
        & $script:ScriptPath @Params
    }

    function script:Read-Pbes2 {
        # EncryptedPrivateKeyInfo -> PBES2 params: returns kdf/prf/cipher OIDs and iteration count.
        param([ReadOnlyMemory[byte]]$Epki)
        $r = [System.Formats.Asn1.AsnReader]::new($Epki, 'DER')
        $epkiSeq = $r.ReadSequence()
        $alg = $epkiSeq.ReadSequence()
        $scheme = $alg.ReadObjectIdentifier()
        $pbes2 = $alg.ReadSequence()
        $kdf = $pbes2.ReadSequence()
        $kdfOid = $kdf.ReadObjectIdentifier()
        $kdfParams = $kdf.ReadSequence()
        $null = $kdfParams.ReadOctetString()
        $iter = [int]$kdfParams.ReadInteger()
        if ($kdfParams.HasData -and $kdfParams.PeekTag().TagValue -eq 2) { $null = $kdfParams.ReadInteger() }
        $prfOid = $kdfParams.ReadSequence().ReadObjectIdentifier()
        $cipherOid = $pbes2.ReadSequence().ReadObjectIdentifier()
        [pscustomobject]@{ Scheme = $scheme; Kdf = $kdfOid; Iterations = $iter; Prf = $prfOid; Cipher = $cipherOid }
    }

    function script:Read-PfxMacData {
        param([byte[]]$Pfx)
        $r = [System.Formats.Asn1.AsnReader]::new($Pfx, 'BER')
        $pfxSeq = $r.ReadSequence()
        $null = $pfxSeq.ReadInteger()
        $null = $pfxSeq.ReadEncodedValue()   # authSafe ContentInfo
        $mac = $pfxSeq.ReadSequence()
        $digestAlg = $mac.ReadSequence().ReadSequence().ReadObjectIdentifier()
        $null = $mac.ReadOctetString()
        [pscustomobject]@{ DigestAlgorithm = $digestAlg; Iterations = [int]$mac.ReadInteger() }
    }
}

Describe 'getSecretMicrosoftAuth.ps1' {
    BeforeEach {
        Reset-FakeTenant
        $script:OutDir = Join-Path $TestDrive ([guid]::NewGuid().ToString())
        $null = New-Item -ItemType Directory -Path $script:OutDir

        Mock Get-Module -ParameterFilter { $ListAvailable } -MockWith {
            $req = if ($Name -eq 'Microsoft.Graph.Applications') { @([pscustomobject]@{ Name = 'Microsoft.Graph.Authentication'; Version = [version]'2.25.0' }) } else { @() }
            [pscustomobject]@{ Name = $Name; Version = [version]'2.25.0'; Path = "/fake/$Name/2.25.0/$Name.psd1"; ModuleBase = "/fake/$Name/2.25.0"; RequiredModules = $req }
        }
        Mock Import-Module -ParameterFilter { "$Name" -like '/fake/*' -or "$Name" -like 'Microsoft.Graph.*' } -MockWith { }
        Mock Install-Module { }
        Mock Write-Host { }
        Mock Write-Warning { }
        Mock Read-Host { throw 'Unexpected Read-Host' }
        Mock Start-Sleep { }
        Mock Connect-MgGraph { }
        Mock Disconnect-MgGraph { }
        Mock Get-MgContext { [pscustomobject]@{ TenantId = $global:ZnFake.ContextTenant } }
        Mock Get-MgServicePrincipal -ParameterFilter { $Filter } -MockWith {
            if ($global:ZnFake.SpExists) {
                if ($global:ZnFake.SpHiddenReads -gt 0) { $global:ZnFake.SpHiddenReads--; return }
                [pscustomobject]@{ Id = 'sp-object-id'; AppId = $global:ZnMfaAppId; DisplayName = 'Azure Multi-Factor Auth Client'; AppOwnerOrganizationId = $global:ZnFake.Owner; AccountEnabled = $global:ZnFake.AccountEnabled }
            }
        }
        Mock New-MgServicePrincipal {
            $global:ZnFake.SpExists = $true
            [pscustomobject]@{ Id = 'sp-object-id'; AppId = $global:ZnMfaAppId; DisplayName = 'Azure Multi-Factor Auth Client'; AppOwnerOrganizationId = $global:ZnFake.Owner; AccountEnabled = $true }
        }
        Mock Add-MgServicePrincipalPassword { [pscustomobject]@{ SecretText = 'super-secret-value'; KeyId = 'aaaaaaaa-0000-0000-0000-000000000001' } }
        Mock Invoke-MgGraphRequest -ParameterFilter { $Method -eq 'GET' -and $Uri -like '*appRoleAssignments*' } -MockWith {
            @{ value = @($global:ZnFake.AppRoles) }
        }
        Mock Invoke-MgGraphRequest -ParameterFilter { $Method -eq 'GET' -and $Uri -like '*select=keyCredentials' } -MockWith {
            $global:ZnFake.Gets++
            if ($global:ZnFake.InjectOnGet -eq $global:ZnFake.Gets) { $global:ZnFake.KeyCredentials.Add((New-KeyCredential -Name 'Added by someone else')) }
            # Return deep copies, like a real HTTP response.
            @{ keyCredentials = @($global:ZnFake.KeyCredentials | ForEach-Object { $_.Clone() }) }
        }
        Mock Invoke-MgGraphRequest -ParameterFilter { $Method -eq 'PATCH' } -MockWith {
            if ($global:ZnFake.FailPatch) { throw 'Graph PATCH failed (simulated)' }
            $global:ZnFake.Patches++
            $incoming = @(($Body | ConvertFrom-Json -AsHashtable)['keyCredentials'])
            if ($global:ZnFake.DropOnPatch) { $incoming = @($incoming | Select-Object -Last 1) }
            $global:ZnFake.KeyCredentials.Clear()
            foreach ($k in $incoming) { $global:ZnFake.KeyCredentials.Add($k) }
        }
    }

    Context 'Secret mode (default) keeps the earlier behavior' {
        It 'adds a client secret without prompting and prints it with the tenant and key ID' {
            # No -Confirm: an unexpected prompt would throw under -NonInteractive.
            Invoke-Target @{ TenantId = $global:ZnTenant }
            Should -Invoke Add-MgServicePrincipalPassword -Times 1 -Exactly -ParameterFilter {
                $ServicePrincipalId -eq 'sp-object-id' -and $PasswordCredential.displayName -match '^ClientSecret-\d{4}-\d{2}-\d{2}$'
            }
            Should -Invoke Write-Host -Times 1 -Exactly -ParameterFilter { "$Object" -eq 'ClientSecret: super-secret-value' }
            Should -Invoke Write-Host -Times 1 -Exactly -ParameterFilter { "$Object" -eq "TenantId: $($global:ZnTenant)" }
            Should -Invoke Write-Host -Times 1 -Exactly -ParameterFilter { "$Object" -like 'Secret KeyId: aaaaaaaa-*' }
            Should -Invoke Write-Warning -ParameterFilter { $Message -like '*transcript*' }
            Should -Invoke Connect-MgGraph -Times 1 -Exactly -ParameterFilter { $ContextScope -eq 'Process' -and $TenantId -eq $global:ZnTenant }
            Should -Invoke Disconnect-MgGraph -Times 1
            Should -Invoke Invoke-MgGraphRequest -Times 0
        }

        It 'accepts the tenant ID positionally (documented usage)' {
            & $script:ScriptPath $global:ZnTenant
            Should -Invoke Connect-MgGraph -Times 1 -Exactly -ParameterFilter { $TenantId -eq $global:ZnTenant }
        }

        It 'accepts a domain name as the tenant' {
            Invoke-Target @{ TenantId = 'contoso.onmicrosoft.com' }
            Should -Invoke Connect-MgGraph -Times 1 -Exactly -ParameterFilter { $TenantId -eq 'contoso.onmicrosoft.com' }
            Should -Invoke Add-MgServicePrincipalPassword -Times 1 -Exactly
        }

        It 'still works without -TenantId' {
            Invoke-Target @{ }
            Should -Invoke Add-MgServicePrincipalPassword -Times 1 -Exactly
        }

        It 'installs missing Graph modules from PSGallery for the current user, as before' {
            $global:ZnInstalled = $false
            Mock Get-Module -ParameterFilter { $ListAvailable } -MockWith {
                if ($global:ZnInstalled) { [pscustomobject]@{ Name = $Name; Version = [version]'2.25.0'; Path = "/fake/$Name.psd1" } }
            }
            Mock Install-Module { $global:ZnInstalled = $true }
            Invoke-Target @{ }
            Should -Invoke Install-Module -ParameterFilter { $Scope -eq 'CurrentUser' -and $Repository -eq 'PSGallery' -and $AllowClobber }
            Should -Invoke Import-Module -ParameterFilter { "$Name" -like 'Microsoft.Graph.*' }
        }

        It 'creates the service principal without prompting when it is missing' {
            Reset-FakeTenant -NoServicePrincipal
            Invoke-Target @{ }
            Should -Invoke New-MgServicePrincipal -Times 1 -Exactly
            Should -Invoke Add-MgServicePrincipalPassword -Times 1 -Exactly
        }

        It 'stops when signed in to a different tenant' {
            $global:ZnFake.ContextTenant = '99999999-9999-9999-9999-999999999999'
            { Invoke-Target @{ TenantId = $global:ZnTenant } } | Should -Throw '*expected*'
            Should -Invoke Add-MgServicePrincipalPassword -Times 0
            Should -Invoke Disconnect-MgGraph -Times 1
        }

        It 'accepts Microsoft owner tenant <Owner>' -ForEach @(
            @{ Owner = 'f8cdef31-a31e-4b4a-93e4-5f571e91255a' }, @{ Owner = '72f988bf-86f1-41af-91ab-2d7cd011db47' }) {
            Reset-FakeTenant -Owner $Owner
            Invoke-Target @{ }
            Should -Invoke Add-MgServicePrincipalPassword -Times 1 -Exactly
        }

        It 'refuses a service principal not owned by Microsoft' {
            Reset-FakeTenant -Owner '00000000-0000-0000-0000-000000000000'
            { Invoke-Target @{ } } | Should -Throw '*not owned by Microsoft*'
            Should -Invoke Add-MgServicePrincipalPassword -Times 0
        }

        It 'warns when the service principal is disabled' {
            $global:ZnFake.AccountEnabled = $false
            Invoke-Target @{ }
            Should -Invoke Write-Warning -ParameterFilter { $Message -like '*disabled*' }
        }

        It 'makes no changes with -WhatIf' {
            Invoke-Target @{ WhatIf = $true }
            Should -Invoke Add-MgServicePrincipalPassword -Times 0
        }

        It 'rejects a malformed TenantId' {
            { Invoke-Target @{ TenantId = 'not a tenant!' } } | Should -Throw
            Should -Invoke Connect-MgGraph -Times 0
        }

        It 'no longer has -RemoveLegacyClientSecrets' {
            (Get-Command $script:ScriptPath).Parameters.Keys | Should -Not -Contain 'RemoveLegacyClientSecrets'
        }
    }

    Context 'Generate certificate mode (preview)' {
        BeforeEach {
            $script:Pfx = Join-Path $script:OutDir 'zn-mfa.pfx'
            $script:GenParams = @{
                TenantId = $global:ZnTenant; GenerateCertificate = $true; PfxPath = $script:Pfx
                PfxPassword = $script:Password; BackupDirectory = $script:OutDir; Confirm = $false
            }
        }

        It 'adds the certificate and keeps the existing NPS key' {
            $result = Invoke-Target $script:GenParams
            $global:ZnFake.KeyCredentials.Count | Should -Be 2
            $global:ZnFake.KeyCredentials.keyId | Should -Contain $global:ZnNpsKeyId
            $global:ZnFake.KeyCredentials.keyId | Should -Contain $result.KeyId
            $result.TenantId | Should -Be $global:ZnTenant
            $result.ClientId | Should -Be $global:ZnMfaAppId
            $result.PfxPath | Should -Be $script:Pfx
            $result.NotAfterUtc.Kind | Should -Be 'Utc'
            Should -Invoke Add-MgServicePrincipalPassword -Times 0
            Should -Invoke Disconnect-MgGraph -Times 1
        }

        It 'requires a GUID tenant' {
            $script:GenParams.TenantId = 'contoso.onmicrosoft.com'
            { Invoke-Target $script:GenParams } | Should -Throw '*GUID*'
            Should -Invoke Connect-MgGraph -Times 0
        }

        It 'uploads a well-formed RSA-3072 client-auth certificate valid for 12 months by default' {
            $result = Invoke-Target $script:GenParams
            $new = $global:ZnFake.KeyCredentials | Where-Object { $_.keyId -eq $result.KeyId }
            $new.type | Should -Be 'AsymmetricX509Cert'
            $new.usage | Should -Be 'Verify'
            $new.displayName | Should -Match '^ZeroNetworks-MFA-\d{4}-\d{2}-\d{2}$'
            $cert = [System.Security.Cryptography.X509Certificates.X509CertificateLoader]::LoadCertificate([Convert]::FromBase64String($new.key))
            $cert.HasPrivateKey | Should -BeFalse
            $cert.Thumbprint | Should -Be $result.Thumbprint
            $cert.PublicKey.GetRSAPublicKey().KeySize | Should -Be 3072
            $cert.SignatureAlgorithm.FriendlyName | Should -Be 'sha256RSA'
            $cert.Subject | Should -Be "CN=ZeroNetworks-AzureMFA-$($global:ZnTenant)"
            ($cert.NotAfter - $cert.NotBefore).TotalDays | Should -BeGreaterThan 360
            ($cert.NotAfter - $cert.NotBefore).TotalDays | Should -BeLessOrEqual 366
            $eku = $cert.Extensions | Where-Object { $_ -is [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension] }
            $eku.EnhancedKeyUsages.Value | Should -Be '1.3.6.1.5.5.7.3.2'
            $bc = $cert.Extensions | Where-Object { $_ -is [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension] }
            $bc.CertificateAuthority | Should -BeFalse
        }

        It 'honors -ValidityMonths up to 24' {
            $script:GenParams.ValidityMonths = 24
            $result = Invoke-Target $script:GenParams
            ($result.NotAfterUtc - [datetime]::UtcNow).TotalDays | Should -BeGreaterThan 720
            $script:GenParams.ValidityMonths = 25
            { Invoke-Target $script:GenParams } | Should -Throw
        }

        It 'writes a PFX that loads under default .NET limits and matches the uploaded key' {
            $result = Invoke-Target $script:GenParams
            $bytes = [IO.File]::ReadAllBytes($script:Pfx)
            $plain = [System.Net.NetworkCredential]::new('', $script:Password).Password
            $loaded = [System.Security.Cryptography.X509Certificates.X509CertificateLoader]::LoadPkcs12($bytes, $plain)
            $loaded.HasPrivateKey | Should -BeTrue
            $loaded.Thumbprint | Should -Be $result.Thumbprint
            { [System.Security.Cryptography.X509Certificates.X509CertificateLoader]::LoadPkcs12($bytes, 'wrong-password-123456') } | Should -Throw
        }

        It 'protects the key with PBES2 AES-256-CBC / PBKDF2-HMAC-SHA256 at 200k and a SHA-256 MAC at 200k' {
            Invoke-Target $script:GenParams
            $bytes = [IO.File]::ReadAllBytes($script:Pfx)
            $info = [System.Security.Cryptography.Pkcs.Pkcs12Info]::Decode($bytes, [ref]0, $true)
            $info.IntegrityMode | Should -Be 'Password'
            $info.VerifyMac([System.Net.NetworkCredential]::new('', $script:Password).Password) | Should -BeTrue
            $keyBag = $info.AuthenticatedSafe.GetBags() | Where-Object { $_ -is [System.Security.Cryptography.Pkcs.Pkcs12ShroudedKeyBag] }
            @($keyBag).Count | Should -Be 1
            $p = Read-Pbes2 $keyBag.EncryptedPkcs8PrivateKey
            $p.Scheme | Should -Be '1.2.840.113549.1.5.13'      # PBES2
            $p.Kdf | Should -Be '1.2.840.113549.1.5.12'         # PBKDF2
            $p.Prf | Should -Be '1.2.840.113549.2.9'            # hmacWithSHA256
            $p.Cipher | Should -Be '2.16.840.1.101.3.4.1.42'    # aes256-CBC
            $p.Iterations | Should -Be 200000
            $mac = Read-PfxMacData $bytes
            $mac.DigestAlgorithm | Should -Be '2.16.840.1.101.3.4.2.1' # SHA-256
            $mac.Iterations | Should -Be 200000
        }

        It 'creates the PFX readable by the owner only' -Skip:$IsWindows {
            Invoke-Target $script:GenParams
            (Get-Item $script:Pfx).UnixFileMode | Should -Be ([System.IO.UnixFileMode]'UserRead, UserWrite')
        }

        It 'backs up the existing key credentials before changing them' {
            $result = Invoke-Target $script:GenParams
            Test-Path $result.BackupPath | Should -BeTrue
            $backup = @(Get-Content $result.BackupPath -Raw | ConvertFrom-Json)
            $backup.Count | Should -Be 1
            $backup[0].keyId | Should -Be $global:ZnNpsKeyId
        }

        It 'works when the service principal has no key credentials yet' {
            Reset-FakeTenant -NoExistingKeys
            $result = Invoke-Target $script:GenParams
            $global:ZnFake.KeyCredentials.Count | Should -Be 1
            $global:ZnFake.KeyCredentials[0].keyId | Should -Be $result.KeyId
        }

        It 'aborts without changes when an existing key comes back without key bytes' {
            Reset-FakeTenant -StripKeyBytes
            { Invoke-Target $script:GenParams } | Should -Throw '*without key bytes*'
            $global:ZnFake.Patches | Should -Be 0
            Test-Path $script:Pfx | Should -BeFalse
        }

        It 'aborts without changes when another writer adds a key while the prompt is open' {
            $global:ZnFake.InjectOnGet = 2   # the re-read right before PATCH sees a new key
            { Invoke-Target $script:GenParams } | Should -Throw '*changed while waiting*'
            $global:ZnFake.Patches | Should -Be 0
            Test-Path $script:Pfx | Should -BeFalse
            $global:ZnFake.KeyCredentials.Count | Should -Be 2   # NPS + the other writer's key, untouched
        }

        It 'warns when an unexpected key appears during the update' {
            $global:ZnFake.InjectOnGet = 3   # appears between PATCH and verification
            Invoke-Target $script:GenParams
            Should -Invoke Write-Warning -ParameterFilter { $Message -like '*Unexpected key credential*' }
        }

        It 'aborts when a pre-existing key is missing after the update' {
            $global:ZnFake.DropOnPatch = $true
            { Invoke-Target $script:GenParams } | Should -Throw '*Verification failed*'
        }

        It 'warns about the unused PFX when the Graph update fails' {
            $global:ZnFake.FailPatch = $true
            { Invoke-Target $script:GenParams } | Should -Throw '*simulated*'
            Should -Invoke Write-Warning -ParameterFilter { $Message -like '*unused key*' }
            $global:ZnFake.KeyCredentials.Count | Should -Be 1
            Should -Invoke Disconnect-MgGraph -Times 1
        }

        It 'warns when the service principal holds app role assignments' {
            $global:ZnFake.AppRoles = @(@{ id = 'x'; appRoleId = 'y' })
            Invoke-Target $script:GenParams
            Should -Invoke Write-Warning -ParameterFilter { $Message -like '*app role assignment*' }
        }

        It 'refuses a service principal not owned by Microsoft' {
            Reset-FakeTenant -Owner '00000000-0000-0000-0000-000000000000'
            { Invoke-Target $script:GenParams } | Should -Throw '*not owned by Microsoft*'
            $global:ZnFake.Patches | Should -Be 0
            Test-Path $script:Pfx | Should -BeFalse
        }

        It 'stops when signed in to a different tenant' {
            $global:ZnFake.ContextTenant = '99999999-9999-9999-9999-999999999999'
            { Invoke-Target $script:GenParams } | Should -Throw '*expected*'
            $global:ZnFake.Patches | Should -Be 0
        }

        It 'rejects a password shorter than 16 characters before signing in' {
            $script:GenParams.PfxPassword = ConvertTo-SecureString 'short-pass' -AsPlainText -Force
            { Invoke-Target $script:GenParams } | Should -Throw '*at least 16*'
            Should -Invoke Connect-MgGraph -Times 0
        }

        It 'never overwrites an existing PFX' {
            Set-Content -Path $script:Pfx -Value 'existing'
            { Invoke-Target $script:GenParams } | Should -Throw '*already exists*'
            Get-Content $script:Pfx | Should -Be 'existing'
            Should -Invoke Connect-MgGraph -Times 0
        }

        It 'warns when the PFX path is in a cloud-synced folder' {
            $saved = $env:OneDrive
            $env:OneDrive = $script:OutDir
            try { Invoke-Target $script:GenParams } finally { $env:OneDrive = $saved }
            Should -Invoke Write-Warning -ParameterFilter { $Message -like '*cloud-synced*' }
        }

        It 'does not auto-install Graph modules' {
            Mock Get-Module -ParameterFilter { $ListAvailable } -MockWith { }
            { Invoke-Target $script:GenParams } | Should -Throw '*not installed*'
            Should -Invoke Install-Module -Times 0
        }

        It 'loads the Authentication version that Applications requires' {
            Mock Get-Module -ParameterFilter { $ListAvailable } -MockWith {
                if ($Name -eq 'Microsoft.Graph.Applications') {
                    [pscustomobject]@{ Name = $Name; Version = [version]'2.25.0'; Path = "/fake/$Name/2.25.0/$Name.psd1"; ModuleBase = "/fake/$Name/2.25.0"
                        RequiredModules = @([pscustomobject]@{ Name = 'Microsoft.Graph.Authentication'; Version = [version]'2.25.0' }) }
                }
                else {
                    foreach ($v in '2.25.0', '2.30.0') {
                        [pscustomobject]@{ Name = $Name; Version = [version]$v; Path = "/fake/$Name/$v/$Name.psd1"; ModuleBase = "/fake/$Name/$v"; RequiredModules = @() }
                    }
                }
            }
            Invoke-Target $script:GenParams
            Should -Invoke Import-Module -Times 1 -Exactly -ParameterFilter { "$Name" -eq '/fake/Microsoft.Graph.Authentication/2.25.0/Microsoft.Graph.Authentication.psd1' }
            Should -Invoke Import-Module -Times 0 -ParameterFilter { "$Name" -like '*/2.30.0/*' }
        }

        It 'makes no changes and asks for no password with -WhatIf' {
            $script:GenParams.Remove('Confirm')
            $script:GenParams.Remove('PfxPassword')
            $script:GenParams.WhatIf = $true
            Invoke-Target $script:GenParams
            Should -Invoke Read-Host -Times 0
            $global:ZnFake.Patches | Should -Be 0
            Test-Path $script:Pfx | Should -BeFalse
            @(Get-ChildItem $script:OutDir).Count | Should -Be 0
        }

        It 'creates the service principal when missing, waiting out replication delay' {
            Reset-FakeTenant -NoServicePrincipal -NoExistingKeys
            $global:ZnFake.SpHiddenReads = 2
            Invoke-Target $script:GenParams
            Should -Invoke New-MgServicePrincipal -Times 1 -Exactly -ParameterFilter { $AppId -eq $global:ZnMfaAppId }
            Should -Invoke Start-Sleep -Times 2 -Exactly
            $global:ZnFake.KeyCredentials.Count | Should -Be 1
        }

        It 'never writes the password or private key to output or host' {
            $result = Invoke-Target $script:GenParams
            ($result | Out-String) | Should -Not -Match 'Correct-Horse|BEGIN'
            Should -Invoke Write-Host -Times 0 -ParameterFilter { "$Object" -match 'Correct-Horse|BEGIN' }
            Should -Invoke Write-Host -Times 1 -Exactly -ParameterFilter { "$Object" -like 'Next:*delete*' }
        }
    }

    Context 'Bring-your-own certificate mode (preview)' {
        BeforeEach {
            $script:PubParams = @{ TenantId = $global:ZnTenant; BackupDirectory = $script:OutDir; Confirm = $false }
            $script:WriteCert = {
                param($Cert, [string]$Name = 'pub.cer')
                $path = Join-Path $script:OutDir $Name
                [IO.File]::WriteAllBytes($path, $Cert.Export('Cert'))
                $path
            }
        }

        It 'uploads a DER certificate and keeps existing keys' {
            $cert = New-TestCert -KeySize 3072
            $path = & $script:WriteCert $cert
            $result = Invoke-Target ($script:PubParams + @{ PublicCertificatePath = $path })
            $result.Thumbprint | Should -Be $cert.Thumbprint
            $result.PfxPath | Should -BeNullOrEmpty
            $global:ZnFake.KeyCredentials.Count | Should -Be 2
            ($global:ZnFake.KeyCredentials | Where-Object keyId -eq $result.KeyId).key | Should -Be ([Convert]::ToBase64String($cert.RawData))
        }

        It 'accepts a PEM certificate' {
            $cert = New-TestCert
            $path = Join-Path $script:OutDir 'pub.pem'
            Set-Content -Path $path -Value $cert.ExportCertificatePem()
            (Invoke-Target ($script:PubParams + @{ PublicCertificatePath = $path })).Thumbprint | Should -Be $cert.Thumbprint
        }

        It 'checks -ExpectedThumbprintSHA256 (colons and case ignored)' {
            $cert = New-TestCert
            $path = & $script:WriteCert $cert
            $sha = [Convert]::ToHexString($cert.GetCertHash('SHA256'))
            $withColons = ($sha.ToLower() -split '(..)' | Where-Object { $_ }) -join ':'
            (Invoke-Target ($script:PubParams + @{ PublicCertificatePath = $path; ExpectedThumbprintSHA256 = $withColons })).ThumbprintSHA256 | Should -Be $sha
        }

        It 'rejects a certificate whose SHA-256 thumbprint does not match' {
            $path = & $script:WriteCert (New-TestCert)
            { Invoke-Target ($script:PubParams + @{ PublicCertificatePath = $path; ExpectedThumbprintSHA256 = ('AB' * 32) }) } | Should -Throw '*does not match*'
            Should -Invoke Connect-MgGraph -Times 0
        }

        It 'accepts a client-auth certificate issued by a customer CA, without warnings' {
            $cert = New-IssuedCert
            $path = & $script:WriteCert $cert
            $result = Invoke-Target ($script:PubParams + @{ PublicCertificatePath = $path })
            $result.Thumbprint | Should -Be $cert.Thumbprint
            ($global:ZnFake.KeyCredentials | Where-Object keyId -eq $result.KeyId).key | Should -Be ([Convert]::ToBase64String($cert.RawData))
            Should -Invoke Write-Warning -Times 0
            Should -Invoke Write-Host -Times 1 -Exactly -ParameterFilter { "$Object" -like 'Next: export this certificate*PFX*' }
        }

        It 'warns when the certificate looks issued for another purpose (<Name>)' -ForEach @(
            @{ Name = 'server auth only'; Eku = @('1.3.6.1.5.5.7.3.1') }
            @{ Name = 'server and client auth'; Eku = @('1.3.6.1.5.5.7.3.1', '1.3.6.1.5.5.7.3.2') }) {
            $path = & $script:WriteCert (New-IssuedCert -Eku $Eku)
            Invoke-Target ($script:PubParams + @{ PublicCertificatePath = $path })
            Should -Invoke Write-Warning -Times 1 -Exactly -ParameterFilter { $Message -like '*issued for another purpose*' }
            $global:ZnFake.Patches | Should -Be 1
        }

        It 'rejects a PFX' {
            $path = Join-Path $script:OutDir 'has-key.pfx'
            [IO.File]::WriteAllBytes($path, (New-TestCert).Export('Pfx', 'pw'))
            { Invoke-Target ($script:PubParams + @{ PublicCertificatePath = $path }) } | Should -Throw '*Pfx*'
            Should -Invoke Connect-MgGraph -Times 0
        }

        It 'rejects a PEM file that includes a private key' {
            $cert = New-TestCert
            $path = Join-Path $script:OutDir 'with-key.pem'
            $keyPem = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($cert).ExportPkcs8PrivateKeyPem()
            Set-Content -Path $path -Value ($cert.ExportCertificatePem() + "`n" + $keyPem)
            { Invoke-Target ($script:PubParams + @{ PublicCertificatePath = $path }) } | Should -Throw '*private key*'
            Should -Invoke Connect-MgGraph -Times 0
        }

        It 'rejects a PEM bundle with more than one certificate' {
            $path = Join-Path $script:OutDir 'bundle.pem'
            Set-Content -Path $path -Value ((New-TestCert -CA -Subject 'CN=RootCA').ExportCertificatePem() + "`n" + (New-TestCert).ExportCertificatePem())
            { Invoke-Target ($script:PubParams + @{ PublicCertificatePath = $path }) } | Should -Throw '*more than one certificate*'
        }

        It 'rejects a CA certificate' {
            $path = & $script:WriteCert (New-TestCert -CA -Subject 'CN=Contoso Root CA')
            { Invoke-Target ($script:PubParams + @{ PublicCertificatePath = $path }) } | Should -Throw '*CA certificate*'
        }

        It 'rejects a certificate whose key usage excludes digital signatures' {
            $path = & $script:WriteCert (New-TestCert -KeyUsage KeyEncipherment)
            { Invoke-Target ($script:PubParams + @{ PublicCertificatePath = $path }) } | Should -Throw '*digital signatures*'
        }

        It 'rejects an oversized file before reading it' {
            $path = Join-Path $script:OutDir 'big.cer'
            [IO.File]::WriteAllBytes($path, [byte[]]::new(65KB + 1))
            { Invoke-Target ($script:PubParams + @{ PublicCertificatePath = $path }) } | Should -Throw '*far smaller*'
        }

        It 'gives a clear error for UTF-16 PEM files' {
            $path = Join-Path $script:OutDir 'utf16.pem'
            [IO.File]::WriteAllText($path, (New-TestCert).ExportCertificatePem(), [System.Text.Encoding]::Unicode)
            { Invoke-Target ($script:PubParams + @{ PublicCertificatePath = $path }) } | Should -Throw '*not a readable certificate*'
        }

        It 'rejects RSA keys under 2048 bits' {
            $path = & $script:WriteCert (New-TestCert -KeySize 1024)
            { Invoke-Target ($script:PubParams + @{ PublicCertificatePath = $path }) } | Should -Throw '*2048*'
        }

        It 'rejects non-RSA keys' {
            $path = & $script:WriteCert (New-TestCert -Ecdsa)
            { Invoke-Target ($script:PubParams + @{ PublicCertificatePath = $path }) } | Should -Throw '*RSA*'
        }

        It 'rejects an expired certificate' {
            $path = & $script:WriteCert (New-TestCert -StartDays -400 -Months 12)
            { Invoke-Target ($script:PubParams + @{ PublicCertificatePath = $path }) } | Should -Throw '*expired*'
        }

        It 'rejects validity over 24 months' {
            $path = & $script:WriteCert (New-TestCert -Months 36)
            { Invoke-Target ($script:PubParams + @{ PublicCertificatePath = $path }) } | Should -Throw '*24 months*'
        }

        It 'rejects a certificate that is already on the service principal' {
            $path = & $script:WriteCert (New-TestCert)
            $params = $script:PubParams + @{ PublicCertificatePath = $path }
            Invoke-Target $params
            { Invoke-Target $params } | Should -Throw '*already on the service principal*'
        }
    }
}

AfterAll {
    foreach ($f in 'Connect-MgGraph', 'Disconnect-MgGraph', 'Get-MgContext', 'Get-MgServicePrincipal', 'New-MgServicePrincipal',
        'Add-MgServicePrincipalPassword', 'Invoke-MgGraphRequest') {
        Remove-Item "function:global:$f" -ErrorAction SilentlyContinue
    }
    if ($script:StubbedInstallModule) { Remove-Item function:global:Install-Module -ErrorAction SilentlyContinue }
    Remove-Variable -Scope Global -Name ZnFake, ZnMfaAppId, ZnMsOwner, ZnInstalled, ZnTenant, ZnNpsKeyId -ErrorAction SilentlyContinue
}
