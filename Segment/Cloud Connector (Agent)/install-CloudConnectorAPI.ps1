<#
.SYNOPSIS
Installs or uninstalls the Zero Networks Cloud Connector on Windows systems.

.DESCRIPTION
This script automates the installation and removal of the Zero Networks Cloud Connector.
It dynamically determines the correct installer endpoint by decoding the provided JWT
token, retrieves the installer package, executes it with the appropriate arguments,
and logs all major actions.

The script supports multiple Cloud Connector source types and includes optional
flag-based behavior for domain-joined manual synchronization. It is compatible with
Windows PowerShell 5.1 and PowerShell 6+.

.PARAMETER CloudConnectorFunction
Specifies whether to install or uninstall the Cloud Connector.

Valid values:

* install   (default)
* uninstall

.PARAMETER CloudConnectorToken
JWT token used to authenticate with Zero Networks and authorize the install or uninstall.
This token is decoded locally to extract the API audience.

.PARAMETER CloudConnectorSource
Specifies the environment or identity source for the Cloud Connector.

Valid values:
AD, WORKGROUP, AZURE, AZURE_AD, AWS, GCP, IBM, ORACLE, VMWARE,
ALIBABA, OVH, LUMEN, AUTO

AUTO lets the installer detect the source on the machine.

Default: AD

.PARAMETER DomainJoinedManuallySync
Optional switch parameter. When specified, the installer is executed with the
-domain-joined-manually-sync flag. If omitted, the flag is not passed.

.NOTES
The script exits with code 1 when the install fails, and also prints its log messages, so
tools such as Azure Run Command can report the result.

Logs are written to:
%TEMP%\CloudConnector.log

Cloud Connector setup logs (if present):
%LOCALAPPDATA%\ZeroNetworks\logs\setup.log
#>

#update 4.1
[CmdletBinding()]
param(
    [Parameter(Mandatory = $False)]
    [ValidateSet("install", "uninstall")]
    [String]$CloudConnectorFunction = "install",

    [Parameter(Mandatory = $False)]
    [String]$CloudConnectorToken = "<INSERT_CC_TOKEN>",

    [ValidateSet(
        "AD",
        "WORKGROUP",
        "AZURE",
        "AZURE_AD",
        "AWS",
        "GCP",
        "IBM",
        "ORACLE",
        "VMWARE",
        "ALIBABA",
        "OVH",
        "LUMEN",
        "AUTO"
    )]
    [Parameter(Mandatory = $False)]
    [String]$CloudConnectorSource = "AD",

    [Parameter(Mandatory = $false)]
    [switch]$DomainJoinedManuallySync
)


# Extract Aud from JWT to find cloud connector URL.
# Your JWT token
$jwt = $CloudConnectorToken

# Split the JWT into its parts
$parts = $jwt -split '\.'

if ($parts.Count -ne 3) {
    throw "Invalid JWT format"
}

# Decode the payload (second part) from Base64URL
$payload = $parts[1]
$remainder = $payload.Length % 4
if ($remainder -ne 0) {
    $payload += '=' * (4 - $remainder)
}
$payload = $payload.Replace('-', '+').Replace('_', '/')
$bytes = [Convert]::FromBase64String($payload)
$json = [System.Text.Encoding]::UTF8.GetString($bytes)

# Convert to a PowerShell object
$payloadObj = $json | ConvertFrom-Json

# Extract the 'aud' field
$audience = $payloadObj.aud

# Windows Server 2016 does not enable TLS 1.2 by default for web requests
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

#Check Powershell version
$pwshVersion = $PSVersionTable.PSVersion

if ($pwshVersion.Major -ge 6) {
    # PowerShell Core or newer - UseBasicParsing is not supported
    $useBasicParsing = $false
} else {
    # Windows PowerShell (e.g., 5.1) - UseBasicParsing is supported
    $useBasicParsing = $true
}

# Logging function
$logFile = "$env:TEMP\CloudConnector.log"
function Write-Log {
    param (
        [string]$Message,
        [string]$Level = "INFO"
    )
    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $entry = "[$timestamp] [$Level] $Message"
    Add-Content -Path $logFile -Value $entry
    Write-Host $entry
}
Write-Log -Message "Script execution started."

if ($CloudConnectorToken -eq "<INSERT_CC_TOKEN>") {
    Write-Log -Message "Cloud Connector Token is required for installation but not provided." -Level "ERROR"
    exit 1
}

# Define installer arguments
switch ($CloudConnectorFunction) {
    "install" {
        $installerArgs = "-install -token $CloudConnectorToken"

        if ($CloudConnectorSource -ne "AUTO") {
            $installerArgs += " -source $CloudConnectorSource"
        }

        if ($DomainJoinedManuallySync.IsPresent) {
            $installerArgs += " -domain-joined-manually-sync"
        }
    }
    "uninstall" {
        $installerArgs = "-uninstall -token $CloudConnectorToken"
    }
}


# Set up headers for API request
$znHeaders = @{
    "Authorization" = $CloudConnectorToken
    "Content-Type"  = "application/json"
}

# API request for download URL
$installerUri = "https://$audience/installer"
try {
    if ($useBasicParsing) {
        $response = Invoke-WebRequest -Uri $installerUri -Method GET -Headers $znHeaders -UseBasicParsing -ErrorAction Stop
    } else {
        $response = Invoke-WebRequest -Uri $installerUri -Method GET -Headers $znHeaders -ErrorAction Stop
    }
} catch {
    Write-Log -Message "Failed to retrieve the download URL: $_" -Level "ERROR"
    exit 1
}
if ($response.StatusCode -ne 200) {
    Write-Log -Message "Failed to retrieve the download URL. HTTP Status Code: $($response.StatusCode)" -Level "ERROR"
    exit 1
}

# Parse the response
[string]$downloadUrl = ($response.Content | ConvertFrom-Json).url
if (-not $downloadUrl) {
    Write-Log -Message "Download URL is missing in the API response." -Level "ERROR"
    exit 1
}

# Download the installer
$fileName = "znCC-Installer"
$zipPath = "$env:TEMP\$fileName.zip"
try {
    Invoke-WebRequest -Uri $downloadUrl -Method GET -OutFile $zipPath -UseBasicParsing -ErrorAction Stop
    Write-Log -Message "Installer downloaded successfully."
} catch {
    Write-Log -Message "Failed to download the installer: $_" -Level "ERROR"
    exit 1
}

# Extract the zip file
$installerFolderPath = "$env:TEMP\$fileName"
try {
    Expand-Archive -Path $zipPath -DestinationPath $installerFolderPath -Force -ErrorAction Stop
    Write-Log -Message "Installer extracted successfully."
} catch {
    Write-Log -Message "Failed to extract the installer: $_" -Level "ERROR"
    exit 1
}

# Locate the installer executable
$installerFile = Get-ChildItem -Path "$installerFolderPath" -Filter "ZnCloudConnectorSetup-x64.exe" -Recurse -ErrorAction Stop
if (-not $installerFile) {
    Write-Log -Message "Installer executable not found in the extracted files." -Level "ERROR"
    exit 1
}

# Run the installer
try {
    $installerProcess = Start-Process -FilePath $installerFile.FullName -NoNewWindow -Wait -PassThru -ArgumentList $installerArgs
    $installerExitCode = $installerProcess.ExitCode
    if ($installerExitCode -eq 0) {
        Write-Log -Message "Installer executed successfully."
    } else {
        Write-Log -Message "Installer failed with exit code $installerExitCode." -Level "ERROR"
    }
} catch {
    Write-Log -Message "Failed to execute the installer: $_" -Level "ERROR"
    exit 1
}

#Tail setup log
$setupLogPath = "$env:LOCALAPPDATA\ZeroNetworks\logs\setup.log"
if (Test-Path -Path $setupLogPath) {
    $setupText = Get-Content $setupLogPath  -Tail 1
    Write-Log -Message "CloudConnector Log Output: $setupText" 
}

# Clean up temporary files
try {
    Remove-Item -Path $zipPath -Force -ErrorAction SilentlyContinue
    Remove-Item -Path $installerFolderPath -Recurse -Force -ErrorAction SilentlyContinue
    Write-Log -Message "Temporary files cleaned up successfully."
} catch {
    Write-Log -Message "Failed to clean up temporary files: $_" -Level "WARNING"
}

# Handle uninstallation-specific tasks
if ($CloudConnectorFunction -eq "uninstall") {
    $systempath = 'C:\Windows\System32\config\systemprofile\AppData\Local\ZeroNetworks'
    $count = 0
    while ($count -lt 5) {
        Start-Sleep -Seconds 2
        $count++
        if (-not (Get-Service -Name 'zncloudconnector' -ErrorAction SilentlyContinue).Status -eq 'Running') {
            break
        }
    }
    if ((Test-Path $systempath -ErrorAction SilentlyContinue)) {
        try {
            Remove-Item -Path $systempath -Recurse -Force -ErrorAction Stop
            Write-Log -Message "Cloud Connector system files cleaned up successfully."
        } catch {
            Write-Log -Message "Failed to remove Cloud Connector system files: $_" -Level "WARNING"
        }
    }
}

if ($CloudConnectorFunction -eq "install" -and $installerExitCode -ne 0) {
    Write-Log -Message "Cloud Connector install failed." -Level "ERROR"
    exit 1
}

Write-Log -Message "Script execution completed successfully."
