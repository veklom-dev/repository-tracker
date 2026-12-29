<#
.SYNOPSIS
  Provisions a single Azure Trusted Launch Windows VM (with dedicated TPM 2.0 vTPM)
  and prepares it as a self-hosted GitHub Actions runner for VEKLOM CapabilityOS.

.NOTES
  Requires: Azure CLI (`az login`) and a GitHub repository runner registration token.
  Security: Uses Trusted Launch + Secure Boot + vTPM. Does NOT expose RDP publicly by default.
#>
param(
  [string]$ResourceGroup = "rg-veklom-vtpm-ci",
  [string]$Location = "canadacentral",
  [string]$VmName = "vm-veklom-vtpm-01",
  [string]$VmSize = "Standard_B2s_v2",
  [string]$AdminUser = "veklomadmin",
  [Parameter(Mandatory = $true)]
  [string]$RepoUrl,
  [Parameter(Mandatory = $true)]
  [string]$RunnerToken
)

$ErrorActionPreference = "Stop"

Write-Host "[1/4] Creating resource group $ResourceGroup in $Location..."
az group create --name $ResourceGroup --location $Location --output none

Write-Host "[2/4] Creating Trusted Launch Windows VM $VmName ($VmSize) with vTPM + Secure Boot..."
$password = -join ((48..57) + (65..90) + (97..122) + (33,35,36,37,38,42) | Get-Random -Count 24 | ForEach-Object {[char]$_})
az vm create `
  --resource-group $ResourceGroup `
  --name $VmName `
  --image "MicrosoftWindowsServer:WindowsServer:2022-datacenter-azure-edition:latest" `
  --size $VmSize `
  --security-type TrustedLaunch `
  --enable-secure-boot true `
  --enable-vtpm true `
  --admin-username $AdminUser `
  --admin-password $password `
  --public-ip-address "" `
  --output json | Out-Null

Write-Host "[3/4] Installing GitHub Actions runner and probing Windows CNG Platform Crypto Provider..."
$installScript = @"
\$ErrorActionPreference = 'Stop'
certutil -csplist | Select-String -Pattern 'Platform Crypto|Software Key' -Context 0,1
New-Item -ItemType Directory -Force -Path C:\actions-runner | Out-Null
Set-Location C:\actions-runner
Invoke-WebRequest -Uri https://github.com/actions/runner/releases/download/v2.323.0/actions-runner-win-x64-2.323.0.zip -OutFile actions-runner.zip
Expand-Archive -Path actions-runner.zip -DestinationPath . -Force
.\config.cmd --url $RepoUrl --token $RunnerToken --labels self-hosted,windows,vtpm --unattended --replace
.\svc.cmd install
.\svc.cmd start
"@

az vm run-command invoke `
  --resource-group $ResourceGroup `
  --name $VmName `
  --command-id RunPowerShellScript `
  --scripts $installScript `
  --output json

Write-Host "[4/4] Done. Verify runner is online at $RepoUrl/settings/actions/runners"
