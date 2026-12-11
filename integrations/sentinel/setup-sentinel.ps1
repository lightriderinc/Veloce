<#
Sets up Microsoft Sentinel ingestion for Veloce Connect with the Azure CLI.

  1. creates an app registration + service principal for Veloce qSearch
  2. deploys the VeloceQSearch_CL table and the data collection rule
  3. gives the app "Monitoring Metrics Publisher" on the rule
  4. prints the values to enter in Veloce Desktop (qSearch > Migrate > Microsoft Sentinel)

Prerequisites: Azure CLI (az), signed in with rights to create app
registrations and role assignments in the workspace resource group.

  .\setup-sentinel.ps1 -ResourceGroup rg-sentinel -WorkspaceName law-sentinel
  .\setup-sentinel.ps1 -ResourceGroup rg-sentinel -WorkspaceName law-sentinel -Cloud usgov
#>
param(
    [Parameter(Mandatory = $true)] [string] $ResourceGroup,
    [Parameter(Mandatory = $true)] [string] $WorkspaceName,
    [string] $AppName = "veloce-qsearch",
    [ValidateSet("public", "usgov")] [string] $Cloud = "public",
    [string] $DcrName = "dcr-veloce-qsearch"
)
$ErrorActionPreference = "Stop"

$azCloud = @{ public = "AzureCloud"; usgov = "AzureUSGovernment" }[$Cloud]
az cloud set --name $azCloud | Out-Null
$account = az account show --output json | ConvertFrom-Json
if (-not $account) { throw "Run 'az login' first." }
Write-Host "Subscription: $($account.name) ($($account.id)), cloud $azCloud"

Write-Host "Creating app registration $AppName ..."
$sp = az ad sp create-for-rbac --name $AppName --years 1 --output json | ConvertFrom-Json
$principalId = az ad sp show --id $sp.appId --query id --output tsv

Write-Host "Deploying table and data collection rule ..."
$template = Join-Path $PSScriptRoot "veloce-sentinel.json"
$deployment = az deployment group create `
    --resource-group $ResourceGroup `
    --template-file $template `
    --parameters workspaceName=$WorkspaceName dcrName=$DcrName principalId=$principalId `
    --output json | ConvertFrom-Json
$out = $deployment.properties.outputs

$settings = [ordered]@{
    "Cloud"              = $(if ($Cloud -eq "usgov") { "Azure Government" } else { "Azure" })
    "Tenant ID"          = $sp.tenant
    "Client ID"          = $sp.appId
    "Ingestion endpoint" = $out.ingestionEndpoint.value
    "DCR immutable ID"   = $out.dcrImmutableId.value
    "Stream"             = $out.streamName.value
}
Write-Host ""
Write-Host "Enter these in Veloce Desktop: qSearch > Migrate > Microsoft Sentinel" -ForegroundColor Green
$settings.GetEnumerator() | ForEach-Object { "  {0,-20} {1}" -f $_.Key, $_.Value }

Write-Host ""
Write-Host "Client secret (shown once). Paste it into Veloce Desktop: qSearch > Migrate > Microsoft Sentinel > Client secret." -ForegroundColor Yellow
Write-Host "  $($sp.password)"
Write-Host ""
Write-Host "The role assignment can take up to 30 minutes to apply. Then press Test on the Microsoft Sentinel card."
