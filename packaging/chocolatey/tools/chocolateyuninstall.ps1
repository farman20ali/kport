$ErrorActionPreference = 'Stop'

# Remove the kport shim that was created by Install-BinFile during installation.
# This is required by Chocolatey policy when Install-BinFile is used.
Uninstall-BinFile -Name "kport"

$packageName  = $env:ChocolateyPackageName
if (-not $packageName) { $packageName = 'kport' }
$softwareName = 'kport*'

$packageArgs = @{
  packageName    = $packageName
  softwareName   = $softwareName
  fileType       = 'exe'
  silentArgs     = '/S'
  validExitCodes = @(0)
}

[array]$key = Get-UninstallRegistryKey -SoftwareName $packageArgs['softwareName']

if ($key.Count -eq 1) {
  $key | ForEach-Object {
    $uninst = if ($_.QuietUninstallString) { $_.QuietUninstallString } else { $_.UninstallString }
    if ($uninst) {
      # Strip surrounding quotes and trailing /S so Uninstall-ChocolateyPackage receives the exe path cleanly
      $uninstPath = ($uninst -replace '\s+/S\s*$', '').Trim().Trim('"')
      $packageArgs['file'] = $uninstPath
      Uninstall-ChocolateyPackage @packageArgs
    }
  }
} elseif ($key.Count -eq 0) {
  Write-Warning "$packageName has already been uninstalled by other means."
} elseif ($key.Count -gt 1) {
  Write-Warning "$($key.Count) uninstaller keys found matching '$softwareName'; please uninstall manually."
  $key | ForEach-Object { Write-Warning "  $($_.DisplayName)" }
}
