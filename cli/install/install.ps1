#Requires -Version 5.1
<#
.SYNOPSIS
  Install the standalone Credentials.one CLI on Windows (no Node.js required).
  Installs `credentials` and `credentials-one` for Windows CMD and PowerShell.

.EXAMPLE
  irm https://raw.githubusercontent.com/credentials-one/credentials/main/cli/install/install.ps1 | iex

.EXAMPLE
  $env:CREDENTIALS_VERSION = "1.0.8"; irm https://raw.githubusercontent.com/credentials-one/credentials/main/cli/install/install.ps1 | iex
#>
$ErrorActionPreference = 'Stop'

$Repo = if ($env:CREDENTIALS_REPO) { $env:CREDENTIALS_REPO } else { 'credentials-one/credentials' }
$Version = $env:CREDENTIALS_VERSION
$InstallDir = if ($env:CREDENTIALS_INSTALL_DIR) {
  $env:CREDENTIALS_INSTALL_DIR
} else {
  Join-Path $env:LOCALAPPDATA 'Programs\credentials-one'
}

$AssetName = 'credentials-windows-x64.exe'
$BaseUrl = if ($Version) {
  $Tag = if ($Version.StartsWith('integrations-v')) { $Version } else { "integrations-v$Version" }
  "https://github.com/$Repo/releases/download/$Tag"
} else {
  "https://github.com/$Repo/releases/latest/download"
}

$BinUrl = "$BaseUrl/$AssetName"
$SumsUrl = "$BaseUrl/SHA256SUMS.txt"

$TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("credentials-install-" + [System.Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $TempDir -Force | Out-Null

try {
  $TempBin = Join-Path $TempDir $AssetName
  $TempSums = Join-Path $TempDir 'SHA256SUMS.txt'

  Write-Host "Downloading $AssetName from $BinUrl ..."
  Invoke-WebRequest -Uri $BinUrl -OutFile $TempBin -UseBasicParsing

  try {
    Invoke-WebRequest -Uri $SumsUrl -OutFile $TempSums -UseBasicParsing
    $ExpectedLine = Get-Content $TempSums | Where-Object { $_ -match "\s+$([regex]::Escape($AssetName))$" } | Select-Object -First 1
    if ($ExpectedLine) {
      $ExpectedHash = ($ExpectedLine -split '\s+')[0].ToLowerInvariant()
      $ActualHash = (Get-FileHash -Path $TempBin -Algorithm SHA256).Hash.ToLowerInvariant()
      if ($ActualHash -ne $ExpectedHash) {
        throw "SHA256 checksum mismatch for $AssetName (expected $ExpectedHash, got $ActualHash)"
      }
      Write-Host "Verified SHA256 checksum."
    }
  } catch {
    if ($_.Exception.Message -like 'SHA256 checksum mismatch*') {
      throw
    }
    Write-Warning "Could not verify SHA256SUMS.txt ($($_.Exception.Message)); continuing."
  }

  New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
  $TargetExe = Join-Path $InstallDir 'credentials.exe'
  Copy-Item -Path $TempBin -Destination $TargetExe -Force

  # Provide `credentials-one` alias for both CMD and PowerShell without duplicating the binary.
  $AliasCmd = Join-Path $InstallDir 'credentials-one.cmd'
  Set-Content -Path $AliasCmd -Value "@echo off`r`n""%~dp0credentials.exe"" %*`r`n" -Encoding Ascii

  $UserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
  $PathEntries = @()
  if ($UserPath) {
    $PathEntries = $UserPath -split ';' | Where-Object { $_ -ne '' }
  }
  $AlreadyOnPath = $PathEntries | Where-Object { $_.TrimEnd('\') -ieq $InstallDir.TrimEnd('\') }
  if (-not $AlreadyOnPath) {
    $NewUserPath = if ($UserPath) { "$UserPath;$InstallDir" } else { $InstallDir }
    [Environment]::SetEnvironmentVariable('Path', $NewUserPath, 'User')
    Write-Host "Added $InstallDir to your User PATH."
  }
  if (($env:Path -split ';') -notcontains $InstallDir) {
    $env:Path = "$InstallDir;$env:Path"
  }

  Write-Host ""
  Write-Host "Installed credentials CLI to $TargetExe"
  & $TargetExe --version
  Write-Host "Open a new Windows CMD or PowerShell window and run: credentials --help"
} finally {
  Remove-Item -Path $TempDir -Recurse -Force -ErrorAction SilentlyContinue
}
