# Installs Gmail Hub for the current user (Windows) and starts the setup wizard.
$ErrorActionPreference = "Stop"
$source = if ($env:GMAIL_HUB_SOURCE) { $env:GMAIL_HUB_SOURCE } else { "https://github.com/ryagnaguru/gmail-hub/archive/refs/tags/v0.4.0.tar.gz" }

if (-not (Get-Command uv -ErrorAction SilentlyContinue)) {
  Write-Host "Installing uv (Python package manager)..."
  Invoke-RestMethod https://astral.sh/uv/install.ps1 | Invoke-Expression
  $env:Path = "$env:USERPROFILE\.local\bin;$env:Path"
}
uv tool install --force --python ">=3.11" $source
if ($LASTEXITCODE -ne 0) { throw "install failed" }
$bin = uv tool dir --bin
$env:Path = "$bin;$env:Path"
if ($env:GMAIL_HUB_NO_SETUP) { Write-Host "Installed. To finish, run: $bin\gmail-hub.exe setup" }
else { & "$bin\gmail-hub.exe" setup }
