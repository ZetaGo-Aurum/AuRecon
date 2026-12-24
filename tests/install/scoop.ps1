# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
#
#   tests/install/scoop.ps1 MANIFEST
#
# Installs, checks and removes AuRecon with Scoop, which it installs first.
param([string]$Manifest)

$ErrorActionPreference = 'Stop'
if (-not (Get-Command scoop -ErrorAction SilentlyContinue)) { Invoke-RestMethod https://get.scoop.sh | Invoke-Expression }
$env:Path = "$env:USERPROFILE\scoop\shims;$env:Path"
scoop install $Manifest
if ((Get-Command aurecon).Source -notlike "$env:USERPROFILE\scoop\*") { throw 'Scoop did not install it' }
& "$env:ProgramFiles\Git\bin\bash.exe" tests/install/check.sh 8790
if ($LASTEXITCODE) { exit 1 }
scoop uninstall aurecon
if (Get-Command aurecon -ErrorAction SilentlyContinue) { throw 'still there' }
