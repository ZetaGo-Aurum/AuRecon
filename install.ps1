# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
<#
.SYNOPSIS
Installs AuRecon on Windows 10 or newer, only for you, without administrator rights.

.DESCRIPTION
    irm https://zetago-aurum.github.io/AuRecon/install.ps1 | iex

The newest release goes to %LOCALAPPDATA%\Programs\AuRecon, and that folder to your PATH.
Python is part of it. Run the same line again to update.

To remove AuRecon (settings and history stay), save the script and run:

    powershell -ExecutionPolicy Bypass -File install.ps1 -Uninstall

$env:AURECON_LANG = 'id' gives these messages in Indonesian.
#>
param([switch]$Uninstall)

# A block of its own, so that nothing here leaks into the terminal that runs it.
& {
    param([bool]$Remove, [string]$Here)

    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue' # the bar makes downloads many times slower
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $repo = if ($env:AURECON_REPO) { $env:AURECON_REPO } else { 'https://github.com/ZetaGo-Aurum/AuRecon' }
    $app = Join-Path $env:LOCALAPPDATA 'Programs\AuRecon'
    $indonesian = $env:AURECON_LANG -like 'id*'

    function Text([string]$English, [string]$Local) { if ($indonesian) { $Local } else { $English } }

    function Say([string]$English, [string]$Local) {
        Write-Host 'Au ' -ForegroundColor Yellow -NoNewline
        Write-Host (Text $English $Local)
    }

    function Get-File([string]$Address, [string]$Path) {
        try {
            Invoke-WebRequest -Uri $Address -OutFile $Path -UseBasicParsing
            $true
        } catch { $false }
    }

    function Set-Path([bool]$Wanted) {
        # The raw value: variables in it must be written back as they were.
        $key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment')
        $old = [string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
        $parts = @($old -split ';' | Where-Object { $_ -and $_.TrimEnd('\') -ne $app })
        if ($Wanted) { $parts += $app }
        $new = $parts -join ';'
        if ($new -ne $old) {
            $key.SetValue('Path', $new, 'ExpandString')
            # Setting and removing any variable tells the running desktop about the change.
            [Environment]::SetEnvironmentVariable('AURECON_NEWS', '1', 'User')
            [Environment]::SetEnvironmentVariable('AURECON_NEWS', $null, 'User')
        }
        $key.Close()
        if ($Wanted -and ($env:Path -split ';') -notcontains $app) { $env:Path = "$app;$env:Path" }
    }

    function Remove-Old {
        if (Test-Path $app) {
            try { Remove-Item $app -Recurse -Force } catch {
                throw (Text "AuRecon is still running. Close it, then try again. ($_)" "AuRecon masih berjalan. Tutup dulu, lalu coba lagi. ($_)")
            }
        }
    }

    function Find-Python {
        $ErrorActionPreference = 'Continue'
        foreach ($name in 'python', 'python3', 'py') {
            $found = Get-Command $name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($found) {
                & $found.Source -c 'import sys; sys.exit(sys.version_info < (3, 10))' 2>&1 | Out-Null
                if ($LASTEXITCODE -eq 0) { return $found.Source }
            }
        }
    }

    function Install-Source([string]$Folder) {
        $python = Find-Python
        if (-not $python) {
            throw (Text 'There is no finished package yet and no Python 3.10 or newer to build one. Get Python: winget install Python.Python.3.14' `
                    'Belum ada paket siap pakai dan tidak ada Python 3.10 atau lebih baru untuk membangunnya. Pasang Python: winget install Python.Python.3.14')
        }
        Say 'Installing from the source code; the slower stand-in in Python replaces the native engine.' `
            'Memasang dari kode sumber; mesin native diganti pengganti dalam Python yang lebih lambat.'
        $code = if ($Folder -and (Test-Path (Join-Path $Folder 'pyproject.toml'))) { $Folder } else { "$repo/archive/refs/heads/main.zip" }
        Remove-Old
        & $python -m venv "$app\venv"
        if ($LASTEXITCODE -eq 0) { & "$app\venv\Scripts\python.exe" -m pip install --quiet --disable-pip-version-check $code }
        if ($LASTEXITCODE -ne 0) { throw (Text 'pip could not install it.' 'pip gagal memasangnya.') }
        Set-Content "$app\aurecon.cmd" '@"%~dp0venv\Scripts\aurecon.exe" %*' -Encoding ascii
    }

    if ($Remove) {
        if (-not (Test-Path $app)) { throw (Text 'AuRecon is not installed.' 'AuRecon tidak terpasang.') }
        Remove-Old
        Set-Path $false
        Say 'Removed. Settings and history are still in %LOCALAPPDATA%\aurecon.' 'Terhapus. Pengaturan dan riwayat masih ada di %LOCALAPPDATA%\aurecon.'
        return
    }

    Say 'Installing AuRecon' 'Memasang AuRecon'
    $work = Join-Path ([IO.Path]::GetTempPath()) "aurecon-$([Guid]::NewGuid().ToString('N'))"
    New-Item -ItemType Directory $work | Out-Null
    try {
        if ([Environment]::Is64BitOperatingSystem -and (Get-File "$repo/releases/latest/download/SHA256SUMS" "$work\sums")) {
            $line = Get-Content "$work\sums" | Where-Object { $_ -match '^([0-9a-f]{64})  (aurecon-[\w.]+-windows-x86_64\.zip)$' } | Select-Object -First 1
            if (-not $line) { throw (Text 'The newest release has no package for Windows.' 'Rilis terbaru tidak punya paket untuk Windows.') }
            $hash, $name = $line -split '  '
            Say "Fetching $name" "Mengunduh $name"
            if (-not (Get-File "$repo/releases/latest/download/$name" "$work\$name")) { throw (Text 'Download failed.' 'Unduhan gagal.') }
            if ((Get-FileHash "$work\$name" -Algorithm SHA256).Hash -ne $hash) {
                throw (Text "$name is damaged: its checksum is wrong." "$name rusak: checksum tidak cocok.")
            }
            Add-Type -AssemblyName System.IO.Compression.FileSystem
            [IO.Compression.ZipFile]::ExtractToDirectory("$work\$name", "$work\new")
            Remove-Old
            New-Item -ItemType Directory (Split-Path $app) -Force | Out-Null
            Move-Item (Get-ChildItem "$work\new" -Directory | Select-Object -First 1).FullName $app
        } else {
            Install-Source $Here
        }
    } finally {
        Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
    }
    Set-Path $true
    Say 'Ready. Type: aurecon' 'Siap. Ketik: aurecon'
} $Uninstall.IsPresent $PSScriptRoot
