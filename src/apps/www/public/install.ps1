# CyberLedger Windows Host Installer (Windows 10 / 11 / Server 2019+)
# Hosted at https://www.cyberledger.dev/install.ps1
# Usage (Command Prompt or PowerShell — auto-prompts for Administrator UAC if needed):
#   powershell -NoProfile -ExecutionPolicy Bypass -Command "irm https://www.cyberledger.dev/install.ps1 | iex"
#   powershell -NoProfile -ExecutionPolicy Bypass -Command "& ([scriptblock]::Create((irm 'https://www.cyberledger.dev/install.ps1'))) -Pair"
#   powershell -NoProfile -ExecutionPolicy Bypass -Command "& ([scriptblock]::Create((irm 'https://www.cyberledger.dev/install.ps1'))) -Key 'cl_live_...'"

[CmdletBinding()]
param(
    [string]$Key = $env:CYBERLEDGER_API_KEY,
    [string]$ApiUrl = $(if ($env:CYBERLEDGER_API_URL) { $env:CYBERLEDGER_API_URL } else { "https://api.cyberledger.dev" }),
    [string]$Hostname = $(if ($env:CYBERLEDGER_HOSTNAME) { $env:CYBERLEDGER_HOSTNAME } else { $env:COMPUTERNAME }),
    [string]$Allowlist = $env:CYBERLEDGER_LOCAL_ALLOWLIST,
    [switch]$DryRun = ($env:CYBERLEDGER_DRY_RUN -eq "true"),
    [switch]$SkipFluentBit = ($env:CYBERLEDGER_SKIP_FLUENT_BIT -eq "true"),
    [string]$PackageSpec = $(if ($env:CYBERLEDGER_PACKAGE_SPEC) { $env:CYBERLEDGER_PACKAGE_SPEC } else { "cyberledger-agent" }),
    [string]$FluentBitVersion = $(if ($env:CYBERLEDGER_FLUENT_BIT_VERSION) { $env:CYBERLEDGER_FLUENT_BIT_VERSION } else { "5.2.1" }),
    [switch]$Pair,
    [switch]$Elevated
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

function Test-IsAdmin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function ConvertTo-PsSingleQuoted {
    param([string]$Value)
    if ($null -eq $Value) { return "''" }
    return "'" + $Value.Replace("'", "''") + "'"
}

if (-not (Test-IsAdmin)) {
    if ($Elevated) {
        Write-Host "Error: Administrator privileges are required to install CyberLedger." -ForegroundColor Red
        exit 1
    }
    Write-Host "Administrator privileges required - requesting Windows UAC elevation..." -ForegroundColor Cyan

    $elevateDir = Join-Path ([System.IO.Path]::GetTempPath()) ("cyberledger-uac-" + [Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $elevateDir -Force | Out-Null
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $logPath = Join-Path $elevateDir "install.log"
    $runnerPath = Join-Path $elevateDir "run.ps1"
    $scriptPath = $PSCommandPath

    try {
        if (-not $scriptPath -or -not (Test-Path $scriptPath)) {
            $scriptPath = Join-Path $elevateDir "install.ps1"
            $installerUrl = if ($env:CYBERLEDGER_INSTALLER_URL) { $env:CYBERLEDGER_INSTALLER_URL } else { "https://www.cyberledger.dev/install.ps1" }
            Invoke-WebRequest -Uri $installerUrl -OutFile $scriptPath -UseBasicParsing
        }

        $paramsLines = @(
            "`$ErrorActionPreference = 'Stop'",
            "Start-Transcript -Path " + (ConvertTo-PsSingleQuoted $logPath) + " -Force | Out-Null",
            "`$exitCode = 0",
            "try {",
            "    `$installParams = @{",
            "        ApiUrl = " + (ConvertTo-PsSingleQuoted $ApiUrl),
            "        Hostname = " + (ConvertTo-PsSingleQuoted $Hostname),
            "        PackageSpec = " + (ConvertTo-PsSingleQuoted $PackageSpec),
            "        FluentBitVersion = " + (ConvertTo-PsSingleQuoted $FluentBitVersion),
            "        Elevated = `$true",
            "    }"
        )
        if ($Key) { $paramsLines += "    `$installParams['Key'] = " + (ConvertTo-PsSingleQuoted $Key) }
        if ($Allowlist) { $paramsLines += "    `$installParams['Allowlist'] = " + (ConvertTo-PsSingleQuoted $Allowlist) }
        if ($DryRun) { $paramsLines += "    `$installParams['DryRun'] = `$true" }
        if ($SkipFluentBit) { $paramsLines += "    `$installParams['SkipFluentBit'] = `$true" }
        if ($Pair) { $paramsLines += "    `$installParams['Pair'] = `$true" }
        $paramsLines += @(
            "    & " + (ConvertTo-PsSingleQuoted $scriptPath) + " @installParams",
            "    if (`$LASTEXITCODE -and `$LASTEXITCODE -ne 0) { `$exitCode = `$LASTEXITCODE }",
            "} catch {",
            "    Write-Host (`$_.Exception.Message) -ForegroundColor Red",
            "    `$exitCode = 1",
            "} finally {",
            "    try { Stop-Transcript | Out-Null } catch {}",
            "}",
            "exit `$exitCode"
        )
        [System.IO.File]::WriteAllText($runnerPath, ($paramsLines -join "`r`n") + "`r`n", $utf8NoBom)

        $psExe = (Get-Process -Id $PID).Path
        if (-not $psExe) { $psExe = "powershell.exe" }
        try {
            $proc = Start-Process -FilePath $psExe -ArgumentList @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $runnerPath) -Verb RunAs -Wait -PassThru
        } catch {
            Write-Host "Elevation canceled. Re-run PowerShell as Administrator to install CyberLedger." -ForegroundColor Yellow
            exit 1
        }

        if (Test-Path $logPath) {
            $lines = Get-Content -Path $logPath -ErrorAction SilentlyContinue
            $inMetaBlock = $false
            foreach ($line in $lines) {
                if ($line.Trim([char]0xFEFF).Trim() -eq "**********************") {
                    $inMetaBlock = -not $inMetaBlock
                    continue
                }
                if (-not $inMetaBlock) {
                    Write-Host $line
                }
            }
        }

        # Refresh PATH in the caller's shell so 'cyberledger' is immediately usable
        $binDir = Join-Path (Join-Path $env:ProgramData "CyberLedger") "bin"
        if ((Test-Path $binDir) -and ($env:Path -notlike "*$binDir*")) {
            $env:Path = "$binDir;$env:Path"
        }
        exit $(if ($null -ne $proc.ExitCode) { $proc.ExitCode } else { 0 })
    } finally {
        if (Test-Path $elevateDir) {
            Remove-Item -Path $elevateDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

if ($Key -and -not $Key.StartsWith("cl_live_")) {
    Write-Host "Error: API key must start with 'cl_live_'." -ForegroundColor Red
    exit 1
}

$BaseDir = Join-Path $env:ProgramData "CyberLedger"
$VenvDir = Join-Path $BaseDir "venv"
$BinDir = Join-Path $BaseDir "bin"
$FlbDir = Join-Path $BaseDir "fluent-bit"
$FlbConfDir = Join-Path $FlbDir "conf"
$FlbStorageDir = Join-Path $BaseDir "flb-storage"
$LogsDir = Join-Path $BaseDir "logs"
$EnvFile = Join-Path $BaseDir "agent.env"
$AllowlistFile = Join-Path $BaseDir "allowlist.txt"
$TaskName = "CyberLedgerAgent"
$FlbServiceName = "CyberLedgerFluentBit"
$CR = [char]13
$LF = [char]10
$CRLF = "$CR$LF"

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("cyberledger-install-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null

function Invoke-Step {
    param(
        [Parameter(Mandatory = $true)][string]$Label,
        [Parameter(Mandatory = $true)][scriptblock]$Action
    )
    Write-Host ("  [*] " + $Label + "...") -ForegroundColor Cyan -NoNewline
    try {
        & $Action
        Write-Host ($CR + "  [ok] " + $Label + "    ") -ForegroundColor Green
    } catch {
        Write-Host ($CR + "  [fail] " + $Label + "  ") -ForegroundColor Red
        Write-Host ("       " + $_.Exception.Message) -ForegroundColor Red
        throw
    }
}

function Invoke-Native {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter(Mandatory = $true)][string[]]$Arguments,
        [Parameter(Mandatory = $true)][string]$FailMessage,
        [switch]$AllowFailure
    )
    # Run native tools with stderr captured so Windows PowerShell 5.1 does not turn
    # harmless stderr output into terminating errors, then check the real exit code.
    $prevPref = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $output = & $FilePath @Arguments 2>&1 | ForEach-Object { "$_" }
        $exitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevPref
    }
    if ($exitCode -ne 0 -and -not $AllowFailure) {
        $tail = ($output | Select-Object -Last 20) -join $LF
        throw ($FailMessage + " (exit code " + $exitCode + ")" + $LF + $tail)
    }
}

function Write-Utf8NoBom {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Content
    )
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Content, $utf8NoBom)
}

function Export-BundledAsset {
    param(
        [Parameter(Mandatory = $true)][string]$VenvPython,
        [Parameter(Mandatory = $true)][string]$AssetName,
        [Parameter(Mandatory = $true)][string]$Destination
    )
    $pyCode = "import sys; from pathlib import Path; from cyberledger_agent.setup_host import read_bundled_asset; Path(sys.argv[2]).write_bytes(read_bundled_asset(sys.argv[1]))"
    Invoke-Native -FilePath $VenvPython -Arguments @("-c", $pyCode, $AssetName, $Destination) -FailMessage ("Failed to extract bundled asset '" + $AssetName + "'.")
}

function Find-Python311 {
    $candidates = New-Object System.Collections.Generic.List[string]
    foreach ($cmdName in @("python", "python3")) {
        $found = Get-Command $cmdName -ErrorAction SilentlyContinue
        if ($found -and $found.Source -and ($found.Source -notlike "*WindowsApps*")) {
            $candidates.Add($found.Source)
        }
    }
    $pyLauncher = Get-Command "py" -ErrorAction SilentlyContinue
    if ($pyLauncher -and $pyLauncher.Source) {
        try {
            $pyPath = (& $pyLauncher.Source -3 -c "import sys; print(sys.executable)" 2>$null).Trim()
            if ($pyPath -and ($pyPath -notlike "*WindowsApps*") -and (Test-Path $pyPath)) {
                $candidates.Add($pyPath)
            }
        } catch {}
    }
    $commonPatterns = @(
        "C:\Program Files\Python313\python.exe",
        "C:\Program Files\Python312\python.exe",
        "C:\Program Files\Python311\python.exe",
        (Join-Path $env:LOCALAPPDATA "Programs\Python\Python313\python.exe"),
        (Join-Path $env:LOCALAPPDATA "Programs\Python\Python312\python.exe"),
        (Join-Path $env:LOCALAPPDATA "Programs\Python\Python311\python.exe")
    )
    foreach ($p in $commonPatterns) {
        if ($p -and (Test-Path $p)) {
            $candidates.Add($p)
        }
    }

    foreach ($exe in ($candidates | Select-Object -Unique)) {
        try {
            & $exe -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" 2>$null
            if ($LASTEXITCODE -eq 0) {
                return $exe
            }
        } catch {}
    }
    return $null
}

Write-Host ""
Write-Host "CyberLedger " -ForegroundColor Cyan -NoNewline
Write-Host "Windows Host Installer" -ForegroundColor DarkGray
Write-Host ""

$script:PythonExe = $null

try {
    Invoke-Step "Checking Python 3.11+ prerequisite" {
        $script:PythonExe = Find-Python311
        if (-not $script:PythonExe) {
            $winget = Get-Command "winget" -ErrorAction SilentlyContinue
            if ($winget) {
                & $winget.Source install -e --id Python.Python.3.12 --scope machine --silent --accept-package-agreements --accept-source-agreements | Out-Null
                $script:PythonExe = Find-Python311
            }
        }
        if (-not $script:PythonExe) {
            throw "Python 3.11+ is required. Install it from https://www.python.org/downloads/windows/ (check 'Add python.exe to PATH') and re-run."
        }
    }

    Invoke-Step "Preparing directories and ACLs" {
        foreach ($dir in @($BaseDir, $BinDir, $FlbDir, $FlbConfDir, $FlbStorageDir, $LogsDir)) {
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
        }
        # Universal SIDs: *S-1-5-18 (SYSTEM), *S-1-5-32-544 (Administrators), *S-1-5-32-545 (Users)
        # Allow Users read/execute so non-elevated shells can invoke cyberledger CLI, while agent.env stays admin/SYSTEM-only.
        & icacls.exe $BaseDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)RX" | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "Failed to apply ACLs on $BaseDir"
        }
    }

    Invoke-Step "Installing cyberledger-agent from PyPI" {
        # Stop any running agent task so Windows does not lock venv binaries during upgrade
        try { Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue } catch {}
        $venvPython = Join-Path $VenvDir "Scripts\python.exe"
        if (-not (Test-Path $venvPython)) {
            Invoke-Native -FilePath $script:PythonExe -Arguments @("-m", "venv", $VenvDir) -FailMessage "Failed to create Python virtual environment."
        }
        # Always go through python -m pip: pip.exe cannot replace itself on Windows.
        Invoke-Native -FilePath $venvPython -Arguments @("-m", "pip", "install", "--quiet", "--disable-pip-version-check", "--upgrade", "pip") -FailMessage "pip self-upgrade failed." -AllowFailure
        Invoke-Native -FilePath $venvPython -Arguments @("-m", "pip", "install", "--quiet", "--disable-pip-version-check", "--upgrade", $PackageSpec) -FailMessage "pip install failed for $PackageSpec."

        $cliExe = Join-Path $VenvDir "Scripts\cyberledger.exe"
        $agentExe = Join-Path $VenvDir "Scripts\cyberledger-agent.exe"
        Write-Utf8NoBom -Path (Join-Path $BinDir "cyberledger.cmd") -Content ('@echo off' + $CRLF + '"' + $cliExe + '" %*' + $CRLF)
        Write-Utf8NoBom -Path (Join-Path $BinDir "cyberledger-agent.cmd") -Content ('@echo off' + $CRLF + '"' + $agentExe + '" %*' + $CRLF)

        $machinePath = [Environment]::GetEnvironmentVariable("Path", "Machine")
        $entries = @()
        if ($machinePath) {
            $entries = $machinePath.Split(";") | Where-Object { $_ -and $_.Trim() -ne "" }
        }
        if (-not ($entries | Where-Object { $_.TrimEnd("\") -ieq $BinDir.TrimEnd("\") })) {
            $newMachinePath = ($entries + $BinDir) -join ";"
            [Environment]::SetEnvironmentVariable("Path", $newMachinePath, "Machine")
        }
        if ($env:Path -notlike "*$BinDir*") {
            $env:Path = "$BinDir;$env:Path"
        }
    }

    Invoke-Step "Configuring Windows Defender Firewall agent task" {
        $venvPython = Join-Path $VenvDir "Scripts\python.exe"
        if (-not (Test-Path $AllowlistFile)) {
            Export-BundledAsset -VenvPython $venvPython -AssetName "allowlist.txt.example" -Destination $AllowlistFile
        }

        if ($Key) {
            $dryRunVal = if ($DryRun) { "true" } else { "false" }
            $envLines = @(
                "CYBERLEDGER_API_URL=$ApiUrl",
                "CYBERLEDGER_API_KEY=$Key",
                "CYBERLEDGER_HOSTNAME=$Hostname",
                "CYBERLEDGER_FIREWALL_BACKEND=windows_firewall",
                "CYBERLEDGER_DRY_RUN=$dryRunVal",
                "CYBERLEDGER_USE_SUDO=false",
                "CYBERLEDGER_ALLOWLIST_FILE=$AllowlistFile",
                "CYBERLEDGER_LOCAL_ALLOWLIST=$Allowlist",
                "CYBERLEDGER_FLUENT_RELAY_ENABLED=true",
                "CYBERLEDGER_FLUENT_RELAY_PORT=24224"
            )
            Write-Utf8NoBom -Path $EnvFile -Content (($envLines -join $LF) + $LF)
        }

        if (Test-Path $EnvFile) {
            & icacls.exe $EnvFile /inheritance:r /grant:r "*S-1-5-18:F" "*S-1-5-32-544:F" | Out-Null
            if ($LASTEXITCODE -ne 0) {
                throw "Failed to apply ACLs on $EnvFile"
            }
        }

        $taskArgs = '-m cyberledger_agent --env-file "' + $EnvFile + '"'
        $action = New-ScheduledTaskAction -Execute $venvPython -Argument $taskArgs -WorkingDirectory $BaseDir
        $trigger = New-ScheduledTaskTrigger -AtStartup
        $principal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest
        $settingsParams = @{
            AllowStartIfOnBatteries    = $true
            DontStopIfGoingOnBatteries = $true
            StartWhenAvailable         = $true
            RestartCount               = 999
            RestartInterval            = (New-TimeSpan -Minutes 1)
            ExecutionTimeLimit         = [TimeSpan]::Zero
            MultipleInstances          = "IgnoreNew"
        }
        $settings = New-ScheduledTaskSettingsSet @settingsParams

        $registerParams = @{
            TaskName    = $TaskName
            Action      = $action
            Trigger     = $trigger
            Principal   = $principal
            Settings    = $settings
            Description = "CyberLedger zero-inbound SOAR Windows Firewall responder agent"
            Force       = $true
        }
        Register-ScheduledTask @registerParams | Out-Null

        if (Test-Path $EnvFile) {
            try { Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue } catch {}
            Start-ScheduledTask -TaskName $TaskName
        }
    }

    if (-not $SkipFluentBit) {
        Invoke-Step "Installing and configuring Fluent Bit collectors" {
            # Enable Windows Defender Firewall dropped-packet logging so pfirewall.log populates
            & netsh.exe advfirewall set allprofiles logging filename "%systemroot%\system32\LogFiles\Firewall\pfirewall.log" | Out-Null
            & netsh.exe advfirewall set allprofiles logging droppedconnections enable | Out-Null
            & netsh.exe advfirewall set allprofiles logging maxfilesize 16384 | Out-Null

            $flbExe = Join-Path $FlbDir "bin\fluent-bit.exe"
            if (-not (Test-Path $flbExe)) {
                $flbUrl = "https://packages.fluentbit.io/windows/fluent-bit-$FluentBitVersion-win64.zip"
                $flbZip = Join-Path $TmpDir "fluent-bit.zip"
                $flbExtract = Join-Path $TmpDir "flb-extract"
                Invoke-WebRequest -Uri $flbUrl -OutFile $flbZip -UseBasicParsing
                Expand-Archive -Path $flbZip -DestinationPath $flbExtract -Force
                $foundFlb = Get-ChildItem -Path $flbExtract -Filter "fluent-bit.exe" -Recurse | Select-Object -First 1
                if (-not $foundFlb) {
                    throw "fluent-bit.exe not found inside downloaded archive."
                }
                $flbSourceRoot = $foundFlb.Directory.Parent.FullName
                Copy-Item -Path (Join-Path $flbSourceRoot "*") -Destination $FlbDir -Recurse -Force
            }

            if (-not (Test-Path $flbExe)) {
                throw "Fluent Bit binary not found at $flbExe"
            }

            $venvPython = Join-Path $VenvDir "Scripts\python.exe"
            $dstWinConf = Join-Path $FlbConfDir "fluent-bit-windows.conf"
            $dstParsers = Join-Path $FlbConfDir "parsers.conf"
            Export-BundledAsset -VenvPython $venvPython -AssetName "fluent-bit-windows.conf" -Destination $dstWinConf
            Export-BundledAsset -VenvPython $venvPython -AssetName "parsers.conf" -Destination $dstParsers

            $existingSvc = Get-Service -Name $FlbServiceName -ErrorAction SilentlyContinue
            if ($existingSvc) {
                if ($existingSvc.Status -ne "Stopped") {
                    Stop-Service -Name $FlbServiceName -Force -ErrorAction SilentlyContinue
                }
                & sc.exe delete $FlbServiceName | Out-Null
                Start-Sleep -Seconds 1
            }

            $binPathArg = '"' + $flbExe + '" -c "' + $dstWinConf + '" -w "' + $FlbConfDir + '"'
            $newSvcParams = @{
                Name           = $FlbServiceName
                BinaryPathName = $binPathArg
                DisplayName    = "CyberLedger Fluent Bit Collector"
                Description    = "Ships Windows Defender Firewall and Security Event Log telemetry to CyberLedger."
                StartupType    = "Automatic"
            }
            New-Service @newSvcParams | Out-Null
            & sc.exe failure $FlbServiceName reset= 86400 actions= restart/5000/restart/15000/restart/30000 | Out-Null
            Start-Service -Name $FlbServiceName
        }
    } else {
        Write-Host "  [-] Skipping Fluent Bit (-SkipFluentBit)" -ForegroundColor Yellow
    }

    Write-Host ""
    if ($Key) {
        Write-Host "CyberLedger installed and running!" -ForegroundColor Green
        Write-Host "  Verify health:   cyberledger status" -ForegroundColor DarkGray
        Write-Host "  Send test event: cyberledger test" -ForegroundColor DarkGray
        Write-Host "  Agent task:      Get-ScheduledTask -TaskName $TaskName" -ForegroundColor DarkGray
    } elseif ($Pair) {
        Write-Host "CyberLedger installed! Starting browser pairing..." -ForegroundColor Green
        Write-Host ""
        $cliExe = Join-Path $VenvDir "Scripts\cyberledger.exe"
        $authArgs = @("auth", "--api-url", $ApiUrl, "--hostname", $Hostname)
        if ($Allowlist) { $authArgs += @("--allowlist", $Allowlist) }
        if ($DryRun) { $authArgs += "--dry-run" }
        & $cliExe @authArgs
        if ($LASTEXITCODE -ne 0) {
            throw "Host pairing failed (exit code $LASTEXITCODE)."
        }
    } else {
        Write-Host "CyberLedger installed!" -ForegroundColor Green
        Write-Host "  Next step - pair this host in your browser (in Administrator PowerShell):"
        Write-Host "  cyberledger auth" -ForegroundColor Cyan
    }
} finally {
    if (Test-Path $TmpDir) {
        Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
