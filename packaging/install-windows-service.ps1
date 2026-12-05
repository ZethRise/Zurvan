#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Install, manage, or remove Zurvan as a background Windows SYSTEM service/task (NSSM-free).

.DESCRIPTION
    Registers Zurvan to start automatically at boot as NT AUTHORITY\SYSTEM with highest privileges,
    enabling unattended always-on Wintun TUN or local proxy gateway mode without third-party wrappers.

.EXAMPLE
    .\install-windows-service.ps1 -Action Install -ConfigPath "C:\ProgramData\Zurvan\config.toml"
    .\install-windows-service.ps1 -Action Status
    .\install-windows-service.ps1 -Action Uninstall
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [ValidateSet("Install", "Uninstall", "Start", "Stop", "Status")]
    [string]$Action = "Install",

    [Parameter(Mandatory = $false)]
    [string]$TaskName = "ZurvanProxyCore",

    [Parameter(Mandatory = $false)]
    [string]$BinaryPath = "$PSScriptRoot\zurvan.exe",

    [Parameter(Mandatory = $false)]
    [string]$ConfigPath = "$env:ProgramData\Zurvan\config.toml",

    [Parameter(Mandatory = $false)]
    [switch]$EnableTun
)

$ErrorActionPreference = "Stop"

switch ($Action) {
    "Install" {
        if (-not (Test-Path -LiteralPath $BinaryPath)) {
            throw "zurvan.exe not found at '$BinaryPath'. Pass -BinaryPath to specify its location."
        }
        $BinaryFull = (Resolve-Path -LiteralPath $BinaryPath).Path
        $BinaryDir = Split-Path -Parent $BinaryFull

        if ($EnableTun -and -not (Test-Path -LiteralPath (Join-Path $BinaryDir "wintun.dll"))) {
            Write-Warning "wintun.dll was not found next to '$BinaryFull'. Place official signed wintun.dll there for TUN mode."
        }
        if (-not (Test-Path -LiteralPath $ConfigPath)) {
            Write-Warning "Config file '$ConfigPath' does not exist yet. Create it before starting the service."
        }

        $Args = "run -c `"$ConfigPath`""
        if ($EnableTun) {
            $Args += " --tun"
        }

        $TaskAction = New-ScheduledTaskAction -Execute $BinaryFull -Argument $Args -WorkingDirectory $BinaryDir
        $TaskTrigger = New-ScheduledTaskTrigger -AtStartup
        $TaskPrincipal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest
        $TaskSettings = New-ScheduledTaskSettingsSet `
            -AllowStartIfOnBatteries `
            -DontStopIfGoingOnBatteries `
            -ExecutionTimeLimit ([TimeSpan]::Zero) `
            -RestartCount 3 `
            -RestartInterval (New-TimeSpan -Minutes 1) `
            -MultipleInstances IgnoreNew

        if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
            Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        }

        Register-ScheduledTask `
            -TaskName $TaskName `
            -Action $TaskAction `
            -Trigger $TaskTrigger `
            -Principal $TaskPrincipal `
            -Settings $TaskSettings `
            -Description "Zurvan High-Performance Rust Proxy Core" | Out-Null

        Write-Host "Installed Zurvan background service task '$TaskName' ($BinaryFull $Args)." -ForegroundColor Green
        Write-Host "Run '.\install-windows-service.ps1 -Action Start' to start it immediately."
    }
    "Start" {
        Start-ScheduledTask -TaskName $TaskName
        Write-Host "Started '$TaskName'." -ForegroundColor Green
    }
    "Stop" {
        Stop-ScheduledTask -TaskName $TaskName
        Write-Host "Stopped '$TaskName'." -ForegroundColor Yellow
    }
    "Status" {
        $Task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        if (-not $Task) {
            Write-Host "Task '$TaskName' is not installed." -ForegroundColor Yellow
        } else {
            $Info = Get-ScheduledTaskInfo -TaskName $TaskName
            [PSCustomObject]@{
                TaskName       = $Task.TaskName
                State          = $Task.State
                LastRunTime    = $Info.LastRunTime
                LastTaskResult = $Info.LastTaskResult
            } | Format-List
        }
    }
    "Uninstall" {
        if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
            Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
            Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
            Write-Host "Removed Zurvan background service task '$TaskName'." -ForegroundColor Green
        } else {
            Write-Host "Task '$TaskName' is not installed." -ForegroundColor Yellow
        }
    }
}
