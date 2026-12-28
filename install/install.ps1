# Bez polskich znakow: Windows PowerShell czyta plik w swoim kodowaniu i bierze niektore z nich za cudzyslow.
# Instaluje agenta Portier jako zadanie uruchamiane przy starcie systemu.
param([Parameter(Mandatory)][string]$Url, [Parameter(Mandatory)][string]$Token, [string]$Name = $env:COMPUTERNAME, [string]$Lang = 'pl')
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { throw $(if ($Lang -eq 'en') { 'Run PowerShell as administrator' } else { 'Uruchom PowerShell jako administrator' }) }
$dir = Join-Path $env:ProgramFiles 'Portier'
New-Item -ItemType Directory -Force $dir | Out-Null
if (Get-ScheduledTask -TaskName 'Portier agent' -ErrorAction SilentlyContinue) {
  Stop-ScheduledTask -TaskName 'Portier agent'
  Start-Sleep 2
}
$exe = Join-Path $dir 'portier.exe'
# takze nowsza wersja uruchomiona przez te zainstalowana
Get-Process -Name 'portier*' -ErrorAction SilentlyContinue | Where-Object { $_.Path -like "$dir\*" } | Stop-Process -Force
Start-Sleep 1
Invoke-WebRequest -UseBasicParsing "$Url/dl/portier-windows-amd64.exe" -OutFile $exe
# Token czyta tylko SYSTEM i administratorzy
$cfg = Join-Path $dir 'agent.cmd'
Set-Content -Encoding ASCII $cfg "@echo off`r`nset PORTIER_URL=$Url`r`nset PORTIER_TOKEN=$Token`r`nset PORTIER_NAME=$Name`r`n`"$exe`" agent"
icacls $cfg /inheritance:r /grant '*S-1-5-18:F' '*S-1-5-32-544:F' | Out-Null
$action = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument "/c `"`"$cfg`"`""
$trigger = New-ScheduledTaskTrigger -AtStartup
$set = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
$who = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -Force -TaskName 'Portier agent' -Action $action -Trigger $trigger -Settings $set -Principal $who | Out-Null
Start-ScheduledTask -TaskName 'Portier agent'
# Bez tego Windows nie zapisuje nieudanych logowan (GUID dziala w kazdej wersji jezykowej)
auditpol /set /subcategory:"{0CCE9215-69AE-11D9-BED3-505054503030}" /failure:enable | Out-Null
Write-Host $(if ($Lang -eq 'en') { 'Done. The agent runs as the task "Portier agent".' } else { 'Gotowe. Agent pracuje jako zadanie "Portier agent".' })
