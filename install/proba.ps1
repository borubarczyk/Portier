# Próba w CI: prawdziwy serwer, prawdziwy instalator i zadanie w Harmonogramie, dwa razy z rzędu.
$ErrorActionPreference = 'Stop'
$v = 'e' * 40
New-Item -ItemType Directory -Force dl | Out-Null
go build -ldflags "-X portier/internal/proto.Version=$v" -o dl/portier-windows-amd64.exe ./cmd/portier
if ($LASTEXITCODE) { throw 'budowanie' }
$env:PORTIER_DATA = "$env:RUNNER_TEMP\dane"; $env:PORTIER_DL = "$PWD\dl"; $env:PORTIER_TOKEN = 'token-proby'; $env:PORTIER_PASSWORD = 'haslo-startowe'
$env:PORTIER_MFA = 'optional'; $env:PORTIER_SYSLOG = 'off'; $env:PORTIER_NETFLOW = 'off'; $env:PORTIER_BACKUP = '0'
$srv = Start-Process -PassThru -NoNewWindow "$PWD\dl\portier-windows-amd64.exe" server
Start-Sleep 5
$u = 'http://127.0.0.1:8099'
Invoke-RestMethod "$u/api/login" -Method Post -ContentType 'application/json' -Body '{"User":"admin","Password":"haslo-startowe"}' -SessionVariable s | Out-Null
foreach ($i in 1, 2) {
  $from = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
  if ($i -eq 1) { # dokładnie to polecenie, które daje panel
    powershell -NoProfile -ExecutionPolicy Bypass -Command "& ([scriptblock]::Create((irm $u/dl/install.ps1))) -Url $u -Token token-proby -Name proba"
  } else {
    Invoke-WebRequest -UseBasicParsing "$u/dl/install.ps1" -OutFile "$env:RUNNER_TEMP\install.ps1"
    powershell -NoProfile -ExecutionPolicy Bypass -File "$env:RUNNER_TEMP\install.ps1" -Url $u -Token token-proby -Name proba
  }
  if ($LASTEXITCODE) { throw "instalator, przebieg $i" }
  $a = $null
  foreach ($n in 1..20) {
    Start-Sleep 2
    $a = (Invoke-RestMethod "$u/api/sources" -WebSession $s).agents | Where-Object { $_.name -eq 'proba' -and $_.last -gt ($from + 3000) }
    if ($a) { break }
  }
  if (-not $a -or $a.version -ne $v -or $a.update -ne 'self') { throw "przebieg ${i}: agent się nie zgłosił albo nie umie się aktualizować: $($a | ConvertTo-Json -Compress)" }
  $n = @(Get-Process -Name 'portier*' | Where-Object { $_.Path -like "$env:ProgramFiles\Portier\*" }).Count
  if ($n -ne 1) { throw "przebieg ${i}: działa $n agentów zamiast jednego" }
  Write-Host "Przebieg ${i}: $($a | ConvertTo-Json -Compress)"
}
$p = (Invoke-RestMethod "$u/api/ports" -WebSession $s | ConvertTo-Json -Depth 6 -Compress)
Write-Host $p.Substring(0, [Math]::Min(600, $p.Length))
Stop-ScheduledTask -TaskName 'Portier agent'
Stop-Process -Id $srv.Id
