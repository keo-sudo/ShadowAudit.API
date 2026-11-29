# Revisa los dispositivos de TU red wifi con la API (sin claves dentro del archivo).
# Uso: powershell -ExecutionPolicy Bypass -File .\scripts\Check-Devices.ps1
# Credenciales: variables SHADOWAUDIT_EMAIL y SHADOWAUDIT_PASS, o las pide en pantalla.
# Lista del router (opcional): pega la tabla de dispositivos conectados de tu router en
#   $HOME\shadowaudit-router.txt (o usa -RouterFile otra_ruta). Aporta nombres y los aparatos dormidos.
# -GuardarConocidos guarda las MAC actuales como conocidas (hazlo solo si TODOS los aparatos son tuyos).
param([string]$Api = "http://localhost:8080", [switch]$GuardarConocidos,
      [string]$RouterFile = (Join-Path $HOME "shadowaudit-router.txt"))
$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Web.Extensions

$email = if ($env:SHADOWAUDIT_EMAIL) { $env:SHADOWAUDIT_EMAIL } else { Read-Host "Correo" }
$pass = if ($env:SHADOWAUDIT_PASS) { $env:SHADOWAUDIT_PASS } else {
  [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR((Read-Host "Clave" -AsSecureString)))
}

# 1) Mi red y mi propia PC
$cfg = Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway } | Select-Object -First 1
$myIp = $cfg.IPv4Address.IPAddress
$myMac = $cfg.NetAdapter.LinkLayerAddress
$base = ($myIp -split '\.')[0..2] -join '.'

# 2) Despertar dispositivos: dos barridos de ping
foreach ($round in 1..2) {
  $tasks = 1..254 | ForEach-Object { (New-Object Net.NetworkInformation.Ping).SendPingAsync("$base.$_", 500) }
  try { [void][Threading.Tasks.Task]::WaitAll($tasks) } catch { }
  Start-Sleep -Seconds 1
}

# 3) arp -a mas mi PC (arp no lista la propia). Solo ASCII para evitar problemas de codificacion.
$arp = [string]::Join("`n", @(arp -a))
$arp += "`n  $myIp  $myMac  propio"
$arp = $arp -replace '[^\x20-\x7E\r\n]', '?'

# 4) Pedir el nombre a cada equipo: DNS inverso y nbtstat (nbtstat solo responde en PCs Windows)
$ips = @([regex]::Matches($arp, '(?m)^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+[0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5}') |
  ForEach-Object { $_.Groups[1].Value } | Where-Object { $_.StartsWith("$base.") } | Select-Object -Unique)
$dns = @{}; $jobs = @{}; $names = @{}
foreach ($ip in $ips) { $dns[$ip] = [Net.Dns]::GetHostEntryAsync($ip) }
foreach ($ip in $ips) { $jobs[$ip] = Start-Job -ScriptBlock { param($a) nbtstat -A $a } -ArgumentList $ip }
if ($jobs.Count -gt 0) { [void](Wait-Job -Job @($jobs.Values) -Timeout 10) }
foreach ($ip in $ips) {
  $out = Receive-Job -Job $jobs[$ip] -ErrorAction SilentlyContinue
  $m = [regex]::Match(($out -join "`n"), '(?m)^\s*(\S+)\s+<00>\s+UNIQUE')
  Remove-Job -Job $jobs[$ip] -Force -ErrorAction SilentlyContinue
  $n = if ($m.Success) { $m.Groups[1].Value } elseif ($dns[$ip].Status -eq 'RanToCompletion') { $dns[$ip].Result.HostName } else { $null }
  if ($n) { $names[$ip] = $n }
}

# 5) Lista del router (opcional) y MAC conocidas (opcional)
$routerText = ""
if (Test-Path $RouterFile) { $routerText = Get-Content $RouterFile -Raw -Encoding UTF8 }
$knownFile = Join-Path $HOME "shadowaudit-conocidos.txt"
[string[]]$known = @()
if (Test-Path $knownFile) { $known = @(Get-Content $knownFile | Where-Object { $_.Trim() }) }

# 6) API
$login = Invoke-RestMethod -Method Post -Uri "$Api/api/auth/login" -ContentType 'application/json' -Body (@{ email = $email; password = $pass } | ConvertTo-Json)
$h = @{ Authorization = "Bearer $($login.token)" }
$json = (New-Object System.Web.Script.Serialization.JavaScriptSerializer).Serialize(@{ output = $arp; knownMacs = $known; routerList = $routerText; names = $names })
try {
  $r = Invoke-RestMethod -Method Post -Uri "$Api/api/network/devices" -Headers $h -ContentType 'application/json; charset=utf-8' -Body ([Text.Encoding]::UTF8.GetBytes($json))
} catch {
  $sr = New-Object IO.StreamReader($_.Exception.Response.GetResponseStream())
  Write-Host "Error: $($sr.ReadToEnd())" -ForegroundColor Red
  return
}
$res = $r.result

"risk=$($res.risk) total=$($res.total) desconocidos=$($res.unknown)"
$res.devices | ForEach-Object {
  [pscustomobject]@{
    ip = $_.ip
    nombre = $_.name
    tipo = $_.kind
    fabricante = if ($_.vendor) { $_.vendor } elseif ($_.privateMac) { "(MAC privada)" } else { "" }
    origen = $_.source
    conocido = $_.known
    mi_pc = ($_.ip -eq $myIp)
  }
} | Format-Table -AutoSize -Wrap
"Consejos: $($res.advice)"
if (-not $routerText) { "Para ver tambien los celulares: pega la tabla de dispositivos conectados de tu router en $RouterFile y vuelve a correr el script." }

if ($GuardarConocidos) {
  $res.devices | ForEach-Object { $_.mac } | Set-Content $knownFile
  "Guardadas $($res.total) MAC como conocidas en $knownFile"
}