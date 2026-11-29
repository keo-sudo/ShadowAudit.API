# Revisa los dispositivos de TU red wifi con la API (sin claves dentro del archivo).
# Uso: powershell -ExecutionPolicy Bypass -File .\scripts\Check-Devices.ps1
# Credenciales: variables SHADOWAUDIT_EMAIL y SHADOWAUDIT_PASS, o las pide en pantalla.
# -GuardarConocidos guarda las MAC actuales como conocidas (hazlo solo si TODOS los aparatos son tuyos).
param([string]$Api = "http://localhost:8080", [switch]$GuardarConocidos)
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

# 4) MAC conocidas (archivo local opcional, una por linea)
$knownFile = Join-Path $HOME "shadowaudit-conocidos.txt"
[string[]]$known = @()
if (Test-Path $knownFile) { $known = @(Get-Content $knownFile | Where-Object { $_.Trim() }) }

# 5) API
$login = Invoke-RestMethod -Method Post -Uri "$Api/api/auth/login" -ContentType 'application/json' -Body (@{ email = $email; password = $pass } | ConvertTo-Json)
$h = @{ Authorization = "Bearer $($login.token)" }
$json = (New-Object System.Web.Script.Serialization.JavaScriptSerializer).Serialize(@{ output = $arp; knownMacs = $known })
try {
  $r = Invoke-RestMethod -Method Post -Uri "$Api/api/network/devices" -Headers $h -ContentType 'application/json; charset=utf-8' -Body ([Text.Encoding]::UTF8.GetBytes($json))
} catch {
  $sr = New-Object IO.StreamReader($_.Exception.Response.GetResponseStream())
  Write-Host "Error: $($sr.ReadToEnd())" -ForegroundColor Red
  return
}
$res = $r.result

# 6) Nombres de los aparatos (DNS inverso: muchos routers responden con el nombre)
$dns = @{}
foreach ($d in $res.devices) { $dns[$d.ip] = [Net.Dns]::GetHostEntryAsync($d.ip) }
try { [void][Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($dns.Values), 4000) } catch { }

"risk=$($res.risk) total=$($res.total) desconocidos=$($res.unknown)"
$res.devices | ForEach-Object {
  $t = $dns[$_.ip]
  [pscustomobject]@{
    ip = $_.ip
    nombre = if ($t.Status -eq 'RanToCompletion') { $t.Result.HostName } else { "" }
    fabricante = if ($_.vendor) { $_.vendor } elseif ($_.privateMac) { "(MAC privada)" } else { "(sin fabricante)" }
    en_mi_red = $_.ip.StartsWith("$base.")
    es_mi_pc = ($_.ip -eq $myIp)
    conocido = $_.known
  }
} | Format-Table -AutoSize
"Consejos: $($res.advice)"

if ($GuardarConocidos) {
  $res.devices | ForEach-Object { $_.mac } | Set-Content $knownFile
  "Guardadas $($res.total) MAC como conocidas en $knownFile"
}