<#
 Instala el agente como tarea programada que inicia con tu sesión (así puede mostrar notificaciones).
 Instalar (PowerShell como administrador):  .\install_agent.ps1 -Server http://IP:9000 -Key <clave-agentes>
 Reinstalar o actualizar: se ejecuta igual; detiene el agente anterior antes de copiar.
 Desinstalar:                               .\install_agent.ps1 -Uninstall
#>
param([string]$Server, [string]$Key, [int]$Interval = 60, [switch]$Uninstall)
$ErrorActionPreference = 'Stop'
$dir = "$env:ProgramFiles\EPP Agent"; $task = 'EPP Agent'
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Ejecuta PowerShell como administrador.' }

function Stop-Agent {
  # Quita la tarea (para que no relance el agente) y espera a que el proceso termine de verdad.
  Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
  Get-Process -Name epp-agent -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
  for ($i = 0; $i -lt 30 -and (Get-Process -Name epp-agent -ErrorAction SilentlyContinue); $i++) { Start-Sleep -Milliseconds 500 }
  if (Get-Process -Name epp-agent -ErrorAction SilentlyContinue) { throw 'No se pudo detener epp-agent.exe. Ciérralo desde el Administrador de tareas y reintenta.' }
}
function Copy-Retry($src, $dst) {
  # Reintenta unos segundos: el antivirus o Windows pueden retener el archivo un instante.
  for ($i = 1; $i -le 10; $i++) {
    try { Copy-Item $src $dst -Force -ErrorAction Stop; return }
    catch {
      if ($i -eq 10) { throw "No se pudo copiar a '$dst' (archivo en uso). Detalle: $($_.Exception.Message)" }
      Start-Sleep -Seconds 1
    }
  }
}

if ($Uninstall) {
  Stop-Agent
  Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue
  if (Test-Path $dir) { 'Agente detenido, pero no se pudo borrar toda la carpeta: ' + $dir } else { 'Agente desinstalado.' }
  return
}
if (-not $Server -or -not $Key) { throw 'Indica -Server y -Key.' }
$exe = Join-Path $PSScriptRoot 'epp-agent.exe'
if (-not (Test-Path $exe)) { throw "No se encuentra $exe" }
Stop-Agent
New-Item $dir -ItemType Directory -Force | Out-Null
Copy-Retry $exe $dir
@{ server = $Server; key = $Key; interval = $Interval } | ConvertTo-Json | Set-Content (Join-Path $dir 'agent.json') -Encoding UTF8
# protege la clave: solo Administradores y SYSTEM (por SID, válido en cualquier idioma)
icacls $dir /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'No se pudieron asignar los permisos de la carpeta.' }
icacls $dir /inheritance:r | Out-Null
$user = "$env:USERDOMAIN\$env:USERNAME"
$a = New-ScheduledTaskAction -Execute "$dir\epp-agent.exe" -WorkingDirectory $dir
$t = New-ScheduledTaskTrigger -AtLogOn -User $user
$p = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Highest
$s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName $task -Action $a -Trigger $t -Principal $p -Settings $s -Force | Out-Null
Start-ScheduledTask -TaskName $task
"Agente instalado en $dir. Registro: $dir\epp-agent.log"
