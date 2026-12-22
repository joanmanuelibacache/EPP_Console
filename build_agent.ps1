<#
 Compila el agente como ejecutable de Windows (epp-agent.exe) con PyInstaller.
 Requisitos: Python 3.9+ en el PATH. Uso: .\build_agent.ps1        (sin consola, para instalar)
                                           .\build_agent.ps1 -Console  (con consola, para depurar)
#>
param([switch]$Console)
$ErrorActionPreference = 'Stop'
python -m pip install --quiet pyinstaller
$mode = if ($Console) { '--console' } else { '--noconsole' }
python -m PyInstaller --onefile $mode --uac-admin --name epp-agent --clean agent.py
New-Item release -ItemType Directory -Force | Out-Null
Copy-Item dist\epp-agent.exe, agent.example.json, install_agent.ps1 release -Force
"Listo. Archivos para distribuir en la carpeta 'release'."
