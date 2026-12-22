# EPP Console

Plataforma de **protección de endpoints y gestión de parches** para **Windows 10 y 11**. Combina:

- **Protección:** orquesta Microsoft Defender (estado, amenazas, escaneos y firmas) y evalúa la postura del endpoint.
- **Parches:** inventario de software, aplicación remota de parches y ventanas de mantenimiento.
- **Vulnerabilidades:** CVE con severidad CVSS y prioridad de remediación (KEV y EPSS), y análisis de dependencias Python.

> **Alcance:** no incluye un motor antimalware propio; orquesta Microsoft Defender. Esta versión (1.0.0) es solo para **Windows**: el soporte de Linux está en pruebas y no forma parte de la versión.

## Componentes
| Archivo | Función |
|---|---|
| `server.py` | API, programación de ventanas de mantenimiento y consola web (`dashboard.html`) |
| `agent.py` | Agente de endpoint: inventario, parches, escaneo de dependencias y notificaciones |
| `vulns.py` | Gestión de vulnerabilidades: NVD (CVSS), CISA KEV y EPSS |

## Inicio rápido (Windows)
Requisitos: Windows 10/11, Python 3.9+ en el servidor y `winget` en los endpoints.

**1. Servidor** (PowerShell, en la carpeta del proyecto):
```powershell
pip install -r requirements.txt
$env:EPP_ADMIN_KEY="<clave-admin>"
$env:EPP_AGENT_KEY="<clave-agentes>"
python server.py          # abre http://127.0.0.1:9000
```
**2. Agente en cada endpoint:** descarga `epp-agent.exe`, `install_agent.ps1` y `agent.example.json` desde Releases (o compílalos, ver más abajo) y ejecuta como administrador:
```powershell
.\install_agent.ps1 -Server http://IP-DEL-SERVIDOR:9000 -Key <clave-agentes>
```

## Variables de entorno
| Variable | Componente | Descripción |
|---|---|---|
| `EPP_ADMIN_KEY`, `EPP_AGENT_KEY` | servidor, agente | Claves de API (cámbialas siempre) |
| `EPP_PORT` | servidor | Puerto de la consola (9000) |
| `EPP_HOST` | servidor | Dirección en la que escucha y que abre el navegador (por defecto `0.0.0.0`, todas las interfaces) |
| `NVD_API_KEY` | servidor | Clave gratuita de NVD (más consultas por minuto) |
| `EPP_SERVER` | agente | URL del servidor (también en `agent.json`) |
| `EPP_INTERVAL` | agente | Segundos entre check-ins (60) |
| `EPP_PROT_INTERVAL` | agente | Segundos entre reportes de protección (300) |
| `EPP_NOTIFY` | agente | `0` desactiva las notificaciones de escritorio |
| `EPP_TEST_NOTIFY` | agente | `1` envía una notificación de prueba al iniciar |
| `EPP_AUTO_INSTALL` | agente | `1` permite instalar `pip-audit` automáticamente |
| `EPP_PY_ROOTS`, `EPP_PIP_INTERVAL` | agente | Carpetas donde buscar entornos Python y frecuencia del escaneo |

## Agente como ejecutable (Windows)
El agente se puede empaquetar en un único `epp-agent.exe`, sin necesidad de instalar Python en cada endpoint (Python solo hace falta si quieres el escaneo de dependencias con `pip-audit`).

**Compilar** (en un equipo Windows con Python 3.9+):
```powershell
.\build_agent.ps1            # genera release\epp-agent.exe (sin consola)
.\build_agent.ps1 -Console   # con consola, para depurar
```
También se compila solo en GitHub: el workflow `.github/workflows/build-agent.yml` genera el ejecutable de Windows y lo adjunta a la sección Releases al publicar una etiqueta `v*` o desde la pestaña Actions.

**Instalar en un endpoint** (PowerShell como administrador, con `epp-agent.exe` e `install_agent.ps1` en la misma carpeta):
```powershell
.\install_agent.ps1 -Server http://IP:9000 -Key <clave-agentes>
.\install_agent.ps1 -Uninstall
```
Crea una tarea programada que inicia con la sesión del usuario (necesario para las notificaciones), guarda la configuración en `agent.json` con permisos restringidos y escribe su registro en `epp-agent.log`.

**Configuración:** `agent.json` junto al ejecutable (ver `agent.example.json`) o variables de entorno, que tienen prioridad. La clave nunca se incrusta en el `.exe`.

**Antivirus:** los ejecutables sin firmar creados con PyInstaller a veces generan falsos positivos. Para distribuirlo en serio, fírmalo con un certificado de firma de código.

## Notificaciones de escritorio
El agente avisa al usuario cuando hay parches nuevos, cuando se aplica (o falla) un parche y cuando aparecen dependencias vulnerables. Se muestran como notificaciones toast de Windows. **Deben ejecutarse en la sesión del usuario**: un servicio de Windows como SYSTEM no puede mostrarlas.

## Glosario
- **Endpoint:** equipo con el agente instalado.
- **Check-in:** reporte periódico del agente al servidor.
- **Parche:** actualización de una aplicación que corrige fallos o vulnerabilidades.
- **Remediación:** acción que elimina o reduce una vulnerabilidad (aplicar un parche).
- **Ventana de mantenimiento:** horario en que se aplican parches automáticamente.
- **CVE:** identificador público de una vulnerabilidad.
- **CVSS (severidad):** puntuación de 0 a 10 de la gravedad técnica de una CVE.
- **KEV:** catálogo de CISA de CVE explotadas activamente.
- **EPSS:** probabilidad de que una CVE sea explotada en los próximos 30 días.
- **Prioridad de remediación:** Urgente si está en KEV; si no, Alta, Media o Baja según EPSS.
- **CPE:** identificador estándar de producto y versión usado por NVD.
- **SCA:** análisis de composición de software (aquí, `pip-audit` sobre dependencias Python).

## Estado de la versión 1.0.0
- **Validado manualmente:** en Windows 11, inventario con winget, aplicación de parches y búsqueda de CVE con NVD; en una VM con Windows Server 2019, el instalador y el registro del agente en el servidor.
- **Implementado, pendiente de validar en equipos reales:** integración con Defender, ventanas de mantenimiento, escaneo de dependencias con `pip-audit` y notificaciones. Se probaron con datos simulados; conviene validarlos en un laboratorio antes de usarlos en producción.
- **Hoja de ruta:** soporte de Linux (en pruebas), reglas ASR de Defender, reputación de archivos por hash y reglas de comportamiento.

## Seguridad
Prototipo para pruebas. Antes de producción: HTTPS, claves largas y aleatorias, usuarios y roles, tokens por agente y registro de auditoría. Úsalo solo en equipos que administras.
