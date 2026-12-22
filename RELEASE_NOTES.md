# EPP Console v1.0.0 (Windows)

Primera versión pública: protección de endpoints (Microsoft Defender) y gestión de parches y vulnerabilidades para Windows 10 y 11.

## Incluye
- **Inventario y parches:** aplicaciones detectadas por winget, aplicación remota de parches con barra de progreso y ventanas de mantenimiento programables.
- **Vulnerabilidades:** CVE por aplicación con severidad CVSS (NVD) y prioridad de remediación (CISA KEV y EPSS).
- **Dependencias Python:** análisis con `pip-audit` en todos los entornos (sistema, venv y conda).
- **Protección:** estado de Microsoft Defender, hallazgos de postura, amenazas detectadas y acciones remotas (escaneo rápido, completo y actualización de firmas).
- **Notificaciones** de escritorio, **agente como `epp-agent.exe`** e instalador `install_agent.ps1`.

## Archivos de la versión
`epp-agent.exe`, `install_agent.ps1`, `agent.example.json`. El servidor se ejecuta con `python server.py`.

## Limitaciones conocidas
- Prototipo: sin HTTPS, usuarios ni roles (claves compartidas de API). No lo expongas a internet.
- Solo Windows. El soporte de Linux está en pruebas.
- El ejecutable no está firmado: Windows o el antivirus pueden mostrar avisos.
- La detección de CVE solo cubre las aplicaciones que se pueden identificar con la tabla interna (ampliable con `cpe_map.json`).
