"""Agente de endpoint (sin dependencias): protección (Microsoft Defender), parches, escaneo de dependencias y notificaciones.
Ejecutar con permisos de administrador/root.
Uso: EPP_SERVER=http://127.0.0.1:9000 EPP_AGENT_KEY=... python agent.py"""
import os, re, sys, json, time, uuid, socket, platform, subprocess, threading, shutil, tempfile, pathlib, urllib.request

VERSION = "1.0.0"
FROZEN = getattr(sys, "frozen", False)   # True cuando corre como .exe empaquetado
BASE = os.path.dirname(sys.executable if FROZEN else os.path.abspath(__file__))
if sys.platform == "win32":  # que las llamadas a PowerShell/winget no abran ventanas de consola
    _run = subprocess.run
    def _quiet(*a, **k): k.setdefault("creationflags", 0x08000000); return _run(*a, **k)
    subprocess.run = _quiet
def _cfg():
    try:
        with open(os.path.join(BASE, "agent.json"), encoding="utf-8-sig") as f: return json.load(f)
    except Exception: return {}
CFG = _cfg()  # agent.json junto al ejecutable; las variables de entorno tienen prioridad
SERVER = os.environ.get("EPP_SERVER") or CFG.get("server", "http://127.0.0.1:9000")
KEY = os.environ.get("EPP_AGENT_KEY") or CFG.get("key", "cambia-agente")
INTERVAL = int(os.environ.get("EPP_INTERVAL") or CFG.get("interval", 60))

def host_python():
    """Intérprete real de Python. En el .exe, sys.executable es el propio agente, así que se busca el del sistema."""
    if not FROZEN: return sys.executable
    for n in ("python", "python3"):
        p = shutil.which(n)
        if p and "windowsapps" not in p.lower(): return p
    if sys.platform == "win32":
        try:
            for l in subprocess.run(["py", "-0p"], capture_output=True, text=True, timeout=20).stdout.splitlines():
                m = re.search(r"([A-Za-z]:\\.*python\.exe)\s*$", l.strip(), re.I)
                if m: return m.group(1)
        except Exception: pass
    return None
SAFE = re.compile(r"^[A-Za-z0-9.+_-]{1,100}$")  # solo IDs de paquete válidos, nunca shell
ID = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"{socket.gethostname()}-{uuid.getnode()}"))
run_lock = threading.Lock()
wake = threading.Event()
_cache = {"t": 0, "v": []}

def os_name():
    if sys.platform == "win32":
        try: build = int(platform.version().split(".")[2])
        except Exception: build = 0
        return f"Windows {'11' if build >= 22000 else '10'} (build {build})"
    try: return platform.freedesktop_os_release()["PRETTY_NAME"]
    except Exception: return f"{platform.system()} {platform.release()}"

def parse_table(out):
    """Convierte la tabla de 'winget list' en filas, leyendo columnas por posición."""
    lines = out.splitlines()
    sep = next((i for i, l in enumerate(lines) if i > 0 and re.match(r"^-{5,}$", l.strip())), None)
    if sep is None: return []
    cols = [m.start() for m in re.finditer(r"\S+", lines[sep - 1])]
    if len(cols) < 4: return []
    rows = []
    for l in lines[sep + 1:]:
        if re.match(r"^\d+ .*\.$", l.strip()): continue  # línea resumen
        f = [l[cols[i]:(cols[i + 1] if i + 1 < len(cols) else None)].strip() for i in range(len(cols))]
        if f[0] and f[1] and f[2]:
            rows.append({"name": f[0], "id": f[1], "version": f[2],
                         "available": f[3] if len(cols) >= 5 else "", "source": f[-1]})
    return rows

def inventory():
    """Todas las apps que detecta winget (Windows) o dpkg/apt (Linux). Cache de 30 min en Windows."""
    if sys.platform == "win32":
        if time.time() - _cache["t"] < 1800: return _cache["v"]
        rows = _cache["v"]
        t0 = time.time()
        try:
            out = subprocess.run(["winget", "list", "--accept-source-agreements"], capture_output=True,
                                 text=True, encoding="utf-8", errors="replace", timeout=240).stdout
            rows = parse_table(out) or rows
        except Exception as e: log("WARN", "winget:", e)
        _cache.update(t=time.time(), s=t0, v=rows)
        return rows
    out = subprocess.run(["dpkg-query", "-W", "-f=${Package}\t${Version}\n"], capture_output=True, text=True).stdout
    sw = {a: {"name": a, "id": a, "version": b, "available": "", "source": "apt"}
          for a, b in (l.split("\t") for l in out.splitlines() if "\t" in l)}
    for l in subprocess.run(["apt", "list", "--upgradable"], capture_output=True, text=True).stdout.splitlines():
        m = re.match(r"^([^/]+)/\S+ (\S+) ", l)
        if m and m[1] in sw: sw[m[1]]["available"] = m[2]
    return list(sw.values())

def http(path, data):
    req = urllib.request.Request(SERVER + path, json.dumps(data).encode(),
                                 {"Content-Type": "application/json", "X-API-Key": KEY})
    with urllib.request.urlopen(req, timeout=30) as r: return json.loads(r.read() or "null")

def run_update(ids):
    win = sys.platform == "win32"
    pkg = ids.get("winget" if win else "apt", "")
    if not SAFE.match(pkg): return False, "ID de paquete no válido"
    cmd = (["winget", "upgrade", "--id", pkg, "--exact", "--silent", "--disable-interactivity",
            "--accept-source-agreements", "--accept-package-agreements"] if win
           else ["apt-get", "install", "--only-upgrade", "-y", pkg])
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=1800)
    return p.returncode == 0, (p.stdout + p.stderr).strip() or f"Código de salida {p.returncode}"

PKG = re.compile(r"^[A-Za-z0-9._!+-]+$")
SKIP = {"node_modules", ".git", "appdata", "site-packages", "__pycache__", "windows", "program files",
        "program files (x86)", "$recycle.bin"}
PIP_INTERVAL = int(os.environ.get("EPP_PIP_INTERVAL", str(6 * 3600)))
registered = threading.Event()

LOGLVL = "%Y-%m-%d %H:%M:%S"
def log(level, *a):
    line = f"{time.strftime(LOGLVL)} [{level}] " + " ".join(map(str, a))
    if sys.stdout: print(line, flush=True)
    if FROZEN:  # sin consola, el registro va a epp-agent.log (máx. ~1 MB, con una copia rotada)
        try:
            lf = os.path.join(BASE, "epp-agent.log")
            if os.path.exists(lf) and os.path.getsize(lf) > 1_000_000: os.replace(lf, lf + ".1")
            with open(lf, "a", encoding="utf-8") as f: f.write(line + "\n")
        except Exception: pass

_notified, _state = set(), {"libs": 0}

def notify(title, msg):
    """Notificación de escritorio nativa. Windows: toast (requiere sesión de usuario). Linux: notify-send.
    Se desactiva con EPP_NOTIFY=0."""
    if os.environ.get("EPP_NOTIFY", "1") == "0": return
    try:
        if sys.platform == "win32":
            ps = ("[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType=WindowsRuntime] | Out-Null;"
                  "[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType=WindowsRuntime] | Out-Null;"
                  "$x=[Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent('ToastText02');"
                  "$t=$x.GetElementsByTagName('text');"
                  "$t.Item(0).AppendChild($x.CreateTextNode($env:EPP_N_TITLE)) | Out-Null;"
                  "$t.Item(1).AppendChild($x.CreateTextNode($env:EPP_N_MSG)) | Out-Null;"
                  "$id='{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\WindowsPowerShell\\v1.0\\powershell.exe';"
                  "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($id).Show("
                  "[Windows.UI.Notifications.ToastNotification]::new($x))")
            subprocess.run(["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps], capture_output=True,
                           timeout=20, env={**os.environ, "EPP_N_TITLE": title, "EPP_N_MSG": msg})
        else:
            cmd = ["notify-send", "-a", "EPP Console", title, msg]
            if os.geteuid() == 0:  # como root, enviar a cada sesión de usuario activa
                import pwd, glob
                for d in glob.glob("/run/user/*"):
                    uid = int(os.path.basename(d))
                    if uid:
                        subprocess.run(["runuser", "-u", pwd.getpwuid(uid).pw_name, "--", "env",
                                        f"DBUS_SESSION_BUS_ADDRESS=unix:path={d}/bus"] + cmd, capture_output=True, timeout=10)
            else: subprocess.run(cmd, capture_output=True, timeout=10)
    except Exception as e: log("WARN", "notify:", e)

def notify_patches(sw):
    """Avisa solo de parches nuevos: no repite los ya notificados."""
    up = {s["id"]: s["name"] for s in sw if s.get("available")}
    _notified.intersection_update(up)
    new = [i for i in up if i not in _notified]
    if new:
        _notified.update(new)
        names = ", ".join(up[i] for i in new[:3])
        notify("Parches disponibles", f"{len(up)} pendientes. Nuevos: {names}")

def find_envs():
    """Intérpretes de Python del sistema, entornos virtuales (pyvenv.cfg) y entornos conda del usuario."""
    envs = {}
    def add(p, kind):
        if p and os.path.isfile(p) and "windowsapps" not in p.lower():
            envs.setdefault(os.path.normcase(p) if kind != "sistema" else os.path.normcase(os.path.realpath(p)), (p, kind))
    def py_in(d):
        return next((p for p in (os.path.join(d, *r) for r in (("Scripts", "python.exe"), ("bin", "python"),
                                                              ("python.exe",), ("bin", "python3"))) if os.path.isfile(p)), None)
    if not FROZEN: add(sys.executable, "sistema")
    if sys.platform == "win32":
        try:
            for l in subprocess.run(["py", "-0p"], capture_output=True, text=True, timeout=20).stdout.splitlines():
                m = re.search(r"([A-Za-z]:\\.*python\.exe)\s*$", l.strip(), re.I)
                if m: add(m.group(1), "sistema")
        except Exception: pass
    for n in ("python3", "python"): add(shutil.which(n), "sistema")
    for root in [r for r in os.environ.get("EPP_PY_ROOTS", "").split(os.pathsep) if r] or [str(pathlib.Path.home())]:
        base = root.rstrip(os.sep).count(os.sep)
        for d, dirs, files in os.walk(root):
            if d.count(os.sep) - base >= 6: dirs[:] = []; continue
            if "pyvenv.cfg" in files: add(py_in(d), "venv"); dirs[:] = []; continue
            if "conda-meta" in dirs: add(py_in(d), "conda"); dirs[:] = [x for x in dirs if x == "envs"]; continue
            dirs[:] = [x for x in dirs if x.lower() not in SKIP]
    return list(envs.values())

def audit_env(py, kind):
    """Lista las librerías del entorno y las revisa con pip-audit (sin instalar nada en el entorno)."""
    e = {"path": py, "kind": kind, "python": "", "packages": [], "vulns": [], "error": None}
    try:
        e["python"] = subprocess.run([py, "-c", "import sys;print('.'.join(map(str,sys.version_info[:3])))"],
                                     capture_output=True, text=True, timeout=30).stdout.strip()
        r = subprocess.run([py, "-m", "pip", "list", "--format=json", "--disable-pip-version-check"],
                           capture_output=True, text=True, timeout=120)
        e["packages"] = [[p["name"], p["version"]] for p in json.loads(r.stdout)]
        req = "\n".join(f"{n}=={v}" for n, v in e["packages"] if PKG.match(n) and PKG.match(v))
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f: f.write(req)
        try:
            r = subprocess.run([host_python(), "-m", "pip_audit", "-r", f.name, "--no-deps", "--disable-pip", "-f", "json",
                                "--progress-spinner", "off"], capture_output=True, text=True, timeout=600)
        finally: os.unlink(f.name)
        for dep in json.loads(r.stdout).get("dependencies", []):
            for v in dep.get("vulns", []):
                cve = next((a for a in [v["id"]] + v.get("aliases", []) if a.startswith("CVE-")), None)
                e["vulns"].append({"name": dep["name"], "version": dep["version"], "id": v["id"], "cve": cve,
                                   "fix": v.get("fix_versions", [])})
    except Exception as ex: e["error"] = str(ex)[:200]
    e["vulns"] = list({(v["name"], v["version"], v["id"]): v for v in e["vulns"]}.values())
    return e

def pip_audit_ready():
    py = host_python()
    if not py: return False
    ok = lambda: subprocess.run([py, "-m", "pip_audit", "--version"], capture_output=True).returncode == 0
    if not ok() and os.environ.get("EPP_AUTO_INSTALL") == "1":
        subprocess.run([py, "-m", "pip", "install", "pip-audit"], capture_output=True, timeout=600)
    return ok()

def libs_worker():
    registered.wait()
    while True:
        try:
            if pip_audit_ready():
                envs = [audit_env(*p) for p in find_envs()]
                http("/api/agent/libs", {"device": ID, "status": "ok", "envs": envs})
                nv = sum(len(e["vulns"]) for e in envs)
                if nv and nv != _state["libs"]: notify("Dependencias vulnerables", f"{nv} vulnerabilidades en {len(envs)} entornos de Python")
                _state["libs"] = nv
            else: http("/api/agent/libs", {"device": ID, "status": "no_pip_audit", "envs": []})
        except Exception as ex: log("WARN", "libs:", ex)
        time.sleep(PIP_INTERVAL)

PROT_INTERVAL = int(os.environ.get("EPP_PROT_INTERVAL", "300"))
scan_lock, protection_wake = threading.Lock(), threading.Event()
PS_STATUS = r'''
$s=Get-MpComputerStatus
$t=@{};Get-MpThreat -ErrorAction SilentlyContinue | % {$t[[string]$_.ThreatID]=$_}
$d=@(Get-MpThreatDetection -ErrorAction SilentlyContinue | Sort-Object InitialDetectionTime -Descending | Select-Object -First 50 | % {
 $x=$t[[string]$_.ThreatID]
 [pscustomobject]@{id=[string]$_.ThreatID;name=$x.ThreatName;severity=$x.SeverityID;active=[bool]$x.IsActive;
  time=$_.InitialDetectionTime.ToUniversalTime().ToString('o');resource=(@($_.Resources)|Select-Object -First 1);success=$_.ActionSuccess}})
$f={param($v) if($v){([datetime]$v).ToUniversalTime().ToString('o')}else{$null}}
[pscustomobject]@{status=[pscustomobject]@{
 service=$s.AMServiceEnabled;antivirus=$s.AntivirusEnabled;realtime=$s.RealTimeProtectionEnabled;behavior=$s.BehaviorMonitorEnabled;
 ioav=$s.IoavProtectionEnabled;tamper=$s.IsTamperProtected;mode=[string]$s.AMRunningMode;engine=$s.AMProductVersion;
 sig_version=$s.AntivirusSignatureVersion;sig_updated=(& $f $s.AntivirusSignatureLastUpdated);sig_age=$s.AntivirusSignatureAge;
 quick_scan=(& $f $s.QuickScanEndTime);full_scan=(& $f $s.FullScanEndTime)};threats=$d}|ConvertTo-Json -Depth 5 -Compress
'''
PS_ACTIONS = {"scan_quick": "Start-MpScan -ScanType QuickScan", "scan_full": "Start-MpScan -ScanType FullScan",
              "update_signatures": "Update-MpSignature"}

def parse_protection(out):
    d = json.loads(out)
    th = d.get("threats") or []
    d["threats"] = [th] if isinstance(th, dict) else th
    d["supported"] = True
    return d

def protection_report():
    """Estado de Microsoft Defender y amenazas detectadas (Windows)."""
    if sys.platform != "win32":
        return {"supported": False, "reason": "Por ahora solo se integra Microsoft Defender (Windows)."}
    r = None
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", PS_STATUS], capture_output=True,
                           text=True, encoding="utf-8", errors="replace", timeout=90)
        return parse_protection(r.stdout)
    except Exception as e:
        return {"supported": True, "error": ((r.stderr if r else "") or str(e)).strip()[:200]}

def run_protection(c):
    """Escaneo o actualización de firmas de Defender. Solo acciones de la lista blanca PS_ACTIONS."""
    if sys.platform != "win32": return False, "No soportado en este sistema operativo."
    p = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", PS_ACTIONS[c["action"]]],
                       capture_output=True, text=True, encoding="utf-8", errors="replace",
                       timeout=14400 if c["action"] == "scan_full" else 1800)
    return p.returncode == 0, (p.stdout + p.stderr).strip() or "Completado"

def protection_worker():
    registered.wait()
    seen, first = set(), True
    while True:
        try:
            rep = protection_report()
            http("/api/agent/protection", {"device": ID, **rep})
            keys = {(t["id"], t["time"]) for t in rep.get("threats", [])}
            if keys - seen and not first:
                notify("Amenaza detectada", f"{len(keys - seen)} detección(es) nueva(s) de Microsoft Defender")
            seen |= keys; first = False
        except Exception as e: log("WARN", "protection:", e)
        protection_wake.wait(PROT_INTERVAL); protection_wake.clear()

def handle(c):
    """Ejecuta una orden en segundo plano para no cortar los reportes del equipo."""
    try:
        http("/api/agent/result", {"device": ID, "id": c["id"], "status": "running"})
        if c.get("action"):
            with scan_lock: ok, out = run_protection(c)
        else:
            with run_lock: ok, out = run_update(c["ids"])
    except Exception as e: ok, out = False, str(e)
    _cache["t"] = 0  # forzar nuevo inventario tras actualizar
    if c.get("action"): protection_wake.set()
    nombre = c.get("name") or c["ids"].get("winget") or c["ids"].get("apt", "")
    if c.get("action"): notify("Tarea de protección completada" if ok else "Error en la tarea de protección", nombre)
    else: notify("Parche aplicado" if ok else "Error al aplicar el parche", nombre)
    try: http("/api/agent/result", {"device": ID, "id": c["id"], "ok": ok, "output": out})
    except Exception as e: log("WARN", "error:", e)
    wake.set()  # re-escanear y confirmar de inmediato

log("INFO", f"EPP Agent v{VERSION} · servidor {SERVER} · intervalo {INTERVAL}s")
if KEY == "cambia-agente": log("WARN", "Se usa la clave por defecto: define EPP_AGENT_KEY o agent.json")
if os.environ.get("EPP_TEST_NOTIFY") == "1": notify("EPP Console", "Notificación de prueba")
threading.Thread(target=libs_worker, daemon=True).start()
threading.Thread(target=protection_worker, daemon=True).start()
while True:
    try:
        sw = inventory()
        resp = http("/api/agent/checkin", {"id": ID, "hostname": socket.gethostname(), "os": os_name(),
                                           "software": sw, "scanned": _cache.get("s") or time.time()})
        for c in resp["commands"]: threading.Thread(target=handle, args=(c,), daemon=True).start()
        registered.set()
        notify_patches(sw)
    except Exception as e: log("WARN", "error:", e)
    wake.wait(INTERVAL); wake.clear()
