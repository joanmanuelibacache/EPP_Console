"""Servidor de gestión de parches y vulnerabilidades: inventario de endpoints, tareas de remediación y consola web.
Uso: pip install flask && EPP_AGENT_KEY=... EPP_ADMIN_KEY=... python server.py"""
import os, re, json, time, hmac, threading, webbrowser
from datetime import datetime
import vulns
from flask import Flask, request, jsonify, Response, abort

app = Flask(__name__)

@app.errorhandler(KeyError)
@app.errorhandler(TypeError)
def bad_request(e): return jsonify(error="Solicitud inválida"), 400
AGENT_KEY = os.environ.get("EPP_AGENT_KEY", "cambia-agente")
ADMIN_KEY = os.environ.get("EPP_ADMIN_KEY", "cambia-admin")
DB = "devices.json"
ACTIVE = ("pending", "sent", "running")
lock = threading.Lock()
def log(level, *a): print(time.strftime("%Y-%m-%d %H:%M:%S"), f"[{level}]", *a, flush=True)

def load():
    try:
        with open(DB) as f: return json.load(f)
    except Exception: return {}

def save(data):
    tmp = DB + ".tmp"
    with open(tmp, "w") as f: json.dump(data, f, indent=1)
    os.replace(tmp, DB)  # escritura atómica: un corte no deja el archivo a medias

def auth(key):
    if not hmac.compare_digest(request.headers.get("X-API-Key", ""), key): abort(401)

@app.post("/api/agent/checkin")
def checkin():
    auth(AGENT_KEY)
    d = request.get_json(force=True)
    with lock:
        db = load()
        dev = db.setdefault(d["id"], {"commands": []})
        sw = d.get("software", [])
        # si una actualización terminó después de que el agente escaneó, ese dato está desfasado
        done = {c["catalog"]: c.get("finished", 0) for c in dev["commands"] if c["status"] == "ok"}
        for s in sw:
            if s.get("available") and done.get(s["id"], 0) > d.get("scanned", time.time()): s["available"] = ""
        dev.update(hostname=d["hostname"], os=d["os"], seen=time.time(), software=sw,
                   upgrades=[s for s in sw if s.get("available")])
        cmds = [c for c in dev["commands"] if c["status"] == "pending"]
        for c in cmds: c["status"] = "sent"
        save(db)
    return jsonify(commands=[{"id": c["id"], "ids": c.get("ids", {}), "name": c.get("name", ""), "action": c.get("action", "")} for c in cmds])

@app.post("/api/agent/result")
def result():
    auth(AGENT_KEY)
    r = request.get_json(force=True)
    with lock:
        db = load()
        dev = db.get(r["device"], {})
        for c in dev.get("commands", []):
            if c["id"] != r["id"]: continue
            if r.get("status") == "running": c.update(status="running", started=time.time())
            else:
                c.update(status="ok" if r["ok"] else "error", output=r["output"][-800:], finished=time.time())
                if r["ok"]:  # quitar de la lista de pendientes al instante
                    for s in dev.get("software", []):
                        if s["id"] == c["catalog"]: s["available"] = ""
                    dev["upgrades"] = [u for u in dev.get("upgrades", []) if u["id"] != c["catalog"]]
        save(db)
    return "", 204

@app.post("/api/agent/libs")
def libs():
    auth(AGENT_KEY)
    r = request.get_json(force=True)
    with lock:
        db = load()
        dev = db.get(r["device"]) or abort(404)
        dev["libs"] = {"status": r.get("status", "ok"), "at": time.time(), "envs": r.get("envs", [])}
        save(db)
    vulns.start_scan(load())  # calcula gravedad y criticidad de las CVE nuevas
    return "", 204

PROT_ACTIONS = {"scan_quick": "Escaneo rápido", "scan_full": "Escaneo completo", "update_signatures": "Actualización de firmas"}

@app.post("/api/agent/protection")
def protection():
    auth(AGENT_KEY)
    r = request.get_json(force=True)
    with lock:
        db = load()
        dev = db.get(r["device"]) or abort(404)
        dev["protection"] = {**{k: r[k] for k in ("supported", "status", "threats", "error", "reason") if k in r}, "at": time.time()}
        save(db)
    return "", 204

@app.post("/api/devices/<dev_id>/protection/<action>")
def protection_task(dev_id, action):
    auth(ADMIN_KEY)
    if action not in PROT_ACTIONS: abort(400)
    with lock:
        db = load()
        dev = db.get(dev_id) or abort(404)
        label = PROT_ACTIONS[action]
        if any(c["catalog"] == label and c["status"] in ACTIVE for c in dev["commands"]): abort(409)
        dev["commands"].append({"id": str(time.time_ns()), "catalog": label, "name": label, "action": action, "ids": {},
                                "status": "pending", "ts": time.time(), "origin": "manual"})
        save(db)
    return "", 204

@app.get("/api/devices")
def devices():
    auth(ADMIN_KEY)
    return jsonify(load())

@app.post("/api/devices/<dev_id>/upgrade")
def upgrade(dev_id):
    """Encola la actualización de un paquete que el propio equipo reportó como actualizable."""
    auth(ADMIN_KEY)
    pkg = request.get_json(force=True)["id"]
    with lock:
        db = load()
        dev = db.get(dev_id) or abort(404)
        item = next((u for u in dev.get("upgrades", []) if u["id"] == pkg), None)
        if not item: abort(400)
        if not enqueue(dev, item): abort(409)
        save(db)
    return "", 204

def enqueue(dev, item, origin="manual"):
    """Agrega una orden de actualización, salvo que ya haya una activa para ese paquete."""
    if any(c["catalog"] == item["id"] and c["status"] in ACTIVE for c in dev["commands"]): return False
    dev["commands"].append({"id": str(time.time_ns()), "catalog": item["id"], "name": item["name"],
                            "ids": {"winget": item["id"], "apt": item["id"]}, "status": "pending",
                            "ts": time.time(), "origin": origin})
    return True

@app.post("/api/devices/<dev_id>/schedule")
def schedule(dev_id):
    auth(ADMIN_KEY)
    b = request.get_json(force=True)
    if (b.get("freq") not in ("daily", "weekly") or not re.match(r"^([01]\d|2[0-3]):[0-5]\d$", str(b.get("time", "")))
            or not isinstance(b.get("day"), int) or not 0 <= b["day"] <= 6): abort(400)
    with lock:
        db = load()
        dev = db.get(dev_id) or abort(404)
        old = dev.get("schedule", {})
        # "anchor" evita que una hora ya pasada de hoy se dispare al guardar
        dev["schedule"] = {"enabled": bool(b.get("enabled")), "freq": b["freq"], "day": b["day"], "time": b["time"],
                           "anchor": time.time(), "last_run": old.get("last_run", 0), "last_count": old.get("last_count")}
        save(db)
    return "", 204

def run_schedules(now=None):
    """Encola todas las actualizaciones pendientes de los equipos cuya programación ya venció."""
    now = now or datetime.now()
    with lock:
        db, changed = load(), False
        for dev in db.values():
            sc = dev.get("schedule")
            if not sc or not sc.get("enabled"): continue
            if sc["freq"] == "weekly" and now.weekday() != sc["day"]: continue
            h, m = map(int, sc["time"].split(":"))
            due = now.replace(hour=h, minute=m, second=0, microsecond=0)
            if now < due or max(sc.get("last_run", 0), sc.get("anchor", 0)) >= due.timestamp(): continue
            sc["last_run"] = time.time()
            sc["last_count"] = sum(enqueue(dev, u, "schedule") for u in dev.get("upgrades", []))
            changed = True
        if changed: save(db)

def scheduler_loop():
    while True:
        time.sleep(30)
        try: run_schedules()
        except Exception as e: log("WARN", "scheduler:", e)

@app.get("/api/vulns")
def vulns_all():
    auth(ADMIN_KEY)
    return jsonify(scanning=vulns.running(), devices={i: {**vulns.rows_for(d.get("software", [])), "libs": vulns.lib_rows(d.get("libs"))} for i, d in load().items()})

@app.post("/api/vulns/scan")
def vulns_scan():
    auth(ADMIN_KEY)
    vulns.start_scan(load())
    return "", 204

def vuln_loop():
    time.sleep(20)
    while True:
        vulns.start_scan(load())
        time.sleep(6 * 3600)

@app.get("/")
def index():
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "dashboard.html"), encoding="utf-8") as f:
        return Response(f.read(), mimetype="text/html")

if __name__ == "__main__":
    port = int(os.environ.get("EPP_PORT", "9000"))
    host = os.environ.get("EPP_HOST", "0.0.0.0")  # 0.0.0.0 = todas las interfaces; una IP concreta = solo esa
    url_host = "127.0.0.1" if host == "0.0.0.0" else host
    if ADMIN_KEY == "cambia-admin" or AGENT_KEY == "cambia-agente":
        log("WARN", "Se usan claves por defecto: define EPP_ADMIN_KEY y EPP_AGENT_KEY.")
    threading.Thread(target=scheduler_loop, daemon=True).start()
    threading.Thread(target=vuln_loop, daemon=True).start()
    threading.Timer(1.5, lambda: webbrowser.open(f"http://{url_host}:{port}")).start()
    log("INFO", f"Consola disponible en http://{url_host}:{port}")
    app.run(host=host, port=port)
