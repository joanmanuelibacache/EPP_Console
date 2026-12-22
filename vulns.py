"""Gestión de vulnerabilidades: NVD (CVE y severidad CVSS), CISA KEV (explotación activa) y EPSS (probabilidad de explotación).
Opcional: NVD_API_KEY (gratuita) sube el límite de consultas. Extiende CPE_MAP con un archivo cpe_map.json."""
import os, re, json, time, threading, urllib.request, urllib.parse

NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS = "https://api.first.org/data/v1/epss"
FILE, TTL = "vulns.json", 24 * 3600
API_KEY = os.environ.get("NVD_API_KEY", "")
DELAY = 0.7 if API_KEY else 6.5          # NVD limita las consultas
SEV = {"CRITICAL": "Crítica", "HIGH": "Alta", "MEDIUM": "Media", "LOW": "Baja"}
# id de winget (minúsculas) -> vendor:product del CPE de NVD
CPE_MAP = {"google.chrome": "google:chrome", "mozilla.firefox": "mozilla:firefox", "mozilla.thunderbird": "mozilla:thunderbird",
           "7zip.7zip": "7-zip:7-zip", "videolan.vlc": "videolan:vlc", "git.git": "git-scm:git", "putty.putty": "putty:putty",
           "winscp.winscp": "winscp:winscp", "wireshark.wireshark": "wireshark:wireshark", "rarlab.winrar": "rarlab:winrar",
           "microsoft.visualstudiocode": "microsoft:visual_studio_code", "microsoft.edge": "microsoft:edge_chromium",
           "openvpn.openvpn": "openvpn:openvpn"}
try: CPE_MAP.update({k.lower(): v for k, v in json.load(open("cpe_map.json")).items()})
except Exception: pass
lock, _running = threading.Lock(), False
def log(level, *a): print(time.strftime("%Y-%m-%d %H:%M:%S"), f"[{level}]", *a, flush=True)

def get(url, data=None):
    h = {"User-Agent": "epp-console"}
    if API_KEY and url.startswith(NVD): h["apiKey"] = API_KEY
    with urllib.request.urlopen(urllib.request.Request(url, data, h), timeout=60) as r: return json.load(r)

SCHEMA = 2  # al cambiar el método de búsqueda se descarta la caché anterior
def _load():
    try:
        with open(FILE) as f: d = json.load(f)
        if d.get("schema") == SCHEMA: return d
    except Exception: pass
    return {"schema": SCHEMA, "cache": {}, "kev": [], "epss": {}, "scanned": 0}

def _save(d):
    with lock:
        with open(FILE + ".tmp", "w") as f: json.dump(d, f)
        os.replace(FILE + ".tmp", FILE)

def key(s):
    """vendor:product:version si podemos identificar el programa; si no, None (no se revisa)."""
    m, v = CPE_MAP.get(s.get("id", "").lower()), re.match(r"\d+(\.\d+)*", s.get("version", ""))
    return f"{m}:{v.group()}" if m and v else None

def _vt(v): return [int(x) for x in re.findall(r"\d+", v)]

def _cmp(a, b):
    n = max(len(a), len(b)); a, b = a + [0] * (n - len(a)), b + [0] * (n - len(b))
    return (a > b) - (a < b)

def affected(ver, matches, vp):
    """¿La versión instalada cae dentro de algún rango vulnerable de este producto? (cpeMatch de NVD)"""
    v = _vt(ver)
    for m in matches:
        p = m.get("criteria", "").split(":")
        if not m.get("vulnerable") or len(p) < 6 or p[2] != "a" or (p[3] + ":" + p[4]).lower() != vp.lower(): continue
        if p[5] == "-": continue
        if p[5] != "*":                      # versión concreta
            if _cmp(v, _vt(p[5])) == 0: return True
            continue
        si, se, ei, ee = (m.get(k) for k in ("versionStartIncluding", "versionStartExcluding",
                                             "versionEndIncluding", "versionEndExcluding"))
        if ((not si or _cmp(v, _vt(si)) >= 0) and (not se or _cmp(v, _vt(se)) > 0) and
                (not ei or _cmp(v, _vt(ei)) <= 0) and (not ee or _cmp(v, _vt(ee)) < 0)): return True
    return False

def query_nvd(vp, ver):
    """CVE del producto que afectan a esa versión. NVD preselecciona por rango, pero cada resultado
    se vuelve a comprobar aquí, porque su filtro por versión no es fiable."""
    q = urllib.parse.quote(vp, safe=":")
    base = (f"{NVD}?virtualMatchString=cpe:2.3:a:{q}:*&versionStart={ver}&versionStartType=including"
            f"&versionEnd={ver}&versionEndType=including&noRejected&resultsPerPage=2000")
    out, idx = [], 0
    while True:
        r = get(f"{base}&startIndex={idx}")
        for v in r.get("vulnerabilities", []):
            c, m = v["cve"], v["cve"].get("metrics", {})
            ms = [x for cfg in c.get("configurations", []) for n in cfg.get("nodes", []) for x in n.get("cpeMatch", [])]
            if not affected(ver, ms, vp): continue
            cv = next((m[k][0] for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2") if m.get(k)), None)
            out.append({"id": c["id"], "score": cv["cvssData"]["baseScore"] if cv else None,
                        "severity": (cv["cvssData"].get("baseSeverity") or cv.get("baseSeverity")) if cv else None})
        idx += r.get("resultsPerPage", 0)
        if not r.get("resultsPerPage") or idx >= r.get("totalResults", 0): return out
        time.sleep(DELAY)

def scan(db):
    data = _load()
    keys = {k for dev in db.values() for s in dev.get("software", []) if (k := key(s))}
    fails = 0  # si NVD no responde, se detiene tras 3 fallos seguidos en vez de insistir con cada programa
    for k in keys:
        if time.time() - data["cache"].get(k, {}).get("t", 0) < TTL: continue
        if fails >= 3: log("WARN", "nvd: sin conexión con NVD, se omite el resto"); break
        try: data["cache"][k] = {"t": time.time(), "cves": query_nvd(*k.rsplit(":", 1))}; fails = 0
        except Exception as e: fails += 1; log("WARN", "nvd:", k, e)
        time.sleep(DELAY)
    data.setdefault("cvss", {})
    lib_ids = sorted({v["cve"] for dev in db.values() for e in dev.get("libs", {}).get("envs", [])
                      for v in e.get("vulns", []) if v.get("cve")})
    fails = 0
    for i in lib_ids:
        if time.time() - data["cvss"].get(i, {}).get("t", 0) < TTL: continue
        if fails >= 3: log("WARN", "cvss: sin conexión con NVD, se omite el resto"); break
        try:
            m = get(f"{NVD}?cveId={i}")["vulnerabilities"][0]["cve"].get("metrics", {})
            cv = next((m[k][0] for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2") if m.get(k)), None)
            data["cvss"][i] = {"t": time.time(), "score": cv["cvssData"]["baseScore"] if cv else None,
                               "severity": (cv["cvssData"].get("baseSeverity") or cv.get("baseSeverity")) if cv else None}
            fails = 0
        except Exception as e: fails += 1; log("WARN", "cvss:", i, e)
        time.sleep(DELAY)
    try: data["kev"] = [v["cveID"] for v in get(KEV)["vulnerabilities"]]
    except Exception as e: log("WARN", "kev:", e)
    ids = sorted({c["id"] for e in data["cache"].values() for c in e["cves"]} | set(lib_ids))
    for i in range(0, len(ids), 50):
        try: data["epss"].update({r["cve"]: float(r["epss"]) for r in get(f"{EPSS}?cve={','.join(ids[i:i+50])}")["data"]})
        except Exception as e: log("WARN", "epss:", e)
    data["scanned"] = time.time()
    _save(data)

def start_scan(db):
    global _running
    if _running: return False
    _running = True
    def job():
        global _running
        try: scan(db)
        except Exception as e: log("WARN", "vulns:", e)
        finally: _running = False
    threading.Thread(target=job, daemon=True).start()
    return True

def running(): return _running

def lib_rows(libs):
    """Vulnerabilidades de librerías Python (pip-audit) con gravedad (NVD) y criticidad (KEV/EPSS)."""
    libs, data = libs or {}, _load()
    kev, rows = set(data.get("kev", [])), []
    for e in libs.get("envs", []):
        for v in e.get("vulns", []):
            c = v.get("cve")
            i, p = data.get("cvss", {}).get(c, {}) if c else {}, data["epss"].get(c) if c else None
            crit = "Urgente" if c in kev else "Sin datos" if p is None else "Alta" if p >= .10 else "Media" if p >= .01 else "Baja"
            rows.append({"env": e["path"], "name": v["name"], "version": v["version"], "id": v["id"], "cve": c, "score": i.get("score"),
                         "severity": SEV.get(i.get("severity") or "", "Sin dato"), "criticidad": crit, "epss": p, "fix": v.get("fix", [])})
    order = {"Urgente": 0, "Alta": 1, "Media": 2, "Baja": 3, "Sin datos": 4}
    rows.sort(key=lambda r: (order[r["criticidad"]], -(r["score"] or 0)))
    return {"rows": rows, "envs": libs.get("envs", []), "status": libs.get("status"), "at": libs.get("at")}

def rows_for(software):
    """Filas CVE | gravedad | criticidad. Criticidad: Urgente si está en KEV; si no, según EPSS."""
    data, kev, rows, checked = _load(), None, [], 0
    kev = set(data.get("kev", []))
    for s in software:
        e = data["cache"].get(key(s) or "")
        if not e: continue
        checked += 1
        for c in e["cves"]:
            p = data["epss"].get(c["id"])
            crit = "Urgente" if c["id"] in kev else "Sin datos" if p is None else "Alta" if p >= .10 else "Media" if p >= .01 else "Baja"
            rows.append({"name": s["name"], "version": s["version"], "cve": c["id"], "score": c["score"],
                         "severity": SEV.get(c["severity"] or "", "Sin dato"), "criticidad": crit, "epss": p})
    order = {"Urgente": 0, "Alta": 1, "Media": 2, "Baja": 3, "Sin datos": 4}
    rows.sort(key=lambda r: (order[r["criticidad"]], -(r["score"] or 0)))
    return {"rows": rows, "checked": checked, "total": len(software), "scanned": data.get("scanned")}
