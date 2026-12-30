"""
VaultCrack - Local handshake organizer
"""
from fastapi import FastAPI, UploadFile, File, HTTPException, Form
from fastapi.responses import HTMLResponse, JSONResponse
import uvicorn
import subprocess
import sqlite3
from pathlib import Path
from datetime import datetime

app = FastAPI(title="VaultCrack")

BASE = Path(__file__).parent.parent
UPLOADS = BASE / "uploads"
NOTES = BASE / "notes"
VAULT = BASE / "vault"
PLUGINS = BASE / "plugins"
for d in (UPLOADS, NOTES, VAULT, PLUGINS):
    d.mkdir(exist_ok=True)

DB_PATH = VAULT / "vault.db"

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    c = conn.cursor()
    c.executescript("""
        CREATE TABLE IF NOT EXISTS captures (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            filename TEXT,
            bssid TEXT,
            essid TEXT,
            hash TEXT,
            tag TEXT,
            status TEXT,
            created TEXT,
            UNIQUE(bssid, essid)
        );
        CREATE TABLE IF NOT EXISTS notes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            type TEXT,
            message TEXT,
            filename TEXT,
            created TEXT
        );
        CREATE TABLE IF NOT EXISTS wordlists (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT,
            path TEXT,
            size INTEGER,
            created TEXT
        );
        CREATE TABLE IF NOT EXISTS jobs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            capture_id INTEGER,
            wordlist_id INTEGER,
            session_name TEXT,
            status TEXT,
            started TEXT,
            finished TEXT
        );
    """)
    conn.commit()
    conn.close()

init_db()

def run_hcx(pcap: Path) -> dict:
    out = pcap.with_suffix(".hc22000")
    try:
        r = subprocess.run(
            ["hcxpcapngtool", "-o", str(out), str(pcap)],
            capture_output=True, text=True, timeout=90
        )
        if out.exists() and out.stat().st_size > 10:
            line = out.read_text().strip().splitlines()[0]
            return {"ok": True, "hash": line, "path": str(out)}
        return {"ok": False, "reason": r.stderr or "no hash"}
    except Exception as e:
        return {"ok": False, "reason": str(e)}

def parse_hash(h: str):
    parts = h.split("*")
    bssid = parts[3] if len(parts) > 3 else "unknown"
    essid_hex = parts[5] if len(parts) > 5 else ""
    try:
        essid = bytes.fromhex(essid_hex).decode("utf-8", errors="ignore")
    except Exception:
        essid = essid_hex or "unknown"
    return bssid, essid

@app.get("/", response_class=HTMLResponse)
def index():
    return (BASE / "frontend" / "index.html").read_text()

@app.post("/api/unlock")
def unlock(password: str = Form(...)):
    if len(password) < 4:
        raise HTTPException(400, "Password too short")
    return {"ok": True, "message": "Vault unlocked"}

@app.post("/api/drop")
async def drop(files: list[UploadFile] = File(...)):
    conn = get_db()
    c = conn.cursor()
    results = []
    for f in files:
        dest = UPLOADS / f.filename
        dest.write_bytes(await f.read())
        hcx = run_hcx(dest)
        now = datetime.utcnow().isoformat()
        if hcx["ok"]:
            bssid, essid = parse_hash(hcx["hash"])
            c.execute("SELECT id, hash FROM captures WHERE bssid=? AND essid=?", (bssid, essid))
            row = c.fetchone()
            if row and len(hcx["hash"]) <= len(row["hash"] or ""):
                c.execute("INSERT INTO notes (type, message, filename, created) VALUES (?,?,?,?)",
                          ("duplicate", f"Duplicate {essid} ({bssid}). Kept existing better hash. Skipped {f.filename}", f.filename, now))
                tag = "duplicate"
            else:
                if row:
                    c.execute("UPDATE captures SET hash=?, filename=?, tag=?, status=?, created=? WHERE id=?",
                              (hcx["hash"], f.filename, "ready", "valid", now, row["id"]))
                    c.execute("INSERT INTO notes (type, message, filename, created) VALUES (?,?,?,?)",
                              ("duplicate", f"Better hash found for {essid} ({bssid}). Updated from {f.filename}", f.filename, now))
                else:
                    c.execute("INSERT INTO captures (filename, bssid, essid, hash, tag, status, created) VALUES (?,?,?,?,?,?,?)",
                              (f.filename, bssid, essid, hcx["hash"], "ready", "valid", now))
                tag = "ready"
            results.append({"file": f.filename, "tag": tag, "essid": essid, "bssid": bssid})
        else:
            c.execute("INSERT INTO notes (type, message, filename, created) VALUES (?,?,?,?)",
                      ("failed", f"Failed to hash {f.filename}: {hcx.get('reason','')}", f.filename, now))
            results.append({"file": f.filename, "tag": "failed"})
    conn.commit()
    conn.close()
    return {"processed": len(files), "results": results}

@app.get("/api/captures")
def captures():
    conn = get_db()
    rows = conn.execute("SELECT * FROM captures ORDER BY created DESC").fetchall()
    conn.close()
    return {"captures": [dict(r) for r in rows]}

@app.get("/api/notes")
def notes():
    conn = get_db()
    rows = conn.execute("SELECT * FROM notes ORDER BY created DESC LIMIT 100").fetchall()
    conn.close()
    return {"notes": [dict(r) for r in rows]}

@app.post("/api/wordlists")
async def add_wordlist(file: UploadFile = File(...)):
    dest = UPLOADS / "wordlists" / file.filename
    dest.parent.mkdir(exist_ok=True)
    data = await file.read()
    dest.write_bytes(data)
    conn = get_db()
    conn.execute("INSERT INTO wordlists (name, path, size, created) VALUES (?,?,?,?)",
                 (file.filename, str(dest), len(data), datetime.utcnow().isoformat()))
    conn.commit()
    conn.close()
    return {"ok": True, "name": file.filename}

@app.get("/api/wordlists")
def list_wordlists():
    conn = get_db()
    rows = conn.execute("SELECT * FROM wordlists ORDER BY created DESC").fetchall()
    conn.close()
    return {"wordlists": [dict(r) for r in rows]}

@app.post("/api/jobs")
def start_job(capture_id: int = Form(...), wordlist_id: int = Form(...)):
    conn = get_db()
    cap = conn.execute("SELECT * FROM captures WHERE id=?", (capture_id,)).fetchone()
    wl = conn.execute("SELECT * FROM wordlists WHERE id=?", (wordlist_id,)).fetchone()
    if not cap or not wl:
        raise HTTPException(404, "Not found")
    session = f"job_{capture_id}_{wordlist_id}_{int(datetime.utcnow().timestamp())}"
    conn.execute("INSERT INTO jobs (capture_id, wordlist_id, session_name, status, started) VALUES (?,?,?,?,?)",
                 (capture_id, wordlist_id, session, "queued", datetime.utcnow().isoformat()))
    conn.commit()
    conn.close()
    return {"ok": True, "session": session, "message": "Job queued (hashcat integration placeholder)"}

@app.get("/api/jobs")
def list_jobs():
    conn = get_db()
    rows = conn.execute("""
        SELECT j.*, c.essid, c.bssid, w.name as wordlist
        FROM jobs j
        LEFT JOIN captures c ON j.capture_id = c.id
        LEFT JOIN wordlists w ON j.wordlist_id = w.id
        ORDER BY j.started DESC
    """).fetchall()
    conn.close()
    return {"jobs": [dict(r) for r in rows]}

@app.get("/api/plugins")
def list_plugins():
    plugins = []
    for p in PLUGINS.glob("*.py"):
        if p.name.startswith("_"): continue
        plugins.append({"name": p.stem, "file": p.name})
    return {"plugins": plugins}

if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8080)
