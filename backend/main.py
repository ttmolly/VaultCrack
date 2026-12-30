from fastapi import FastAPI, UploadFile, File, HTTPException
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse, JSONResponse
import uvicorn
import os
import subprocess
import hashlib
import json
from pathlib import Path
from datetime import datetime

app = FastAPI(title="VaultCrack")

BASE_DIR = Path(__file__).parent.parent
UPLOAD_DIR = BASE_DIR / "uploads"
NOTES_DIR = BASE_DIR / "notes"
VAULT_DIR = BASE_DIR / "vault"
UPLOAD_DIR.mkdir(exist_ok=True)
NOTES_DIR.mkdir(exist_ok=True)
VAULT_DIR.mkdir(exist_ok=True)

# Simple in-memory store for demo (replace with SQLCipher later)
captures = []
notes = []

def run_hcx(pcap_path: Path) -> dict:
    """Run hcxpcapngtool and return result."""
    out_hash = pcap_path.with_suffix(".hc22000")
    try:
        result = subprocess.run(
            ["hcxpcapngtool", "-o", str(out_hash), str(pcap_path)],
            capture_output=True, text=True, timeout=60
        )
        if out_hash.exists() and out_hash.stat().st_size > 0:
            with open(out_hash) as f:
                hash_line = f.read().strip().split("\n")[0]
            return {"status": "valid", "hash": hash_line, "path": str(out_hash)}
        else:
            return {"status": "failed", "reason": result.stderr or "no hash produced"}
    except Exception as e:
        return {"status": "failed", "reason": str(e)}

def get_bssid_essid(hash_line: str) -> tuple:
    """Extract BSSID and ESSID from hashcat 22000 line (rough)."""
    parts = hash_line.split("*")
    if len(parts) >= 4:
        bssid = parts[3] if len(parts) > 3 else "unknown"
        essid_hex = parts[5] if len(parts) > 5 else ""
        try:
            essid = bytes.fromhex(essid_hex).decode("utf-8", errors="ignore")
        except:
            essid = essid_hex
        return bssid, essid
    return "unknown", "unknown"

@app.post("/api/drop")
async def drop_files(files: list[UploadFile] = File(...)):
    results = []
    seen = {}  # key: bssid+essid -> best capture

    for file in files:
        dest = UPLOAD_DIR / file.filename
        with open(dest, "wb") as f:
            f.write(await file.read())

        hcx_result = run_hcx(dest)
        entry = {
            "filename": file.filename,
            "timestamp": datetime.utcnow().isoformat(),
            "hcx": hcx_result
        }

        if hcx_result["status"] == "valid":
            bssid, essid = get_bssid_essid(hcx_result["hash"])
            key = f"{bssid}:{essid}"
            entry["bssid"] = bssid
            entry["essid"] = essid
            entry["tag"] = "ready"

            if key in seen:
                # Duplicate found — keep the best (longer/fuller hash preferred)
                old = seen[key]
                if len(hcx_result["hash"]) > len(old.get("hcx", {}).get("hash", "")):
                    # New one is better
                    notes.append({
                        "type": "duplicate",
                        "message": f"Duplicate of {essid} ({bssid}). Kept better hash from {file.filename}",
                        "old_file": old["filename"],
                        "new_file": file.filename,
                        "timestamp": datetime.utcnow().isoformat()
                    })
                    seen[key] = entry
                else:
                    notes.append({
                        "type": "duplicate",
                        "message": f"Duplicate of {essid} ({bssid}). Kept previous better hash. Skipped {file.filename}",
                        "old_file": old["filename"],
                        "new_file": file.filename,
                        "timestamp": datetime.utcnow().isoformat()
                    })
                    entry["tag"] = "duplicate-skipped"
            else:
                seen[key] = entry
                captures.append(entry)
        else:
            # Failed to hash
            notes.append({
                "type": "failed",
                "message": f"Failed to produce valid hash: {file.filename} — {hcx_result.get('reason', 'unknown')}",
                "filename": file.filename,
                "timestamp": datetime.utcnow().isoformat()
            })
            entry["tag"] = "failed"
            results.append(entry)

    # Add the best ones
    for entry in seen.values():
        if entry not in captures:
            captures.append(entry)
        results.append(entry)

    return {"processed": len(files), "results": results, "notes_added": len(notes)}

@app.get("/api/notes")
async def get_notes():
    return {"notes": notes[-50:]}  # last 50

@app.get("/api/captures")
async def get_captures():
    return {"captures": captures}

@app.get("/", response_class=HTMLResponse)
async def root():
    with open(BASE_DIR / "frontend" / "index.html") as f:
        return f.read()

if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8080)
