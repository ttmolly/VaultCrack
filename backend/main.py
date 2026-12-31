"""VaultCrack HTTP API and UI.

The process starts locked. Nothing in the vault is readable until the
passphrase opens the SQLCipher database. A wrong passphrase does not
decrypt the file.
"""

from __future__ import annotations

import json
import logging
import os
import sys
import threading
from logging.handlers import RotatingFileHandler
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from fastapi import FastAPI, File, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles

from backend.cleaner import ingest_many, safe_filename, unique_path
from backend.errors import VaultError
from backend.paths import FRONTEND, LOG_DIR, MAX_UPLOAD_BYTES, POTFILE, WORDLISTS, ensure_runtime_dirs
from backend.plugins import discover, run_on_captures
from backend.runner import JobRunner
from backend.vault import Vault, public_capture
from backend.wardrive import parse_wardrive_csv

logger = logging.getLogger("vaultcrack")

vault = Vault()
runner = JobRunner(vault)

app = FastAPI(title="VaultCrack")


class _Redact(logging.Filter):
    """Drop lines that look like a hash or a recovered secret."""

    def filter(self, record: logging.LogRecord) -> bool:
        text = record.getMessage()
        if "WPA*" in text or "passphrase=" in text.lower():
            record.msg = "redacted sensitive record"
            record.args = ()
        return True


def setup_logging() -> None:
    ensure_runtime_dirs()
    logger.setLevel(logging.INFO)
    logger.handlers.clear()
    formatter = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    redact = _Redact()
    stream = logging.StreamHandler()
    stream.setFormatter(formatter)
    stream.addFilter(redact)
    logger.addHandler(stream)
    try:
        handle = RotatingFileHandler(
            LOG_DIR / "vaultcrack.log",
            maxBytes=512_000,
            backupCount=4,
            encoding="utf-8",
        )
        handle.setFormatter(formatter)
        handle.addFilter(redact)
        logger.addHandler(handle)
    except OSError:
        logger.warning("file logging unavailable")
    logger.propagate = False


def _tools() -> dict:
    import shutil

    return {
        "hashcat": bool(shutil.which("hashcat")),
        "hcxpcapngtool": bool(shutil.which("hcxpcapngtool")),
    }


def _job(row: dict) -> dict:
    data = dict(row)
    secret = data.pop("recovered", None)
    data["has_secret"] = bool(secret) or bool(data.get("has_secret"))
    data.pop("wordlist_path", None)
    data.pop("hash_line", None)
    return data


def _require() -> None:
    if vault.conn is None:
        raise HTTPException(status_code=423, detail="Vault is locked")


@app.exception_handler(VaultError)
async def vault_error(_request: Request, exc: VaultError):
    return JSONResponse({"detail": exc.message}, status_code=exc.status)


@app.middleware("http")
async def log_request(request: Request, call_next):
    try:
        response = await call_next(request)
    except Exception:
        logger.exception("request failed %s %s", request.method, request.url.path)
        raise
    if response.status_code >= 500:
        logger.error("%s %s -> %s", request.method, request.url.path, response.status_code)
    return response


@app.get("/api/health")
def health():
    return {"ok": True, "unlocked": vault.conn is not None}


@app.get("/api/vault/status")
def vault_status():
    return vault.status()


@app.post("/api/vault/unlock")
async def unlock(request: Request):
    body = await request.json()
    password = body.get("password") or ""
    create = bool(body.get("create"))
    status = vault.unlock(password, create=create)
    runner.attach()
    logger.info("vault unlocked (created=%s)", create)
    return status


@app.post("/api/vault/lock")
def lock():
    runner.detach()
    vault.lock()
    logger.info("vault locked")
    return vault.status()


@app.get("/api/tools")
def tools():
    _require()
    return _tools()


@app.get("/api/captures")
def list_captures(
    tag: str | None = None,
    q: str | None = None,
    limit: int = 50,
    offset: int = 0,
    hash_only: bool = False,
    since: str | None = None,
    until: str | None = None,
):
    _require()
    page = vault.list_captures(
        tag=tag or None,
        query=q,
        limit=limit,
        offset=offset,
        hash_only=hash_only,
        since=since,
        until=until,
    )
    return {
        "captures": [public_capture(row) for row in page["rows"]],
        "total": page["total"],
        "limit": page["limit"],
        "offset": page["offset"],
        "counts": page["counts"],
    }


@app.get("/api/captures/{capture_id}")
def capture_detail(capture_id: int):
    _require()
    detail = vault.capture_detail(capture_id)
    detail["capture"] = public_capture(detail["capture"], include_hash=True)
    return detail


@app.patch("/api/captures/{capture_id}")
async def patch_capture(capture_id: int, request: Request):
    _require()
    body = await request.json()
    fields = {}
    if "tag" in body and body["tag"]:
        fields["tag"] = str(body["tag"])
    if "notes" in body:
        fields["notes"] = str(body["notes"])[:4000]
    if body.get("clear_location"):
        fields["lat"] = None
        fields["lon"] = None
        fields["signal"] = None
    else:
        if "lat" in body or "lon" in body:
            try:
                lat = float(body["lat"])
                lon = float(body["lon"])
            except (TypeError, ValueError, KeyError):
                raise VaultError("Latitude and longitude must both be numbers.")
            if not (-90 <= lat <= 90 and -180 <= lon <= 180):
                raise VaultError("Coordinates are out of range.")
            fields["lat"] = lat
            fields["lon"] = lon
    if not fields:
        raise VaultError("Nothing to update.")
    row = vault.update_capture(capture_id, **fields)
    if "notes" in fields and row.get("tag") == "cracked":
        vault.set_recovered_note(capture_id, fields["notes"])
    if "notes" in fields:
        vault.add_event(capture_id, "manual", fields["notes"] or "(cleared note)")
    return {"capture": public_capture(row, include_hash=True)}


@app.delete("/api/captures/{capture_id}")
def delete_capture(capture_id: int):
    _require()
    vault.delete_capture(capture_id)
    return {"ok": True}


@app.post("/api/drop")
async def drop(files: list[UploadFile] = File(...)):
    _require()
    if len(files) > 40:
        raise VaultError("Drop up to 40 files at a time.", 400)
    items = []
    for upload in files:
        data = await upload.read()
        if len(data) > MAX_UPLOAD_BYTES:
            raise VaultError(f"{upload.filename} is larger than 256 MB.", 413)
        items.append((upload.filename or "capture", data))
    result = ingest_many(vault, items)
    return result


@app.post("/api/captures/{capture_id}/mark-cracked")
async def mark_cracked(capture_id: int, request: Request):
    _require()
    body = await request.json()
    password = str(body.get("password") or body.get("passphrase") or "").strip()
    if not password:
        raise VaultError("Paste the password first.")
    if len(password) > 128 or "\n" in password or "\x00" in password:
        raise VaultError("Password must be a single line, 128 characters or less.")
    already = vault.has_secret(capture_id)
    vault.remember_secret(capture_id, password, "manual")
    if already:
        vault.add_event(capture_id, "job", "Manual mark ignored. The stored passphrase was kept.")
    else:
        vault.add_event(capture_id, "job", "Marked cracked with a pasted password.")
    logger.info("capture %s marked cracked manually (kept_existing=%s)", capture_id, already)
    return {"ok": True, "kept_existing": already}


@app.get("/api/notes")
def notes(limit: int = 80, offset: int = 0, q: str | None = None, tag: str | None = None, since: str | None = None, until: str | None = None):
    _require()
    page = vault.list_events(limit, offset, query=q, kind=tag or None, since=since, until=until)
    return {"notes": page["rows"], "total": page["total"], "limit": page["limit"], "offset": page["offset"]}


@app.post("/api/notes")
async def add_note(request: Request):
    _require()
    body = await request.json()
    message = str(body.get("message") or "").strip()
    if not message:
        raise VaultError("Write a note first.")
    capture_id = body.get("capture_id")
    if capture_id is not None:
        capture_id = int(capture_id)
        if not vault.get_capture(capture_id):
            raise VaultError("Capture not found.", 404)
    event = vault.add_event(capture_id, "manual", message[:2000])
    return {"note": event}


@app.get("/api/cracked")
def cracked(limit: int = 50, offset: int = 0, q: str | None = None, since: str | None = None, until: str | None = None):
    _require()
    page = vault.list_cracked(limit, offset, query=q, since=since, until=until)
    return {
        "count": page["total"],
        "unfiltered": page["unfiltered"],
        "entries": page["rows"],
        "limit": page["limit"],
        "offset": page["offset"],
    }


@app.get("/api/export/cracked.csv")
def export_cracked_csv():
    _require()
    return Response(
        content=vault.cracked_csv(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=cracked.csv"},
    )


@app.get("/api/export/metadata.json")
def export_metadata():
    _require()
    payload = vault.export_metadata()
    logger.info("exported vault metadata (secrets excluded)")
    return Response(
        content=json.dumps(payload, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": "attachment; filename=vault-metadata.json"},
    )


@app.patch("/api/cracked/{capture_id}")
async def patch_cracked(capture_id: int, request: Request):
    _require()
    body = await request.json()
    note = str(body.get("notes") if "notes" in body else body.get("note") or "")
    saved = vault.set_recovered_note(capture_id, note)
    return {"note": saved["note"]}


@app.get("/api/insights")
def insights():
    _require()
    return vault.insights()


def _count_lines_later(wordlist_id: int, path: Path) -> None:
    def work():
        try:
            count = 0
            size = path.stat().st_size
            with path.open("rb") as handle:
                while True:
                    chunk = handle.read(1024 * 1024)
                    if not chunk:
                        break
                    count += chunk.count(b"\n")
            if vault.conn is not None:
                vault.update_wordlist(wordlist_id, line_count=count, size_bytes=size)
        except OSError as exc:
            logger.info("wordlist count failed: %s", exc)

    threading.Thread(target=work, name="wordlist-count", daemon=True).start()


@app.get("/api/wordlists")
def wordlists():
    _require()
    return {"wordlists": vault.list_wordlists()}


@app.post("/api/wordlists/path")
async def add_wordlist_path(request: Request):
    _require()
    body = await request.json()
    raw = str(body.get("path") or "").strip()
    if not raw:
        raise VaultError("Give a path to a wordlist file.")
    path = Path(raw).expanduser().resolve()
    if not path.is_file():
        raise VaultError("That path is not a file.", 400)
    name = str(body.get("name") or path.name)[:160]
    row = vault.add_wordlist(name, str(path), path.stat().st_size, None)
    _count_lines_later(row["id"], path)
    return {"wordlist": row}


@app.post("/api/wordlists/upload")
async def upload_wordlist(file: UploadFile = File(...)):
    _require()
    dest = unique_path(WORDLISTS, safe_filename(file.filename or "wordlist.txt"))
    size = 0
    with dest.open("wb") as handle:
        while True:
            chunk = await file.read(1024 * 1024)
            if not chunk:
                break
            size += len(chunk)
            if size > MAX_UPLOAD_BYTES:
                dest.unlink(missing_ok=True)
                raise VaultError("Wordlist is larger than 256 MB.", 413)
            handle.write(chunk)
    row = vault.add_wordlist(dest.name, str(dest.resolve()), size, None)
    _count_lines_later(row["id"], dest)
    return {"wordlist": row}


@app.delete("/api/wordlists/{wordlist_id}")
def delete_wordlist(wordlist_id: int):
    _require()
    row = vault.delete_wordlist(wordlist_id)
    path = Path(row["path"])
    try:
        if path.is_file() and WORDLISTS.resolve() in path.resolve().parents:
            path.unlink()
    except OSError:
        logger.info("left wordlist file in place")
    return {"ok": True}


@app.get("/api/jobs")
def list_jobs(limit: int = 50, offset: int = 0):
    _require()
    page = vault.list_jobs(limit, offset)
    return {"jobs": [_job(row) for row in page["rows"]], "total": page["total"], "limit": page["limit"], "offset": page["offset"]}


@app.post("/api/jobs")
async def start_job(request: Request):
    _require()
    body = await request.json()
    try:
        capture_id = int(body["capture_id"])
        wordlist_id = int(body["wordlist_id"])
    except (KeyError, TypeError, ValueError):
        raise VaultError("Pick a handshake and a wordlist.")
    result = runner.enqueue(capture_id, wordlist_id, confirm=bool(body.get("confirm")))
    result["job"] = _job(result["job"])
    return result


@app.post("/api/jobs/{job_id}/pause")
def pause_job(job_id: int):
    _require()
    return {"job": _job(runner.pause(job_id))}


@app.post("/api/jobs/{job_id}/resume")
def resume_job(job_id: int):
    _require()
    return {"job": _job(runner.resume(job_id))}


@app.post("/api/jobs/{job_id}/stop")
def stop_job(job_id: int):
    _require()
    return {"job": _job(runner.stop(job_id))}


@app.get("/api/map")
def map_data():
    _require()
    captures = [public_capture(row) for row in vault.list_located()]
    return {"points": vault.list_points(), "captures": captures}


@app.post("/api/map/import")
async def import_map(file: UploadFile = File(...)):
    _require()
    data = await file.read()
    if len(data) > 32 * 1024 * 1024:
        raise VaultError("CSV is larger than 32 MB.", 413)
    text = data.decode("utf-8-sig", errors="replace")
    points, skipped = parse_wardrive_csv(text)
    saved = vault.add_points(points, file.filename or "import.csv")
    vault.add_event(None, "map", f"Imported {saved['imported']} points from {file.filename or 'csv'}.")
    return {**saved, "skipped": skipped}


@app.delete("/api/map/points/{point_id}")
def delete_point(point_id: int):
    _require()
    vault.delete_point(point_id)
    return {"ok": True}


@app.delete("/api/map/points")
def clear_points():
    _require()
    removed = vault.clear_points()
    return {"removed": removed}


@app.get("/api/plugins")
def plugins():
    _require()
    return {"plugins": discover()}


@app.post("/api/plugins/run")
async def run_plugins(request: Request):
    _require()
    body = {}
    if request.headers.get("content-type", "").startswith("application/json"):
        body = await request.json()
    capture_id = body.get("capture_id")
    if capture_id:
        capture = vault.get_capture(int(capture_id))
        if not capture:
            raise VaultError("Capture not found.", 404)
        targets = [capture]
    else:
        targets = vault.captures_for_plugins()
    results = run_on_captures(vault, targets)
    return {"results": results}


@app.get("/", response_class=HTMLResponse)
def index():
    page = FRONTEND / "index.html"
    return HTMLResponse(page.read_text(encoding="utf-8"))


app.mount("/static", StaticFiles(directory=str(FRONTEND)), name="static")


def main() -> None:
    import uvicorn

    setup_logging()
    ensure_runtime_dirs()
    POTFILE.parent.mkdir(parents=True, exist_ok=True)
    host = os.environ.get("VAULTCRACK_HOST", "127.0.0.1")
    port = int(os.environ.get("VAULTCRACK_PORT", "8080"))
    logger.info("listening on %s:%s", host, port)
    uvicorn.run(app, host=host, port=port, log_level="info")


if __name__ == "__main__":
    main()
