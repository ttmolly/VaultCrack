"""Drop & clean. Convert captures with hcxpcapngtool, then keep the best hash per network."""

from __future__ import annotations

import logging
import shutil
import subprocess
from pathlib import Path

from backend.hashparse import extract_hash_lines, is_pcap, looks_like_hash_text
from backend.paths import UPLOADS

logger = logging.getLogger("vaultcrack.cleaner")

HCX_TIMEOUT = 90


def safe_filename(name: str) -> str:
    raw = Path(name or "capture").name
    cleaned = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in raw).strip("._")
    return (cleaned or "capture")[:120]


def unique_path(directory: Path, filename: str) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    candidate = directory / filename
    if not candidate.exists():
        return candidate
    stem, suffix = candidate.stem, candidate.suffix
    for index in range(1, 1000):
        nxt = directory / f"{stem}-{index}{suffix}"
        if not nxt.exists():
            return nxt
    raise RuntimeError("Could not find a free filename")


def run_hcx(pcap_path: Path) -> dict:
    tool = shutil.which("hcxpcapngtool")
    if not tool:
        return {"ok": False, "reason": "hcxpcapngtool is not installed or not on PATH"}
    out_path = pcap_path.with_suffix(".hc22000")
    try:
        result = subprocess.run(
            [tool, "-o", str(out_path), str(pcap_path)],
            capture_output=True,
            text=True,
            timeout=HCX_TIMEOUT,
        )
    except subprocess.TimeoutExpired:
        return {"ok": False, "reason": "hcxpcapngtool timed out"}
    except OSError as exc:
        return {"ok": False, "reason": str(exc)}
    if not out_path.exists() or out_path.stat().st_size == 0:
        detail = (result.stderr or result.stdout or "no hash produced").strip()
        return {"ok": False, "reason": detail[-500:] or "no hash produced"}
    return {"ok": True, "path": str(out_path), "text": out_path.read_text(errors="replace")}


def _store(filename: str, data: bytes) -> Path:
    path = unique_path(UPLOADS, safe_filename(filename))
    path.write_bytes(data)
    return path


def ingest_one(vault, filename: str, data: bytes) -> dict:
    """Store one upload and fold every network in it into the vault."""
    if not data:
        return {"filename": filename, "outcomes": [_failed(vault, filename, "", "Empty file")]}
    stored = _store(filename, data)
    outcomes = []
    if is_pcap(data) or not looks_like_hash_text(data):
        converted = run_hcx(stored)
        if not converted["ok"]:
            outcomes.append(_failed(vault, stored.name, str(stored), converted["reason"]))
            return {"filename": stored.name, "outcomes": outcomes}
        text = converted["text"]
        hash_path = converted["path"]
    else:
        text = data.decode("utf-8", errors="replace")
        hash_path = str(stored)
    parsed_lines = extract_hash_lines(text)
    if not parsed_lines:
        outcomes.append(_failed(vault, stored.name, str(stored), "No WPA hash lines found"))
        return {"filename": stored.name, "outcomes": outcomes}
    with vault.transaction():
        for parsed in parsed_lines:
            action, row = vault.keep_best(parsed, stored.name, str(stored), hash_path)
            label = parsed["essid"] or "(hidden)"
            if action == "kept":
                message = f"Kept {label} ({parsed['bssid']}) from {stored.name}. Quality {parsed['quality']}."
                vault.add_event(row["id"], "import", message)
            elif action == "replaced":
                message = (
                    f"Replaced {label} ({parsed['bssid']}) with a better hash from {stored.name}. "
                    f"Quality {parsed['quality']}."
                )
                vault.add_event(row["id"], "duplicate", message)
            else:
                message = (
                    f"Duplicate of {label} ({parsed['bssid']}). "
                    f"Kept the earlier hash and skipped {stored.name}."
                )
                vault.add_event(row["id"], "duplicate", message)
            outcomes.append({
                "action": action,
                "message": message,
                "bssid": parsed["bssid"],
                "essid": parsed["essid"],
                "tag": row["tag"],
                "quality": row["quality"],
                "capture_id": row["id"],
            })
    logger.info("ingested %s (%s outcome(s))", stored.name, len(outcomes))
    return {"filename": stored.name, "outcomes": outcomes}


def _failed(vault, filename: str, stored_path: str, reason: str) -> dict:
    reason = (reason or "unknown error").replace("\n", " ")[:500]
    with vault._guard:
        existing = vault.find_failed_filename(filename)
        if existing:
            row = existing
        else:
            row = vault.insert_capture(
                filename=filename,
                stored_path=stored_path or None,
                tag="failed",
                quality=0,
                essid="",
                bssid=None,
            )
        message = f"Failed to produce a valid hash: {filename} — {reason}"
        vault.add_event(row["id"], "failed", message)
    logger.info("hash failed for %s: %s", filename, reason)
    return {
        "action": "failed",
        "message": message,
        "bssid": "",
        "essid": "",
        "tag": "failed",
        "quality": 0,
        "capture_id": row["id"],
    }


def ingest_many(vault, items: list[tuple[str, bytes]]) -> dict:
    results = [ingest_one(vault, name, data) for name, data in items]
    return {"processed": len(items), "results": results}
