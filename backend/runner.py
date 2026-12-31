"""One hashcat at a time, with a session file so a quit or reboot can resume.

The runner only starts hashcat in dictionary mode 22000 against a hash that is
already in the vault. It does not capture traffic and it does not inject frames.
Pause sends SIGINT so hashcat can write its .restore file before it exits.
"""

from __future__ import annotations

import logging
import shutil
import signal
import subprocess
import threading
import time
from pathlib import Path

from backend.errors import VaultError
from backend.hashcat_status import parse_status_line
from backend.hashparse import mac_compact
from backend.paths import POTFILE, SESSIONS
from backend.vault import RESUMABLE_JOB, utcnow

logger = logging.getLogger("vaultcrack.jobs")


def _tail(lines: list[str]) -> str:
    kept = []
    for line in lines:
        lowered = line.lower()
        if "recovered" in lowered and not lowered.startswith("status") and not lowered.startswith("{"):
            continue
        kept.append(line.rstrip())
    return "\n".join(kept)[-600:]


def _read_secret(out_path: Path, pot_path: Path, bssid: str) -> str | None:
    if out_path.exists():
        text = out_path.read_text(errors="replace").strip()
        if text:
            last = text.splitlines()[-1].strip()
            if last:
                return last.rsplit(":", 1)[-1] if ":" in last else last
    if pot_path.exists() and bssid:
        compact = mac_compact(bssid)
        for line in pot_path.read_text(errors="replace").splitlines():
            if compact and compact in line.lower().replace(":", ""):
                piece = line.strip()
                if piece:
                    return piece.rsplit(":", 1)[-1] if ":" in piece else piece
    return None


class JobRunner:
    def __init__(self, vault):
        self.vault = vault
        self._thread: threading.Thread | None = None
        self._wake = threading.Event()
        self._shutdown = threading.Event()
        self._guard = threading.Lock()
        self._proc: subprocess.Popen | None = None
        self._proc_job: int | None = None
        self._pause = False
        self._stop = False

    def attach(self) -> None:
        first = self._thread is None or not self._thread.is_alive()
        if not first:
            return
        self._shutdown.clear()
        try:
            self.vault.mark_orphaned_jobs()
        except Exception:
            logger.exception("could not reconcile jobs")
        self._thread = threading.Thread(target=self._loop, name="vaultcrack-jobs", daemon=True)
        self._thread.start()

    def detach(self) -> None:
        """Stop the worker before the vault connection is closed."""
        self._shutdown.set()
        self._wake.set()
        with self._guard:
            proc = self._proc
            self._pause = True
        if proc and proc.poll() is None:
            _signal(proc, signal.SIGINT)
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=12)
        with self._guard:
            proc = self._proc
        if proc and proc.poll() is None:
            _signal(proc, signal.SIGTERM)
            if self._thread:
                self._thread.join(timeout=3)
        try:
            if self.vault.conn is not None:
                self.vault.mark_orphaned_jobs()
        except Exception:
            logger.exception("could not mark jobs after shutdown")

    def enqueue(self, capture_id: int, wordlist_id: int, confirm: bool = False) -> dict:
        capture = self.vault.get_capture(capture_id)
        if not capture:
            raise VaultError("Capture not found.", 404)
        if not capture.get("hash_line"):
            raise VaultError("That capture has no hash to run.", 400)
        if capture.get("tag") == "cracked" or self.vault.has_secret(capture_id):
            raise VaultError("This handshake is already recovered. The passphrase stays as it is.", 409)
        wordlist = self.vault.get_wordlist(wordlist_id)
        if not wordlist:
            raise VaultError("Wordlist not found.", 404)
        if not Path(wordlist["path"]).is_file():
            raise VaultError("The wordlist file is missing on disk.", 400)
        active = self.vault.active_job_for_pair(capture_id, wordlist_id)
        if active and active["status"] in ("queued", "running", "pausing"):
            raise VaultError("A job for that handshake and wordlist is already in progress.", 409)
        if active and active["status"] in RESUMABLE_JOB:
            raise VaultError("That pair already has a session. Resume it instead of starting another.", 409)
        already = self.vault.prior_finished_attempt(capture_id, wordlist_id)
        if already and not confirm:
            raise VaultError("This wordlist was already tried on that handshake. Confirm to run it again.", 409)
        job = self.vault.create_job(capture_id, wordlist_id)
        self.vault.add_event(
            capture_id,
            "job",
            f"Queued {wordlist['name']} against {capture.get('essid') or '(hidden)'}.",
        )
        self._wake.set()
        return {"job": self.vault.get_job(job["id"]), "already_tried": already}

    def pause(self, job_id: int) -> dict:
        job = self._require_job(job_id)
        if job["status"] == "queued":
            self.vault.update_job(job_id, status="paused")
            self.vault.record_attempt_status(job_id, "paused")
            return self.vault.get_job(job_id)
        if job["status"] != "running":
            raise VaultError("That job is not running.", 409)
        self._ask(job_id, pause=True)
        self.vault.update_job(job_id, status="pausing")
        return self.vault.get_job(job_id)

    def stop(self, job_id: int) -> dict:
        job = self._require_job(job_id)
        if job["status"] == "queued":
            self.vault.update_job(job_id, status="aborted", finished_at=utcnow(), error="Stopped before start")
            self.vault.record_attempt_status(job_id, "aborted")
            return self.vault.get_job(job_id)
        if job["status"] != "running":
            raise VaultError("That job is not running.", 409)
        self._ask(job_id, pause=False)
        self.vault.update_job(job_id, status="pausing")
        return self.vault.get_job(job_id)

    def resume(self, job_id: int) -> dict:
        job = self._require_job(job_id)
        if job["status"] not in RESUMABLE_JOB:
            raise VaultError("That job cannot be resumed.", 409)
        restore = SESSIONS / f"{job['session_name']}.restore"
        if not restore.exists():
            raise VaultError("No hashcat session file for that job. Start a new one instead.", 404)
        self.vault.update_job(job_id, status="queued", resume=1, error=None, finished_at=None)
        self.vault.record_attempt_status(job_id, "queued")
        self._wake.set()
        return self.vault.get_job(job_id)

    def _require_job(self, job_id: int) -> dict:
        job = self.vault.get_job(job_id)
        if not job:
            raise VaultError("Job not found.", 404)
        return job

    def _ask(self, job_id: int, pause: bool) -> None:
        with self._guard:
            if self._proc_job != job_id or self._proc is None:
                raise VaultError("That job is not the one hashcat is running.", 409)
            self._pause = pause
            self._stop = not pause
            proc = self._proc
        _signal(proc, signal.SIGINT)

    def _loop(self) -> None:
        while not self._shutdown.is_set():
            job = None
            try:
                job = self.vault.next_queued_job()
            except Exception:
                logger.exception("queue read failed")
            if self._shutdown.is_set():
                break
            if not job:
                self._wake.wait(1.0)
                self._wake.clear()
                continue
            try:
                self._run_job(job)
            except Exception:
                logger.exception("job %s crashed", job.get("id"))
                try:
                    self.vault.update_job(
                        job["id"],
                        status="failed",
                        error="Job runner crashed",
                        finished_at=utcnow(),
                    )
                    self.vault.record_attempt_status(job["id"], "failed")
                except Exception:
                    logger.exception("could not record job failure")

    def _run_job(self, job: dict) -> None:
        job_id = job["id"]
        binary = shutil.which("hashcat")
        if not binary:
            self._fail(job_id, "hashcat is not installed or not on PATH")
            return
        wordlist = Path(job["wordlist_path"])
        if not wordlist.is_file():
            self._fail(job_id, "Wordlist file is missing")
            return
        if not job.get("hash_line"):
            self._fail(job_id, "Capture has no hash")
            return
        SESSIONS.mkdir(parents=True, exist_ok=True)
        session = job["session_name"]
        hash_path = SESSIONS / f"{session}.hc22000"
        out_path = SESSIONS / f"{session}.out"
        log_path = SESSIONS / f"{session}.log"
        restore_path = SESSIONS / f"{session}.restore"
        if job.get("resume"):
            if not restore_path.exists():
                self._fail(job_id, "Session file disappeared before resume")
                return
            command = [
                binary,
                "--session", session,
                "--restore",
                "--potfile-path", str(POTFILE),
                "--status",
                "--status-json",
                "--status-timer", "3",
                "--logfile-disable",
            ]
        else:
            hash_path.write_text(job["hash_line"].strip() + "\n", encoding="utf-8")
            command = [
                binary,
                "-m", "22000",
                "-a", "0",
                "--session", session,
                "--potfile-path", str(POTFILE),
                "--status",
                "--status-json",
                "--status-timer", "3",
                "--outfile", str(out_path),
                "--outfile-format", "3",
                "--logfile-disable",
                str(hash_path),
                str(wordlist.resolve()),
            ]
        if shutil.which("stdbuf"):
            command = ["stdbuf", "-oL", "-eL", *command]
        self.vault.update_job(
            job_id,
            status="running",
            started_at=job.get("started_at") or utcnow(),
            error=None,
        )
        self.vault.record_attempt_status(job_id, "running")
        log_handle = open(log_path, "a", encoding="utf-8", errors="replace")
        try:
            proc = subprocess.Popen(
                command,
                cwd=str(SESSIONS),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
            )
        except OSError as exc:
            log_handle.close()
            self._fail(job_id, str(exc))
            return
        with self._guard:
            self._proc = proc
            self._proc_job = job_id
            self._pause = False
            self._stop = False
        tail: list[str] = []
        last_write = 0.0
        code = None
        paused = False
        stopped = False
        try:
            assert proc.stdout is not None
            for line in proc.stdout:
                log_handle.write(_log_line(line))
                tail.append(line)
                if len(tail) > 40:
                    del tail[0]
                parsed = parse_status_line(line)
                if not parsed:
                    continue
                now = time.time()
                if now - last_write < 2:
                    continue
                self.vault.update_job(
                    job_id,
                    progress=parsed.get("progress", 0),
                    speed=parsed.get("speed") or "",
                    eta=parsed.get("eta") or "",
                )
                last_write = now
            code = proc.wait()
        except Exception:
            if proc.poll() is None:
                _signal(proc, signal.SIGTERM)
            raise
        finally:
            log_handle.close()
            with self._guard:
                paused = self._pause
                stopped = self._stop
                if self._proc is proc:
                    self._proc = None
                    self._proc_job = None
        if code is None:
            if proc.poll() is None:
                _signal(proc, signal.SIGTERM)
            return
        if self._shutdown.is_set() and code not in (0, 1):
            paused = True
        if code == 0:
            secret = _read_secret(out_path, POTFILE, job.get("bssid") or "")
            self.vault.update_job(
                job_id,
                status="cracked",
                progress=100,
                recovered=secret or "",
                error=None,
                eta="",
                finished_at=utcnow(),
            )
            self.vault.record_attempt_status(job_id, "cracked")
            if secret:
                self.vault.remember_secret(job["capture_id"], secret, job.get("wordlist") or "")
            else:
                self.vault.update_capture(job["capture_id"], tag="cracked")
            self.vault.add_event(
                job["capture_id"],
                "job",
                f"Recovered a passphrase for {job.get('essid') or '(hidden)'} with {job.get('wordlist')}.",
            )
            logger.info("job %s recovered a passphrase", job_id)
            return
        if code == 1:
            self.vault.update_job(job_id, status="exhausted", progress=100, eta="", finished_at=utcnow(), error=None)
            self.vault.record_attempt_status(job_id, "exhausted")
            self.vault.add_event(
                job["capture_id"],
                "job",
                f"{job.get('wordlist')} was exhausted on {job.get('essid') or '(hidden)'}.",
            )
            return
        if paused or stopped or code in (2, 3, 4, 5):
            status = "aborted" if stopped else "paused"
            self.vault.update_job(
                job_id,
                status=status,
                finished_at=utcnow() if status == "aborted" else None,
                error=None if restore_path.exists() or status == "paused" else _tail(tail),
            )
            self.vault.record_attempt_status(job_id, status)
            return
        self._fail(job_id, _tail(tail) or f"hashcat exited {code}")

    def _fail(self, job_id: int, message: str) -> None:
        self.vault.update_job(job_id, status="failed", error=message[:600], finished_at=utcnow())
        self.vault.record_attempt_status(job_id, "failed")
        logger.info("job %s failed: %s", job_id, message.splitlines()[0][:160] if message else "")


def _log_line(line: str) -> str:
    """Keep hashcat's status stream, but never write a recovered passphrase to disk twice."""
    text = line or ""
    if "WPA*" in text and ":" in text:
        return "[recovered line omitted]\n"
    return text


def _signal(proc: subprocess.Popen, sig: int) -> None:
    try:
        proc.send_signal(sig)
    except OSError:
        pass
