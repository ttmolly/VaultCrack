"""Runtime paths. Tests can point VAULTCRACK_HOME at a temp directory."""

import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = Path(os.environ.get("VAULTCRACK_HOME", ROOT)).resolve()

UPLOADS = DATA / "uploads"
WORDLISTS = DATA / "wordlists"
VAULT_DIR = DATA / "vault"
SESSIONS = VAULT_DIR / "sessions"
LOG_DIR = VAULT_DIR / "logs"
DB_PATH = VAULT_DIR / "vault.db"
POTFILE = VAULT_DIR / "vault.pot"
PLUGINS = ROOT / "plugins"
FRONTEND = ROOT / "frontend"

MAX_UPLOAD_BYTES = 256 * 1024 * 1024


def ensure_runtime_dirs() -> None:
    for path in (UPLOADS, WORDLISTS, VAULT_DIR, SESSIONS, LOG_DIR):
        path.mkdir(parents=True, exist_ok=True)
