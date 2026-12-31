# VaultCrack

Local tool for organizing Wi-Fi captures you already have. It keeps one encrypted vault, cleans duplicates, tracks which wordlists have been tried, and can launch hashcat with a session file so a job can resume after the app closes.

It does **not** capture traffic, deauthenticate clients, or inject frames. It only organizes files and, when you ask, calls `hcxpcapngtool` and `hashcat` on disk.

Only use it on networks you own or have permission to test.

## What works

- Password unlock. The database is SQLCipher. A wrong password does not decrypt it.
- Drop & clean: pcap/pcapng/cap through `hcxpcapngtool`, or a ready `.hc22000` file. Same BSSID + ESSID collapses to the stronger hash. Failures and duplicates land in Notes.
- Notes and a small insight board (ESSID patterns, wordlist hit rate, lists that failed together).
- Cracked: a sidebar page for recovered handshakes only. It shows the ESSID, BSSID, passphrase, wordlist, and time, with one-click copy and a short note. Search by ESSID, BSSID, wordlist, or date, and export the list as CSV. Once a passphrase is stored it stays stored. A later import keeps the cracked tag, and deleting a wordlist does not delete the passphrase.
- Mark cracked by hand: open a handshake and paste a password you already know, or find it from the Cracked page. That does not run hashcat, and it will not replace a passphrase that is already stored.
- Search on Vault, Notes, and Cracked (ESSID, BSSID, tag or note kind, and a date range).
- Export metadata writes a JSON backup of names, tags, notes, job status, and map points. It leaves out hash lines and passphrases. Use the Cracked CSV when you need the passwords.
- Large vaults stay paged. Captures, notes, jobs, and cracked results load 50 at a time. List queries do not pull hash lines into memory. The log rotates (about 2 MB total) and redacts hash lines.
- Wordlists: upload a file or register a path. Line counts run in the background. Each job records an attempt against the handshake.
- Jobs: one hashcat at a time, mode 22000, dictionary only, `--session` restore files under `vault/sessions/`. Pause sends SIGINT so hashcat can write the restore file. After a restart the job shows as Interrupted and Resume continues it.
- Map: Leaflet + OpenStreetMap. Import a WiGLE CSV or a file with `bssid,essid,lat,lon`. Points with a matching BSSID are linked onto the capture.
- Plugins: any `plugins/*.py` with `process(handshake) -> dict`. See `plugins/example_plugin.py`.

## Requirements

- Python 3.10+
- Optional: `hcxpcapngtool` (pcap conversion) and `hashcat` (jobs). The UI still runs without them and records a clear failure when a step needs a missing tool.

`sqlcipher3` ships its own SQLCipher build, so you do not need a system SQLCipher library.

## Quick start

```bash
git clone https://github.com/ttmolly/VaultCrack.git
cd VaultCrack
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python -m backend.main
```

Open http://127.0.0.1:8080

The first screen creates the vault. After that, the same password unlocks it. Lock from the sidebar when you are done. The passphrase is not written to the log.

Set `VAULTCRACK_HOST` and `VAULTCRACK_PORT` if you need something other than `127.0.0.1:8080`.

## Jobs and resume

1. Import a handshake and add a wordlist.
2. Start a job. VaultCrack runs `hashcat -m 22000 -a 0` with `--session`.
3. Pause, or quit the app. The `.restore` file stays in `vault/sessions/`.
4. Unlock again and press Resume. That runs `hashcat --restore` in the same directory.

Only one hashcat process runs at a time. Extra jobs stay queued. Nothing is bundled as a wordlist.

## Map

Import a CSV. WiGLE's download format (the `WigleWifi-` preamble plus `CurrentLatitude`) and a plain `bssid,essid,lat,lon,signal` header both work. Vault captures that already have coordinates are drawn in brass. Wardrive rows are drawn in grey. Tiles are OpenStreetMap.

## Plugins

Put a Python file in `plugins/`. It needs a `process(handshake)` function. The dict includes `bssid`, `essid`, `filename`, `tag`, `hash`, `quality`, `hash_type`, `lat`, `lon`, `signal`, and `notes`. Return a dict; `note` is shown in the log. A broken plugin is reported and skipped.

## Layout

- `backend/` — FastAPI app, SQLCipher vault, cleaner, job runner, plugins, map import
- `frontend/` — UI (Leaflet is vendored under `frontend/vendor/leaflet/`)
- `plugins/` — drop-in modules
- `uploads/`, `wordlists/`, `vault/` — created at runtime, not committed. `vault/vault.db` is the encrypted database.

## Tests

```bash
python -m unittest discover -s tests
```

## Fonts and map library

IBM Plex is embedded for the UI and licensed under the SIL Open Font License. See `frontend/fonts/OFL.txt`. Leaflet 1.9.4 is BSD-2-Clause.
