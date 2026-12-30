# VaultCrack

Local desktop-style tool for organizing and managing Wi-Fi packet captures and handshake files.

It helps you keep captures clean, track what has been tried, resume work after restarts, and see useful stats — all in one place with a dark, clean UI.

## What it is
VaultCrack is a local management tool for people who collect WPA handshakes (from their own networks or authorized testing). It does **not** perform attacks itself. It organizes files, converts them with external tools (hcxtools), tracks progress, and can launch hashcat jobs that can be paused and resumed.

## Current Status
This is a **frame / skeleton**. The Drop & Clean area works. Everything else is structured but not fully implemented yet.

## Features (planned)
- Password-protected encrypted vault (SQLCipher)
- Drop & Clean area (PCAP → hcxpcapngtool, dedupe, tag best version, log failures)
- Notes & Insights (wordlist scores, failed groups, ESSID patterns, manual notes)
- Wordlist management (drop files or set paths, track which have been tried)
- Resume-capable job runner (hashcat sessions that survive app close / reboot)
- Map view (Leaflet + OpenStreetMap, import wardrive CSVs, overlay captures)
- Plugin system (plugins receive BSSID, ESSID, and other metadata)
- Clean dark OpenBullet-style UI with sidebar navigation

## What still needs to be done
- [ ] Replace in-memory storage with encrypted SQLite (SQLCipher) + password unlock on launch
- [ ] Persist captures, notes, tags, and job history to the database
- [ ] Wordlist management page (add/remove, set path, track attempts per handshake)
- [ ] Job runner that starts hashcat with `--session` and can restore after restart
- [ ] Map page with Leaflet + OpenStreetMap and CSV import
- [ ] Plugin loader (simple Python modules that receive handshake metadata)
- [ ] Full UI polish (sidebar navigation that actually switches views, better tables, progress)
- [ ] Error handling, logging, and progress callbacks so the UI stays responsive
- [ ] Proper project structure and comments so it’s easy to extend

## Requirements
- Python 3.10+
- hashcat
- hcxtools (`hcxpcapngtool`)

## Quick Start
```bash
git clone https://github.com/ttmolly/VaultCrack.git
cd VaultCrack
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python backend/main.py
```

Open http://127.0.0.1:8080

## Project Layout
- `backend/` — FastAPI app
- `frontend/` — UI
- `plugins/` — drop-in plugins
- `docs/` — ideas and notes
- `uploads/`, `notes/`, `vault/` — runtime folders (created on start)

Only use this on networks you own or have permission to test.
