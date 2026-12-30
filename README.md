# VaultCrack

Local desktop-style tool for organizing and managing Wi-Fi packet captures and handshake files.

## Features
- Password-protected encrypted vault (SQLCipher)
- Import PCAPs and convert with hcxpcapngtool (only keeps valid hashcat hashes)
- Store metadata (BSSID, ESSID, client MAC, etc.)
- Wordlist management and tracking of which lists have been tried
- Resume-capable job runner using hashcat session files
- Leaflet + OpenStreetMap view for wardrive CSVs
- Simple plugin system (BSSID / ESSID metadata)
- Clean dark UI

## Requirements
- Python 3.10+
- hashcat
- hcxtools (`hcxpcapngtool`)
- (Optional) Tauri for true desktop packaging

## Quick Start
```bash
cd VaultCrack
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python backend/main.py
```

Then open the local UI (it launches automatically or you can open the generated URL).

## Project Layout
- `backend/` — FastAPI app, database, job runner
- `frontend/` — UI files
- `plugins/` — drop-in plugins
- `docs/` — extra notes

This is a management and organization tool. It calls external tools (hashcat, hcxtools) for processing. Only use on networks you own or have permission to test.
