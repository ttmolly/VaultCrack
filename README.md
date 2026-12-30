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
- **Notes & Insights panel** with useful stats and scores

## Notes & Insights
A dedicated Notes section that automatically tracks and scores useful information:

- **Wordlist leaderboard** — which wordlists cracked the most handshakes, success rate, average time, and total attempts
- **Handshake summary** — total captures, cracked percentage, uncracked count, and breakdown by ESSID patterns
- **Common patterns** — which wordlists work best on certain ESSID types (e.g. default routers, phone hotspots, long random names)
- **Failed-together groups** — handshakes that all survived the same wordlist (so you can try them with a different list later)
- **Per-handshake notes** — free-text notes + automatic tags (cracked / still running / high priority)
- **Quick insights** — auto-generated highlights like “Top 3 wordlists this month”, “Most cracked ESSID prefix”, “Longest running uncracked handshake”
- **Export** — copy stats or notes as text/CSV for your own records

All notes and scores stay inside the encrypted vault and update as jobs finish.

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
