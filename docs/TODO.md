# Remaining work for VaultCrack

## Core
- [ ] Encrypted vault (SQLCipher) with password prompt on launch
- [ ] Database models for captures, notes, wordlists, jobs
- [ ] Persist everything so it survives restarts

## Drop & Clean
- [x] Basic drop zone
- [x] hcxpcapngtool conversion
- [x] Simple dedupe by BSSID+ESSID
- [ ] Better hash quality comparison
- [ ] Save results to database

## Notes & Insights
- [ ] Wordlist leaderboard (success count, rate, average time)
- [ ] Failed-together groups
- [ ] ESSID pattern stats
- [ ] Manual notes per handshake

## Jobs
- [ ] Launch hashcat with session files
- [ ] Pause / resume that works after closing the app or rebooting
- [ ] Track which wordlist was used on each handshake

## Map
- [ ] Leaflet + OpenStreetMap
- [ ] Import wardrive CSVs
- [ ] Plot captures and link them to the vault

## Plugins
- [ ] Load plugins from `plugins/` folder
- [ ] Pass BSSID, ESSID, and metadata
- [ ] Show plugin output in the UI

## UI
- [ ] Working sidebar navigation
- [ ] Clean tables and progress indicators
- [ ] Dark OpenBullet-style polish
