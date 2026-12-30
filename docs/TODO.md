# Remaining work for VaultCrack

Shipped in the app. Left here so the original list stays visible.

## Core
- [x] Encrypted vault (SQLCipher) with password prompt on launch
- [x] Database models for captures, notes, wordlists, jobs, map points
- [x] Persist everything so it survives restarts

## Drop & Clean
- [x] Basic drop zone
- [x] hcxpcapngtool conversion
- [x] Dedupe by BSSID + ESSID, keep the higher-quality hash
- [x] Save results to the database, including failures

## Notes & Insights
- [x] Wordlist leaderboard (hits, misses, rate, average time)
- [x] Failed-together groups
- [x] ESSID pattern stats
- [x] Manual notes per handshake and vault-wide

## Jobs
- [x] Launch hashcat with `--session`
- [x] Pause / resume after the app closes (restore file)
- [x] Track which wordlist was used on each handshake

## Map
- [x] Leaflet + OpenStreetMap
- [x] Import wardrive CSVs
- [x] Plot captures and link them to the vault by BSSID

## Plugins
- [x] Load plugins from `plugins/`
- [x] Pass BSSID, ESSID, and metadata
- [x] Show plugin output in the UI

## UI
- [x] Sidebar navigation that switches views
- [x] Tables, empty states, and job progress
- [x] Dark layout in the OpenBullet vein
