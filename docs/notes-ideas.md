# Notes & Insights Ideas

## Automatic Stats
- Wordlist scoreboard (cracked count, success %, average runtime, handshakes attempted)
- Handshake totals (captured / cracked / still running)
- ESSID pattern breakdown (how many start with "NETGEAR", "iPhone", random hex, etc.)
- Time-based views (what cracked today / this week)

## Smart Grouping
- Handshakes that failed the same wordlist together
- Handshakes that cracked with the same wordlist
- High-value targets (strong signal + common ESSID pattern)

## Manual + Auto Notes
- Free-text notes on any handshake or job
- Auto-tags: cracked, priority, location, ESSID type
- Quick copy of stats for your own notes

## Drop & Clean Area
A dedicated drop zone (or folder watcher) where you drop PCAPs / handshake files:

1. **Clean** — runs each file through hcxpcapngtool and separates:
   - Valid full hashes (kept and ready to use)
   - Failed / incomplete (added to notes as "failed to hash")
2. **Deduplicate** — if the same BSSID + ESSID (or same handshake) appears more than once:
   - Automatically picks the best one (the one with a full valid hash)
   - Tags the best one
   - Keeps the duplicates visible in notes so you can still see them
3. **Auto-tag** — the best version gets tagged (e.g. "ready", "priority", ESSID type, etc.)
4. **Notes update** — everything that failed or was a duplicate is logged in the Notes section with a clear reason

You can review the duplicates and failed ones later without them cluttering the main vault.

## Useful Extras
- "Try next" suggestions (wordlists that worked on similar ESSIDs)
- Export leaderboard or failed groups as CSV
- Simple charts (wordlist success over time)
