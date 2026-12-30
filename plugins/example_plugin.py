"""Example plugin: note the ESSID and what kind of hash is stored.

Drop more modules next to this file. Each one must define process(handshake)
and return a dict. handshake includes:

  bssid, essid, filename, tag, hash (may be empty), quality,
  hash_type, lat, lon, signal, notes
"""


def process(handshake: dict) -> dict:
    essid = handshake.get("essid") or "unknown"
    bssid = handshake.get("bssid") or "unknown"
    kind = handshake.get("hash_type") or "no-hash"
    return {
        "note": f"Checked {essid} ({bssid})",
        "extra": kind,
    }
