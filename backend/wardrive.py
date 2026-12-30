"""Import wardrive CSV exports (WiGLE and simple bssid/essid/lat/lon files)."""

from __future__ import annotations

import csv
import io

from backend.errors import VaultError
from backend.hashparse import format_mac

_MAX_ROWS = 20000


def _header_map(fieldnames: list[str]) -> dict[str, str]:
    return {name.strip().lower(): name for name in fieldnames if name}


def _pick(headers: dict[str, str], *names: str) -> str | None:
    for name in names:
        if name in headers:
            return headers[name]
    return None


def _float(value: str | None):
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    try:
        return float(text)
    except ValueError:
        return None


def _int(value: str | None):
    number = _float(value)
    if number is None:
        return None
    return int(number)


def parse_wardrive_csv(text: str) -> tuple[list[dict], int]:
    lines = text.splitlines()
    if lines and lines[0].lower().startswith("wiglewifi"):
        lines = lines[1:]
    if not lines:
        raise VaultError("The CSV file is empty.", 400)
    reader = csv.DictReader(io.StringIO("\n".join(lines)))
    if not reader.fieldnames:
        raise VaultError("The CSV file has no header row.", 400)
    headers = _header_map(list(reader.fieldnames))
    col_bssid = _pick(headers, "bssid", "mac", "station mac", "mac address")
    col_essid = _pick(headers, "essid", "ssid", "name")
    col_lat = _pick(headers, "currentlatitude", "lat", "latitude", "bestlat")
    col_lon = _pick(headers, "currentlongitude", "lon", "lng", "longitude", "bestlon")
    col_signal = _pick(headers, "rssi", "signal", "power", "bestsignal")
    col_channel = _pick(headers, "channel", "chan")
    col_enc = _pick(headers, "authmode", "encryption", "privacy", "security")
    if not col_lat or not col_lon:
        raise VaultError(
            "Could not find latitude/longitude columns. Expected WiGLE (CurrentLatitude) or lat/lon.",
            400,
        )
    points = []
    skipped = 0
    truncated = False
    for row in reader:
        if len(points) >= _MAX_ROWS:
            truncated = True
            break
        lat = _float(row.get(col_lat))
        lon = _float(row.get(col_lon))
        if lat is None or lon is None or not (-90 <= lat <= 90) or not (-180 <= lon <= 180):
            skipped += 1
            continue
        if lat == 0 and lon == 0:
            skipped += 1
            continue
        bssid = format_mac(row.get(col_bssid) or "") if col_bssid else ""
        points.append({
            "bssid": bssid,
            "essid": (row.get(col_essid) or "").strip() if col_essid else "",
            "lat": lat,
            "lon": lon,
            "signal": _int(row.get(col_signal)) if col_signal else None,
            "channel": (row.get(col_channel) or "").strip() if col_channel else "",
            "encryption": (row.get(col_enc) or "").strip() if col_enc else "",
        })
    if not points and not truncated:
        raise VaultError("No rows with usable coordinates.", 400)
    if truncated:
        skipped += 1
    return points, skipped
