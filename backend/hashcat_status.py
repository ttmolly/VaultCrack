"""Read hashcat --status-json lines (and the older tab status form)."""

import json
import time


def format_speed(value) -> str:
    try:
        speed = float(value)
    except (TypeError, ValueError):
        return ""
    units = ["H/s", "kH/s", "MH/s", "GH/s"]
    unit = units[0]
    for unit in units:
        if speed < 1000 or unit == units[-1]:
            break
        speed /= 1000
    if unit == "H/s" and speed >= 100:
        return f"{speed:.0f} {unit}"
    return f"{speed:.1f} {unit}"


def format_eta(seconds: int) -> str:
    seconds = max(0, int(seconds))
    if seconds < 60:
        return f"{seconds}s"
    minutes, sec = divmod(seconds, 60)
    if minutes < 60:
        return f"{minutes}m {sec:02d}s"
    hours, minutes = divmod(minutes, 60)
    return f"{hours}h {minutes:02d}m"


def parse_status_line(line: str) -> dict | None:
    text = (line or "").strip()
    if not text:
        return None
    if text.startswith("{"):
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return None
        if "progress" not in data and "status" not in data:
            return None
        progress = data.get("progress") or [0, 0]
        if not isinstance(progress, (list, tuple)) or len(progress) < 2:
            progress = [0, 0]
        current, total = progress[0] or 0, progress[1] or 0
        try:
            pct = (float(current) / float(total) * 100.0) if float(total) else 0.0
        except (TypeError, ValueError):
            pct = 0.0
        speeds = []
        for device in data.get("devices") or []:
            if isinstance(device, dict) and device.get("speed") is not None:
                speeds.append(device.get("speed") or 0)
        eta = ""
        stop = data.get("estimated_stop")
        if isinstance(stop, (int, float)) and stop > 0:
            eta = format_eta(int(stop - time.time()))
        return {
            "progress": round(max(0.0, min(100.0, pct)), 2),
            "speed": format_speed(sum(speeds)) if speeds else "",
            "eta": eta,
            "status_code": data.get("status"),
        }
    if not text.startswith("STATUS"):
        return None
    parts = text.split("\t")
    parsed: dict = {}
    if "PROGRESS" in parts:
        index = parts.index("PROGRESS")
        try:
            current = float(parts[index + 1])
            total = float(parts[index + 2])
            pct = (current / total * 100.0) if total else 0.0
            parsed["progress"] = round(max(0.0, min(100.0, pct)), 2)
        except (IndexError, ValueError):
            pass
    if "SPEED" in parts:
        try:
            parsed["speed"] = format_speed(parts[parts.index("SPEED") + 1])
        except (IndexError, ValueError):
            pass
    return parsed or None
