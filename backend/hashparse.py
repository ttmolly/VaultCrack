"""Parse hashcat 22000 lines and score which capture is the best copy.

Hash line (hashcat mode 22000):

    WPA*01*PMKID*MAC_AP*MAC_CLIENT*ESSID***
    WPA*02*MIC*MAC_AP*MAC_CLIENT*ESSID*ANONCE*EAPOL*MESSAGEPAIR

MESSAGEPAIR bits 0-2 say which EAPOL frames we have. Bit 7 means the
replay counter was not checked, so that copy is a weaker candidate.
"""

import re

# Low 3 bits of MESSAGEPAIR. See hashcat's WPA writeup.
_PAIR_SCORE = {
    0: 92,  # M1+M2, EAPOL from M2 (challenge)
    1: 84,  # M1+M4, EAPOL from M4 (authorized)
    2: 100,  # M2+M3, EAPOL from M2 (authorized) — strongest EAPOL
    3: 60,  # unused combination
    4: 60,  # unused combination
    5: 80,  # M3+M4, EAPOL from M4
}

_VENDORS = (
    ("iphone", "Apple hotspot"),
    ("android", "Android"),
    ("direct-", "Wi-Fi Direct"),
    ("netgear", "NETGEAR"),
    ("tp-link", "TP-Link"),
    ("tplink", "TP-Link"),
    ("linksys", "Linksys"),
    ("dlink", "D-Link"),
    ("asus", "ASUS"),
    ("huawei", "Huawei"),
    ("xiaomi", "Xiaomi"),
    ("vodafone", "Vodafone"),
    ("fritz!", "FRITZ!"),
    ("home-", "ISP default"),
)


def format_mac(raw: str) -> str:
    hexonly = re.sub(r"[^0-9a-fA-F]", "", raw or "")
    if len(hexonly) != 12:
        return (raw or "").strip().lower()
    hexonly = hexonly.lower()
    return ":".join(hexonly[i : i + 2] for i in range(0, 12, 2))


def mac_compact(mac: str) -> str:
    return re.sub(r"[^0-9a-fA-F]", "", mac or "").lower()


def decode_essid(hexstr: str) -> str:
    text = (hexstr or "").strip()
    if not text:
        return ""
    try:
        return bytes.fromhex(text).decode("utf-8", errors="replace")
    except ValueError:
        return text


def score_quality(kind: str, message_pair: str) -> int:
    """Higher is a better copy of the same network. Range 1-100."""
    if kind == "01":
        return 74  # PMKID is complete, but it is not a 4-way handshake
    if kind != "02":
        return 10
    try:
        value = int(message_pair, 16) if message_pair else 0
    except ValueError:
        return 40
    score = _PAIR_SCORE.get(value & 0x07, 50)
    if value & 0x80:  # replay counter was not checked
        score -= 18
    if value & 0x20 or value & 0x40:  # endian-specific nonce corrections
        score -= 6
    return max(1, min(100, score))


def parse_hash_line(line: str) -> dict | None:
    text = (line or "").strip()
    parts = text.split("*")
    if len(parts) < 6 or parts[0] != "WPA":
        return None
    kind = parts[1]
    if kind not in {"01", "02"}:
        return None
    message_pair = parts[8].strip() if len(parts) > 8 else ""
    return {
        "hash": text,
        "bssid": format_mac(parts[3]),
        "essid": decode_essid(parts[5]),
        "quality": score_quality(kind, message_pair),
        "message_pair": message_pair,
        "hash_type": "pmkid" if kind == "01" else "eapol",
    }


def extract_hash_lines(blob: str) -> list[dict]:
    found = []
    seen = set()
    for line in blob.splitlines():
        parsed = parse_hash_line(line)
        if not parsed:
            continue
        if parsed["hash"] in seen:
            continue
        seen.add(parsed["hash"])
        found.append(parsed)
    return found


def looks_like_hash_text(data: bytes) -> bool:
    head = data[:8000].decode("utf-8", errors="ignore")
    for line in head.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        return stripped.startswith("WPA*")
    return False


def is_pcap(data: bytes) -> bool:
    if len(data) < 4:
        return False
    magic = data[:4]
    return magic in {
        b"\xd4\xc3\xb2\xa1",
        b"\xa1\xb2\xc3\xd4",
        b"\x4d\x3c\xb2\xa1",
        b"\xa1\xb2\x3c\x4d",
        b"\x0a\x0d\x0d\x0a",  # pcapng
    }


def classify_essid(essid: str) -> str:
    if not essid:
        return "Hidden"
    lowered = essid.lower()
    for prefix, label in _VENDORS:
        if lowered.startswith(prefix):
            return label
    if re.fullmatch(r"[0-9a-fA-F]{8,}", essid):
        return "Hex-like"
    return "Other"


def better_capture(new: dict, old: dict) -> bool:
    """True when the new hash should replace the one already in the vault."""
    if int(new.get("quality") or 0) != int(old.get("quality") or 0):
        return int(new["quality"]) > int(old["quality"])
    return len(new.get("hash") or "") > len(old.get("hash_line") or old.get("hash") or "")
