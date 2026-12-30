"""Load plugins from the plugins/ directory.

A plugin is a Python file that defines process(handshake) -> dict.
handshake carries bssid, essid, filename, tag, and optional hash plus metadata.
Plugins are local code the operator put on disk. Failures are reported, not fatal.
"""

from __future__ import annotations

import importlib.util
import logging
import sys

from backend.paths import PLUGINS

logger = logging.getLogger("vaultcrack.plugins")


def _handshake_from_capture(capture: dict) -> dict:
    return {
        "bssid": capture.get("bssid") or "",
        "essid": capture.get("essid") or "",
        "filename": capture.get("filename") or "",
        "tag": capture.get("tag") or "",
        "hash": capture.get("hash_line") or "",
        "quality": capture.get("quality") or 0,
        "hash_type": capture.get("hash_type") or "",
        "lat": capture.get("lat"),
        "lon": capture.get("lon"),
        "signal": capture.get("signal"),
        "notes": capture.get("notes") or "",
    }


def _clean_result(value) -> dict:
    if not isinstance(value, dict):
        raise TypeError("process() must return a dict")
    cleaned = {}
    for index, (key, item) in enumerate(value.items()):
        if index >= 12:
            break
        cleaned[str(key)[:40]] = str(item)[:500]
    return cleaned


def discover() -> list[dict]:
    found = []
    if not PLUGINS.is_dir():
        return found
    for path in sorted(PLUGINS.glob("*.py")):
        if path.name.startswith("_"):
            continue
        if path.resolve().parent != PLUGINS.resolve():
            continue
        entry = {"name": path.stem, "file": path.name, "ok": False, "summary": "", "error": ""}
        try:
            module = _load(path)
            process = getattr(module, "process", None)
            if not callable(process):
                entry["error"] = "No process(handshake) function"
            else:
                entry["ok"] = True
                doc = (module.__doc__ or "").strip().splitlines()
                entry["summary"] = doc[0] if doc else "Plugin loaded"
        except Exception as exc:  # a bad plugin should not take the app down
            entry["error"] = str(exc)
            logger.warning("plugin %s failed to load: %s", path.name, exc)
        found.append(entry)
    return found


def _load(path):
    name = f"vaultcrack_plugin_{path.stem}"
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot load {path.name}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def run_on_captures(vault, captures: list[dict]) -> list[dict]:
    results = []
    modules = []
    for path in sorted(PLUGINS.glob("*.py")):
        if path.name.startswith("_"):
            continue
        try:
            module = _load(path)
        except Exception as exc:
            results.append({
                "plugin": path.stem,
                "capture_id": None,
                "ok": False,
                "error": str(exc),
                "result": None,
            })
            continue
        if not callable(getattr(module, "process", None)):
            continue
        modules.append((path.stem, module))
    for capture in captures:
        payload = _handshake_from_capture(capture)
        for plugin_name, module in modules:
            try:
                result = _clean_result(module.process(dict(payload)))
                message = result.get("note") or ", ".join(f"{key}={val}" for key, val in result.items())
                vault.add_event(capture.get("id"), "plugin", f"{plugin_name}: {message}"[:500])
                results.append({
                    "plugin": plugin_name,
                    "capture_id": capture.get("id"),
                    "essid": capture.get("essid") or "",
                    "ok": True,
                    "error": "",
                    "result": result,
                })
            except Exception as exc:
                logger.info("plugin %s failed on capture %s: %s", plugin_name, capture.get("id"), exc)
                vault.add_event(capture.get("id"), "plugin", f"{plugin_name} failed: {exc}"[:500])
                results.append({
                    "plugin": plugin_name,
                    "capture_id": capture.get("id"),
                    "essid": capture.get("essid") or "",
                    "ok": False,
                    "error": str(exc),
                    "result": None,
                })
    return results
