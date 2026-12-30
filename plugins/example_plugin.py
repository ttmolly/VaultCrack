# VaultCrack Plugin Example

Plugins are simple Python modules placed in the `plugins/` folder.

Each plugin should define a function:

```python
def process(handshake: dict) -> dict:
    """
    handshake contains:
      - bssid
      - essid
      - filename
      - tag
      - hash (optional)
    Return a dict with extra info to show in the UI.
    """
    return {
        "note": f"Checked {handshake.get('essid', 'unknown')}",
        "extra": "example"
    }
```

The app will call `process()` on every capture and display the result in Notes or a plugin panel.
