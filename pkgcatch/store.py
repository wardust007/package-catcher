"""Where Package Catcher keeps its config, event log and lookup cache."""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

HOME = Path(os.environ.get("PKGCATCH_HOME") or (Path.home() / ".package-catcher"))
EVENTS = HOME / "events.jsonl"
CONFIG = HOME / "config.json"
CACHE = HOME / "cache.json"
HEARTBEAT = HOME / "dashboard.heartbeat"
LAUNCHING = HOME / "dashboard.launching"
ERRORS = HOME / "errors.log"

DEFAULT_CONFIG = {
    # enforce: blocked installs are denied.  monitor: everything is logged, nothing is denied.
    "mode": "enforce",
    # Ask npm / PyPI / crates.io whether the package exists, how old it is, and if it runs install scripts.
    "online_checks": True,
    "network_timeout": 4.0,
    # Open the live dashboard automatically the first time an install is caught.
    "auto_open_dashboard": True,
    "desktop_popup": True,
    # Packages younger than this are blocked / warned about.
    "block_new_packages_days": 3,
    "warn_new_packages_days": 30,
    # When something is blocked, wait this long for you to press O / A / C / B in the dashboard
    # (or run `pkgcatch override|always|change|keep`). Capped to fit inside the hook timeout.
    "decision_wait_seconds": 45,
    # What happens if you don't answer in time: "change" (agent looks for a safer alternative) or "block".
    "on_timeout": "change",
    # Must match the hook timeout in ~/.claude/settings.json (install-hook sets both).
    "hook_timeout_seconds": 30,
    "allowlist": [],
    "blocklist": [],
}


def ensure_home() -> None:
    HOME.mkdir(parents=True, exist_ok=True)


def load_config() -> dict:
    cfg = dict(DEFAULT_CONFIG)
    try:
        cfg.update(json.loads(CONFIG.read_text(encoding="utf-8")))
    except FileNotFoundError:
        pass
    except Exception as exc:  # broken config: keep defaults, but say so
        log_error(f"config.json unreadable, using defaults: {exc}")
    return cfg


def save_config(cfg: dict) -> None:
    ensure_home()
    CONFIG.write_text(json.dumps(cfg, indent=2), encoding="utf-8")


def append_events(events: list[dict]) -> None:
    if not events:
        return
    ensure_home()
    data = "".join(json.dumps(e, ensure_ascii=False) + "\n" for e in events)
    with open(EVENTS, "a", encoding="utf-8") as fh:
        fh.write(data)


def read_events(offset: int = 0) -> tuple[list[dict], int]:
    """Read events appended since byte `offset`. Returns (events, new_offset)."""
    try:
        size = EVENTS.stat().st_size
    except FileNotFoundError:
        return [], 0
    if size < offset:  # log was reset
        offset = 0
    out = []
    with open(EVENTS, "rb") as fh:
        fh.seek(offset)
        chunk = fh.read()
    # only consume complete lines
    end = chunk.rfind(b"\n") + 1
    for line in chunk[:end].splitlines():
        try:
            out.append(json.loads(line.decode("utf-8")))
        except Exception:
            continue
    return out, offset + end


def cache_get(key: str, ttl: float = 6 * 3600):
    try:
        data = json.loads(CACHE.read_text(encoding="utf-8"))
        hit = data.get(key)
        if hit and time.time() - hit["t"] < ttl:
            return hit["v"]
    except Exception:
        pass
    return None


def cache_put(items: dict) -> None:
    if not items:
        return
    ensure_home()
    try:
        data = json.loads(CACHE.read_text(encoding="utf-8"))
    except Exception:
        data = {}
    now = time.time()
    data = {k: v for k, v in data.items() if now - v.get("t", 0) < 24 * 3600}
    for k, v in items.items():
        data[k] = {"t": now, "v": v}
    try:
        CACHE.write_text(json.dumps(data), encoding="utf-8")
    except Exception:
        pass


def log_error(msg: str) -> None:
    try:
        ensure_home()
        with open(ERRORS, "a", encoding="utf-8") as fh:
            fh.write(time.strftime("%Y-%m-%d %H:%M:%S ") + msg.rstrip() + "\n")
    except Exception:
        pass
