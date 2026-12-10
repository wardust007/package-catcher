"""The user's answer to a block: override once, always allow, change (find a safer alternative), or keep blocked.

The hook waits for a decision file written by the dashboard hotkeys or the CLI; whatever is
chosen (or the timeout default) is also appended to the event log so the dashboard can show it.
"""
from __future__ import annotations

import json
import time

from . import store

ACTIONS = {
    "override": "Override once",
    "always": "Always allow",
    "change": "Change: find a safer alternative",
    "block": "Keep blocked",
}
DECISIONS = store.HOME / "decisions"
KEYS = {"override": "O", "always": "A", "change": "C", "block": "B"}
SHORT = {"override": "override once", "always": "always allow", "change": "change to a safer package",
         "block": "block it"}
# Block reasons that offer only Change or Block (none right now: every block gets all four keys).
NO_OVERRIDE: set = set()


def allowed_actions(events: list, command_id: str) -> list[str]:
    """Which answers make sense for this blocked command."""
    codes = {f["code"] for e in events if e.get("command_id") == command_id and e.get("verdict") == "blocked"
             for f in e.get("findings", []) if f["severity"] == "block" and f["code"] != "HELD"}
    if codes & NO_OVERRIDE:
        return ["change", "block"]
    return ["override", "always", "change", "block"]


def record(command_id: str, action: str, source: str) -> dict:
    if action not in ACTIONS:
        raise ValueError(f"unknown action {action!r}")
    DECISIONS.mkdir(parents=True, exist_ok=True)
    rec = {"type": "decision", "command_id": command_id, "action": action, "source": source, "ts": time.time()}
    path = DECISIONS / f"{command_id}.json"
    if path.exists():  # first answer wins
        return json.loads(path.read_text(encoding="utf-8"))
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(rec), encoding="utf-8")
    tmp.replace(path)
    store.append_events([rec])
    if action == "always":
        allow_blocked_packages(command_id)
    return rec


def get(command_id: str) -> dict | None:
    try:
        return json.loads((DECISIONS / f"{command_id}.json").read_text(encoding="utf-8"))
    except Exception:
        return None


def wait(command_id: str, seconds: float, on_tick=None) -> dict | None:
    """Wait for the user's answer. on_tick() runs about once a second (used to reopen a closed dashboard)."""
    end = time.time() + seconds
    next_tick = time.time() + 1
    while time.time() < end:
        d = get(command_id)
        if d:
            return d
        if on_tick and time.time() >= next_tick:
            next_tick = time.time() + 1
            try:
                on_tick()
            except Exception as e:
                store.log_error(f"wait: {e}")
        time.sleep(0.2)
    return get(command_id)


def allow_blocked_packages(command_id: str) -> list[str]:
    """Add the packages that caused a block to the allowlist (scripts can't be allowlisted)."""
    events, _ = store.read_events(0)
    names = []
    for e in events:
        if e.get("command_id") != command_id or e.get("type") == "decision" or e.get("verdict") != "blocked":
            continue
        if e.get("kind") in ("script",) or e.get("ecosystem") in ("self", "script", "download"):
            continue
        if any(f["code"] == "HELD" for f in e.get("findings", [])) and \
                all(f["code"] == "HELD" or f["severity"] != "block" for f in e.get("findings", [])):
            continue  # only held back because of another package
        names.append(f"{e['ecosystem']}:{e['package']}")
    if names:
        cfg = store.load_config()
        cfg["allowlist"] = list(dict.fromkeys(list(cfg.get("allowlist") or []) + names))
        store.save_config(cfg)
    return names


def pending(events: list, decided: dict, now: float | None = None) -> list[dict]:
    """Blocked commands still waiting for an answer, newest first (one event per command)."""
    now = now or time.time()
    seen, out = set(), []
    for e in reversed(events):
        cid = e.get("command_id")
        if (e.get("verdict") == "blocked" and e.get("awaiting_until", 0) > now and cid not in decided
                and cid not in seen):
            seen.add(cid)
            out.append(e)
    return out


def cleanup(max_age: float = 2 * 86400) -> None:
    try:
        for p in DECISIONS.glob("*.json"):
            if time.time() - p.stat().st_mtime > max_age:
                p.unlink()
    except Exception:
        pass
