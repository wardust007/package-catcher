"""Save the records to a CSV file (opens in Excel / Google Sheets)."""
from __future__ import annotations

import csv
from datetime import datetime
from pathlib import Path

from . import store
from .rules import LABELS

NAMES = {"override": "override once", "always": "always allow", "change": "change", "block": "keep blocked"}


def default_path() -> Path:
    """Downloads if it exists, else the home folder; one file per minute."""
    folder = Path.home() / "Downloads"
    if not folder.is_dir():
        folder = Path.home()
    return folder / f"package-catcher-{datetime.now():%Y-%m-%d-%H%M}.csv"


def export_csv(out: Path) -> int:
    records = store.read_events(0)[0]
    decided = {r["command_id"]: r["action"] for r in records if r.get("type") == "decision"}
    events = [r for r in records if r.get("type") != "decision"]
    with open(out, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(["time", "verdict", "your decision", "package", "version", "ecosystem", "agent", "reason",
                    "details", "command", "folder"])
        for e in events:
            found = [x for x in e.get("findings", []) if x["severity"] != "info"] or e.get("findings", [])
            w.writerow([datetime.fromtimestamp(e["ts"]).strftime("%Y-%m-%d %H:%M:%S"), e["verdict"],
                        NAMES.get(decided.get(e.get("command_id")), ""), e["package"], e.get("version") or "",
                        e["ecosystem"], e.get("agent", ""), "; ".join(LABELS.get(x["code"], x["code"]) for x in found),
                        "; ".join(x["reason"] for x in found), " ; ".join(e.get("command", "").splitlines()),
                        e.get("cwd", "")])
    return len(events)
