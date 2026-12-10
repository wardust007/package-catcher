"""Live terminal dashboard.

Layout (top to bottom), each part with one job:
  header      what this is, live or not, mode, clock
  decision    only while an agent waits on you: package, reason, O / A / C / B
  counters    caught / allowed / warned / blocked; also the filter tabs (keys 1-4)
  list        the installs for the selected tab; ↑↓ moves the selection
  details     everything about the selected install: all reasons, your decision, the full command
  keys        what you can press right now
"""
from __future__ import annotations

import os
import shutil
import sys
import textwrap
import time
from collections import Counter
from datetime import datetime

from . import decisions, store
from .rules import LABELS

RST, BOLD, DIM, INV, UND = "\x1b[0m", "\x1b[1m", "\x1b[2m", "\x1b[7m", "\x1b[4m"
RED, GRN, YEL, BLU, MAG, CYN, GRY = "\x1b[91m", "\x1b[92m", "\x1b[93m", "\x1b[94m", "\x1b[95m", "\x1b[96m", "\x1b[90m"

STYLE = {"blocked": RED + BOLD, "warned": YEL + BOLD, "allowed": GRN}
BADGE = {"blocked": " BLOCKED ", "warned": " WARNED  ", "allowed": " ALLOWED "}
DECIDED_BADGE = {"override": (" OVERRODE", MAG + BOLD), "always": (" ALLOWED+", MAG + BOLD),
                 "change": (" CHANGED ", BLU + BOLD), "block": (" BLOCKED ", RED + BOLD)}
DECIDED_TEXT = {"override": "you overrode it once", "always": "you allowed it always",
                "change": "you chose change (agent picks a safer package)",
                "block": "you kept it blocked"}
HOTKEYS = {"o": "override", "a": "always", "c": "change", "b": "block"}
KEY_COLOR = {"override": MAG, "always": MAG, "change": BLU, "block": RED}
# tabs: key, label, verdict filter, colour
TABS = (("1", "CAUGHT", None, CYN), ("2", "ALLOWED", "allowed", GRN),
        ("3", "WARNED", "warned", YEL), ("4", "BLOCKED", "blocked", RED))

DIGITS = {
    "0": ("█▀█", "█ █", "▀▀▀"), "1": ("▀█ ", " █ ", "▀▀▀"), "2": ("▀▀█", "█▀▀", "▀▀▀"),
    "3": ("▀▀█", " ▀█", "▀▀▀"), "4": ("█ █", "▀▀█", "  ▀"), "5": ("█▀▀", "▀▀█", "▀▀▀"),
    "6": ("█▀▀", "█▀█", "▀▀▀"), "7": ("▀▀█", "  █", "  ▀"), "8": ("█▀█", "█▀█", "▀▀▀"),
    "9": ("█▀█", "▀▀█", "▀▀▀"),
}


def split(records: list):
    """Separate package events from decision records."""
    evs, dec = [], {}
    for r in records:
        if r.get("type") == "decision":
            dec[r["command_id"]] = r["action"]
        else:
            evs.append(r)
    return evs, dec


# ---------------------------------------------------------------- terminal helpers

def enable_vt() -> None:
    if os.name == "nt":
        try:
            import ctypes
            k = ctypes.windll.kernel32
            h = k.GetStdHandle(-11)
            mode = ctypes.c_uint32()
            if k.GetConsoleMode(h, ctypes.byref(mode)):
                k.SetConsoleMode(h, mode.value | 0x0004)
        except Exception:
            pass
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass


class Keys:
    """Non-blocking key reads on Windows and POSIX. Arrow keys come back as 'up' / 'down'."""

    def __enter__(self):
        self.old = None
        if os.name != "nt" and sys.stdin.isatty():
            import termios
            import tty
            self.old = termios.tcgetattr(sys.stdin)
            tty.setcbreak(sys.stdin.fileno())
        return self

    def __exit__(self, *a):
        if self.old is not None:
            import termios
            termios.tcsetattr(sys.stdin, termios.TCSADRAIN, self.old)

    def poll(self, timeout: float):
        if os.name == "nt":
            import msvcrt
            end = time.time() + timeout
            while time.time() < end:
                if msvcrt.kbhit():
                    ch = msvcrt.getwch()
                    if ch in ("\x00", "\xe0"):  # arrow / function key prefix
                        return {"H": "up", "P": "down"}.get(msvcrt.getwch())
                    return ch
                time.sleep(0.03)
            return None
        import select
        r, _, _ = select.select([sys.stdin], [], [], timeout)
        if not r:
            return None
        ch = sys.stdin.read(1)
        if ch == "\x1b":  # ESC alone = quit; ESC [ A / B = arrows
            r, _, _ = select.select([sys.stdin], [], [], 0.05)
            if not r:
                return "\x1b"
            seq = sys.stdin.read(2)
            return {"[A": "up", "[B": "down"}.get(seq)
        return ch


def cell(text, width: int, style: str = "", align: str = "<") -> tuple:
    text = str(text)
    if len(text) > width:
        text = text[: max(0, width - 1)] + "…" if width > 0 else ""
    return (format(text, f"{align}{width}"), style)


def render_line(parts, width: int) -> str:
    out, used = [], 0
    for text, style in parts:
        if used >= width:
            break
        text = text[: width - used]
        used += len(text)
        out.append(f"{style}{text}{RST}" if style else text)
    return "".join(out) + " " * (width - used)


def big_number(n: int) -> list[str]:
    return [" ".join(DIGITS[c][row] for c in str(n)) for row in range(3)]


def _name(e) -> str:
    return e["package"] + (f"@{e['version']}" if e.get("version") else "")


def _main_code(e) -> str:
    return next((f["code"] for f in e.get("findings", []) if f["severity"] == "block" and f["code"] != "HELD"),
                next((f["code"] for f in e.get("findings", []) if f["severity"] in ("warn", "block")), ""))


# ---------------------------------------------------------------- frame

def gid(e) -> str:
    return f"{e['ecosystem']}:{e['package']}"


def visible(events: list, tab: int, query: str = "") -> list:
    """Rows for the selected tab, newest first. Repeats of one package are one row: {"e": latest, "all": [...]}."""
    verdict = TABS[tab][2]
    q = query.lower().strip()
    groups: dict = {}
    for e in reversed(events):
        if verdict is not None and e["verdict"] != verdict:
            continue
        if q and q not in e["package"].lower():
            continue
        g = groups.setdefault(gid(e), {"id": gid(e), "e": e, "all": []})
        g["all"].append(e)
    return list(groups.values())


def _status(e, decided) -> tuple:
    v, act = e["verdict"], decided.get(e.get("command_id"))
    if act:
        return f"{decisions.KEYS[act]} · {decisions.SHORT[act]}", KEY_COLOR[act]
    if v == "blocked":
        return ("waiting for your key", YEL) if e.get("awaiting_until", 0) > time.time() else ("not installed", "")
    return ("installed, flagged" if v == "warned" else "installed"), ""


def _reasons(e) -> list:
    return [f["reason"] for f in e.get("findings", []) if f["severity"] != "info"] or \
           [f["reason"] for f in e.get("findings", [])]


def _clauses(text: str, width: int) -> str:
    """Shorten a reason to the whole clauses that fit (cut at ': ' or '; '), so it never ends mid-word."""
    text = " ".join(str(text).split())
    if len(text) <= width:
        return text
    import re as _re
    parts = _re.split(r"(?<=[:;]) ", text)
    out = ""
    for part in parts:
        cand = (out + " " + part).strip() if out else part
        if len(cand.rstrip(":;")) > width:
            break
        out = cand
    return out.rstrip(":;") if out else _fit(text, width)


def _fit(text: str, width: int) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= width else text[: max(0, width - 1)] + "…"


def frame(events: list, width: int, height: int | None, tab: int, cfg: dict, live: bool,
          decided: dict | None = None, toast: str = "", selected_id: str | None = None,
          query: str = "", searching: bool = False, full: bool = False) -> list[str]:
    W = max(60, width)
    decided = decided or {}
    rows = []
    add = lambda *p: rows.append(list(p))  # noqa: E731
    rule = lambda: add(("─" * W, GRY))  # noqa: E731
    waiting = decisions.pending(events, decided) if live else []
    mode = cfg.get("mode", "enforce")

    # header
    dot = ("● LIVE", GRN + BOLD) if live else ("○ snapshot", GRY)
    right = f"{mode} · {datetime.now().strftime('%H:%M:%S')} "
    gap = W - 17 - 2 - len(dot[0]) - len(right)
    add((" PACKAGE CATCHER ", INV + BOLD + CYN), ("  ", ""), dot, (" " * max(1, gap), ""), (right, GRY))
    rule()

    # decision (only while an agent is waiting)
    if waiting:
        e = waiting[0]
        left = max(0, int(e["awaiting_until"] - time.time()))
        flash = INV if int(time.time() * 2) % 2 else ""
        more = f"   +{len(waiting) - 1} more" if len(waiting) > 1 else ""
        add((" ⚠ BLOCKED ", flash + RED + BOLD), ("  ", ""), (_name(e), BOLD),
            (f"   {e['ecosystem']} · {e.get('agent', '?')}", GRY), (f"   {left}s{more}", YEL))
        add(("   ", ""), (LABELS.get(_main_code(e), _main_code(e)), RED))
        keys = []
        for act in decisions.allowed_actions(events, e["command_id"]):
            keys += [(f" {decisions.KEYS[act]} ", INV + KEY_COLOR[act] + BOLD), (f" {decisions.SHORT[act]}   ", "")]
        add(("   ", ""), *keys, (f"no answer → {cfg.get('on_timeout', 'change')}", GRY))
        rule()

    # counters = filter tabs
    counts = Counter(e["verdict"] for e in events)
    nums = [len(events), counts["allowed"], counts["warned"], counts["blocked"]]
    colw = W // 4
    labels = []
    for i, (key, label, _, col) in enumerate(TABS):
        if i == 3 and mode != "enforce":
            label = "FLAGGED"
        sel = i == tab
        labels.append(cell(f" {key} {label}" + ("  ◂" if sel else ""), colw, (INV if sel else "") + col + BOLD))
    add(*labels)
    if W >= 72:
        bigs = [big_number(n) for n in nums]
        for r in range(3):
            add(*[cell("  " + bigs[i][r], colw, TABS[i][3] + ("" if i == tab or tab == 0 else DIM)) for i in range(4)])
    else:
        add(*[cell(f"   {n}", colw, TABS[i][3] + BOLD) for i, n in enumerate(nums)])
    dc = Counter(decided.values())
    if dc:
        add(("  your decisions: ", GRY), (f"{dc['override'] + dc['always']} overridden", MAG), ("  ·  ", GRY),
            (f"{dc['change']} changed", BLU), ("  ·  ", GRY), (f"{dc['block']} kept blocked", RED))
    rule()

    # list
    feed = visible(events, tab, query)
    grp = next((g for g in feed if g["id"] == selected_id), feed[0] if feed else None)
    sel = grp["e"] if grp else None
    detail_rows = 0 if full else 4
    footer_rows = 2
    space = (height - len(rows) - 1 - detail_rows - 1 - footer_rows) if height else 12
    space = max(3, space)
    t_now = time.time()
    if full and sel:
        # full details of the selected package, in place of the list
        lab = lambda s: ("   " + s.ljust(10), GRY)  # noqa: E731
        wrapw = max(20, W - 14)
        add((" ▶ " + _name(sel), BOLD), (f"   {sel['ecosystem']} · {sel.get('agent', '?')}", GRY))
        note, ns = _status(sel, decided)
        add(lab("Result"), (sel["verdict"].upper(), STYLE[sel["verdict"]]), ("  →  ", GRY), (note, ns))
        for i, r in enumerate(_reasons(sel)):
            for j, ln in enumerate(textwrap.wrap(r, wrapw)):
                add(lab("Why" if i == 0 and j == 0 else ""), ("• " if j == 0 else "  ", GRY), (ln, ""))
        for j, ln in enumerate(textwrap.wrap(sel.get("command", "").replace("\n", " ⏎ "), wrapw) or [""]):
            add(lab("Command" if j == 0 else ""), (ln, ""))
        add(lab("Folder"), (_fit(sel.get("cwd", ""), wrapw), GRY))
        times = [datetime.fromtimestamp(x["ts"]).strftime("%m-%d %H:%M") for x in grp["all"]]
        add(lab("Seen"), (f"{len(times)}× ", BOLD), (_fit(", ".join(times), wrapw - 5), GRY))
    else:
        pw = max(16, int(W * 0.24))
        rw = W - 48 - pw
        add(cell("  TIME", 12, GRY), cell("RESULT", 10, GRY), cell("ECO", 8, GRY), cell("PACKAGE", pw, GRY),
            cell("", 5, GRY), cell("AGENT", 13, GRY), cell("REASON", rw, GRY))
        idx = feed.index(grp) if grp in feed else 0
        start = idx - space + 1 if idx >= space else 0
        shown = feed[start:start + space]
        for g in shown:
            e = g["e"]
            is_sel = g is grp
            fresh = t_now - e["ts"] < 4
            badge, badge_style = BADGE[e["verdict"]], (INV + STYLE[e["verdict"]]) if e["verdict"] != "allowed" else STYLE["allowed"]
            if e["verdict"] == "blocked":
                act = decided.get(e.get("command_id"))
                if act:
                    badge, s = DECIDED_BADGE[act]
                    badge_style = INV + s
                elif e.get("awaiting_until", 0) > t_now:
                    badge, badge_style = " WAITING ", INV + YEL + BOLD
            reason = LABELS.get(_main_code(e), "") if e["verdict"] != "allowed" else LABELS.get(_main_code(e) or
                     next((f["code"] for f in e.get("findings", [])), ""), "")
            n = len(g["all"])
            add(cell(("▶ " if is_sel else "  ") + datetime.fromtimestamp(e["ts"]).strftime("%H:%M:%S"), 12,
                     (INV if is_sel else "") + (BOLD if fresh or is_sel else "")),
                cell(badge, 9, badge_style), cell("", 1), cell(e["ecosystem"], 8, CYN),
                cell(_name(e), pw - 1, BOLD if fresh or is_sel else ""), cell("", 1),
                cell(f"×{n}" if n > 1 else "", 5, YEL), cell(e.get("agent", "?"), 13, GRY), cell(reason, rw, "" if e["verdict"] != "allowed" else GRY))
        if not shown:
            msg = (f"No package matches '{query}'." if query else
                   "Waiting for an agent to install something…" if tab == 0 else "Nothing here yet.")
            add(("   " + msg, GRY))
    if height:
        while len(rows) < height - detail_rows - 1 - footer_rows:
            rows.append([("", "")])

    # details of the selected package: 4 lines, never wrapping (Enter shows everything)
    if not full:
        rule()
        if sel:
            meta = f"{sel.get('agent', '?')} · {sel['ecosystem']} · {datetime.fromtimestamp(sel['ts']).strftime('%H:%M')} "
            title = _fit(_name(sel), W - len(meta) - 4)
            add((" ▶ " + title, BOLD), (" " * max(1, W - 3 - len(title) - len(meta)), ""), (meta, GRY))
            note, ns = _status(sel, decided)
            v = sel["verdict"]
            add(("   ", ""), (v.upper(), STYLE[v]), ("  →  ", GRY), (note, ns))
            rs = _reasons(sel)
            why = _clauses(rs[0], W - 30) if rs else ""
            more = "  (Enter for more)" if len(rs) > 1 or (rs and why != " ".join(rs[0].split())) else ""
            add(("   Why  ", GRY), (why, RED if v == "blocked" else
                                     (YEL if v == "warned" else "")), (more, GRY))
            add(("   Cmd  ", GRY), (_fit(sel.get("command", ""), W - 9), ""))
        else:
            for _ in range(detail_rows):
                add(("", ""))

    # keys
    if height:
        rule()
        if toast:
            add(("  " + toast, CYN + BOLD))
        elif waiting:
            add(("  press a key shown above", YEL + BOLD), ("     ", ""), ("E", BOLD), (" export   ", GRY),
                ("Q", BOLD), (" quit", GRY))
        elif searching:
            add(("  search: ", YEL + BOLD), (query + "▏", BOLD), ("    Enter keep   Esc clear", GRY))
        elif full:
            add(("  Enter", BOLD), (" / ", GRY), ("Esc", BOLD), (" back   ", GRY), ("↑↓", BOLD), (" next package   ", GRY),
                ("A", BOLD), (" allow this package", GRY))
        else:
            keys = [("↑↓", "select", "select"), ("Enter", "details", "info"), ("/", "search", "find"),
                    ("1-4", "filter", "filter"), ("A", "allow selected", "allow"), ("E", "export", "export"),
                    ("Q", "quit", "quit")]
            long_ = sum(len(k) + len(lab) + 4 for k, lab, _ in keys) + 2 <= W
            parts = [("  ", "")]
            for k, lab, short in keys:  # short labels when the window is narrow, so E and Q always show
                parts += [(k, BOLD), (f" {lab if long_ else short}" + ("   " if long_ else "  "), GRY)]
            if query:
                parts += [("    filter: ", GRY), (query, YEL + BOLD), (" (Esc clears)", GRY)]
            add(*parts)
    return [render_line(r, W) for r in rows]


# ---------------------------------------------------------------- entry points

def snapshot() -> None:
    enable_vt()
    events, decided = split(store.read_events(0)[0])
    width = shutil.get_terminal_size((100, 40)).columns - 1
    print("\n".join(frame(events, width, None, 0, store.load_config(), live=False, decided=decided)))


def _answer(key: str, events: list, decided: dict, selected) -> str:
    """O / A / C / B. Answers the waiting block; with nothing waiting, A allows the selected package."""
    action = HOTKEYS.get(key)
    waiting = decisions.pending(events, decided)
    if waiting:
        e = waiting[0]
        allowed = decisions.allowed_actions(events, e["command_id"])
        if action not in allowed:
            return f"{key.upper()} isn't an option here. Press {' or '.join(decisions.KEYS[a] for a in allowed)}"
        rec = decisions.record(e["command_id"], action, source="dashboard")
        return f"{decisions.ACTIONS[rec['action']]}: {e['package']}"
    if action != "always":
        return "Nothing is waiting for a decision"
    if not selected:
        return "Select a package first (↑↓)"
    if selected["verdict"] == "allowed":
        return f"{selected['package']} is already allowed"
    if selected.get("kind") == "script" or selected["ecosystem"] in ("self", "script", "download"):
        return "Scripts and downloads can't be allowlisted, only packages"
    entry = f"{selected['ecosystem']}:{selected['package']}"
    cfg = store.load_config()
    if entry not in (cfg.get("allowlist") or []):
        cfg["allowlist"] = list(cfg.get("allowlist") or []) + [entry]
        store.save_config(cfg)
    return f"Added {entry} to the allowlist: the agent can retry it now"


def watch() -> None:
    enable_vt()
    store.ensure_home()
    decisions.cleanup()
    records, offset = store.read_events(0)
    events, decided = split(records)
    tab, selected_id = 0, None
    query, searching, full = "", False, False
    toast, toast_until = "", 0.0
    out = sys.stdout
    out.write("\x1b[?1049h\x1b[?25l")
    last_hb = 0.0
    try:
        with Keys() as keys:
            dirty, last_draw = True, 0.0
            while True:
                now = time.time()
                if now - last_hb > 1:
                    store.HEARTBEAT.write_text(str(now))
                    last_hb = now
                new, offset = store.read_events(offset)
                if offset == 0 and not new and events:
                    events, decided = [], {}  # log reset
                    dirty = True
                if new:
                    new_ev, new_dec = split(new)
                    events = (events + new_ev)[-20000:]
                    decided.update(new_dec)
                    dirty = True
                    if any(e["verdict"] == "blocked" for e in new_ev):
                        out.write("\a")
                        selected_id, full = None, False  # jump to the newest
                if now > toast_until:
                    toast = ""
                if dirty or now - last_draw > 0.5:
                    size = shutil.get_terminal_size((100, 40))
                    lines = frame(events, size.columns - 1, size.lines, tab, store.load_config(), live=True,
                                  decided=decided, toast=toast, selected_id=selected_id,
                                  query=query, searching=searching, full=full)
                    out.write("\x1b[H" + "\n".join(lines) + "\x1b[J")
                    out.flush()
                    dirty, last_draw = False, now
                key = keys.poll(0.25)
                if not key:
                    continue
                dirty = True
                if searching:
                    if key in ("\r", "\n"):
                        searching = False
                    elif key == "\x1b":
                        searching, query = False, ""
                    elif key in ("\x08", "\x7f"):
                        query = query[:-1]
                    elif len(key) == 1 and key.isprintable():
                        query += key
                    selected_id = None
                    continue
                key = key.lower() if len(key) == 1 else key
                feed = visible(events, tab, query)
                ids = [g["id"] for g in feed]
                cur = ids.index(selected_id) if selected_id in ids else 0
                if key == "\x1b" and (full or query):
                    full, query = (False, query) if full else (False, "")
                elif key in ("q", "\x1b", "\x03"):
                    break
                elif key in ("\r", "\n") and feed:
                    full = not full
                elif key == "/":
                    searching, full = True, False
                elif key in ("up", "k") and feed:
                    selected_id = ids[max(0, cur - 1)]
                elif key in ("down", "j") and feed:
                    selected_id = ids[min(len(ids) - 1, cur + 1)]
                elif key in ("1", "2", "3", "4"):
                    tab, selected_id, full = int(key) - 1, None, False
                elif key in HOTKEYS:
                    sel = feed[cur]["e"] if feed else None
                    toast, toast_until = _answer(key, events, decided, sel), time.time() + 6
                elif key == "e":
                    try:
                        from .export import default_path, export_csv
                        path = default_path()
                        toast = f"Exported {export_csv(path)} records to {path}"
                    except Exception as ex:
                        toast = f"Export failed: {ex}"
                    toast_until = time.time() + 8
                elif key == "l" and os.name == "nt":
                    os.startfile(str(store.EVENTS))  # noqa
                dirty = True
    except KeyboardInterrupt:
        pass
    finally:
        out.write("\x1b[?25h\x1b[?1049l")
        out.flush()
        try:
            store.HEARTBEAT.unlink()
        except Exception:
            pass
