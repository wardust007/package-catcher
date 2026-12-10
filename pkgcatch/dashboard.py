"""Live terminal dashboard: caught / allowed / warned / blocked, why, and a feed of recent installs."""
from __future__ import annotations

import os
import shutil
import sys
import time
from collections import Counter
from datetime import datetime

from . import decisions, store
from .rules import LABELS

RST, BOLD, DIM, INV = "\x1b[0m", "\x1b[1m", "\x1b[2m", "\x1b[7m"
RED, GRN, YEL, BLU, MAG, CYN, GRY = "\x1b[91m", "\x1b[92m", "\x1b[93m", "\x1b[94m", "\x1b[95m", "\x1b[96m", "\x1b[90m"

STYLE = {"blocked": RED + BOLD, "warned": YEL + BOLD, "allowed": GRN}
BADGE = {"blocked": " BLOCKED ", "warned": " WARNED  ", "allowed": " ALLOWED "}
DECIDED_BADGE = {"override": (" OVERRODE", MAG + BOLD), "always": (" ALLOWED+", MAG + BOLD),
                 "change": (" CHANGED ", BLU + BOLD), "block": (" BLOCKED ", RED + BOLD)}
HOTKEYS = {"o": "override", "a": "always", "c": "change", "b": "block", "k": "block"}
KEY_COLOR = {"override": MAG, "always": MAG, "change": BLU, "block": RED}


def split(records: list):
    """Separate package events from decision records."""
    evs, dec = [], {}
    for r in records:
        if r.get("type") == "decision":
            dec[r["command_id"]] = r["action"]
        else:
            evs.append(r)
    return evs, dec
FILTERS = ("all", "blocked", "warned", "allowed")

DIGITS = {
    "0": ("█▀█", "█ █", "▀▀▀"), "1": ("▀█ ", " █ ", "▀▀▀"), "2": ("▀▀█", "█▀▀", "▀▀▀"),
    "3": ("▀▀█", " ▀█", "▀▀▀"), "4": ("█ █", "▀▀█", "  ▀"), "5": ("█▀▀", "▀▀█", "▀▀▀"),
    "6": ("█▀▀", "█▀█", "▀▀▀"), "7": ("▀▀█", "  █", "  ▀"), "8": ("█▀█", "█▀█", "▀▀▀"),
    "9": ("█▀█", "▀▀█", "▀▀▀"),
}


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
    """Non-blocking single-key reads on Windows and POSIX."""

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
                    return msvcrt.getwch()
                time.sleep(0.03)
            return None
        import select
        r, _, _ = select.select([sys.stdin], [], [], timeout)
        return sys.stdin.read(1) if r else None


def cell(text, width: int, style: str = "", align: str = "<") -> tuple:
    text = str(text)
    if len(text) > width:
        text = text[: max(0, width - 1)] + "…" if width > 0 else ""
    return (format(text, f"{align}{width}"), style)


def line(*parts) -> list:
    return list(parts)


def render_line(parts, width: int) -> str:
    out, used = [], 0
    for text, style in parts:
        if used >= width:
            break
        text = text[: width - used]
        used += len(text)
        out.append(f"{style}{text}{RST}" if style else text)
    return "".join(out) + " " * (width - used)


# ---------------------------------------------------------------- frame

def big_number(n: int) -> list[str]:
    s = str(n)
    return [" ".join(DIGITS[c][row] for c in s) for row in range(3)]


def frame(events: list, width: int, height: int | None, flt: str, cfg: dict, live: bool,
          decided: dict | None = None, toast: str = "") -> list[str]:
    W = max(60, width)
    decided = decided or {}
    rows = []
    add = lambda *p: rows.append(line(*p))  # noqa: E731
    rule = lambda: add((("─" * W), GRY))  # noqa: E731
    waiting = decisions.pending(events, decided) if live else []

    counts = Counter(e["verdict"] for e in events)
    caught = len(events)
    mode = cfg.get("mode", "enforce")
    now = datetime.now().strftime("%H:%M:%S")
    dot = ("● LIVE", GRN + BOLD) if live else ("○ snapshot", GRY)
    title = " PACKAGE CATCHER "
    right = f"mode: {mode}   registry checks: {'on' if cfg.get('online_checks') else 'off'}   {now} "
    gap = W - len(title) - len(dot[0]) - 3 - len(right)
    add((title, INV + BOLD + CYN), ("  ", ""), dot, (" " * max(1, gap), ""), (right, GRY))
    rule()

    # decision banner: an agent is waiting on the user's answer
    if waiting:
        e = waiting[0]
        left = max(0, int(e["awaiting_until"] - time.time()))
        name = e["package"] + (f"@{e['version']}" if e.get("version") else "")
        flash = INV if int(time.time() * 2) % 2 else ""
        more = f"   +{len(waiting) - 1} more" if len(waiting) > 1 else ""
        code = next((f["code"] for f in e.get("findings", []) if f["severity"] == "block" and f["code"] != "HELD"),
                    "HELD")
        add((" ⚠ BLOCKED ", flash + RED + BOLD), ("  ", ""), (name, BOLD),
            (f"   {e['ecosystem']} · {e.get('agent', '?')}", GRY), (f"   {left}s{more}", YEL))
        add(("   ", ""), (LABELS.get(code, code), RED))
        keys = []
        for act in decisions.allowed_actions(events, e["command_id"]):
            keys += [(f" {decisions.KEYS[act]} ", INV + KEY_COLOR[act] + BOLD), (f" {decisions.SHORT[act]}   ", "")]
        add(("   ", ""), *keys, (f"no answer → {cfg.get('on_timeout', 'change')}", GRY))
        rule()
    elif toast:
        add(("   " + toast, CYN + BOLD))
        rule()

    # big counters
    blocked_label = "BLOCKED" if mode == "enforce" else "FLAGGED"
    stats = [("CAUGHT", caught, CYN), ("ALLOWED", counts["allowed"], GRN),
             ("WARNED", counts["warned"], YEL), (blocked_label, counts["blocked"], RED)]
    colw = W // 4
    if W >= 72:
        add(*[cell("  " + lbl, colw, col + BOLD) for lbl, _, col in stats])
        bigs = [big_number(n) for _, n, _ in stats]
        for r in range(3):
            add(*[cell("  " + bigs[i][r], colw, stats[i][2]) for i in range(4)])
    else:
        add(*[cell(f" {lbl} {n}", colw, col + BOLD) for lbl, n, col in stats])

    # proportion bar
    barw = W - 4
    if caught:
        segs = [(counts["allowed"], GRN), (counts["warned"], YEL), (counts["blocked"], RED)]
        widths = [round(barw * c / caught) for c, _ in segs]
        widths[0] += barw - sum(widths)
        add(("  ", ""), *[("█" * w, col) for w, (_, col) in zip(widths, segs) if w > 0])
    else:
        add(("  " + "░" * barw, GRY))
    since = datetime.fromtimestamp(events[0]["ts"]).strftime("%Y-%m-%d %H:%M") if events else "—"
    cmds = len({e.get("command_id") for e in events})
    agents = Counter(e.get("agent", "?") for e in events)
    add((f"  {cmds} install commands since {since}   agents: " +
         (", ".join(f"{a} ({n})" for a, n in agents.most_common(3)) or "—"), GRY))
    dc = Counter(decided.values())
    if dc:
        add(("  your decisions: ", GRY), (f"{dc['override'] + dc['always']} overridden", MAG),
            ("  ·  ", GRY), (f"{dc['change']} changed", BLU), ("  ·  ", GRY), (f"{dc['block']} kept blocked", RED))
    rule()

    # why panel + ecosystem panel
    reasons = Counter()
    for e in events:
        for f in e.get("findings", []):
            if f["severity"] in ("block", "warn") and f["code"] != "HELD":
                reasons[(f["severity"], f["code"])] += 1
    ecos = Counter(e["ecosystem"] for e in events)
    lw = int(W * 0.58)
    rw = W - lw
    add(cell(" WHY BLOCKED / WARNED", lw, BOLD), cell(" BY ECOSYSTEM", rw, BOLD))
    rlist = sorted(reasons.items(), key=lambda kv: (-SEV(kv[0][0]), -kv[1]))[:6]
    elist = ecos.most_common(6)
    maxe = max(ecos.values()) if ecos else 1
    for i in range(max(len(rlist), len(elist), 1)):
        left = [cell("", lw)]
        if i < len(rlist):
            (sev, code), n = rlist[i]
            mark, col = ("■", RED) if sev == "block" else ("▲", YEL)
            left = [cell(f"  {mark} ", 5, col), cell(LABELS.get(code, code), lw - 12), cell(f"{n:>5}  ", 7, col + BOLD)]
        elif i == 0:
            left = [cell("  nothing blocked or warned yet", lw, GRY)]
        right = [cell("", rw)]
        if i < len(elist):
            eco, n = elist[i]
            bar = "▇" * max(1, int((rw - 20) * n / maxe))
            right = [cell(f" {eco}", 11, CYN), cell(f"{n:>4} ", 5), cell(bar, rw - 16, BLU)]
        add(*left, *right)
    rule()

    # last block detail
    last_block = next((e for e in reversed(events) if e["verdict"] == "blocked"), None)
    if last_block:
        t = datetime.fromtimestamp(last_block["ts"]).strftime("%H:%M:%S")
        name = last_block["package"] + (f"@{last_block['version']}" if last_block.get("version") else "")
        add((" LAST BLOCK ", INV + RED + BOLD), (f"  {t}  {last_block['ecosystem']}  ", GRY), (name, BOLD),
            (f"   via {last_block.get('agent', '?')}", GRY))
        why = [f for f in last_block.get("findings", []) if f["severity"] == "block"][:2]
        for f in why:
            add(("   why: ", RED), (f["reason"], ""))
        add(("   cmd: ", GRY), (last_block.get("command", "").replace("\n", " ⏎ "), GRY))
        rule()

    # recent feed
    feed = [e for e in events if flt == "all" or e["verdict"] == flt]
    add(cell(f" RECENT  ", 10, BOLD), cell(f"filter: {flt}", 20, GRY))
    pw = max(16, int(W * 0.24))
    add(cell("  TIME", 11, GRY), cell("VERDICT", 10, GRY), cell("ECO", 9, GRY), cell("PACKAGE", pw, GRY),
        cell("AGENT", 13, GRY), cell("REASON", W - 43 - pw, GRY))
    footer_rows = 2
    space = (height - len(rows) - footer_rows) if height else 15
    space = max(3, space)
    t_now = time.time()
    shown = feed[-space:][::-1]
    for e in shown:
        fresh = t_now - e["ts"] < 4
        ts = datetime.fromtimestamp(e["ts"]).strftime("%H:%M:%S")
        name = e["package"] + (f"@{e['version']}" if e.get("version") else "")
        st = STYLE[e["verdict"]]
        badge, badge_style = BADGE[e["verdict"]], (INV + st) if e["verdict"] != "allowed" or fresh else st
        reason = e.get("reason", "")
        if e["verdict"] == "blocked":
            act = decided.get(e.get("command_id"))
            if act:
                badge, s = DECIDED_BADGE[act]
                badge_style = INV + s
            elif e in waiting or (e.get("awaiting_until", 0) > t_now and e.get("command_id") not in decided):
                badge, badge_style = " WAITING ", INV + YEL + BOLD
        add(cell(("▶ " if fresh else "  ") + ts, 11, BOLD if fresh else ""), cell(badge, 9, badge_style),
            cell("", 1), cell(e["ecosystem"], 9, CYN), cell(name, pw, BOLD if fresh else ""),
            cell(e.get("agent", "?"), 13, GRY), cell(reason, W - 43 - pw, "" if e["verdict"] != "allowed" else GRY))
    if not shown:
        add(("   Waiting for an agent to install something…", GRY))

    if height:
        while len(rows) < height - footer_rows:
            rows.append(line(("", "")))
        rows = rows[: height - footer_rows]
        rule()
        keys = [(" press a key shown above   ", YEL + BOLD)] if waiting else [(" A", BOLD), (" allow last block   ", GRY)]
        add(*keys, ("F", BOLD), (" filter   ", GRY), ("L", BOLD), (" open log   ", GRY), ("Q", BOLD), (" quit", GRY))
    return [render_line(r, W) for r in rows]


def SEV(s):
    return {"block": 2, "warn": 1}.get(s, 0)


# ---------------------------------------------------------------- entry points

def snapshot() -> None:
    enable_vt()
    events, decided = split(store.read_events(0)[0])
    width = shutil.get_terminal_size((100, 40)).columns - 1
    print("\n".join(frame(events, width, None, "all", store.load_config(), live=False, decided=decided)))


def _answer(key: str, events: list, decided: dict) -> str:
    """Handle O/A/C/B. Returns a short message for the toast line."""
    action = HOTKEYS.get(key)
    waiting = decisions.pending(events, decided)
    if waiting:
        e = waiting[0]
        allowed = decisions.allowed_actions(events, e["command_id"])
        if action not in allowed:
            return (f"{key.upper()} isn't an option here: {e['package']} doesn't exist. "
                    f"Press {' or '.join(decisions.KEYS[a] for a in allowed)}")
        rec = decisions.record(e["command_id"], action, source="dashboard")
        return f"{decisions.ACTIONS[rec['action']]}: {e['package']}"
    if action == "always":  # nothing waiting: allowlist the most recent block so the agent can retry
        last = next((e for e in reversed(events) if e["verdict"] == "blocked"), None)
        if last:
            names = decisions.allow_blocked_packages(last["command_id"])
            if names:
                return f"Added {', '.join(names)} to the allowlist: ask the agent to retry"
            return "The last block was a script or a settings change: those can't be allowlisted"
    return "Nothing is waiting for a decision right now"


def watch() -> None:
    enable_vt()
    store.ensure_home()
    decisions.cleanup()
    records, offset = store.read_events(0)
    events, decided = split(records)
    flt_i = 0
    toast, toast_until = "", 0.0
    out = sys.stdout
    out.write("\x1b[?1049h\x1b[?25l")
    last_hb = 0.0
    try:
        with Keys() as keys:
            dirty = True
            last_draw = 0.0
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
                    events.extend(new_ev)
                    events = events[-20000:]
                    decided.update(new_dec)
                    dirty = True
                    if any(e["verdict"] == "blocked" for e in new_ev):
                        out.write("\a")
                if now > toast_until:
                    toast = ""
                if dirty or now - last_draw > 0.5:
                    size = shutil.get_terminal_size((100, 40))
                    lines = frame(events, size.columns - 1, size.lines, FILTERS[flt_i], store.load_config(),
                                  live=True, decided=decided, toast=toast)
                    out.write("\x1b[H" + "\n".join(lines) + "\x1b[J")
                    out.flush()
                    dirty, last_draw = False, now
                key = keys.poll(0.25)
                if not key:
                    continue
                key = key.lower()
                if key in ("q", "\x1b", "\x03"):
                    break
                if key in HOTKEYS:
                    toast, toast_until = _answer(key, events, decided), time.time() + 6
                    dirty = True
                elif key == "f":
                    flt_i = (flt_i + 1) % len(FILTERS)
                    dirty = True
                elif key == "l":
                    if os.name == "nt":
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
