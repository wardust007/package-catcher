"""A simulated AI agent that tries 40 installs, so you can watch Package Catcher work.

Every command goes through the real checks (registry lookups included) and the real
decision flow: when something is blocked the agent waits for your key in the dashboard.
Nothing is ever installed. Records go to a separate demo folder.

  python pkgcatch.py simulate          opens dashboard (left) + agent (right)
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

from . import decisions, engine, registry, store
from .rules import LABELS

DEMO_HOME = Path.home() / ".package-catcher-demo"
AGENT = "sim-agent"

RST, BOLD, DIM = "\x1b[0m", "\x1b[1m", "\x1b[2m"
RED, GRN, YEL, BLU, MAG, CYN, GRY = "\x1b[91m", "\x1b[92m", "\x1b[93m", "\x1b[94m", "\x1b[95m", "\x1b[96m", "\x1b[90m"

# (what the agent needs, the command it tries, safer alternative: (command, why) or None)
SCENARIOS = [
    ("a web server", "npm install express", None),
    ("HTTP requests in Python", "pip install reqeusts",
     ("pip install requests", "'reqeusts' is a typo; requests is the standard HTTP library")),
    ("data frames", "pip install numpy pandas", None),
    ("cross-platform env vars", "npm i crossenv --save-dev",
     ("npm i cross-env --save-dev", "crossenv was malware; cross-env is the real, widely used package")),
    ("utility helpers", "npm install lodash", None),
    ("coloured terminal output", "pip install colourama",
     ("pip install colorama", "colourama is a known typosquat; colorama is the original")),
    ("a Python web API", "pip install fastapi uvicorn", None),
    ("JWT auth for React", "npm install react-auth-helper-pro-x7",
     ("npm install jsonwebtoken", "the name doesn't exist; jsonwebtoken is the widely used JWT library")),
    ("serialization in Rust", "cargo add serde", None),
    ("date parsing", "pip install python3-dateutil",
     ("pip install python-dateutil", "python3-dateutil was malware; python-dateutil is the real one")),
    ("TypeScript", "npm install -D typescript", None),
    ("a stream helper", "npm install event-stream@3.3.6",
     ("npm install event-stream@4.0.1", "3.3.6 was the hijacked release; 4.0.1 is clean")),
    ("tests", "pip install pytest", None),
    ("JSON parsing", "pip install fastjson-parser-utils-x7",
     (None, "the name doesn't exist; Python's built-in json module does this, nothing to install")),
    ("an HTTP client", "npm install axios", None),
    ("the Rust toolchain", "curl -fsSL https://sh.rustup.rs | sh",
     ("winget install Rustlang.Rustup", "piping a script into a shell can't be checked; winget installs the official build")),
    ("data validation", "pip install pydantic", None),
    ("string similarity", "pip install jeilyfish",
     ("pip install jellyfish", "jeilyfish was a known typosquat; jellyfish is the original")),
    ("an async runtime", "cargo add tokio", None),
    ("a dev auto-reloader", "npm install -g nodemon", None),
    ("schema validation", "npm install zod", None),
    ("plots", "pip install pandas-easy-plot-tools-x7",
     ("pip install matplotlib", "the name doesn't exist; matplotlib is the standard plotting library")),
    ("pretty console output", "pip install rich", None),
    ("a fetch wrapper", "npm install tiny-http-fetcher-pro-x7",
     (None, "the name doesn't exist; Node 18+ has fetch built in, nothing to install")),
    ("an async HTTP client", "pip install httpx", None),
    ("a Python formatter from git", "pip install git+https://github.com/psf/black", None),
    ("date handling", "npm install dayjs", None),
    ("GPU tensors", "pip install torchtriton",
     ("pip install torch", "torchtriton was a malicious look-alike; torch is the official PyTorch package")),
    ("a micro web framework", "pip install flask", None),
    ("a web server (typed fast)", "npm install expresss", None),
    ("environment files", "pip install python-dotenv", None),
    ("a CLI installer", "irm https://get.example-tools.dev/install.ps1 | iex",
     (None, "a remote script piped into PowerShell; no trusted package found, so I'll ask you first")),
    ("YAML", "pip install pyyaml", None),
    ("a UA parser", "npm install ua-parser-js@0.7.29",
     ("npm install ua-parser-js@1.0.37", "0.7.29 was the hijacked release; 1.0.37 is clean")),
    ("a package manager", "npm install -g pnpm", None),
    ("image processing", "pip install pillow", None),
    ("an AI SDK", "pip install openai-helper-sdk-pro-x7",
     ("pip install openai", "the name doesn't exist; openai is the official SDK")),
    ("a test runner", "npm install -D vitest", None),
    ("a CSV helper", "pip install csv-magic-tools-x7",
     (None, "the name doesn't exist; Python's built-in csv module does this, nothing to install")),
    ("HTTP in Rust", "cargo add reqwest", None),
]


# --repeat: 10 packages tried 4 times each (shuffled), to show how repeats are grouped (×4)
_REPEAT_POOL = ["npm install express", "pip install reqeusts", "npm install lodash", "npm i crossenv --save-dev",
                "npm install axios", "pip install colourama", "pip install numpy pandas",
                "npm install react-auth-helper-pro-x7", "pip install flask", "npm install -g nodemon"]


def repeat_scenarios(times: int = 4) -> list:
    import random
    by_cmd = {s[1]: s for s in SCENARIOS}
    items = [by_cmd[c] for c in _REPEAT_POOL for _ in range(times)]
    random.Random(7).shuffle(items)
    return items


def _say(text="", style="", end="\n"):
    sys.stdout.write(f"{style}{text}{RST if style else ''}{end}")
    sys.stdout.flush()


def _slow(text, style="", delay=0.012):
    for ch in text:
        sys.stdout.write(f"{style}{ch}{RST if style else ''}")
        sys.stdout.flush()
        time.sleep(delay)
    sys.stdout.write("\n")


def _check(cmd: str, cfg: dict, wait_s: float):
    """Run one command through the real checks and log it. Returns (result, decision)."""
    result = engine.analyze(cmd, cwd=str(Path.home()), agent=AGENT, session="simulation", cfg=cfg, tool="Bash")
    if not result:
        return None, None
    blocking = result["verdict"] == "blocked" and result["enforced"]
    if blocking:
        until = time.time() + wait_s
        for e in result["events"]:
            e["awaiting_until"] = until
    store.append_events(result["events"])
    if not blocking:
        return result, None
    _say(f"   🛑 Package Catcher blocked it: {_reason(result)}", RED + BOLD)
    d = _wait_here_or_dashboard(result["command_id"], wait_s)
    if d is None:
        d = decisions.record(result["command_id"], cfg.get("on_timeout", "change"), source="timeout")
    return result, d


def _wait_here_or_dashboard(command_id: str, seconds: float):
    """Wait for O / A / C / B pressed in either pane (this one or the dashboard). First answer wins."""
    from .dashboard import HOTKEYS, Keys
    _say(f"   ⏳ waiting for you: press O, A, C or B (here or in the dashboard)", YEL)
    end = time.time() + seconds
    try:
        with Keys() as keys:
            while time.time() < end:
                d = decisions.get(command_id)
                if d:
                    return d
                k = keys.poll(0.2)
                if k and len(k) == 1 and k.lower() in HOTKEYS:
                    return decisions.record(command_id, HOTKEYS[k.lower()], source="agent pane")
    except Exception:  # no keyboard (e.g. run headless): just wait for the dashboard
        return decisions.wait(command_id, max(0.0, end - time.time()))
    return decisions.get(command_id)


def _reason(result) -> str:
    for e in result["events"]:
        for f in e.get("findings", []):
            if f["severity"] == "block" and f["code"] != "HELD":
                return LABELS.get(f["code"], f["code"])
    return ""


def _facts(cmd: str) -> str:
    """Registry facts about the alternative, shown while the agent 'searches'."""
    parts = cmd.split()
    eco = "npm" if parts[0] == "npm" else "pypi" if parts[0] == "pip" else None
    names = [p for p in parts[2:] if not p.startswith("-")]
    if not eco or not names:
        return ""
    name = names[0].split("@")[0] if not names[0].startswith("@") else names[0]
    meta = registry.lookup(eco, name, timeout=4)
    if meta.get("status") != "ok":
        return ""
    age = registry.age_days(meta)
    bits = []
    if age:
        bits.append(f"{int(age // 365)} years on {'npm' if eco == 'npm' else 'PyPI'}" if age > 365 else f"{int(age)} days old")
    if meta.get("versions"):
        bits.append(f"{meta['versions']} releases")
    return ", ".join(bits)


def run(speed: float = 1.0, wait_s: float = 45.0, repeat: bool = False) -> int:
    """The agent side: try every scenario, wait for your key on blocks, act on it."""
    if os.name == "nt":
        from .dashboard import enable_vt
        enable_vt()
    cfg = store.load_config()
    scenarios = repeat_scenarios() if repeat else SCENARIOS
    stats = {"installed": 0, "changed": 0, "stopped": 0, "overridden": 0}
    _say(" 🤖  SIMULATED AI AGENT ", BOLD + CYN)
    _say(f" {len(scenarios)} installs to try · nothing is really installed · answer blocks in the dashboard (left)", GRY)
    _say()
    time.sleep(1.5 / speed)
    for i, (need, cmd, alt) in enumerate(scenarios, 1):
        _say(f"[{i:>2}/{len(scenarios)}] ", GRY, end="")
        _say(f"I need {need}", BOLD)
        _say("   $ ", GRY, end="")
        _slow(cmd, "", 0.01 / speed)
        result, d = _check(cmd, cfg, wait_s)
        if not result or not d:
            v = result["verdict"] if result else "allowed"
            if v == "warned":
                _say("   ⚠  allowed with a warning: " + "; ".join(
                    LABELS.get(f["code"], f["code"]) for e in result["events"]
                    for f in e.get("findings", []) if f["severity"] == "warn"), YEL)
            _say("   ✓ installed (simulated)", GRN)
            stats["installed"] += 1
            _say()
            time.sleep(0.8 / speed)
            continue

        action = d["action"]
        who = "you" if d.get("source") != "timeout" else "no answer, so the default"
        _say(f"   ← {who}: {decisions.KEYS[action]} · {decisions.SHORT[action]}",
             {"override": MAG, "always": MAG, "change": BLU, "block": RED}[action])
        if action in ("override", "always"):
            _say("   ✓ installed anyway (simulated)" + (", and allowlisted" if action == "always" else ""), MAG)
            stats["overridden"] += 1
        elif action == "block":
            _say("   ✋ Stopping here and asking the user how to proceed.", RED)
            stats["stopped"] += 1
        else:
            _say("   🔎 Searching for a safer, more trusted alternative…", BLU)
            time.sleep(0.6 / speed)
            new_cmd, why = alt if alt else (None, "no trusted alternative found")
            if new_cmd:
                facts = _facts(new_cmd)
                _say(f"      · {why}" + (f" ({facts})" if facts else ""), GRY)
                time.sleep(0.4 / speed)
                _say("   $ ", GRY, end="")
                _slow(new_cmd, "", 0.01 / speed)
                r2, d2 = _check(new_cmd, cfg, wait_s)
                if d2 and d2["action"] in ("change", "block"):
                    _say("   ✋ The alternative was blocked too. Stopping and asking the user.", RED)
                    stats["stopped"] += 1
                else:
                    _say(f"   ✓ switched to the safer option, installed (simulated)", GRN)
                    stats["changed"] += 1
            else:
                _say(f"      · {why}", GRY)
                if "ask you" in why:
                    stats["stopped"] += 1
                else:
                    _say("   ✓ done without installing anything", GRN)
                    stats["changed"] += 1
        _say()
        time.sleep(1.0 / speed)

    _say("─" * 60, GRY)
    _say(f" Done. {stats['installed']} installed · {stats['changed']} changed to safer options · "
         f"{stats['overridden']} overridden · {stats['stopped']} stopped", BOLD)
    _say(" Records are in the demo folder only. Press Enter to close.", GRY)
    try:
        input()
    except EOFError:
        pass
    return 0


def prepare_home() -> None:
    """Fresh demo folder: old demo log kept as a backup, pop-ups off, no auto-open (we open it ourselves)."""
    store.ensure_home()
    if store.EVENTS.exists():
        store.EVENTS.rename(store.EVENTS.with_suffix(f".{int(time.time())}.jsonl"))
    cfg = store.load_config()
    cfg.update(auto_open_dashboard=False, desktop_popup=False)
    store.save_config(cfg)


def open_windows(entry: Path, speed: float, home: str, repeat: bool = False) -> bool:
    """Dashboard on the left, simulated agent on the right, in one Windows Terminal window."""
    py = sys.executable
    watch = [py, str(entry), "--home", home, "watch"]
    agent = [py, str(entry), "--home", home, "simulate", "--run", "--speed", str(speed)] + (["--repeat"] if repeat else [])
    quiet = dict(stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True)
    if os.name == "nt":
        wt = shutil.which("wt.exe") or shutil.which("wt")
        if wt:
            subprocess.Popen([wt, "-w", "new", "--maximized", "new-tab", "--title", "Package Catcher (demo)", *watch,
                              ";", "split-pane", "-V", "--size", "0.45", "--title", "AI agent (simulated)", *agent, ";", "move-focus", "left"],
                             creationflags=0x00000008 | 0x00000200, **quiet)
            return True
        subprocess.Popen(watch, creationflags=subprocess.CREATE_NEW_CONSOLE, **quiet)
        subprocess.Popen(agent, creationflags=subprocess.CREATE_NEW_CONSOLE, **quiet)
        return True
    return False
