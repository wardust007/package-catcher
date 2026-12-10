"""Pop the live dashboard open in its own terminal window if it isn't already running."""
from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path

from . import store

ENTRY = Path(__file__).resolve().parent.parent / "pkgcatch.py"


def dashboard_running() -> bool:
    try:
        return time.time() - store.HEARTBEAT.stat().st_mtime < 4
    except FileNotFoundError:
        return False


def dashboard_launching() -> bool:
    try:
        return time.time() - store.LAUNCHING.stat().st_mtime < 15
    except FileNotFoundError:
        return False


def launch_dashboard(force: bool = False) -> bool:
    if not force:
        if dashboard_running():
            return False
        try:  # another hook just launched one; give it time to start
            if time.time() - store.LAUNCHING.stat().st_mtime < 15:
                return False
        except FileNotFoundError:
            pass
    store.ensure_home()
    store.LAUNCHING.write_text(str(time.time()))

    # pass --home explicitly: Windows Terminal tabs don't inherit our environment
    cmd = [sys.executable, str(ENTRY), "--home", str(store.HOME), "watch"]
    quiet = dict(stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True)

    if os.name == "nt":
        wt = shutil.which("wt.exe") or shutil.which("wt")
        if wt:
            subprocess.Popen([wt, "-w", "pkgcatch", "new-tab", "--title", "Package Catcher", *cmd],
                             creationflags=0x00000008 | 0x00000200, **quiet)  # DETACHED | NEW_PROCESS_GROUP
        else:
            subprocess.Popen(cmd, creationflags=subprocess.CREATE_NEW_CONSOLE, **quiet)
        return True

    line = " ".join(shlex.quote(c) for c in cmd)
    if sys.platform == "darwin":
        subprocess.Popen(["osascript", "-e", f'tell application "Terminal" to do script "{line}"',
                          "-e", 'tell application "Terminal" to activate'], **quiet)
        return True
    for term, flag in (("x-terminal-emulator", "-e"), ("gnome-terminal", "--"), ("konsole", "-e"), ("xterm", "-e")):
        if shutil.which(term):
            subprocess.Popen([term, flag, *cmd], start_new_session=True, **quiet)
            return True
    return False
