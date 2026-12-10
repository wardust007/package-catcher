"""Claude Code PreToolUse hook: reads the tool call on stdin, logs installs, and handles blocks.

When something is blocked, the hook waits briefly for the user's decision in the dashboard:
  O  override once     A  always allow     C  change (agent finds a safer alternative)     B  keep blocked
No answer in time -> config "on_timeout" (default: change).

Fails open: if anything inside Package Catcher breaks, the agent's command is left alone
and the error goes to ~/.package-catcher/errors.log.
"""
from __future__ import annotations

import json
import os
import sys
import time
import traceback

from . import decisions, engine, launcher, store

CHANGE_MSG = (
    "Package Catcher blocked this install and the user chose CHANGE.\n{detail}\n"
    "Do not install the blocked package(s) and do not work around this block. Instead, find a safer, more "
    "trusted way to do the same job: prefer the standard library, or a widely used, actively maintained package "
    "from the official registry (several years old, many downloads, reputable maintainers, ideally no install "
    "scripts). For a script piped into a shell, use the tool's official package-manager install instead. "
    "Tell the user in one line which alternative you picked and why, then install it normally; Package Catcher "
    "will check it again."
)
BLOCK_MSG = (
    "Package Catcher blocked this install and the user chose to keep it blocked.\n{detail}\n"
    "Stop: do not install it or a substitute, and do not work around this block (other managers, manual "
    "downloads, editing Package Catcher). Tell the user what was blocked and why, and ask how to proceed."
)


def _emit(obj: dict) -> None:
    sys.stdout.write(json.dumps(obj))
    sys.stdout.flush()


def _deny(reason: str) -> None:
    _emit({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                  "permissionDecisionReason": reason}})


def run() -> int:
    started = time.time()
    try:
        raw = sys.stdin.buffer.read().decode("utf-8-sig", "replace")
        data = json.loads(raw or "{}")
    except Exception as e:
        store.log_error(f"hook: bad input: {e}")
        return 0

    try:
        tool = data.get("tool_name") or ""
        ti = data.get("tool_input") or {}
        agent = "claude-code"
        session = data.get("session_id")
        cwd = data.get("cwd")
        cfg = store.load_config()

        if isinstance(ti.get("command"), str):
            result = engine.analyze(ti["command"], cwd=cwd, agent=agent, session=session, cfg=cfg, tool=tool)
        elif isinstance(ti.get("file_path"), str):
            result = engine.analyze_file_write(ti["file_path"], agent=agent, session=session, cfg=cfg, tool=tool)
        else:
            return 0
        if not result:
            return 0

        blocking = result["verdict"] == "blocked" and result["enforced"]
        launched = False
        if cfg.get("auto_open_dashboard", True):
            try:
                launched = launcher.launch_dashboard()
            except Exception as e:
                store.log_error(f"hook: dashboard launch failed: {e}")

        if result["verdict"] == "blocked" and cfg.get("desktop_popup", True) and not os.environ.get("PKGCATCH_NO_POPUP"):
            try:
                from . import notify
                from .rules import LABELS
                b = next(e for e in result["events"] if e["verdict"] == "blocked")
                code = next((f["code"] for f in b.get("findings", []) if f["severity"] == "block"), "")
                notify.popup(f"Package Catcher blocked {b['package']}",
                             f"{LABELS.get(code, code)}. Choose O / A / C / B in the dashboard."
                             if blocking else f"{LABELS.get(code, code)} (monitor mode: allowed).")
            except Exception as e:
                store.log_error(f"hook: popup failed: {e}")

        # how long we can wait for the user, staying well inside the hook timeout
        wait_s = 0.0
        if blocking and (launched or launcher.dashboard_running() or launcher.dashboard_launching()):
            budget = float(cfg.get("hook_timeout_seconds", 30)) - (time.time() - started) - 6
            wait_s = max(0.0, min(float(cfg.get("decision_wait_seconds", 45)), budget))
        if wait_s >= 3:
            until = time.time() + wait_s
            for e in result["events"]:
                e["awaiting_until"] = until
        store.append_events(result["events"])

        detail = engine.explain(result)
        if not blocking:
            if result["verdict"] == "blocked":
                _emit({"systemMessage": "Package Catcher (monitor mode) would have blocked:\n" + detail})
            elif result["verdict"] == "warned":
                _emit({"systemMessage": "Package Catcher warning:\n" + detail})
            return 0

        cid = result["command_id"]
        def keep_dashboard_open():
            # the dashboard may have been closed just as this block came in: open it again
            if cfg.get("auto_open_dashboard", True) and not launcher.dashboard_running()                     and not launcher.dashboard_launching():
                launcher.launch_dashboard()

        decision = decisions.wait(cid, wait_s, on_tick=keep_dashboard_open) if wait_s >= 3 else None
        if decision is None:
            action = cfg.get("on_timeout", "change")
            action = action if action in ("change", "block") else "change"
            decision = decisions.record(cid, action, source="timeout" if wait_s >= 3 else "no dashboard")
        action = decision["action"]
        if action not in decisions.allowed_actions(result["events"], cid):
            action = "block"  # e.g. override on a package that doesn't exist

        if action in ("override", "always"):
            note = " and added it to the allowlist" if action == "always" else " for this one command"
            _emit({"systemMessage": f"Package Catcher: you overrode the block{note}.\n" + detail})
            return 0  # hand back to Claude Code's normal permission flow
        if action == "change":
            _deny(CHANGE_MSG.format(detail=detail))
        else:
            _deny(BLOCK_MSG.format(detail=detail))
        return 0
    except Exception:
        store.log_error("hook crashed:\n" + traceback.format_exc())
        return 0
