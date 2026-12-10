"""Run: python tests/test_decisions.py
Drives the real hook as a subprocess and answers it like the dashboard / CLI would."""
import json
import os
import subprocess
import sys
import tempfile
import threading
import time

HOME = tempfile.mkdtemp(prefix="pkgcatch-dec-")
os.environ["PKGCATCH_HOME"] = HOME
os.environ["PKGCATCH_NO_POPUP"] = "1"  # no desktop pop-ups during tests
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)

from pkgcatch import cli, dashboard, decisions, store  # noqa: E402

cfg = store.load_config()
cfg.update(auto_open_dashboard=False, decision_wait_seconds=15, hook_timeout_seconds=30, on_timeout="change")
store.save_config(cfg)

alive = True


def heartbeat():  # pretend the dashboard is open
    while alive:
        store.HEARTBEAT.write_text(str(time.time()))
        time.sleep(0.5)


threading.Thread(target=heartbeat, daemon=True).start()


def run_hook(command):
    payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": command}})
    return subprocess.Popen([sys.executable, os.path.join(ROOT, "pkgcatch.py"), "hook"], stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, text=True, env=os.environ.copy()), payload


def answer_when_waiting(answer, via):
    for _ in range(100):
        events, decided = dashboard.split(store.read_events(0)[0])
        w = decisions.pending(events, decided)
        if w:
            if via == "cli":
                cli.main([{"block": "keep"}.get(answer, answer)])
            else:
                dashboard._answer({"override": "o", "always": "a", "change": "c", "block": "b"}[answer], events, decided, None)
            return True
        time.sleep(0.1)
    return False


def case(name, command, answer, via, expect_deny, expect_text):
    proc, payload = run_hook(command)
    t0 = time.time()
    if answer:
        th = threading.Thread(target=answer_when_waiting, args=(answer, via))
        th.start()
    out, _ = proc.communicate(payload, timeout=60)
    took = time.time() - t0
    data = json.loads(out) if out.strip() else {}
    denied = data.get("hookSpecificOutput", {}).get("permissionDecision") == "deny"
    text = json.dumps(data)
    ok = denied == expect_deny and expect_text in text
    print(f"{'PASS' if ok else 'FAIL'}  {name:42} {took:5.1f}s  deny={denied}")
    if not ok:
        print("      ", text[:400])
    return ok


results = [
    case("O override once (dashboard key)", "npm install event-stream@3.3.6", "override", "dashboard", False, "overrode"),
    case("O on a missing package", "pip install pkgcatch-missing-demo-1", "override", "dashboard", False, "overrode"),
    case("C on a missing package", "pip install pkgcatch-missing-demo-3", "change", "dashboard", True, "chose CHANGE"),
    case("B on a missing package", "pip install pkgcatch-missing-demo-4", "block", "dashboard", True, "keep it blocked"),
    case("C change (dashboard key)", "pip install reqeusts", "change", "dashboard", True, "safer, more trusted"),
    case("B keep blocked (dashboard key)", "npm i crossenv", "block", "dashboard", True, "keep it blocked"),
    case("change via CLI", "npm i crossenv", "change", "cli", True, "chose CHANGE"),
    case("override via CLI", "npm install event-stream@3.3.6", "override", "cli", False, "overrode"),
    case("no answer -> timeout default (change)", "pip install python3-dateutil", None, "", True, "chose CHANGE"),
]
# A: always allow, then the same install passes with no prompt
results.append(case("A always allow (dashboard key)", "pip install colourama", "always", "dashboard", False, "allowlist"))
print("      allowlist now:", store.load_config()["allowlist"])
results.append(case("...same package again is allowed", "pip install colourama", None, "", False, ""))

alive = False
time.sleep(1)
store.HEARTBEAT.unlink(missing_ok=True)
results.append(case("dashboard closed -> no wait, change", "npm i crossenv", None, "", True, "chose CHANGE"))

events, decided = dashboard.split(store.read_events(0)[0])
print("\ndecisions logged:", dict(__import__("collections").Counter(decided.values())))
print(f"{sum(results)}/{len(results)} passed")
sys.exit(0 if all(results) else 1)
