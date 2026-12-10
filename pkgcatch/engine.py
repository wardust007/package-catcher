"""Turn a command into a verdict plus one log event per caught package."""
from __future__ import annotations

import re
import time
import uuid
from concurrent.futures import ThreadPoolExecutor

from . import detect, registry, rules, store
from .rules import Finding, SEVERITY_RANK

VERDICTS = ("allowed", "warned", "blocked")


def _verdict(findings) -> str:
    return VERDICTS[max((SEVERITY_RANK[f.severity] for f in findings), default=0)]


def _lookup_all(targets, cfg) -> dict:
    wanted = {(t.ecosystem, rules.norm(t.ecosystem, t.name)) for t in targets if rules.wants_online(t, cfg)}
    metas, fresh = {}, {}
    for eco, name in list(wanted):
        hit = store.cache_get(f"{eco}:{name}")
        if hit:
            metas[(eco, name)] = hit
            wanted.discard((eco, name))
    if wanted:
        timeout = float(cfg.get("network_timeout", 4.0))
        with ThreadPoolExecutor(max_workers=min(8, len(wanted))) as ex:
            futs = {k: ex.submit(registry.lookup, k[0], k[1], timeout) for k in wanted}
        for k, f in futs.items():
            try:
                metas[k] = f.result()
            except Exception as e:
                metas[k] = {"status": "error", "error": str(e)}
            if metas[k].get("status") != "error":
                fresh[f"{k[0]}:{k[1]}"] = metas[k]
        store.cache_put(fresh)
    return metas


def analyze(command: str, cwd=None, agent="manual", session=None, cfg=None, tool="shell") -> dict | None:
    """Return None when the command installs nothing, else a result dict with events."""
    cfg = cfg or store.load_config()
    dets = detect.detect(command, cwd)
    cmd_findings = rules.check_command(command)
    if not dets and not cmd_findings:
        return None

    if any(f.code == "REMOTE_SCRIPT" for f in cmd_findings):
        dets = [d for d in dets if d.ecosystem != "download"]  # the script itself is the caught item
    items = [(d, t) for d in dets for t in d.targets]
    if cmd_findings:
        if any(f.code == "TAMPER" for f in cmd_findings):
            pseudo = detect.Target("self", "package-catcher settings", None, "script", command)
        else:
            url = re.search(r"https?://[^\s'\"|);]+", rules.strip_data(command))
            pseudo = detect.Target("script", url.group(0)[:80] if url else "remote script", None, "script", command)
        items.append((None, pseudo))

    metas = _lookup_all([t for _, t in items], cfg)
    results = []
    for d, t in items:
        f = rules.check_target(t, d.flags if d else {}, cfg, metas.get((t.ecosystem, rules.norm(t.ecosystem, t.name))))
        if d is None:
            f = cmd_findings + f
        results.append([d, t, f])

    blockers = [t.name for _, t, f in results if _verdict(f) == "blocked"]
    if blockers:
        for r in results:
            if _verdict(r[2]) != "blocked":
                r[2].append(Finding("block", "HELD", f"Not installed: the same command was blocked because of {', '.join(blockers[:3])}"))

    enforced = cfg.get("mode", "enforce") == "enforce"
    cid = uuid.uuid4().hex[:10]
    now = time.time()
    events = []
    for d, t, f in results:
        verdict = _verdict(f)
        ranked = sorted(f, key=lambda x: -SEVERITY_RANK[x.severity])
        events.append({
            "id": uuid.uuid4().hex[:12],
            "command_id": cid,
            "ts": now,
            "agent": agent,
            "session": (session or "")[:8],
            "tool": tool,
            "cwd": cwd or "",
            "command": command[:600],
            "manager": d.manager if d else "shell",
            "ecosystem": t.ecosystem,
            "package": t.name,
            "version": t.version,
            "kind": t.kind,
            "verdict": verdict,
            "enforced": enforced,
            "reason": ranked[0].reason if ranked else "",
            "findings": [x.to_dict() for x in ranked],
        })

    overall = _verdict([x for _, _, f in results for x in f])
    return {"verdict": overall, "enforced": enforced, "events": events, "command_id": cid}


def analyze_file_write(path: str, agent="manual", session=None, cfg=None, tool="Write") -> dict | None:
    findings = rules.check_file_write(path)
    if not findings:
        return None
    cfg = cfg or store.load_config()
    enforced = cfg.get("mode", "enforce") == "enforce"
    ev = {
        "id": uuid.uuid4().hex[:12], "command_id": uuid.uuid4().hex[:10], "ts": time.time(), "agent": agent,
        "session": (session or "")[:8], "tool": tool, "cwd": "", "command": f"{tool} {path}"[:600], "manager": tool,
        "ecosystem": "self", "package": "package-catcher settings", "version": None, "kind": "script",
        "verdict": "blocked", "enforced": enforced, "reason": findings[0].reason,
        "findings": [x.to_dict() for x in findings],
    }
    return {"verdict": "blocked", "enforced": enforced, "events": [ev], "command_id": ev["command_id"]}


def explain(result: dict, color: bool = False) -> str:
    """Human-readable summary used for the hook's deny message and the CLI."""
    lines = []
    for e in result["events"]:
        if e["verdict"] == "allowed":
            continue
        name = e["package"] + (f"@{e['version']}" if e.get("version") else "")
        tag = "BLOCKED" if e["verdict"] == "blocked" else "WARNING"
        reasons = [f for f in e["findings"] if f["severity"] != "info"]
        lines.append(f"[{tag}] {name} ({e['ecosystem']})")
        for f in reasons[:4]:
            lines.append(f"   - {f['reason']}")
    return "\n".join(lines)
