"""Public registry lookups (npm, PyPI, crates.io). Only the package name is sent."""
from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

UA = "package-catcher/1.0 (local install guard)"
ONLINE_ECOSYSTEMS = ("npm", "pypi", "cargo")


def _get(url: str, timeout: float, max_bytes: int = 15_000_000):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read(max_bytes + 1)
        if len(body) > max_bytes:
            return "error", "metadata too large"
        return 200, json.loads(body)
    except urllib.error.HTTPError as e:
        return e.code, None
    except Exception as e:  # timeouts, DNS, offline
        return "error", f"{type(e).__name__}: {e}"


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat()


def _parse(ts: str) -> datetime | None:
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except Exception:
        return None


def lookup(eco: str, name: str, timeout: float = 4.0) -> dict:
    """Return {'status': ok|missing|error, 'created', 'versions', 'latest', 'scripts', 'deprecated', 'error'}."""
    if eco == "npm":
        return _npm(name, timeout)
    if eco == "pypi":
        return _pypi(name, timeout)
    if eco == "cargo":
        return _cargo(name, timeout)
    return {"status": "error", "error": "no registry lookup for " + eco}


def _npm(name, timeout):
    status, data = _get("https://registry.npmjs.org/" + name.replace("/", "%2f"), timeout)
    if status == 404:
        return {"status": "missing"}
    if status != 200:
        return {"status": "error", "error": str(data or status)}
    versions = data.get("versions") or {}
    latest = (data.get("dist-tags") or {}).get("latest")
    scripts = {}
    for v, man in versions.items():
        s = (man or {}).get("scripts") or {}
        hooks = {k: s[k] for k in ("preinstall", "install", "postinstall") if k in s}
        if hooks:
            scripts[v] = hooks
    if not versions and data.get("time", {}).get("unpublished"):
        return {"status": "missing", "unpublished": True}
    return {
        "status": "ok",
        "created": (data.get("time") or {}).get("created"),
        "versions": list(versions)[-400:],
        "latest": latest,
        "scripts": {k: v for k, v in scripts.items() if k == latest or len(scripts) < 50},
        "deprecated": ((versions.get(latest) or {}).get("deprecated") if latest else None),
    }


def _pypi(name, timeout):
    status, data = _get(f"https://pypi.org/pypi/{urllib.parse.quote(name)}/json", timeout)
    if status == 404:
        return {"status": "missing"}
    if status != 200:
        return {"status": "error", "error": str(data or status)}
    created = None
    for files in (data.get("releases") or {}).values():
        for f in files or []:
            t = _parse(f.get("upload_time_iso_8601") or (f.get("upload_time", "") + "Z"))
            if t and (created is None or t < created):
                created = t
    info = data.get("info") or {}
    return {
        "status": "ok",
        "created": _iso(created) if created else None,
        "versions": list(data.get("releases") or {})[-400:],
        "latest": info.get("version"),
        "scripts": {},
        "deprecated": "yanked" if info.get("yanked") else None,
    }


def _cargo(name, timeout):
    status, data = _get(f"https://crates.io/api/v1/crates/{urllib.parse.quote(name)}", timeout)
    if status == 404:
        return {"status": "missing"}
    if status != 200:
        return {"status": "error", "error": str(data or status)}
    crate = data.get("crate") or {}
    return {
        "status": "ok",
        "created": crate.get("created_at"),
        "versions": [v.get("num") for v in (data.get("versions") or [])][:400],
        "latest": crate.get("max_stable_version") or crate.get("max_version"),
        "scripts": {},
        "deprecated": None,
    }


def age_days(meta: dict) -> float | None:
    t = _parse(meta.get("created") or "")
    if not t:
        return None
    if t.tzinfo is None:
        t = t.replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - t).total_seconds() / 86400
