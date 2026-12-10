"""Risk rules. Each rule yields Findings with a severity: block, warn or info."""
from __future__ import annotations

import re
from dataclasses import dataclass, asdict
from urllib.parse import urlparse

from . import data, registry


@dataclass
class Finding:
    severity: str  # block | warn | info
    code: str
    reason: str

    def to_dict(self):
        return asdict(self)


LABELS = {
    "MALICIOUS": "Known malicious package",
    "USER_BLOCKLIST": "On your blocklist",
    "TYPOSQUAT": "Typosquat of a popular package",
    "NOT_FOUND": "Doesn't exist (hallucinated name?)",
    "NEW_PACKAGE": "Brand-new package",
    "REMOTE_SCRIPT": "Remote script piped into a shell",
    "TAMPER": "Agent tried to change Package Catcher",
    "INSECURE_SOURCE": "Insecure source (http / no TLS check)",
    "DEP_CONFUSION": "Extra index (dependency confusion)",
    "CUSTOM_REGISTRY": "Non-default registry",
    "DIRECT_SOURCE": "Installed from URL / git",
    "INSTALL_SCRIPT": "Runs code at install time",
    "VERSION_NOT_FOUND": "Requested version doesn't exist",
    "DEPRECATED": "Deprecated / yanked",
    "GLOBAL_INSTALL": "Global / system-wide install",
    "ELEVATED": "Runs as admin / sudo",
    "BREAK_SYSTEM": "--break-system-packages",
    "DOWNLOAD": "Direct file download",
    "HELD": "Held: same command was blocked",
    "WELL_KNOWN": "Well-known package",
    "REGISTRY_OK": "Registry check passed",
    "ONLINE_SKIPPED": "Registry check unavailable",
    "ALLOWLISTED": "On your allowlist",
    "LOCAL_PATH": "Local path install",
    "MANIFEST": "Project manifest install",
}

SEVERITY_RANK = {"info": 0, "warn": 1, "block": 2}


def norm(eco: str, name: str) -> str:
    n = name.strip().lower()
    if eco in ("pypi", "conda"):
        n = re.sub(r"[-_.]+", "-", n)
    return n


def _in_list(eco, name, entries) -> bool:
    key = norm(eco, name)
    for e in entries or []:
        e = str(e)
        if ":" in e and not e.startswith("@"):
            e_eco, e_name = e.split(":", 1)
            if e_eco == eco and norm(eco, e_name) == key:
                return True
        elif norm(eco, e) == key:
            return True
    return False


def is_popular(eco, name) -> bool:
    return norm(eco, name) in data.POPULAR.get(eco, ())


def malicious(eco, name, version):
    hit = data.MALICIOUS.get(eco, {}).get(norm(eco, name))
    if not hit:
        return None
    versions, reason = hit
    if versions is None:
        return f"{name} is a known malicious package: {reason}"
    if version and version.lstrip("=v") in versions:
        return f"{name}@{version} is a known malicious release: {reason}"
    return None


# ---------------------------------------------------------------- typosquatting

def _osa(a: str, b: str, limit: int) -> int:
    """Optimal string alignment distance (Levenshtein + adjacent swaps), early exit above limit."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    prev2, prev = None, list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        if min(cur) > limit:
            return limit + 1
        prev2, prev = prev, cur
    return prev[-1]


def _strip(s):
    return re.sub(r"[-_.@/]", "", s)


def typosquat(eco, name):
    """Return (popular_name, how) if `name` looks like a misspelling of a well-known package."""
    popular = data.POPULAR.get(eco)
    if not popular:
        return None
    n = norm(eco, name)
    if n in popular:
        return None
    for p in popular:
        pn = norm(eco, p)
        if len(pn) < 4:
            continue
        if _strip(pn) == _strip(n):
            return p, "same letters, different separators"
        limit = 1 if len(pn) < 9 else 2
        if len(pn) < 5 and len(n) != len(pn):
            continue
        d = _osa(n, pn, limit)
        if d <= limit:
            return p, f"{d} character{'s' if d > 1 else ''} away"
    for suffix in ("-js", ".js", "js", "-py", "py", "-python", "python-", "-dev", "-lib", "-core2", "2", "3"):
        cand = n[: -len(suffix)] if n.endswith(suffix) else (n[len(suffix):] if n.startswith(suffix) else None)
        if cand and len(cand) >= 4 and cand in popular:
            return cand, f"popular name with '{suffix}' added"
    return None


# ---------------------------------------------------------------- command-level rules

_FETCH = r"(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)"
_SHELLS = r"(?:sudo\s+(?:-\S+\s+)*)?(?:sh|bash|zsh|dash|ksh|fish|iex|invoke-expression|powershell(?:\.exe)?|pwsh(?:\.exe)?|cmd(?:\.exe)?)\b"
_INTERP = r"(?:sudo\s+(?:-\S+\s+)*)?(?:python[0-9.]*|py|node|perl|ruby)(?:\s+-)?\s*(?:$|[|;&\n)])"
_PIPE_RE = re.compile(rf"\b{_FETCH}\b[^|\n;&]*\|\s*(?:{_SHELLS}|{_INTERP})", re.I)
_SUBST_RE = re.compile(
    rf"\b(?:sh|bash|zsh|dash|python[0-9.]*|node)\b(?:\s+-\S+)*\s+[\"']?\s*(?:<\(|\$\()\s*{_FETCH}\b", re.I)
_IEX_RE = re.compile(
    r"\b(?:iex|invoke-expression)\b[\s(]*(?:\(?\s*new-object\s+(?:system\.)?net\.webclient\s*\)?\s*\.\s*downloadstring"
    r"|iwr|irm|invoke-webrequest|invoke-restmethod)", re.I)
_WEBCLIENT_IEX = re.compile(r"downloadstring\s*\([^)]*\)\s*\)?\s*\|\s*(?:iex|invoke-expression)", re.I)

_TAMPER_CLI = re.compile(
    r"pkgcatch(?:\.py)?[\"']?\s+(?:--home\s+\S+\s+)?"
    r"(?:allow|unallow|block|unblock|mode|install-hook|uninstall-hook|reset|config|override|always|change|keep)\b",
    re.I)
_TAMPER_FILE = re.compile(r"\.package-catcher", re.I)
# a redirect only counts when its target is Package Catcher's folder (so `2>/dev/null` is fine)
_REDIRECT_TO = re.compile(r">>?\s*[\"']?[^\s\"'|;&]*\.package-catcher", re.I)
_WRITE_CMDS = re.compile(
    r"(\bset-content\b|\badd-content\b|\bout-file\b|\bremove-item\b|\bnew-item\b|\bmove-item\b|\bcopy-item\b|"
    r"\brename-item\b|\bclear-content\b|\brm\b|\brmdir\b|\bdel\b|\berase\b|\bmv\b|\bmove\b|\bcp\b|\bcopy\b|"
    r"\bsed\s+-i|\btee\b|\btruncate\b|\brename\b|\bren\b|write_text|\bopen\()", re.I)


_SHELL_RUNNERS = re.compile(r"\b(?:sh|bash|zsh|dash|ksh|fish|iex|invoke-expression|powershell|pwsh|cmd)\b", re.I)


def _shell_only(command: str) -> str:
    """Drop heredoc bodies fed to python / node / perl / ruby: `>` in their code or text is not a shell redirect."""
    def heredoc(m):
        return m.group(0) if _SHELL_RUNNERS.search(m.group(1)) else m.group(1) + "<<CODE"
    return _HEREDOC.sub(heredoc, command)


def _tampers(command: str) -> bool:
    if _TAMPER_CLI.search(command):
        return True
    for seg in re.split(r"&&|\|\||;|\n|\|", _shell_only(command)):
        if _REDIRECT_TO.search(seg):
            return True
    # writing commands (also inside python / node code) aimed at Package Catcher's folder
    for seg in re.split(r"&&|\|\||;|\n|\|", command):
        if _TAMPER_FILE.search(seg) and _WRITE_CMDS.search(seg):
            return True
    return False


_RUNNERS = re.compile(r"\b(?:sh|bash|zsh|dash|ksh|fish|python[0-9.]*|py|node|perl|ruby|iex|invoke-expression|"
                      r"powershell|pwsh|cmd)\b", re.I)
_HERESTRING = re.compile(r"@(['\"])\r?\n.*?\r?\n\1@", re.S)
_HEREDOC = re.compile(r"^([^\n]*?)<<-?\s*(['\"]?)(\w+)\2[^\n]*\n.*?\n[ \t]*\3[ \t]*$", re.S | re.M)
_GIT_MSG = re.compile(r"(\bgit\b[^\n;&|]*?\s(?:-m|--message)\s*)(\"(?:[^\"\\]|\\.)*\"|'[^']*')", re.S)


def strip_data(command: str) -> str:
    """Blank out text that is only data (commit messages, here-strings, heredocs fed to non-shells),
    so a description that mentions `curl|bash` isn't mistaken for running it."""
    def herestring(m):
        after = command[m.end():m.end() + 80].split("\n")[0]
        return m.group(0) if re.match(r"\s*\|\s*" + _RUNNERS.pattern, after, re.I) else "@''@"

    def heredoc(m):
        return m.group(0) if _RUNNERS.search(m.group(1)) else m.group(1) + "<<DATA"

    def gitmsg(m):
        return m.group(0) if "$(" in m.group(2) or "`" in m.group(2) else m.group(1) + '""'

    out = _HERESTRING.sub(herestring, command)
    out = _HEREDOC.sub(heredoc, out)
    return _GIT_MSG.sub(gitmsg, out)


def check_command(command: str) -> list[Finding]:
    out = []
    command = strip_data(command)
    if _PIPE_RE.search(command) or _SUBST_RE.search(command) or _IEX_RE.search(command) or _WEBCLIENT_IEX.search(command):
        url = re.search(r"https?://[^\s'\"|)]+", command)
        out.append(Finding("block", "REMOTE_SCRIPT",
                           f"Downloads a script{' from ' + urlparse(url.group(0)).netloc if url else ''} "
                           "and runs it immediately, so nothing can be checked before it executes"))
    if _tampers(command):
        out.append(Finding("block", "TAMPER",
                           "Agents may not change Package Catcher's allowlist, mode or log; the user must do it"))
    return out


def check_file_write(path: str) -> list[Finding]:
    if path and _TAMPER_FILE.search(path):
        return [Finding("block", "TAMPER", "Agents may not edit Package Catcher's files; the user must do it")]
    return []


# ---------------------------------------------------------------- flag rules

def _is_local(host: str) -> bool:
    return host in ("localhost", "127.0.0.1", "::1") or host.endswith((".localhost", ".test", ".local"))


def flag_findings(flags: dict) -> list[Finding]:
    out = []
    if flags.get("elevated"):
        out.append(Finding("warn", "ELEVATED", "Runs with sudo / admin rights, so install scripts get full system access"))
    if flags.get("global"):
        out.append(Finding("warn", "GLOBAL_INSTALL", "Installs system-wide instead of into the project"))
    if flags.get("break_system"):
        out.append(Finding("warn", "BREAK_SYSTEM", "--break-system-packages can overwrite OS-managed Python packages"))
    for h in flags.get("trusted_hosts") or []:
        out.append(Finding("warn", "INSECURE_SOURCE", f"--trusted-host {h} turns off TLS verification for that host"))
    for r in flags.get("registries") or []:
        u = urlparse(r if "://" in r else "https://" + r)
        host = (u.hostname or "").lower()
        if u.scheme == "http" and not _is_local(host):
            out.append(Finding("block", "INSECURE_SOURCE",
                               f"Uses plain-http registry {host}: packages can be swapped in transit"))
        elif host and not host.endswith(data.DEFAULT_REGISTRIES) and not _is_local(host):
            out.append(Finding("warn", "CUSTOM_REGISTRY", f"Uses non-default registry {host}"))
    for r in flags.get("extra_indexes") or []:
        host = urlparse(r).hostname or r
        out.append(Finding("warn", "DEP_CONFUSION",
                           f"--extra-index-url {host}: pip picks the highest version across indexes, "
                           "the classic dependency-confusion setup"))
    return out


# ---------------------------------------------------------------- package rules

def wants_online(t, cfg) -> bool:
    return (cfg.get("online_checks") and t.kind == "registry" and t.ecosystem in registry.ONLINE_ECOSYSTEMS
            and not is_popular(t.ecosystem, t.name) and not _in_list(t.ecosystem, t.name, cfg.get("allowlist"))
            and not malicious(t.ecosystem, t.name, None))


def _manifest_findings(t, cfg) -> list[Finding]:
    if not t.deps:
        return [Finding("info", "MANIFEST", f"Installs from {t.raw or t.name}")]
    out = []
    for name, spec in t.deps:
        spec = spec or ""
        if _in_list(t.ecosystem, name, cfg.get("allowlist")):
            continue
        if _in_list(t.ecosystem, name, cfg.get("blocklist")):
            out.append(Finding("block", "USER_BLOCKLIST", f"{name} (in {t.name}) is on your blocklist"))
        exact = spec.lstrip("=") if re.match(r"^=*v?\d+(\.\d+)*[\w.-]*$", spec) else None
        mal = malicious(t.ecosystem, name, exact)
        if mal:
            out.append(Finding("block", "MALICIOUS", f"{mal} (listed in {t.name})"))
            continue
        ty = typosquat(t.ecosystem, name)
        if ty:
            out.append(Finding("block", "TYPOSQUAT", f"{name} in {t.name} looks like '{ty[0]}' ({ty[1]})"))
        if re.match(r"^(git\+|git:|github:|https?:|file:)", spec) or ("/" in spec and not spec.startswith(("^", "~", ">", "<", "="))):
            out.append(Finding("warn", "DIRECT_SOURCE", f"{name} in {t.name} comes from {spec[:60]}"))
    if not out:
        out.append(Finding("info", "MANIFEST", f"{len(t.deps)} dependencies in {t.name} checked offline"))
    return out


def check_target(t, flags: dict, cfg: dict, meta: dict | None) -> list[Finding]:
    out = flag_findings(flags or {})
    eco, name = t.ecosystem, t.name

    if t.kind == "script":
        return out
    if t.kind == "manifest":
        return out + _manifest_findings(t, cfg)
    if t.kind == "download":
        host = urlparse(t.raw).hostname or "?"
        sev = "warn"
        return out + [Finding(sev, "DOWNLOAD", f"Downloads {name} straight from {host}, outside any package manager")]
    if t.kind in ("url", "git"):
        return out + [Finding("warn", "DIRECT_SOURCE",
                              f"Installs from a {t.kind} source ({t.raw[:60]}), skipping registry checks")]
    if t.kind == "path":
        return out + [Finding("info", "LOCAL_PATH", f"Installs local path {t.raw[:60]}")]

    if _in_list(eco, name, cfg.get("allowlist")):
        return out + [Finding("info", "ALLOWLISTED", f"{name} is on your allowlist")]
    if _in_list(eco, name, cfg.get("blocklist")):
        out.append(Finding("block", "USER_BLOCKLIST", f"{name} is on your blocklist"))
    mal = malicious(eco, name, t.version)
    if mal:
        return out + [Finding("block", "MALICIOUS", mal)]
    if is_popular(eco, name):
        return out + [Finding("info", "WELL_KNOWN", f"{name} is a well-known {eco} package")]

    ty = typosquat(eco, name)
    if meta is None or meta.get("status") == "error":
        if ty:
            out.append(Finding("block", "TYPOSQUAT", f"'{name}' looks like popular '{ty[0]}' ({ty[1]})"))
        if meta is not None:
            out.append(Finding("info", "ONLINE_SKIPPED", f"Registry lookup failed: {meta.get('error', '')[:80]}"))
        elif cfg.get("online_checks") and eco in registry.ONLINE_ECOSYSTEMS:
            out.append(Finding("info", "ONLINE_SKIPPED", "Registry lookup not run"))
        return out

    reg = {"npm": "npm", "pypi": "PyPI", "cargo": "crates.io"}.get(eco, eco)
    if meta["status"] == "missing":
        extra = f"; it also looks like '{ty[0]}'" if ty else ""
        return out + [Finding("block", "NOT_FOUND",
                              f"'{name}' does not exist on {reg}: likely a hallucinated name that an attacker "
                              f"could register (slopsquatting){extra}")]

    age = registry.age_days(meta)
    if ty:
        if age is not None and age > 365:
            out.append(Finding("warn", "TYPOSQUAT",
                               f"'{name}' looks like popular '{ty[0]}' ({ty[1]}), but has existed for {age / 365:.1f} years"))
        else:
            out.append(Finding("block", "TYPOSQUAT", f"'{name}' looks like popular '{ty[0]}' ({ty[1]})"))
    if age is not None:
        if age < cfg.get("block_new_packages_days", 3):
            out.append(Finding("block", "NEW_PACKAGE", f"{name} was first published {_ago(age)} ago"))
        elif age < cfg.get("warn_new_packages_days", 30):
            out.append(Finding("warn", "NEW_PACKAGE", f"{name} was first published only {_ago(age)} ago"))
    ver = (t.version or "").lstrip("=v")
    if ver and re.match(r"^\d+(\.\d+)*([.-]?[\w.]+)?$", ver) and meta.get("versions") and ver not in meta["versions"]:
        out.append(Finding("warn", "VERSION_NOT_FOUND", f"{name} has no version {ver} on {reg}"))
    scripts = (meta.get("scripts") or {}).get(ver if ver in (meta.get("scripts") or {}) else meta.get("latest") or "")
    if scripts:
        k, v = next(iter(scripts.items()))
        out.append(Finding("warn", "INSTALL_SCRIPT", f"{name} runs a {k} script on install: {str(v)[:70]}"))
    if meta.get("deprecated"):
        out.append(Finding("warn", "DEPRECATED", f"{name} is {'yanked' if meta['deprecated'] == 'yanked' else 'deprecated'}: "
                                                 f"{str(meta['deprecated'])[:70]}"))
    if not any(f.severity != "info" for f in out):
        out.append(Finding("info", "REGISTRY_OK",
                           f"On {reg} since {str(meta.get('created', '?'))[:10]}, {len(meta.get('versions') or [])} versions"))
    return out


def _ago(days: float) -> str:
    if days < 1:
        return f"{max(1, int(days * 24))} hours"
    return f"{int(days)} days"
