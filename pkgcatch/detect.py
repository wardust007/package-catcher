"""Find package installs and downloads inside a shell command (bash or PowerShell)."""
from __future__ import annotations

import json
import os
import re
import shlex
from dataclasses import dataclass, field
from urllib.parse import urlparse


@dataclass
class Target:
    ecosystem: str
    name: str
    version: str | None = None
    kind: str = "registry"  # registry | url | git | path | manifest | download | script
    raw: str = ""
    deps: list = field(default_factory=list)  # manifests: [(name, spec)]


@dataclass
class Detection:
    manager: str
    ecosystem: str
    segment: str
    targets: list
    flags: dict = field(default_factory=dict)


# ---------------------------------------------------------------- tokenizing

_SEG_SPLIT = re.compile(r"\s*(?:&&|\|\||;|\r?\n|\|)\s*")
_ENV_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_PREFIXES = {"time", "nohup", "exec", "command", "&", "call", "env", "start", "start-process"}


def _tokenize(seg: str) -> list[str]:
    try:
        toks = shlex.split(seg, posix=False)
    except ValueError:
        toks = seg.split()
    toks = [t[1:-1] if len(t) >= 2 and t[0] == t[-1] and t[0] in "'\"" else t for t in toks]
    # drop shell redirections: 2>&1, >out.txt, 2>/dev/null, > file, *>$null ...
    out, skip = [], False
    for t in toks:
        if skip:
            skip = False
            continue
        if _REDIRECT_TOK.match(t):
            skip = _REDIRECT_OP_ONLY.match(t) is not None  # bare ">" / "2>": the next token is the target
            continue
        out.append(t)
    return out


_REDIRECT_TOK = re.compile(r"^(\d|\*|&)?(>>?|<)")
_REDIRECT_OP_ONLY = re.compile(r"^(\d|\*|&)?(>>?|<)$")


def _exe(tok: str) -> str:
    base = re.split(r"[\\/]", tok)[-1].lower()
    for ext in (".exe", ".cmd", ".bat", ".ps1"):
        if base.endswith(ext):
            return base[: -len(ext)]
    return base


def _parse(args, value_flags=(), ci=False):
    """Split args into positionals and {flag: [values]}."""
    value_flags = set(value_flags)
    pos, flags = [], {}
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            pos.extend(args[i + 1:])
            break
        if a.startswith("-") and len(a) > 1:
            k = a.lower() if ci else a
            if k.startswith("--") and "=" in k:
                k, v = a.split("=", 1)
                flags.setdefault(k.lower() if ci else k, []).append(v)
            elif k in value_flags and i + 1 < len(args):
                flags.setdefault(k, []).append(args[i + 1])
                i += 1
            else:
                flags.setdefault(k, []).append(True)
        else:
            pos.append(a)
        i += 1
    return pos, flags


def _first_positional(args, value_flags=()):
    """For runners like npx/uvx: flags before the package, then the package, then its own args."""
    flags = {}
    i = 0
    while i < len(args):
        a = args[i]
        if a.startswith("-"):
            if "=" in a and a.startswith("--"):
                k, v = a.split("=", 1)
                flags.setdefault(k, []).append(v)
            elif a in value_flags and i + 1 < len(args):
                flags.setdefault(a, []).append(args[i + 1])
                i += 1
            else:
                flags.setdefault(a, []).append(True)
            i += 1
            continue
        return a, flags
    return None, flags


def _vals(flags, *names):
    out = []
    for n in names:
        out.extend(v for v in flags.get(n, []) if v is not True)
    return out


def _has(flags, *names):
    return any(n in flags for n in names)


# ---------------------------------------------------------------- spec parsing

def _is_path(s: str) -> bool:
    return s.startswith((".", "/", "~", "\\")) or re.match(r"^[A-Za-z]:[\\/]", s) is not None


def _source_kind(s: str):
    low = s.lower()
    if low.startswith(("git+", "git://", "git@", "github:", "gitlab:", "bitbucket:", "gist:")) or low.endswith(".git"):
        return "git"
    if low.startswith(("http://", "https://", "ssh://")):
        return "url"
    if low.startswith("file:") or _is_path(s) or low.endswith((".tgz", ".tar.gz", ".whl", ".zip", ".tar.bz2")):
        return "path"
    return None


def _short(s: str, n: int = 70) -> str:
    return s if len(s) <= n else s[: n - 1] + "…"


_NPM_SPEC = re.compile(r"^(@?[^@\s]+)(?:@(.+))?$")


def npm_target(spec: str) -> Target:
    kind = _source_kind(spec)
    if kind:
        return Target("npm", _short(spec), None, kind, spec)
    if not spec.startswith("@") and re.match(r"^[\w.-]+/[\w.-]+(#.*)?$", spec):
        return Target("npm", spec, None, "git", spec)  # github user/repo shorthand
    m = _NPM_SPEC.match(spec)
    if not m:
        return Target("npm", spec, None, "registry", spec)
    name, ver = m.group(1), m.group(2)
    if ver and ver.startswith("npm:"):  # alias@npm:real@1.0
        m2 = _NPM_SPEC.match(ver[4:])
        if m2:
            name, ver = m2.group(1), m2.group(2)
    return Target("npm", name, ver, "registry", spec)


_PY_SPEC = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$")


def pypi_target(spec: str, eco: str = "pypi") -> Target | None:
    kind = _source_kind(spec)
    if kind or spec == ".":
        return Target(eco, _short(spec), None, kind or "path", spec)
    m = _PY_SPEC.match(spec)
    if not m:
        return None
    name, rest = m.group(1), m.group(3).split(";")[0].strip()
    if rest.startswith("@"):
        return Target(eco, name, None, "url", spec)
    ver = None
    mv = re.match(r"^===?\s*([^\s,]+)$", rest)
    if mv:
        ver = mv.group(1)
    return Target(eco, name, ver, "registry", spec)


def _simple_target(eco: str, spec: str, sep: str = "@") -> Target:
    kind = _source_kind(spec)
    if kind:
        return Target(eco, _short(spec), None, kind, spec)
    name, _, ver = spec.partition(sep)
    return Target(eco, name, ver or None, "registry", spec)


# ---------------------------------------------------------------- manifests

def _read(cwd, rel):
    path = rel if os.path.isabs(rel) else os.path.join(cwd or os.getcwd(), rel)
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read(512_000)
    except OSError:
        return None


def package_json_target(cwd) -> Target:
    t = Target("npm", "package.json", None, "manifest", "package.json")
    text = _read(cwd, "package.json")
    if text:
        try:
            pj = json.loads(text)
            for sec in ("dependencies", "devDependencies", "optionalDependencies"):
                for n, v in (pj.get(sec) or {}).items():
                    t.deps.append((n, str(v)))
        except Exception:
            pass
    else:
        t.raw = "package.json (not found)"
    return t


def requirements_target(cwd, rel) -> Target:
    t = Target("pypi", os.path.basename(rel) or rel, None, "manifest", rel)
    text = _read(cwd, rel)
    if text is None:
        t.raw = f"{rel} (not found)"
        return t
    for line in text.splitlines():
        line = line.split(" #")[0].strip()
        if not line or line.startswith(("#", "-")):
            continue
        p = pypi_target(line)
        if p:
            t.deps.append((p.name if p.kind == "registry" else p.raw, p.version or (p.raw if p.kind != "registry" else "")))
    return t


# ---------------------------------------------------------------- handlers

NPM_VALUE = {"--registry", "--prefix", "--tag", "-w", "--workspace", "--cache", "--userconfig", "--loglevel",
             "--omit", "--include", "--install-strategy", "--before", "-C", "--dir", "--filter", "--cwd",
             "--modules-folder", "--network-timeout", "--save-prefix", "--node-linker", "--reporter"}
NPM_INSTALL = {"install", "i", "add", "in", "ins", "inst", "insta", "instal", "isnt", "isnta", "isntal",
               "isntall", "ci", "it", "install-test", "a"}


def _npm_flags(flags, extra_global=False):
    return {
        "global": extra_global or _has(flags, "-g", "--global", "--location=global"),
        "registries": _vals(flags, "--registry"),
    }


def h_npm(exe, args, cwd, seg):
    pos, flags = _parse(args, NPM_VALUE)
    glob = False
    if exe == "yarn" and not pos:
        return Detection("yarn install", "npm", seg, [package_json_target(cwd)], _npm_flags(flags))
    if not pos:
        return None
    sub, specs = pos[0], pos[1:]
    if (exe == "npm" and sub in ("exec", "x")) or (exe in ("yarn", "pnpm") and sub == "dlx") or (exe == "bun" and sub == "x"):
        return h_npx(exe + " " + sub, args[args.index(sub) + 1:], cwd, seg)
    if exe == "yarn" and sub == "global" and specs[:1] == ["add"]:
        sub, specs, glob = "global add", specs[1:], True
    elif exe == "yarn" and sub not in ("add", "install"):
        return None
    elif exe != "yarn" and sub not in NPM_INSTALL:
        return None
    if sub in ("ci", "it", "install-test"):
        specs = []
    targets = [npm_target(s) for s in specs] or [package_json_target(cwd)]
    return Detection(f"{exe} {sub}", "npm", seg, targets, _npm_flags(flags, glob))


def h_npx(manager, args, cwd, seg):
    first, flags = _first_positional(args, NPM_VALUE | {"-p", "--package", "-c", "--call"})
    specs = _vals(flags, "-p", "--package") or ([first] if first else [])
    if not specs:
        return None
    return Detection(manager, "npm", seg, [npm_target(s) for s in specs], _npm_flags(flags))


PIP_VALUE = {"-r", "--requirement", "-c", "--constraint", "-e", "--editable", "-i", "--index-url",
             "--extra-index-url", "-f", "--find-links", "-t", "--target", "--prefix", "--root", "--platform",
             "--python-version", "--implementation", "--abi", "--trusted-host", "--src", "--upgrade-strategy",
             "--progress-bar", "--log", "--cache-dir", "--proxy", "--retries", "--timeout", "--exists-action",
             "--cert", "--client-cert", "--config-settings", "-C", "--report", "--only-binary", "--no-binary",
             "--python", "-d", "--dest", "--index", "--default-index", "-p", "--group", "--extra", "--optional",
             "--package", "--project", "--with", "-w", "--requirements", "--build-constraint", "--overrides"}


def _pip_flags(flags):
    return {
        "registries": _vals(flags, "-i", "--index-url", "--default-index", "--index"),
        "extra_indexes": _vals(flags, "--extra-index-url"),
        "trusted_hosts": _vals(flags, "--trusted-host"),
        "break_system": _has(flags, "--break-system-packages"),
        "global": _has(flags, "--system"),
    }


def _pip_targets(specs, flags, cwd, eco="pypi"):
    targets = [t for t in (pypi_target(s, eco) for s in specs) if t]
    for e in _vals(flags, "-e", "--editable"):
        targets.append(Target(eco, _short(e), None, _source_kind(e) or "path", e))
    for r in _vals(flags, "-r", "--requirement", "--requirements"):
        targets.append(requirements_target(cwd, r))
    return targets


def h_pip(exe, args, cwd, seg, manager=None):
    pos, flags = _parse(args, PIP_VALUE)
    if not pos or pos[0] not in ("install", "download"):
        return None
    targets = _pip_targets(pos[1:], flags, cwd)
    return Detection(manager or f"pip {pos[0]}", "pypi", seg, targets, _pip_flags(flags)) if targets else None


def h_uv(exe, args, cwd, seg):
    pos, flags = _parse(args, PIP_VALUE)
    if not pos:
        return None
    if pos[0] == "pip":
        return _rename(h_pip(exe, args[args.index("pip") + 1:], cwd, seg), "uv pip install")
    if pos[0] == "add":
        targets = _pip_targets(pos[1:], flags, cwd)
        return Detection("uv add", "pypi", seg, targets, _pip_flags(flags)) if targets else None
    if pos[0] == "tool" and len(pos) > 2 and pos[1] in ("install", "run"):
        return h_uvx("uv tool " + pos[1], args[args.index(pos[1]) + 1:], cwd, seg)
    if pos[0] in ("sync",):
        return Detection("uv sync", "pypi", seg, [Target("pypi", "pyproject.toml", None, "manifest", "pyproject.toml")], _pip_flags(flags))
    return None


def _rename(det, name):
    if det:
        det.manager = name
    return det


def h_uvx(manager, args, cwd, seg):
    first, flags = _first_positional(args, PIP_VALUE | {"--from"})
    specs = _vals(flags, "--from") or ([first] if first else [])
    specs += _vals(flags, "--with", "-w")
    targets = [t for t in (pypi_target(s) for s in specs) if t]
    return Detection(manager, "pypi", seg, targets, _pip_flags(flags)) if targets else None


def h_pipx(exe, args, cwd, seg):
    pos, flags = _parse(args, PIP_VALUE | {"--pip-args", "--spec", "--index-url"})
    if not pos or pos[0] not in ("install", "run", "inject"):
        return None
    if pos[0] == "run":
        return h_uvx("pipx run", args[args.index("run") + 1:], cwd, seg)
    specs = pos[2:] if pos[0] == "inject" else pos[1:]
    specs += _vals(flags, "--spec")
    targets = [t for t in (pypi_target(s) for s in specs) if t]
    return Detection("pipx " + pos[0], "pypi", seg, targets, _pip_flags(flags)) if targets else None


def h_pyproject_tool(exe, args, cwd, seg):  # poetry / pdm / rye / hatch
    pos, flags = _parse(args, PIP_VALUE | {"-G", "--group", "--source"})
    if not pos:
        return None
    if pos[0] == "add":
        targets = _pip_targets(pos[1:], flags, cwd)
        return Detection(f"{exe} add", "pypi", seg, targets, _pip_flags(flags)) if targets else None
    if pos[0] in ("install", "sync"):
        return Detection(f"{exe} {pos[0]}", "pypi", seg,
                         [Target("pypi", "pyproject.toml", None, "manifest", "pyproject.toml")], {})
    return None


def h_conda(exe, args, cwd, seg):
    pos, flags = _parse(args, {"-c", "--channel", "-n", "--name", "-p", "--prefix", "--file"})
    if not pos or pos[0] not in ("install", "create"):
        return None
    targets = [t for t in (pypi_target(s, "conda") for s in pos[1:]) if t]
    return Detection(f"{exe} {pos[0]}", "conda", seg, targets,
                     {"registries": [c for c in _vals(flags, "-c", "--channel") if c.startswith("http")]}) if targets else None


def h_cargo(exe, args, cwd, seg):
    vf = {"--version", "--vers", "--git", "--branch", "--tag", "--rev", "--path", "--registry", "--index", "--root",
          "--features", "-F", "--target", "--profile", "-j", "--jobs", "--rename", "--manifest-path", "-p",
          "--package"}
    pos, flags = _parse(args, vf)
    if not pos or pos[0] not in ("install", "add", "binstall"):
        return None
    targets = []
    for g in _vals(flags, "--git"):
        targets.append(Target("cargo", _short(g), None, "git", g))
    if not targets:
        ver = (_vals(flags, "--version", "--vers") or [None])[0]
        for s in pos[1:]:
            t = _simple_target("cargo", s)
            t.version = t.version or ver
            targets.append(t)
    if not targets:
        return None
    return Detection(f"cargo {pos[0]}", "cargo", seg, targets,
                     {"registries": _vals(flags, "--index"), "global": pos[0] == "install"})


def h_go(exe, args, cwd, seg):
    pos, flags = _parse(args, set())
    if not pos or pos[0] not in ("install", "get"):
        return None
    targets = [_simple_target("go", s) for s in pos[1:] if not s.startswith(".")]
    return Detection(f"go {pos[0]}", "go", seg, targets, {}) if targets else None


def h_gem(exe, args, cwd, seg):
    pos, flags = _parse(args, {"-v", "--version", "-s", "--source", "-i", "--install-dir"})
    if not pos or pos[0] not in ("install", "i"):
        return None
    ver = (_vals(flags, "-v", "--version") or [None])[0]
    targets = [Target("gem", s, ver, "registry", s) for s in pos[1:]]
    return Detection("gem install", "gem", seg, targets, {"registries": _vals(flags, "-s", "--source")}) if targets else None


def h_composer(exe, args, cwd, seg):
    pos, flags = _parse(args, set())
    if not pos or pos[0] not in ("require", "global"):
        return None
    specs = pos[2:] if pos[0] == "global" else pos[1:]
    targets = [_simple_target("composer", s, ":") for s in specs]
    return Detection("composer require", "composer", seg, targets, {"global": pos[0] == "global"}) if targets else None


def h_dotnet(exe, args, cwd, seg):
    pos, flags = _parse(args, {"-v", "--version", "-s", "--source", "-f", "--framework", "--package-directory"})
    if "package" not in pos or pos[:1] != ["add"]:
        return None
    i = pos.index("package")
    if i + 1 >= len(pos):
        return None
    ver = (_vals(flags, "-v", "--version") or [None])[0]
    return Detection("dotnet add package", "nuget", seg, [Target("nuget", pos[i + 1], ver, "registry", pos[i + 1])],
                     {"registries": _vals(flags, "-s", "--source")})


def h_ps_install(exe, args, cwd, seg):  # Install-Package / Install-Module / Install-Script / Install-PSResource
    pos, flags = _parse(args, {"-name", "-requiredversion", "-minimumversion", "-version", "-source", "-repository",
                               "-scope", "-providername"}, ci=True)
    names = _vals(flags, "-name") or pos[:1]
    if not names:
        return None
    eco = "nuget" if exe == "install-package" else "psgallery"
    ver = (_vals(flags, "-requiredversion", "-version") or [None])[0]
    targets = [Target(eco, n, ver, "registry", n) for n in names[0].split(",")]
    scope = (_vals(flags, "-scope") or [""])[0].lower()
    return Detection(exe, eco, seg, targets, {"global": scope == "allusers",
                                              "registries": [s for s in _vals(flags, "-source") if "://" in s]})


def h_nuget(exe, args, cwd, seg):
    pos, flags = _parse(args, {"-version", "-source", "-outputdirectory"}, ci=True)
    if len(pos) < 2 or pos[0].lower() != "install":
        return None
    return Detection("nuget install", "nuget", seg, [Target("nuget", pos[1], None, "registry", pos[1])], {})


def h_system(exe, args, cwd, seg):  # choco / winget / scoop / brew / apt ...
    vf = {"--id", "--name", "-v", "--version", "-s", "--source", "--scope", "-l", "--location", "--override",
          "--custom", "--params", "--package-parameters"}
    pos, flags = _parse(args, vf)
    sub_ok = {"install", "i", "add", "upgrade"}
    if exe == "pacman":
        if not _has(flags, "-S", "-Sy", "-Syu"):
            return None
        names = pos
    elif exe == "apk":
        if not pos or pos[0] != "add":
            return None
        names = pos[1:]
    elif exe in ("cinst",):
        names = pos
    else:
        if not pos or pos[0] not in sub_ok:
            return None
        names = pos[1:]
    names += _vals(flags, "--id", "--name")
    if not names:
        return None
    eco = {"cinst": "choco", "apt-get": "apt", "yum": "dnf", "zypper": "dnf"}.get(exe, exe)
    targets = [Target(eco, n, None, "registry", n) for n in names]
    return Detection(f"{exe} install", eco, seg, targets, {"global": True})


DL_EXT = (".exe", ".msi", ".msix", ".appx", ".zip", ".7z", ".rar", ".tar", ".tar.gz", ".tgz", ".tar.xz",
          ".tar.bz2", ".whl", ".deb", ".rpm", ".dmg", ".pkg", ".apk", ".sh", ".ps1", ".bat", ".cmd", ".appimage",
          ".jar", ".vsix", ".nupkg", ".gem", ".crate", ".egg", ".iso", ".dll", ".bin", ".run", ".py", ".js")
DL_VALUE = {"-o", "--output", "-H", "--header", "-d", "--data", "-u", "--user", "-X", "--request", "-A",
            "--user-agent", "-e", "--referer", "-x", "--proxy", "-T", "--upload-file", "--connect-timeout", "-m",
            "--max-time", "-w", "--write-out", "-b", "--cookie", "-c", "--cookie-jar", "-F", "--form", "-K",
            "--config", "-r", "--range", "--retry", "-C", "--output-document", "-P", "--directory-prefix",
            "--tries", "-t", "--timeout", "-uri", "-outfile", "-method", "-headers", "-body", "-useragent",
            "-source", "-destination", "-proxy", "-contenttype", "-timeoutsec"}


def h_download(exe, args, cwd, seg):
    vf = set(DL_VALUE)
    if exe == "wget":
        vf |= {"-O"}
    pos, flags = _parse(args, vf, ci=exe not in ("curl", "wget"))
    urls = [p for p in pos if re.match(r"^https?://", p, re.I)]
    urls += [u for u in _vals(flags, "-uri", "-source") if re.match(r"^https?://", u, re.I)]
    outs = _vals(flags, "-o", "--output", "-O", "--output-document", "-outfile", "-destination")
    targets = []
    for u in urls:
        fname = urlparse(u).path.rsplit("/", 1)[-1]
        out = outs[0] if outs else ""
        if fname.lower().endswith(DL_EXT) or str(out).lower().endswith(DL_EXT):
            name = fname if fname.lower().endswith(DL_EXT) else os.path.basename(str(out))
            targets.append(Target("download", name, None, "download", u))
    return Detection(f"{exe} download", "download", seg, targets, {}) if targets else None


HANDLERS = {
    "npm": h_npm, "pnpm": h_npm, "yarn": h_npm, "bun": h_npm, "cnpm": h_npm,
    "npx": lambda e, a, c, s: h_npx("npx", a, c, s),
    "pnpx": lambda e, a, c, s: h_npx("pnpx", a, c, s),
    "bunx": lambda e, a, c, s: h_npx("bunx", a, c, s),
    "uv": h_uv,
    "uvx": lambda e, a, c, s: h_uvx("uvx", a, c, s),
    "pipx": h_pipx,
    "poetry": h_pyproject_tool, "pdm": h_pyproject_tool, "rye": h_pyproject_tool,
    "conda": h_conda, "mamba": h_conda, "micromamba": h_conda,
    "cargo": h_cargo, "go": h_go, "gem": h_gem, "composer": h_composer, "dotnet": h_dotnet, "nuget": h_nuget,
    "install-package": h_ps_install, "install-module": h_ps_install, "install-script": h_ps_install,
    "install-psresource": h_ps_install,
    "choco": h_system, "cinst": h_system, "winget": h_system, "scoop": h_system, "brew": h_system,
    "apt": h_system, "apt-get": h_system, "dnf": h_system, "yum": h_system, "zypper": h_system,
    "pacman": h_system, "apk": h_system,
    "curl": h_download, "wget": h_download, "iwr": h_download, "invoke-webrequest": h_download,
    "irm": h_download, "invoke-restmethod": h_download, "start-bitstransfer": h_download,
}

_PY = re.compile(r"^(python|pythonw|py|python3(\.\d+)?)$")
_PIP = re.compile(r"^pip(3(\.\d+)?)?$")


def detect_segment(seg: str, cwd=None) -> Detection | None:
    toks = _tokenize(seg)
    elevated = False
    i = 0
    while i < len(toks):
        t, low = toks[i], _exe(toks[i])
        if _ENV_ASSIGN.match(t):
            i += 1
        elif low in ("sudo", "doas", "runas", "gsudo"):
            elevated = True
            i += 1
            while i < len(toks) and toks[i].startswith("-"):
                i += 1
        elif low in _PREFIXES:
            i += 1
        elif low == "cmd" and i + 1 < len(toks) and toks[i + 1].lower() in ("/c", "/k"):
            i += 2
        else:
            break
    toks = toks[i:]
    if not toks:
        return None
    exe, args = _exe(toks[0]), toks[1:]

    det = None
    if _PY.match(exe):
        for j, a in enumerate(args):
            mod = args[j + 1] if a == "-m" and j + 1 < len(args) else (a[2:] if a.startswith("-m") and len(a) > 2 else None)
            if mod:
                rest = args[j + 2:] if a == "-m" else args[j + 1:]
                if mod == "pip":
                    det = h_pip("pip", rest, cwd, seg)
                elif mod == "uv":
                    det = h_uv("uv", rest, cwd, seg)
                elif mod == "pipx":
                    det = h_pipx("pipx", rest, cwd, seg)
                break
            if not a.startswith("-"):
                break
    elif _PIP.match(exe):
        det = h_pip(exe, args, cwd, seg)
    elif exe in HANDLERS:
        det = HANDLERS[exe](exe, args, cwd, seg)

    if det:
        det.flags.setdefault("elevated", elevated)
    return det


def detect(command: str, cwd=None) -> list[Detection]:
    if not command:
        return []
    out = []
    for seg in _SEG_SPLIT.split(command):
        seg = seg.strip().lstrip("({").rstrip(")}").strip()
        if not seg:
            continue
        try:
            det = detect_segment(seg, cwd)
        except Exception:
            det = None
        if det and det.targets:
            out.append(det)
    return out
