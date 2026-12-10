# Package Catcher

Watches every package an AI agent installs or downloads, blocks the risky ones, and shows it all
live in a terminal dashboard that opens by itself the first time something is caught.

Pure Python 3.9+ standard library. No dependencies.

## How it works

1. A Claude Code `PreToolUse` hook runs before every Bash / PowerShell command (and Write/Edit, for tamper checks).
2. The command is parsed for installs: npm, pnpm, yarn, bun, npx, pip, uv, uvx, pipx, poetry, pdm, conda,
   cargo, go, gem, composer, dotnet/NuGet, Install-Module, winget, choco, scoop, brew, apt…, plus
   `curl`/`wget`/`iwr` downloads of installers and archives.
3. Each package is checked; the verdict is **allowed**, **warned** (allowed and flagged) or **blocked** (the agent's command is denied, with the reason).
4. Every caught package is appended to `~/.package-catcher/events.jsonl`; the dashboard tails that file.

| Blocks | Warns |
|---|---|
| Known malicious packages / compromised versions | Global or sudo/admin installs |
| Typosquats of popular packages (`reqeusts`, `crossenv`) | Packages younger than 30 days |
| Names that don't exist on the registry (hallucinated / slopsquatting) | npm install scripts (`postinstall` …) |
| Packages first published < 3 days ago | `--extra-index-url` (dependency confusion), custom registries |
| `curl … \| bash`, `irm … \| iex` and similar | Installs from git / URLs, direct installer downloads |
| Plain-http registries | Deprecated / yanked packages |
| The agent trying to change Package Catcher itself | |

Registry checks (npm, PyPI, crates.io) only send the package name, are cached for 6 h, and fail open.
Well-known packages skip the network entirely.

## Override or change a block

When something is blocked, the agent waits (45 s by default) while the dashboard flashes
**DECISION NEEDED** with a countdown. Press a key:

| Key | What happens |
|---|---|
| **O** | Override once: the command runs (through Claude Code's normal permission prompt) |
| **A** | Always allow: same, and the package is added to the allowlist |
| **C** | Change: denied, and the agent is told to find a safer, more trusted alternative (stdlib or a well-established package from the official registry) and install that instead, which gets checked again |
| **B** | Keep blocked: denied, and the agent is told to stop and ask you |

No answer in time → `on_timeout` (default `change`). If the dashboard isn't open, the default applies at once.
The same choices work from any terminal: `pkgcatch override`, `always`, `change`, `keep`.
With nothing waiting, **A** allowlists the most recent block so the agent can simply retry.

Agents can't answer for you: commands that run these, or that edit `~/.package-catcher`, are blocked as tampering.

## Commands

```
python pkgcatch.py install-hook      # copy app to ~/.package-catcher/app and register the Claude Code hook
python pkgcatch.py watch             # live dashboard (O/A/C/B decide, F filter, L open log, Q quit)
python pkgcatch.py override | always | change | keep   # answer the waiting block from any terminal
python pkgcatch.py stats             # print the dashboard once
python pkgcatch.py check "pip install foo" --agent cursor   # exit 2 if blocked: use from other agents' hooks
python pkgcatch.py allow foo         # or npm:foo / pypi:foo
python pkgcatch.py block foo
python pkgcatch.py mode monitor      # log only, never block   (mode enforce to switch back)
python pkgcatch.py config online_checks false
python pkgcatch.py reset             # zero the counters (old log kept)
python pkgcatch.py demo --open       # feed sample installs through, to see the dashboard
python pkgcatch.py uninstall-hook
python tests/test_cases.py           # 42 detection cases (uses a temp data folder)
python tests/test_decisions.py       # drives the real hook through every O/A/C/B path
```

`--home DIR` (or `PKGCATCH_HOME`) points everything at a different data folder.
