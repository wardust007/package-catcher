<div align="center">

# 🛡️ Package Catcher

**See every package your AI agent installs. Block the dangerous ones. Decide with one key.**

[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-3776ab?logo=python&logoColor=white)](https://www.python.org/)
[![No dependencies](https://img.shields.io/badge/dependencies-none-2ea44f)](#)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Works with Claude Code](https://img.shields.io/badge/works%20with-Claude%20Code-d97757)](#how-it-works)

[Website](https://wardust007.github.io/package-catcher/) · [Quick start](#-quick-start) · [Dashboard keys](#-when-something-is-blocked) · [What it catches](#-what-it-catches)

<img src="docs/dashboard.svg" alt="Package Catcher live dashboard" width="900">

</div>

AI coding agents install packages all the time: `npm install`, `pip install`, `curl … | bash`.
One typo, one made-up package name or one compromised release is enough to run an attacker's code on your machine.

Package Catcher sits between the agent and your shell. It checks every install **before it runs**,
blocks the risky ones, and shows everything live in a terminal dashboard that **opens by itself**.

---

## 🚀 Quick start

You need **Python 3.9+** (nothing else to install).

```bash
git clone https://github.com/wardust007/package-catcher.git
cd package-catcher
python pkgcatch.py install-hook
```

That's it. New Claude Code sessions are now protected. The dashboard pops up the first time an agent installs something.

> On macOS / Linux use `python3` instead of `python`.

**Try it without an agent:**

```bash
python pkgcatch.py demo --open
```

---

## ⌨️ When something is blocked

The agent pauses and a ⚠ BLOCKED banner shows the package, the reason and a countdown. Press one key:

| Key | Choice | What happens |
|:---:|---|---|
| **O** | Override once | The install runs this one time |
| **A** | Always allow | The install runs, and the package is added to your allowlist |
| **C** | Change | Not installed. The agent is told to find a **safer, more trusted alternative** and install that instead (checked again) |
| **B** | Keep blocked | Not installed. The agent stops and asks you what to do |

No answer within 45 seconds → **Change** (you can switch this to *Keep blocked*).
Not at the dashboard? Run `override`, `always`, `change` or `keep` from any terminal.

### Browsing the dashboard

| Key | What it does |
|:---:|---|
| **1–4** | Filter by the counters: caught · allowed · warned · blocked |
| **↑ ↓** | Select a package. A short summary shows at the bottom |
| **Enter** | Full details: every reason, your decision, the whole command, the folder, and each time it was seen |
| **/** | Search by package name (Enter keeps the filter, Esc clears it) |
| **A** | Add the selected blocked package to your allowlist, so the agent can retry it |
| **E** | Export all records to a CSV in your Downloads folder |
| **L** / **Q** | Open the log / quit |

A package caught more than once shows as one row with a count (**×3**).
When something is blocked you also get a **desktop pop-up**, so you notice even if the dashboard is behind other windows.

---

## 🔍 What it catches

| 🚫 Blocked | ⚠️ Warned (allowed, but flagged) |
|---|---|
| Known malicious packages and compromised versions (`crossenv`, `event-stream@3.3.6`, `chalk@5.6.1`…) | Global or admin/`sudo` installs |
| Typosquats of popular packages (`reqeusts` instead of `requests`) | Packages less than 30 days old |
| Names that don't exist on the registry: hallucinated by the AI, waiting to be registered by an attacker | Packages that run scripts while installing (`postinstall`) |
| Brand-new packages (first published under 3 days ago) | `--extra-index-url` (dependency confusion) and custom registries |
| Scripts piped straight into a shell: `curl … \| bash`, `irm … \| iex` | Installs from git URLs and direct installer downloads |
| Registries over plain `http` | Deprecated or yanked packages |
| The agent trying to change Package Catcher itself | |

**Package managers it understands:** npm, pnpm, yarn, bun, npx · pip, uv, uvx, pipx, poetry, pdm, conda ·
cargo · go · gem · composer · dotnet / NuGet · PowerShell `Install-Module` · winget, choco, scoop, brew, apt ·
`curl` / `wget` / `Invoke-WebRequest` downloads of installers and archives.

---

## How it works

1. **The agent runs a command.** Claude Code calls Package Catcher first (a `PreToolUse` hook).
2. **Is it an install or a download?** If not, the command runs right away (about 0.15 s of overhead).
3. **Offline checks:** known-malware list, typosquats, `curl | bash`, risky flags (global, plain http, extra indexes).
4. **Registry check** (npm, PyPI, crates.io): does the package exist, how old is it, does it run install scripts, is it deprecated?
5. **Verdict:** *allowed* and *warned* installs run; *blocked* ones wait for your **O / A / C / B**.
6. **Every result** is written to `~/.package-catcher/events.jsonl`, which the live dashboard follows.

- **Private:** only the package name is sent, to the public registry. Popular packages skip the network entirely.
- **Fails open:** if Package Catcher itself breaks, your agent's command runs and the error goes to `~/.package-catcher/errors.log`.
- **Tamper-proof against the agent:** commands that change the allowlist, the mode or Package Catcher's files are blocked. Only you can do that.

---

## 📁 Your records

Every install the catcher sees, and every key you press, is saved in one file on your computer:

```
~/.package-catcher/events.jsonl      (Windows: C:\Users\<you>\.package-catcher\events.jsonl)
```

Nothing is uploaded. To keep a copy or check it later, save it as a spreadsheet:

```powershell
python pkgcatch.py export                  # package-catcher-<date>.csv in the current folder
python pkgcatch.py export D:\audit.csv     # or any file you choose
```

Or press **E** in the dashboard: it saves the CSV to your Downloads folder.

The CSV has the time, verdict, your decision, package, ecosystem, agent, reason, full command and folder, and opens in Excel or Google Sheets.

---

## 🎬 Try it: 40-package simulation

```powershell
python pkgcatch.py simulate
```

Opens one window: the dashboard on the left, a simulated AI agent on the right that tries 40 installs
(normal ones, typos, made-up names, known malware, `curl | bash`). On each block, press **O / A / C / B**
in either pane. Press **C** and the agent looks for a safer, more trusted package and tries that instead.
Nothing is really installed, and the records go to a separate demo folder. Add `--speed 2` to go faster.

---

## 🧰 Commands

Run from the cloned folder (or from `~/.package-catcher/app` after installing).

| Command | What it does |
|---|---|
| `python pkgcatch.py watch` | Open the live dashboard |
| `python pkgcatch.py stats` | Print the dashboard once |
| `python pkgcatch.py override` / `always` / `change` / `keep` | Answer the block that's waiting |
| `python pkgcatch.py allow <name>` | Always allow a package (`npm:name`, `pypi:name` or just `name`) |
| `python pkgcatch.py block <name>` | Always block a package |
| `python pkgcatch.py mode monitor` | Log everything, block nothing (`mode enforce` to switch back) |
| `python pkgcatch.py check "pip install foo"` | Check a command by hand. Exit code `2` = blocked |
| `python pkgcatch.py config` | Show settings (`config <key> <value>` to change one) |
| `python pkgcatch.py reset` | Start the counters from zero (the old log is kept) |
| `python pkgcatch.py demo --open` | Feed sample installs through, to see the dashboard |
| `python pkgcatch.py uninstall-hook` | Remove the hook from Claude Code |

<details>
<summary><b>Tip: make a short <code>pkgcatch</code> command</b></summary>

PowerShell (add to your `$PROFILE`):

```powershell
function pkgcatch { python "$HOME\.package-catcher\app\pkgcatch.py" @args }
```

bash / zsh (add to `~/.bashrc` or `~/.zshrc`):

```bash
alias pkgcatch='python3 ~/.package-catcher/app/pkgcatch.py'
```

Then just `pkgcatch watch`, `pkgcatch allow left-pad`, …
</details>

---

## ⚙️ Settings

Stored in `~/.package-catcher/config.json`. Change with `python pkgcatch.py config <key> <value>`.

| Setting | Default | Meaning |
|---|---|---|
| `mode` | `enforce` | `enforce` blocks; `monitor` only logs |
| `online_checks` | `true` | Ask npm / PyPI / crates.io whether a package exists, its age, install scripts |
| `auto_open_dashboard` | `true` | Open the dashboard the first time something is caught |
| `desktop_popup` | `true` | Show a desktop notification when something is blocked |
| `decision_wait_seconds` | `45` | How long a blocked agent waits for your O / A / C / B |
| `on_timeout` | `change` | What happens with no answer: `change` or `block` |
| `block_new_packages_days` | `3` | Block packages younger than this |
| `warn_new_packages_days` | `30` | Warn on packages younger than this |
| `allowlist` / `blocklist` | `[]` | Package names, optionally `ecosystem:name` |

---

## 🤖 Other agents (Cursor, Codex, …)

Claude Code is hooked in automatically. For any other tool that can run a command before a shell command,
call the checker and treat exit code `2` as "blocked":

```bash
python ~/.package-catcher/app/pkgcatch.py check "<the command>" --agent cursor
```

Everything still shows up in the same dashboard.

---

## 🧪 Tests

```bash
python tests/test_cases.py       # 48 detection cases (real registry lookups)
python tests/test_decisions.py   # drives the real hook through every O / A / C / B path
```

## Uninstall

```bash
python pkgcatch.py uninstall-hook
```

Your log and settings stay in `~/.package-catcher` (delete the folder to remove them too).

## License

[MIT](LICENSE)
