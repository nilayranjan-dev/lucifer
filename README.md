# LUCIFER

**A personal AI assistant for Windows that has to ask before it acts.**
Designed and built by [Nilay Ranjan](https://github.com/nilayranjan-dev).

![LUCIFER asking for approval before it deletes a folder](docs/images/approval.png)

LUCIFER lives on my PC. It listens for its name, answers in its own voice,
opens apps, works with files, browses, reads email, runs tasks with a small
team of agents and can be reached from my phone. An assistant with that much
reach is only useful if you can trust it, so I built the safety layer first.
That layer is what this repository contains.

> **Status:** version 1.0. All eight phases are built and it runs on my PC.
> The full app is private. The screenshots show the real interface with
> demo data.

## The idea

The language model can *propose* an action. It can never approve one, choose
how risky it is, or change the rules. Those decisions are plain Python with no
model inside, so nothing the model reads or writes can talk its way past them.

```mermaid
flowchart LR
  M["Model"] -->|proposes| G["Security gate"]
  G -->|level 1| R["Runs"]
  G -->|level 2 or 3| A["You approve or deny"]
  G -->|not allowed| D["Denied"]
  A --> R
  G --> L["Audit log"]
  A --> L
```

| Level | Meaning | Example |
|---|---|---|
| 1 | Runs on its own, and is logged | read system status |
| 2 | Asks first; can be remembered for up to 24 hours | change a file |
| 3 | Always asks, never remembered | delete something |

## What is in this repository

| File | What it does |
|---|---|
| [`security/policy.py`](lucifer/security/policy.py) | Decides allow, ask or deny. Anything not registered is denied |
| [`security/approvals.py`](lucifer/security/approvals.py) | Approval requests that expire if nobody answers |
| [`security/grants.py`](lucifer/security/grants.py) | "Remember this for N hours", tied to one exact action and target |
| [`security/control.py`](lucifer/security/control.py) | Pause and emergency stop. Both survive a restart |
| [`security/secrets_guard.py`](lucifer/security/secrets_guard.py) | Spots API keys, passwords and card numbers so they can be refused or redacted |
| [`security/auth.py`](lucifer/security/auth.py) | Protects the local API from web pages open in your browser |
| [`audit.py`](lucifer/audit.py) | Append-only, hash-chained log, so an edited row is detected |

**Prompt injection.** Once LUCIFER has read a web page, a file or another
window, that turn is marked *tainted*. Standing approvals stop working for it,
and it has to ask again. A spoken request is treated with the same care, because
nobody checks whose voice it was.

The full design, including what it does **not** protect against, is in
[docs/security-model.md](docs/security-model.md).

## Try it

Needs Python 3.12 or newer. The code itself has no dependencies.

```bash
python example.py

pip install pytest pytest-asyncio
python -m pytest
```

## Screens

![Command Center](docs/images/command-center.png)
![Permissions](docs/images/permissions.png)

## The full app

Python and FastAPI core, a Tauri + React + TypeScript desktop app, SQLite for
memory and the audit log, a local voice and local speech recognition on the
graphics card, and Claude models for the language part.

| Phase | What it added |
|---|---|
| 1. Foundation | chat, the security gate, the audit log, memory |
| 2. Computer control | files, apps, a sandboxed PowerShell, its own browser |
| 3. Autonomy | a task queue that survives crashes, agents, search by meaning |
| 4. Projects | git, sites, email, media, schedules and a daily briefing |
| 5. Phone | approvals and calls through a relay that cannot read them |
| 6. Phone app | the same assistant on Android |
| 7. Skills | small plug-ins that run in a sandbox and ask the same gate |
| 8. Hardening | signed releases, backups, health checks, fuzz tests |

## License

© 2026 Nilay Ranjan. All rights reserved. The code is here to read and learn
from; please ask before reusing it.
