# LUCIFER

**A personal AI assistant for Windows that has to ask before it acts.**
Designed and built by [Nilay Ranjan](https://github.com/nilayranjan-dev).

### [Download LUCIFER for Windows](https://github.com/nilayranjan-dev/lucifer/releases/latest/download/LUCIFER-Setup.exe)

Free. Windows 11, 64-bit; Windows 10 should work too, but I have not tried it
yet. You bring your own key for Claude, ChatGPT or Gemini. For people aged 18 or
older. [How to install it](#install-it)

![LUCIFER asking for approval before it deletes a folder](docs/images/approval.png)

LUCIFER lives on my PC. It listens for its name, answers in its own voice,
opens apps, works with files, browses, reads email, runs tasks with a small
team of agents and can be reached from my phone. An assistant with that much
reach is only useful if you can trust it, so I built the safety layer first.
That layer is what this repository contains.

> **Status:** version 1.0.1. All eight phases are built and it runs on my PC.
> The app is free to download; its full source is not public. The screenshots
> show the real interface with demo data.

## Install it

1. Download [LUCIFER-Setup.exe](https://github.com/nilayranjan-dev/lucifer/releases/latest/download/LUCIFER-Setup.exe)
   and open it. It installs for your Windows account only and needs no
   administrator rights.
2. Windows will probably say *"Windows protected your PC"*, because the file
   has no paid code-signing certificate. Press **More info**, then **Run
   anyway**. To check that the file is the one published here first, compare
   its SHA-256 with the one on the
   [release page](https://github.com/nilayranjan-dev/lucifer/releases/latest):
   `Get-FileHash LUCIFER-Setup.exe`
3. Choose the AI it should think with and paste your own key:

   | AI | Where the key comes from | Cost |
   |---|---|---|
   | Claude | [platform.claude.com](https://platform.claude.com/settings/keys) | Paid as you go |
   | ChatGPT | [platform.openai.com](https://platform.openai.com/api-keys) | Paid as you go. A ChatGPT subscription does not include it |
   | Gemini | [aistudio.google.com](https://aistudio.google.com/apikey) | Has a free tier with limits. On it, Google may use what you send to improve its products |

   I run LUCIFER with Claude. ChatGPT and Gemini are built to their official
   documentation and pass my automated tests, but I have not used them with a
   real key yet. If one of them gives you trouble, please
   [open an issue](https://github.com/nilayranjan-dev/lucifer/issues).

4. Tell it what to call you, and talk to it.

An AI makes mistakes, also when it sounds sure. Read what an approval says before
you press yes, and do not rely on LUCIFER for medical, legal or financial
decisions.

**Where your things are.** Your key is kept in Windows Credential Manager. Your
chats, memory and settings are on your PC, in `%LOCALAPPDATA%\LUCIFER Data`.
What you ask, and what LUCIFER reads to answer you, goes to the AI you chose
under your own account. Nothing is sent to me.

**What the download does not have.** On my PC, LUCIFER also has a large local
voice, speech recognition on the graphics card, Hindi, and a phone app. Those
need a strong graphics card, many gigabytes or a server of their own, so the
download uses Windows' own voice and speech recognition, in English, and has no
phone app.

**To remove it,** use Windows Settings > Apps. Tick *Delete the application
data* to remove its memory and keys too. Its encrypted backups stay in the folder
`LUCIFER backups` in your user folder until you delete them.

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
memory and the audit log, a local voice and local speech recognition, and
Claude, ChatGPT or Gemini for the language part.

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

© 2026 Nilay Ranjan. All rights reserved. The app is free to install and use.
The code is here to read and learn from; please ask before reusing it.
