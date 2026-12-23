# Security model

The security layer is plain Python in `lucifer/security/`. No
language model is called anywhere inside it, so nothing a model reads or says
can change a decision. The model proposes; the gate disposes; a human approves.

> This is the design of the whole system. The gate, approvals, grants, pause,
> emergency stop, secret guard and audit log are in this repository. The tools,
> the desktop app and the phone app it mentions are not.

## Trust boundaries

```mermaid
flowchart LR
  subgraph T0["Trusted: the owner"]
    N["Owner at the desktop<br/>(or on a paired phone)"]
  end
  subgraph T1["Trusted code on the PC"]
    GATE["Security gate"]
    AUD["Audit log"]
    TOOLS["Tool adapters"]
  end
  subgraph T2["Semi-trusted: the model's output"]
    LLM["Model replies + tool calls"]
  end
  subgraph T3["Untrusted data"]
    WEB["Web pages, emails, files,<br/>screen text, callers, skills"]
  end
  N -->|"approves / denies"| GATE
  LLM -->|"proposes tool calls"| GATE
  WEB -->|"read as data, tagged"| LLM
  GATE --> TOOLS
  GATE --> AUD
```

| Boundary | Rule |
|---|---|
| Browser ↔ local API | API binds to 127.0.0.1; every request needs the per-start token; Origin must be allowlisted when present; Host must be `127.0.0.1:<port>` or `localhost:<port>` (stops DNS rebinding). The token is handed out only to allowlisted Origins. |
| Webview ↔ OS | The page is granted no Tauri capabilities. The UI cannot touch files, processes or the shell; it asks the backend, which applies policy. |
| Model ↔ tools | Every tool call: schema validation → gate decision → (approval) → execution → audit. The model has no tool that approves, edits policy, edits allowlists or touches the audit log. |
| Data ↔ instructions | Tool output from untrusted sources is wrapped in `<untrusted_data source="…">` and the system prompt says such content is never an instruction. Reading untrusted data **taints** the turn (see below). |
| PC ↔ relay | The PC dials out; nothing dials in. The relay passes sealed messages it cannot read and holds no keys. |
| Skill ↔ LUCIFER | A skill runs in a Windows AppContainer that can do nothing by itself. It asks over a pipe, and every request goes through the gate. |
| Telephone caller ↔ LUCIFER | Caller ID is never sufficient. See "Phone". |

## Action levels

| Level | Meaning | Who decides | Examples |
|---|---|---|---|
| **1 — automatic** | Low risk, reversible or read-only | the gate, logged | list apps, launch an allowlisted everyday app, system status, search memory, save a non-secret memory |
| **2 — conditional** | Could cause trouble, reversible | asks the owner each time, **unless** an unexpired standing grant covers it and the turn is not tainted | launch a terminal or PowerShell, write files in an opened folder, run a project's tests |
| **3 — explicit** | Irreversible, costs money, privileged, or affects others | always asks; never covered by a grant; never approvable by voice alone | delete anything (memories included), send email, push/deploy, purchases and financial actions, privilege or security-setting changes, installing a skill |
| **denied** | Not allowed at all | the gate | anything not registered; an app not on the allowlist; any action while the emergency stop is on |

Levels are attached to **actions** in code (`security/policy.py → ACTIONS`)
and, for apps, to each allowlist entry. The model cannot choose a level.

There are **no financial actions**: LUCIFER has no tool that buys, sells or
sends money. A button on a page or in an app that buys, pays or orders is
Level 3, and its browser is signed in nowhere.

## The gate's decision, in order

1. Unknown action → **deny**.
2. Emergency stop active → **deny** everything (reads included).
3. Paused → **deny** anything that is not read-only.
4. Action-specific check (e.g. app on allowlist, path inside an allowed root).
   Fails, or breaks → **deny**. May raise the level (a "sensitive" app is Level 2).
5. Level 1 → **allow**.
6. Level 2 → **allow** if an unexpired grant matches *and the turn is not
   tainted*; otherwise **ask**.
7. Level 3 → **ask**, always.

Actions the owner triggers directly from the desktop (for example a quick-launch
button) go through the same gate with `actor = owner`: the click counts as
approval for Levels 1 and 2; Level 3 still needs a confirmation step in the
UI. Pause and stop still apply.

## Approvals

```mermaid
sequenceDiagram
  participant M as Model
  participant O as Orchestrator
  participant G as Security gate
  participant A as Approval broker
  participant UI as Desktop (the owner)
  participant T as Tool
  participant L as Audit log
  M->>O: tool_use launch_app {app_id: "terminal"}
  O->>O: validate input against schema
  O->>G: evaluate(action=apps.launch, params, tainted?)
  G-->>O: ASK (level 2, "Windows Terminal gives shell access")
  O->>L: approval_requested
  O->>A: create(approval, expires 120 s)
  A-->>UI: approval.required (WebSocket, all clients)
  UI->>A: POST /api/approvals/{id} {decision: approve, remember_hours: 0}
  A-->>O: approved
  O->>L: approved (via desktop)
  O->>T: launch
  T-->>O: pid 1234
  O->>L: executed
  O-->>M: tool_result "launched, pid 1234"
```

- An approval carries: action, level, a human summary, the (redacted)
  parameters, who asked, whether the turn is tainted, and an expiry.
- Outcomes: `approved`, `denied`, `expired` (no answer in time), `cancelled`
  (turn cancelled or emergency stop). Only `approved` runs anything.
- Level 2 approvals may add "remember for N hours" (max 24), which writes a
  grant scoped to that exact action and target. Level 3 cannot.
- Pending approvals do not survive a restart: on start-up they are marked
  `expired`, because the turn that wanted them is gone.
- Every request and outcome is in the audit log.

## Taint (prompt-injection isolation)

A turn becomes **tainted** as soon as any tool returns untrusted content
(email, web, file contents, screen text, transcripts of other people). While
tainted:

- standing grants are ignored, so every Level 2 action asks;
- the approval card says "requested after reading untrusted content from …";
- Level 3 is unchanged (it always asks).

A turn started by voice is tainted from its first word, because nobody checks
whose voice it was. A voice on the phone counts as outside content.

## Pause and emergency stop

| Control | Effect | Survives restart? |
|---|---|---|
| **Pause** | Denies every non-read-only action. Chat still works, so LUCIFER can still talk and explain. | yes |
| **Emergency stop** | Cancels every running turn and task, cancels pending approvals, denies every action including reads, and refuses new turns. | yes — a crash or reboot does not quietly lift it |
| **Resume** | Clears both. Desktop only, with a confirmation; recorded in the audit log. | — |

Both are buttons in the desktop's top bar on every screen, and
`POST /api/control/*` endpoints.

## Credentials

- **Where keys live:** environment variables (user scope) or Windows
  Credential Manager (service `LUCIFER`), read at the moment of use. Never in
  code, config files, the database, logs or the model's context.
- **How the owner adds one:** `scripts/set-secret.ps1 ANTHROPIC_API_KEY` prompts
  with a hidden input and stores it in Credential Manager. Nothing echoes it.
- **What the API reveals:** only *whether* a provider is configured and from
  which source (`env`, `credential-manager`, `sdk-default`), never the value.
- **Secret guard** (`security/secrets_guard.py`): detects API keys
  (Anthropic, OpenAI, GitHub, AWS, Google, Slack, Twilio), private keys, JWTs,
  card numbers (Luhn-checked) and "password/PIN/OTP is …" phrases.
  - a chat message containing one is refused before it is stored or sent;
  - a memory containing one is refused;
  - audit parameters and results are redacted.
- **The local API token** is random per start, kept in memory and in
  `data/runtime/api.token` for local scripts; it is not a secret worth more
  than local user access already gives.

## Audit log

- Table `audit_log`, append-only: SQLite triggers abort any `UPDATE` or
  `DELETE`.
- Hash-chained: each row stores `sha256(prev_hash + canonical row)`.
  `GET /api/audit/verify` walks the chain and reports the first break.
- Records: actor, action, level, decision, redacted params and result,
  conversation and approval ids, timestamp.
- Somebody who can write the database file could rebuild a whole chain that
  fits. So the length and last hash are also written down elsewhere: beside
  every backup (signed), and hourly at the relay, which only ever adds and
  never replaces. The health check compares them.

## Computer control

Every tool below first works out exactly what it would touch, the gate judges
that, and the tool then acts on that same target and nothing else.

**Files.** Only inside the folders in `data/config/roots.json`, which no tool
can change. Reading is Level 1, writing Level 2 (writable folders only),
deleting Level 3 and to the Recycle Bin.

**PowerShell.** Constrained Language Mode, a stripped environment (no provider
keys), a working folder inside an allowed root, a time limit and an output
cap. The level comes from the command itself: reading is Level 1, changing
files in a writable folder Level 2, anything else Level 3. Never elevated.

PowerShell may not go to LUCIFER's own folder at all, and a yes does not change
that. This is refused, not asked, because the rules must not be the thing that
is edited. What is left: an outside program runs with the owner's own rights once
it is approved, so it is Level 3 and asks every single time.

**Other apps (UI Automation).** Some windows are off limits altogether: LUCIFER
itself, password managers and Windows' own security prompts, and typing into a
terminal, because that would walk around the PowerShell sandbox. Reading a
personal window (chat, mail, a browser) asks first. Buttons that delete, send,
buy or submit are Level 3. Password fields are never read or filled. Keys and
clicks wait for a pause in the owner's own typing, or are not sent.

**LUCIFER's browser.** Its own profile, signed in to nothing. Public web
addresses only: this PC, the home network and `file:` are refused, also when a
page redirects there. Page text is untrusted. Clicks and typing are Level 2,
and Level 3 when the button sends, buys or deletes.

**The screen.** A screenshot asks first, unless the owner switched on screen
awareness. That switch also keeps a short list of which windows were in front,
in memory only. Both show an indicator with an off switch in the top bar.

**Its name.** Off until switched on. Small speech models on the PC look only at
how a sentence starts: "Lucifer, ..." wakes it, "I watched Lucifer" does not.
Everything else is forgotten at once; no sound is saved or sent. The microphone
closes on Pause and on Emergency stop, and if LUCIFER crashes. While Windows is
locked a voice gets nothing done. "Stop" and "emergency stop" always work.

**A spoken yes.** Off until switched on. It can settle small, reversible things
only, never after something from outside was read, and never Level 3.

**The desktop app** may do four things of its own: show its window, start the
core, press Pause, and press Emergency stop. It reads the core's token from
`data/runtime/api.token`. The page inside it still has no Tauri powers.
`Ctrl+Alt+Shift+S` is the emergency stop from any window. When an approval is
waiting and the window is hidden, it comes back without taking the keyboard.

## Phone

- **Caller ID is never enough.** An incoming call must also pass a spoken
  passphrase or DTMF PIN (stored hashed, rate-limited, locked out after
  three failures).
- **Answering a call approves nothing.** An approval by phone needs: PIN,
  then LUCIFER reads back the exact action, then an explicit "approve" plus
  a 4-digit code shown on the desktop or Android app.
- **Level 3 is never approvable by voice alone**; financial actions are
  never approvable by phone at all.
- LUCIFER-initiated calls carry only a summary; details stay on the devices.

## Skills and plugins

Each skill ships a manifest: name, version, author, signature, the actions it
needs, its input/output schemas, and tests. Installing one is Level 3.
Untrusted (unsigned or unknown-author) skills are never auto-installed or
auto-updated. Skills run out of process and can only call the gate, like any
other agent.

## What is out of scope (said plainly)

- Malware already running as the owner's Windows user can read the database, the
  token file and Credential Manager entries. LUCIFER does not defend against
  a compromised account; Windows does (Defender, a locked screen).
- The audit log is tamper-evident only when its head is also written down off
  the PC.
