"""The policy engine: decides allow / ask / deny for every action.

Plain code and configuration only. The model can propose an action; it can
never choose the action's level, approve it, or change these rules.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum, IntEnum
from typing import Any, Callable, Iterable, Literal

from .control import Control
from .grants import Grants


# Where the words of a turn came from, besides his keyboard. These two are his side of it; every other source is outside.
VOICE_TAINT = "a voice nobody verified"         # at the PC; a voice on the phone has a name of its own and counts as outside
OWN_CHANGE = "the result of a file change"      # what New-Item and the like answer: no words from elsewhere in it


def from_outside(action: str, params: dict[str, Any], sources: Iterable[str]) -> bool:
    """Has anything been read that somebody else may have written? Unknown sources count as such."""
    fine = {VOICE_TAINT, OWN_CHANGE}
    if action.startswith("ui."):                # pressing a button takes finding its window and reading what is in it
        w = ((params.get("_facts") or {}).get("window") or {}).get("process")
        fine |= {"window titles", f"window of {w}"}
    return any(s not in fine for s in sources)


class Level(IntEnum):
    AUTO = 1          # runs automatically, logged
    CONDITIONAL = 2   # asks, unless a standing grant covers it and the turn is untainted
    EXPLICIT = 3      # always asks; never covered by a grant


class Decision(str, Enum):
    ALLOW = "allow"
    ASK = "ask"
    DENY = "deny"


@dataclass(frozen=True)
class ActionSpec:
    id: str
    level: Level
    description: str
    read_only: bool = False
    irreversible: bool = False
    needs_check: bool = False   # its real level or target comes from a registered check; without one, deny


# Every action LUCIFER can take. Anything not listed here is denied.
ACTIONS: dict[str, ActionSpec] = {
    a.id: a
    for a in [
        ActionSpec("apps.list", Level.AUTO, "List the apps LUCIFER may open", read_only=True),
        ActionSpec("apps.launch", Level.AUTO, "Open an app from the allowlist (level set per app)", needs_check=True),
        ActionSpec("system.status", Level.AUTO, "Read CPU, memory and disk usage", read_only=True),
        ActionSpec("memory.search", Level.AUTO, "Search long-term memory", read_only=True),
        ActionSpec("memory.write", Level.AUTO, "Save a non-secret memory"),
        ActionSpec("memory.delete", Level.EXPLICIT, "Delete a memory", irreversible=True),
        # Phase 2: files, inside the folders in roots.json
        ActionSpec("files.list", Level.AUTO, "List a folder inside an allowed folder", read_only=True, needs_check=True),
        ActionSpec("files.read", Level.AUTO, "Read a text file inside an allowed folder (untrusted content)",
                   read_only=True, needs_check=True),
        ActionSpec("files.write", Level.CONDITIONAL, "Create or change a file inside a writable folder", needs_check=True),
        ActionSpec("files.delete", Level.EXPLICIT, "Move a file or folder to the Recycle Bin", needs_check=True),
        # Phase 2: sandboxed PowerShell. The check sets the real level from what the command would do.
        ActionSpec("shell.run", Level.AUTO, "Run PowerShell in the sandbox (level set per command: read-only 1, "
                   "file changes in writable folders 2, anything else 3)", needs_check=True),
        # Phase 2: Windows UI Automation
        ActionSpec("ui.windows", Level.AUTO, "List open windows (titles are untrusted)", read_only=True),
        ActionSpec("ui.read", Level.AUTO, "Read the controls of a window (untrusted; password fields are never read)",
                   read_only=True, needs_check=True),
        ActionSpec("ui.focus", Level.AUTO, "Bring a window to the front", needs_check=True),
        ActionSpec("ui.invoke", Level.CONDITIONAL, "Press a button, menu item or checkbox in another app", needs_check=True),
        ActionSpec("ui.type", Level.CONDITIONAL, "Put text into a named field in another app (never a password field)", needs_check=True),
        ActionSpec("ui.keys", Level.CONDITIONAL, "Send keystrokes to a window (last resort; never a password field)", needs_check=True),
        ActionSpec("ui.click", Level.CONDITIONAL, "Click at a point inside a window (last resort)", needs_check=True),
        # Phase 2: the browser (Playwright, LUCIFER's own profile)
        ActionSpec("browser.open", Level.AUTO, "Open a public web page in LUCIFER's own browser", needs_check=True),
        ActionSpec("browser.read", Level.AUTO, "Read the open web page (untrusted)", read_only=True),
        ActionSpec("browser.click", Level.CONDITIONAL, "Click something on a web page", needs_check=True),
        ActionSpec("browser.type", Level.CONDITIONAL, "Type into a field on a web page (never a password field)", needs_check=True),
        ActionSpec("browser.close", Level.AUTO, "Close LUCIFER's browser"),
        # Phase 3: tasks, agents and LUCIFER looking after itself
        ActionSpec("tasks.start", Level.AUTO, "Start a task that runs by itself (each thing it does is still gated)",
                   needs_check=True),
        ActionSpec("tasks.delegate", Level.AUTO, "An agent hands part of its task to another agent"),
        ActionSpec("tasks.read", Level.AUTO, "Read the tasks and their reports", read_only=True),
        ActionSpec("tasks.cancel", Level.AUTO, "Stop a task"),
        ActionSpec("audit.read", Level.AUTO, "Read the audit log (untrusted: it quotes titles and pages)",
                   read_only=True),
        ActionSpec("policy.read", Level.AUTO, "Read the rules: levels, allowed apps and folders, standing approvals",
                   read_only=True),
        ActionSpec("security.check", Level.AUTO, "Look for unusual activity in the audit log", read_only=True),
        ActionSpec("reports.write", Level.AUTO, "Save a new report in LUCIFER's own reports folder"),
        ActionSpec("health.check", Level.AUTO, "Check that LUCIFER's own parts work", read_only=True),
        ActionSpec("health.repair", Level.AUTO, "Restart or rebuild one of LUCIFER's own parts (deletes nothing)"),
        ActionSpec("memory.merge", Level.CONDITIONAL, "Merge repeated memories into one (the old ones are kept, "
                   "hidden, and can be brought back)", needs_check=True),
        # Phase 4: projects. What leaves this PC is Level 3; the commands come from projects.json, never from the model.
        ActionSpec("projects.list", Level.AUTO, "List the owner's projects", read_only=True),
        ActionSpec("projects.read", Level.AUTO, "Read a project's git, GitHub, site and channel state (untrusted)",
                   read_only=True, needs_check=True),
        ActionSpec("projects.branch", Level.CONDITIONAL, "Start a lucifer/ branch in a project the owner opened for writing", needs_check=True),
        ActionSpec("projects.commit", Level.CONDITIONAL, "Commit named files on a lucifer/ branch; stays on this PC", needs_check=True),
        ActionSpec("projects.test", Level.CONDITIONAL, "Run the test command the owner set for a project", needs_check=True),
        ActionSpec("projects.pull_request", Level.EXPLICIT, "Send a lucifer/ branch to GitHub and open a draft pull request",
                   irreversible=True, needs_check=True),
        ActionSpec("projects.deploy", Level.EXPLICIT, "Put a project live with the deploy command the owner set for it",
                   irreversible=True, needs_check=True),
        # Phase 4: watching, reports, schedules
        ActionSpec("alerts.read", Level.AUTO, "Read what needs the owner's attention", read_only=True),
        ActionSpec("reports.read", Level.AUTO, "Read a saved report or make today's briefing", read_only=True),
        ActionSpec("schedule.read", Level.AUTO, "Read what is scheduled", read_only=True),
        ActionSpec("schedule.add", Level.CONDITIONAL, "Schedule a briefing or a task for an agent", needs_check=True),
        ActionSpec("schedule.remove", Level.CONDITIONAL, "Remove something from the schedule"),
        # Phase 4: media. Results are always new files in LUCIFER's own media folder.
        ActionSpec("media.read", Level.AUTO, "Look at a video or sound file inside an allowed folder", read_only=True, needs_check=True),
        ActionSpec("media.make", Level.AUTO, "Cut, convert or transcribe into a new file in LUCIFER's own media folder", needs_check=True),
        ActionSpec("media.control", Level.AUTO, "See what is playing, and play, pause or skip"),
        ActionSpec("media.song", Level.AUTO, "Find a song on YouTube and play it in the owner's browser", needs_check=True),
        # Phase 4: email
        ActionSpec("mail.read", Level.AUTO, "Search and read the owner's Gmail (untrusted; nothing is marked as read)", read_only=True),
        ActionSpec("mail.draft", Level.CONDITIONAL, "Leave an email in Gmail's Drafts"),
        ActionSpec("mail.send", Level.EXPLICIT, "Send an email", irreversible=True),
        # Phase 2: vision
        ActionSpec("screen.look", Level.AUTO, "Take a screenshot and show it to the model (asks unless screen "
                   "awareness is on)", read_only=True, needs_check=True),
        ActionSpec("screen.activity", Level.AUTO, "Read which windows the owner had in front recently (only while screen "
                   "awareness is on)", read_only=True, needs_check=True),
        # Phase 7: skills. What a running skill asks for comes back through this gate under its own name.
        ActionSpec("skills.read", Level.AUTO, "Look at the skills", read_only=True),
        ActionSpec("skills.run", Level.AUTO, "Run an installed skill in its sandbox (each thing it asks for is gated)", needs_check=True),
        ActionSpec("skills.write", Level.AUTO, "Write a skill as a draft and test it in the sandbox (it does nothing until installed)"),
        ActionSpec("skills.install", Level.EXPLICIT, "Install or update a skill", needs_check=True),
        ActionSpec("skills.remove", Level.EXPLICIT, "Remove a skill", irreversible=True),
    ]
}


@dataclass(frozen=True)
class Check:
    """Result of an action-specific check (e.g. 'is this app on the allowlist')."""

    ok: bool
    reason: str = ""
    level: Level | None = None     # may raise the action's level, never lower it
    scope: str | None = None       # what a grant would cover, e.g. "app:terminal"
    tainted_level: Level | None = None   # a higher level once the turn has read untrusted content


@dataclass(frozen=True)
class Verdict:
    decision: Decision
    level: Level
    reason: str
    action: str
    scope: str | None = None
    grant_id: int | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision.value,
            "level": int(self.level),
            "reason": self.reason,
            "action": self.action,
            "scope": self.scope,
            "grant_id": self.grant_id,
        }


@dataclass
class Context:
    actor: Literal["lucifer", "owner"]
    tainted: bool = False
    owner_confirmed: bool = False
    conversation_id: str | None = None
    taint_sources: list[str] = field(default_factory=list)
    # A task's agent works through the same gate, with less: only its role's tools, and it is named in the
    # audit log and on the approval card.
    agent: str | None = None
    task_id: str | None = None
    allowed_tools: frozenset[str] | None = None
    approval_timeout_s: float | None = None      # a task may wait longer than a chat turn

    @property
    def label(self) -> str:
        return f"{self.actor}/{self.agent}" if self.agent else self.actor


class Policy:
    def __init__(self, control: Control, grants: Grants, small_things: Callable[[], bool] = lambda: False):
        self.control = control
        self.grants = grants
        self.small_things = small_things        # his switch: do Level 2 without asking when he asked for it himself
        self._checks: dict[str, Callable[[dict[str, Any]], Check]] = {}

    def register_check(self, action_id: str, fn: Callable[[dict[str, Any]], Check]) -> None:
        if action_id not in ACTIONS:
            raise KeyError(f"unknown action {action_id}")
        self._checks[action_id] = fn

    def evaluate(self, action_id: str, params: dict[str, Any], ctx: Context) -> Verdict:
        spec = ACTIONS.get(action_id)
        if spec is None:
            return Verdict(Decision.DENY, Level.EXPLICIT, f"'{action_id}' is not a registered action", action_id)

        st = self.control.state()
        if st.stopped:
            return Verdict(Decision.DENY, spec.level, "Emergency stop is active", action_id)
        if st.paused and not spec.read_only:
            return Verdict(Decision.DENY, spec.level, "LUCIFER is paused", action_id)

        level, scope = spec.level, None
        check = self._checks.get(action_id)
        if check is None and spec.needs_check:
            return Verdict(Decision.DENY, spec.level, f"'{action_id}' has no safety check registered", action_id)
        if check is not None:
            c = check(params)
            if not c.ok:
                return Verdict(Decision.DENY, spec.level, c.reason or "check failed", action_id, c.scope)
            if c.level is not None and c.level > level:
                level = c.level
            # A spoken request alone raises nothing: opening a page he asks for is as harmless as when he types it.
            only_spoken = bool(ctx.taint_sources) and set(ctx.taint_sources) == {VOICE_TAINT}
            if ctx.tainted and not only_spoken and c.tainted_level is not None and c.tainted_level > level:
                level = c.tainted_level
            scope = c.scope

        if ctx.actor == "owner":
            if level == Level.EXPLICIT and not ctx.owner_confirmed:
                return Verdict(Decision.ASK, level, "Level 3: needs your confirmation", action_id, scope)
            return Verdict(Decision.ALLOW, level, "Requested by you", action_id, scope)

        if level == Level.AUTO:
            return Verdict(Decision.ALLOW, level, "Level 1: automatic", action_id, scope)

        if level == Level.CONDITIONAL:
            if self._his_own(action_id, params, ctx) and self.small_things():
                return Verdict(Decision.ALLOW, level, "You asked for it yourself", action_id, scope)
            if not ctx.tainted:
                g = self.grants.find_active(action_id, scope or "*")
                if g is not None:
                    return Verdict(Decision.ALLOW, level, f"Standing grant #{g}", action_id, scope, g)
                return Verdict(Decision.ASK, level, "Level 2: needs approval", action_id, scope)
            return Verdict(
                Decision.ASK, level, "Level 2 after reading untrusted content: needs approval", action_id, scope
            )

        return Verdict(Decision.ASK, level, "Level 3: needs explicit approval", action_id, scope)

    @staticmethod
    def _his_own(action_id: str, params: dict[str, Any], ctx: Context) -> bool:
        """He asked in this very turn, at this PC, and nothing somebody else wrote was read since."""
        return (not ctx.agent and not ctx.task_id and (bool(ctx.taint_sources) or not ctx.tainted)
                and not from_outside(action_id, params, ctx.taint_sources))
