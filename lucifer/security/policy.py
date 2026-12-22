"""The policy engine: decides allow / ask / deny for every action.

Plain code and configuration only. The model can propose an action; it can
never choose the action's level, approve it, or change these rules.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum, IntEnum
from typing import Any, Callable, Literal

from .control import Control
from .grants import Grants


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
        # Phase 2: vision
        ActionSpec("screen.look", Level.AUTO, "Take a screenshot and show it to the model (asks unless screen "
                   "awareness is on)", read_only=True, needs_check=True),
        ActionSpec("screen.activity", Level.AUTO, "Read which windows the owner had in front recently (only while screen "
                   "awareness is on)", read_only=True, needs_check=True),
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


class Policy:
    def __init__(self, control: Control, grants: Grants):
        self.control = control
        self.grants = grants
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
            if ctx.tainted and c.tainted_level is not None and c.tainted_level > level:
                level = c.tainted_level
            scope = c.scope

        if ctx.actor == "owner":
            if level == Level.EXPLICIT and not ctx.owner_confirmed:
                return Verdict(Decision.ASK, level, "Level 3: needs your confirmation", action_id, scope)
            return Verdict(Decision.ALLOW, level, "Requested by you", action_id, scope)

        if level == Level.AUTO:
            return Verdict(Decision.ALLOW, level, "Level 1: automatic", action_id, scope)

        if level == Level.CONDITIONAL:
            if not ctx.tainted:
                g = self.grants.find_active(action_id, scope or "*")
                if g is not None:
                    return Verdict(Decision.ALLOW, level, f"Standing grant #{g}", action_id, scope, g)
                return Verdict(Decision.ASK, level, "Level 2: needs approval", action_id, scope)
            return Verdict(
                Decision.ASK, level, "Level 2 after reading untrusted content: needs approval", action_id, scope
            )

        return Verdict(Decision.ASK, level, "Level 3: needs explicit approval", action_id, scope)
