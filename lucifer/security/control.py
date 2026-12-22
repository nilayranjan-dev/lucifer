"""Global pause and emergency stop. Stored in the database so that a crash or
a restart never quietly lifts an emergency stop."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from ..db import Database, now_iso


@dataclass(frozen=True)
class ControlState:
    paused: bool
    stopped: bool
    reason: str | None
    changed_at: str | None

    def as_dict(self) -> dict:
        return {"paused": self.paused, "stopped": self.stopped, "reason": self.reason, "changed_at": self.changed_at}


class Control:
    def __init__(self, db: Database):
        self.db = db
        self._listeners: list[Callable[[ControlState], None]] = []

    def on_change(self, fn: Callable[[ControlState], None]) -> None:
        self._listeners.append(fn)

    def state(self) -> ControlState:
        r = self.db.one("SELECT paused, stopped, reason, changed_at FROM control_state WHERE id = 1")
        return ControlState(bool(r["paused"]), bool(r["stopped"]), r["reason"], r["changed_at"])

    def _set(self, paused: bool, stopped: bool, reason: str | None) -> ControlState:
        self.db.execute(
            "UPDATE control_state SET paused = ?, stopped = ?, reason = ?, changed_at = ? WHERE id = 1",
            (int(paused), int(stopped), reason, now_iso()),
        )
        st = self.state()
        for fn in list(self._listeners):
            fn(st)
        return st

    def pause(self, reason: str | None = None) -> ControlState:
        cur = self.state()
        return self._set(True, cur.stopped, reason or "paused by owner")

    def emergency_stop(self, reason: str | None = None) -> ControlState:
        return self._set(True, True, reason or "emergency stop")

    def resume(self) -> ControlState:
        return self._set(False, False, None)
