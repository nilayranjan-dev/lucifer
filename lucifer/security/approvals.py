"""Approval broker: a tool call that needs a human waits here.

Only a decision posted through the authenticated API resolves an approval.
The model has no tool that reaches this module.
"""

from __future__ import annotations

import asyncio
import json
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Awaitable, Callable

from ..audit import AuditLog
from ..db import Database, now_iso
from .grants import MAX_GRANT_HOURS, Grants
from .policy import Level
from .secrets_guard import redact_obj

Notify = Callable[[dict[str, Any]], Awaitable[None]]


class ApprovalError(Exception):
    pass


@dataclass(frozen=True)
class Outcome:
    approval_id: str
    status: str            # approved | denied | expired | cancelled
    grant_id: int | None = None

    @property
    def approved(self) -> bool:
        return self.status == "approved"


def _public(row: dict[str, Any]) -> dict[str, Any]:
    d = dict(row)
    d["params"] = json.loads(d.pop("params_json"))
    d["tainted"] = bool(d["tainted"])
    return d


class ApprovalBroker:
    def __init__(self, db: Database, audit: AuditLog, grants: Grants, timeout_s: float, notify: Notify | None = None):
        self.db = db
        self.audit = audit
        self.grants = grants
        self.timeout_s = timeout_s
        self.notify = notify
        self._waiting: dict[str, asyncio.Future[tuple[str, int | None]]] = {}

    async def _emit(self, event: dict[str, Any]) -> None:
        if self.notify is not None:
            await self.notify(event)

    def expire_stale(self) -> int:
        """Called at start-up: a pending approval's waiting turn died with the old process."""
        return self.db.execute(
            "UPDATE approvals SET status = 'expired', decided_at = ?, decided_via = 'restart'"
            " WHERE status = 'pending'",
            (now_iso(),),
        ).rowcount

    def get(self, approval_id: str) -> dict[str, Any] | None:
        r = self.db.one("SELECT * FROM approvals WHERE id = ?", (approval_id,))
        return _public(dict(r)) if r else None

    def list(self, status: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        if status:
            rows = self.db.query(
                "SELECT * FROM approvals WHERE status = ? ORDER BY created_at DESC LIMIT ?", (status, limit)
            )
        else:
            rows = self.db.query("SELECT * FROM approvals ORDER BY created_at DESC LIMIT ?", (limit,))
        return [_public(dict(r)) for r in rows]

    async def request(
        self,
        *,
        action: str,
        level: Level,
        summary: str,
        params: dict[str, Any],
        scope: str | None,
        requested_by: str,
        conversation_id: str | None,
        tainted: bool,
        taint_sources: list[str] | None = None,
        task_id: str | None = None,
        timeout_s: float | None = None,
    ) -> Outcome:
        timeout_s = timeout_s or self.timeout_s
        approval_id = "apr_" + uuid.uuid4().hex[:16]
        created = datetime.now(timezone.utc)
        expires = created + timedelta(seconds=timeout_s)
        safe_params = redact_obj(params)
        self.db.execute(
            "INSERT INTO approvals (id, action, level, summary, params_json, scope, requested_by, conversation_id,"
            " tainted, status, created_at, expires_at, task_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?)",
            (
                approval_id, action, int(level), summary, json.dumps(safe_params), scope, requested_by,
                conversation_id, int(tainted), created.isoformat(timespec="milliseconds"),
                expires.isoformat(timespec="milliseconds"), task_id,
            ),
        )
        self.audit.record(
            actor=requested_by, action=action, level=int(level), decision="approval_requested",
            params=params, conversation_id=conversation_id, approval_id=approval_id,
        )
        fut: asyncio.Future[tuple[str, int | None]] = asyncio.get_running_loop().create_future()
        self._waiting[approval_id] = fut
        event = {"type": "approval.required", "approval": self.get(approval_id)}
        if tainted and taint_sources:
            event["approval"]["taint_sources"] = taint_sources
        await self._emit(event)

        try:
            status, grant_id = await asyncio.wait_for(asyncio.shield(fut), timeout=timeout_s)
        except asyncio.TimeoutError:
            status, grant_id = self._close(approval_id, "expired", via="timeout"), None
            await self._emit({"type": "approval.resolved", "approval_id": approval_id, "status": status})
        except asyncio.CancelledError:
            self._close(approval_id, "cancelled", via="cancel")
            await self._emit({"type": "approval.resolved", "approval_id": approval_id, "status": "cancelled"})
            raise
        finally:
            self._waiting.pop(approval_id, None)
        return Outcome(approval_id, status, grant_id)

    def _close(self, approval_id: str, status: str, via: str) -> str:
        cur = self.db.execute(
            "UPDATE approvals SET status = ?, decided_at = ?, decided_via = ? WHERE id = ? AND status = 'pending'",
            (status, now_iso(), via, approval_id),
        )
        if cur.rowcount:
            row = self.get(approval_id)
            self.audit.record(
                actor="system", action=row["action"], level=row["level"], decision=f"approval_{status}",
                conversation_id=row["conversation_id"], approval_id=approval_id,
            )
        return status

    async def decide(self, approval_id: str, decision: str, via: str = "desktop", remember_hours: float = 0) -> dict:
        if decision not in ("approve", "deny"):
            raise ApprovalError("decision must be 'approve' or 'deny'")
        row = self.get(approval_id)
        if row is None:
            raise ApprovalError("no such approval")
        if row["status"] != "pending":
            raise ApprovalError(f"approval is already {row['status']}")
        if datetime.fromisoformat(row["expires_at"]) <= datetime.now(timezone.utc):
            self._close(approval_id, "expired", via="timeout")
            raise ApprovalError("approval has expired")
        if remember_hours:
            if row["level"] >= Level.EXPLICIT:
                raise ApprovalError("Level 3 approvals cannot be remembered")
            if decision != "approve":
                raise ApprovalError("only an approval can be remembered")
            if not 0 < remember_hours <= MAX_GRANT_HOURS:
                raise ApprovalError(f"remember_hours must be between 0 and {MAX_GRANT_HOURS}")

        status = "approved" if decision == "approve" else "denied"
        cur = self.db.execute(
            "UPDATE approvals SET status = ?, decided_at = ?, decided_via = ? WHERE id = ? AND status = 'pending'",
            (status, now_iso(), via, approval_id),
        )
        if not cur.rowcount:
            raise ApprovalError("approval was resolved by something else first")
        grant_id = None
        if status == "approved" and remember_hours:
            grant_id = self.grants.add(row["action"], row["scope"] or "*", remember_hours)
        self.audit.record(
            actor="owner", action=row["action"], level=row["level"], decision=f"approval_{status}",
            params={"via": via, "remember_hours": remember_hours or 0, "grant_id": grant_id},
            conversation_id=row["conversation_id"], approval_id=approval_id,
        )
        fut = self._waiting.get(approval_id)
        if fut is not None and not fut.done():
            fut.set_result((status, grant_id))
        await self._emit({"type": "approval.resolved", "approval_id": approval_id, "status": status})
        return self.get(approval_id)

    async def cancel_all(self, reason: str = "emergency stop") -> int:
        n = 0
        for approval_id, fut in list(self._waiting.items()):
            if not fut.done():
                self._close(approval_id, "cancelled", via=reason)
                fut.set_result(("cancelled", None))
                n += 1
        n += self.db.execute(
            "UPDATE approvals SET status = 'cancelled', decided_at = ?, decided_via = ? WHERE status = 'pending'",
            (now_iso(), reason),
        ).rowcount
        return n
