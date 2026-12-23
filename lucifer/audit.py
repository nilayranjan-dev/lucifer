"""Append-only, hash-chained audit log.

SQLite triggers refuse UPDATE and DELETE on the table. Each row's hash covers
the previous row's hash plus this row's content, so any edit made by going
around the triggers breaks the chain from that row on; `verify()` finds it.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any

from .db import Database, clean, now_iso
from .security.secrets_guard import redact_obj

GENESIS = "0" * 64

_FIELDS = ("ts", "actor", "action", "level", "decision", "params_json", "result_json",
           "conversation_id", "approval_id")


def _canonical(row: dict[str, Any]) -> str:
    return json.dumps({k: row.get(k) for k in _FIELDS}, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _hash(prev: str, row: dict[str, Any]) -> str:
    return hashlib.sha256((prev + _canonical(row)).encode("utf-8")).hexdigest()


def _dump(obj: Any) -> str | None:
    if obj is None:
        return None
    return json.dumps(redact_obj(clean(obj)), sort_keys=True, ensure_ascii=False, default=str)


@dataclass
class VerifyResult:
    ok: bool
    rows: int
    broken_at: int | None = None
    reason: str | None = None


class AuditLog:
    def __init__(self, db: Database):
        self.db = db

    def record(
        self,
        *,
        actor: str,
        action: str,
        decision: str,
        level: int | None = None,
        params: Any = None,
        result: Any = None,
        conversation_id: str | None = None,
        approval_id: str | None = None,
    ) -> int:
        row = {
            "ts": now_iso(),
            "actor": actor,
            "action": action,
            "level": level,
            "decision": decision,
            "params_json": _dump(params),
            "result_json": _dump(result),
            "conversation_id": conversation_id,
            "approval_id": approval_id,
        }
        with self.db.tx() as c:
            last = c.execute("SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
            prev = last["hash"] if last else GENESIS
            row["prev_hash"] = prev
            row["hash"] = _hash(prev, row)
            cur = c.execute(
                "INSERT INTO audit_log (ts, actor, action, level, decision, params_json, result_json,"
                " conversation_id, approval_id, prev_hash, hash) VALUES"
                " (:ts, :actor, :action, :level, :decision, :params_json, :result_json,"
                " :conversation_id, :approval_id, :prev_hash, :hash)",
                row,
            )
            return int(cur.lastrowid)

    def recent(self, limit: int = 100, action_prefix: str | None = None) -> list[dict[str, Any]]:
        limit = max(1, min(limit, 1000))
        if action_prefix:
            rows = self.db.query(
                "SELECT * FROM audit_log WHERE action LIKE ? ORDER BY id DESC LIMIT ?",
                (action_prefix + "%", limit),
            )
        else:
            rows = self.db.query("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,))
        out = []
        for r in rows:
            d = dict(r)
            d["params"] = json.loads(d.pop("params_json")) if d.get("params_json") else None
            d["result"] = json.loads(d.pop("result_json")) if d.get("result_json") else None
            out.append(d)
        return out

    def head(self) -> tuple[int, str | None]:
        """How many entries there are, and the hash of the last one."""
        r = self.db.one("SELECT (SELECT COUNT(*) FROM audit_log) AS n, (SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1) AS hash")
        return r["n"], r["hash"]

    def holds(self, n: int, hash_: str) -> bool:
        """Whether entry n is still the one that was written down somewhere else."""
        r = self.db.one("SELECT hash FROM audit_log ORDER BY id LIMIT 1 OFFSET ?", (n - 1,))
        return r is not None and r["hash"] == hash_

    def verify(self) -> VerifyResult:
        prev = GENESIS
        n = 0
        for r in self.db.query("SELECT * FROM audit_log ORDER BY id ASC"):
            n += 1
            d = dict(r)
            if d["prev_hash"] != prev:
                return VerifyResult(False, n, d["id"], "prev_hash does not match the previous row")
            if _hash(prev, d) != d["hash"]:
                return VerifyResult(False, n, d["id"], "row content does not match its hash")
            prev = d["hash"]
        return VerifyResult(True, n)
