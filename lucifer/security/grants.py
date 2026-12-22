"""Standing approvals for Level 2 actions ("remember for N hours")."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from ..db import Database, now_iso

MAX_GRANT_HOURS = 24


class Grants:
    def __init__(self, db: Database):
        self.db = db

    def add(self, action: str, scope: str, hours: float) -> int:
        if not 0 < hours <= MAX_GRANT_HOURS:
            raise ValueError(f"a grant lasts between 0 and {MAX_GRANT_HOURS} hours")
        expires = (datetime.now(timezone.utc) + timedelta(hours=hours)).isoformat(timespec="milliseconds")
        cur = self.db.execute(
            "INSERT INTO grants (action, scope, created_at, expires_at) VALUES (?, ?, ?, ?)",
            (action, scope, now_iso(), expires),
        )
        return int(cur.lastrowid)

    def find_active(self, action: str, scope: str) -> int | None:
        r = self.db.one(
            "SELECT id FROM grants WHERE action = ? AND scope = ? AND revoked_at IS NULL AND expires_at > ?"
            " ORDER BY id DESC LIMIT 1",
            (action, scope, now_iso()),
        )
        return int(r["id"]) if r else None

    def list_active(self) -> list[dict]:
        return [
            dict(r)
            for r in self.db.query(
                "SELECT * FROM grants WHERE revoked_at IS NULL AND expires_at > ? ORDER BY id DESC", (now_iso(),)
            )
        ]

    def revoke(self, grant_id: int) -> bool:
        cur = self.db.execute(
            "UPDATE grants SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL", (now_iso(), grant_id)
        )
        return cur.rowcount > 0

    def revoke_all(self) -> int:
        return self.db.execute("UPDATE grants SET revoked_at = ? WHERE revoked_at IS NULL", (now_iso(),)).rowcount
