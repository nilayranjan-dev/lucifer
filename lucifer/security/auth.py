"""Local API protection.

Threat: a web page open in the owner's browser calling http://127.0.0.1:8765
(cross-site requests, DNS rebinding). Defences:
- the server binds to 127.0.0.1 only;
- Host must be 127.0.0.1:<port> or localhost:<port> (defeats DNS rebinding);
- Origin, when a browser sends one, must be on the allowlist;
- every request carries a random per-start token, handed out only to
  allowlisted Origins by /api/session.
Local programs running as the owner can read the token file; that is expected
(they could read the database too) and is out of scope.
"""

from __future__ import annotations

import hmac
import os
import secrets
from pathlib import Path


class LocalAuth:
    def __init__(self, runtime_dir: Path, allowed_origins: tuple[str, ...], allowed_hosts: tuple[str, ...]):
        self.allowed_origins = {o.lower().rstrip("/") for o in allowed_origins}
        self.allowed_hosts = {h.lower() for h in allowed_hosts}
        self.token = secrets.token_urlsafe(32)
        self.token_path = runtime_dir / "api.token"
        self.token_path.write_text(self.token, encoding="utf-8")
        try:
            os.chmod(self.token_path, 0o600)
        except OSError:
            pass

    def host_ok(self, host: str | None) -> bool:
        return bool(host) and host.lower() in self.allowed_hosts

    def origin_ok(self, origin: str | None, *, required: bool) -> bool:
        if not origin:
            return not required
        return origin.lower().rstrip("/") in self.allowed_origins

    def token_ok(self, presented: str | None) -> bool:
        return bool(presented) and hmac.compare_digest(presented, self.token)

    @staticmethod
    def bearer(authorization: str | None) -> str | None:
        if authorization and authorization.lower().startswith("bearer "):
            return authorization[7:].strip()
        return None
