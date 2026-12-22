"""A two-minute tour of the gate: python example.py"""

import tempfile
from pathlib import Path

from lucifer.audit import AuditLog
from lucifer.db import Database
from lucifer.security.control import Control
from lucifer.security.grants import Grants
from lucifer.security.policy import Check, Context, Policy

with tempfile.TemporaryDirectory() as folder:
    db = Database(Path(folder) / "demo.db")
    control, audit = Control(db), AuditLog(db)
    policy = Policy(control, Grants(db))
    policy.register_check("files.write", lambda p: Check(ok=p["path"].startswith("notes/"),
                                                         reason="outside the writable folder"))

    def ask(action, params=None, tainted=False):
        v = policy.evaluate(action, params or {}, Context(actor="lucifer", tainted=tainted))
        audit.record(actor="lucifer", action=action, decision=v.decision.value, level=int(v.level), params=params or {})
        print(f"{action:<16} {v.decision.value:<6} {v.reason}")

    ask("system.status")                               # read-only: allowed
    ask("files.write", {"path": "notes/todo.txt"})     # changes something: asks
    ask("files.write", {"path": "C:/Windows/x.dll"})   # outside the folder: denied
    ask("memory.delete")                               # irreversible: always asks
    ask("format.disk")                                 # never registered: denied
    control.emergency_stop("demo")
    ask("system.status")                               # emergency stop: even reading is denied
    print("audit log intact:", audit.verify().ok)
    db.close()
