"""Secret guard, audit chain, policy gate, grants, approvals, pause and stop."""

from __future__ import annotations

import asyncio
import sqlite3

import pytest

from lucifer.audit import AuditLog
from lucifer.db import Database
from lucifer.security import secrets_guard as sg
from lucifer.security.approvals import ApprovalBroker, ApprovalError
from lucifer.security.control import Control
from lucifer.security.grants import Grants
from lucifer.security.policy import VOICE_TAINT
from lucifer.security.policy import Check, Context, Decision, Level, Policy

# Built at runtime so no credential-shaped literal sits in the source.
FAKE_ANTHROPIC = "sk-" + "ant-" + "api03-" + "x" * 24
FAKE_GITHUB = "gh" + "p_" + "A1b2C3d4" * 5
FAKE_AWS = "AKIA" + "ABCDEFGHIJKLMNOP"
VISA_TEST = "4111 1111 1111 1111"   # the well-known test card number (passes Luhn)


@pytest.fixture
def db(tmp_path):
    d = Database(tmp_path / "t.db")
    yield d
    d.close()


# -- secrets guard ---------------------------------------------------------------------------

@pytest.mark.parametrize("text,kind", [
    (f"here is my key {FAKE_ANTHROPIC}", "anthropic_key"),
    (f"token {FAKE_GITHUB}", "github_token"),
    (f"aws {FAKE_AWS} ok", "aws_access_key"),
    ("my password is hunter2", "credential_phrase"),
    ("the otp = 553901", "credential_phrase"),
    (f"card {VISA_TEST} exp 12/29", "card_number"),
    ("-----BEGIN RSA PRIVATE KEY-----", "private_key"),
])
def test_secret_guard_finds_secrets(text, kind):
    assert kind in sg.secret_kinds(text)
    assert sg.contains_secret(text)


@pytest.mark.parametrize("text", [
    "the password is wrong, help me reset it",
    "open notepad please",
    "remember that I pinned the music tab",
    "call me at 10:30 tomorrow",
    "order 1234 5678 shipped",           # too short for a card, and fails Luhn anyway
    "1111 1111 1111 1111",               # repeated digits are not treated as a card
])
def test_secret_guard_leaves_ordinary_text_alone(text):
    assert sg.secret_kinds(text) == []


def test_redact_and_redact_obj():
    red = sg.redact(f"use {FAKE_ANTHROPIC} now")
    assert FAKE_ANTHROPIC not in red and "[REDACTED:anthropic_key]" in red
    obj = sg.redact_obj({"api_key": "abc", "pinned": True, "nested": {"note": f"x {FAKE_GITHUB}"},
                         "list": [FAKE_AWS]})
    assert obj["api_key"] != "abc"
    assert obj["pinned"] is True
    assert FAKE_GITHUB not in str(obj) and FAKE_AWS not in str(obj)


# -- audit log ----------------------------------------------------------------------------------

def test_audit_chain_verifies_and_redacts(db):
    log = AuditLog(db)
    for i in range(5):
        log.record(actor="owner", action="test.event", decision="executed", params={"i": i})
    log.record(actor="owner", action="test.secret", decision="executed", params={"note": FAKE_ANTHROPIC})
    assert log.verify().ok
    assert log.verify().rows == 6
    raw = db.query("SELECT params_json FROM audit_log")
    assert all(FAKE_ANTHROPIC not in (r["params_json"] or "") for r in raw)


def test_audit_log_is_append_only(db):
    log = AuditLog(db)
    log.record(actor="owner", action="a", decision="executed")
    with pytest.raises(sqlite3.DatabaseError):
        db.execute("UPDATE audit_log SET decision = 'denied'")
    with pytest.raises(sqlite3.DatabaseError):
        db.execute("DELETE FROM audit_log")


def test_audit_verify_detects_tampering(db):
    log = AuditLog(db)
    for i in range(3):
        log.record(actor="owner", action="a", decision="executed", params={"i": i})
    # Someone with raw access drops the trigger and edits a row: verify must notice.
    db.execute("DROP TRIGGER audit_no_update")
    db.execute("UPDATE audit_log SET decision = 'denied' WHERE id = 2")
    r = log.verify()
    assert not r.ok and r.broken_at == 2


# -- policy ---------------------------------------------------------------------------------------

@pytest.fixture
def policy(db):
    return Policy(Control(db), Grants(db))


def lucifer(tainted=False):
    return Context(actor="lucifer", tainted=tainted)


def test_unknown_action_is_denied(policy):
    assert policy.evaluate("shell.format_disk", {}, lucifer()).decision == Decision.DENY


def test_an_action_that_needs_a_check_is_denied_without_one(policy):
    v = policy.evaluate("shell.run", {"command": "Get-Date"}, lucifer())
    assert v.decision == Decision.DENY and "no safety check" in v.reason
    v = policy.evaluate("files.read", {"path": "C:\\Windows\\win.ini"}, lucifer())
    assert v.decision == Decision.DENY


def test_levels(policy):
    assert policy.evaluate("system.status", {}, lucifer()).decision == Decision.ALLOW
    assert policy.evaluate("memory.delete", {}, lucifer()).decision == Decision.ASK


def test_check_can_raise_level_and_deny(policy):
    policy.register_check("apps.launch", lambda p: Check(True, level=Level.CONDITIONAL, scope="app:x")
                          if p["app_id"] == "x" else Check(False, "not allowlisted"))
    v = policy.evaluate("apps.launch", {"app_id": "x"}, lucifer())
    assert v.decision == Decision.ASK and v.level == Level.CONDITIONAL and v.scope == "app:x"
    assert policy.evaluate("apps.launch", {"app_id": "y"}, lucifer()).decision == Decision.DENY


def test_check_cannot_lower_level(policy):
    policy.register_check("memory.delete", lambda p: Check(True, level=Level.AUTO))
    assert policy.evaluate("memory.delete", {}, lucifer()).level == Level.EXPLICIT


def test_grant_covers_level2_only_when_untainted(policy):
    policy.register_check("apps.launch", lambda p: Check(True, level=Level.CONDITIONAL, scope="app:x"))
    gid = policy.grants.add("apps.launch", "app:x", 1)
    v = policy.evaluate("apps.launch", {"app_id": "x"}, lucifer())
    assert v.decision == Decision.ALLOW and v.grant_id == gid
    assert policy.evaluate("apps.launch", {"app_id": "x"}, lucifer(tainted=True)).decision == Decision.ASK
    policy.grants.revoke(gid)
    assert policy.evaluate("apps.launch", {"app_id": "x"}, lucifer()).decision == Decision.ASK


def test_level3_is_never_covered_by_a_grant(policy):
    policy.grants.add("memory.delete", "*", 24)
    assert policy.evaluate("memory.delete", {}, lucifer()).decision == Decision.ASK


def test_grants_are_capped_at_24_hours(policy):
    with pytest.raises(ValueError):
        policy.grants.add("apps.launch", "app:x", 25)


def test_owner_level3_needs_confirmation(policy):
    assert policy.evaluate("memory.delete", {}, Context(actor="owner")).decision == Decision.ASK
    assert policy.evaluate("memory.delete", {}, Context(actor="owner", owner_confirmed=True)).decision \
        == Decision.ALLOW


def test_pause_blocks_changes_but_not_reads(policy):
    policy.control.pause()
    assert policy.evaluate("system.status", {}, lucifer()).decision == Decision.ALLOW
    assert policy.evaluate("memory.write", {}, lucifer()).decision == Decision.DENY
    assert policy.evaluate("memory.write", {}, Context(actor="owner")).decision == Decision.DENY


def test_emergency_stop_blocks_everything_and_survives_restart(tmp_path):
    db1 = Database(tmp_path / "s.db")
    Control(db1).emergency_stop()
    db1.close()
    db2 = Database(tmp_path / "s.db")  # a restart
    pol = Policy(Control(db2), Grants(db2))
    assert pol.evaluate("system.status", {}, lucifer()).decision == Decision.DENY
    pol.control.resume()
    assert pol.evaluate("system.status", {}, lucifer()).decision == Decision.ALLOW
    db2.close()


# -- approvals -------------------------------------------------------------------------------------

@pytest.fixture
def broker(db):
    events = []

    async def notify(e):
        events.append(e)

    b = ApprovalBroker(db, AuditLog(db), Grants(db), timeout_s=2.0, notify=notify)
    b.events = events
    return b


async def _request(broker, level=Level.CONDITIONAL):
    return await broker.request(action="apps.launch", level=level, summary="Open X", params={"app_id": "x"},
                                scope="app:x", requested_by="lucifer", conversation_id=None, tainted=False)


async def _wait_pending(broker):
    for _ in range(100):
        pending = broker.list(status="pending")
        if pending:
            return pending[0]
        await asyncio.sleep(0.01)
    raise AssertionError("no pending approval appeared")


async def test_approve_with_remember_creates_grant(broker):
    task = asyncio.create_task(_request(broker))
    p = await _wait_pending(broker)
    await broker.decide(p["id"], "approve", remember_hours=8)
    out = await task
    assert out.approved and out.grant_id is not None
    assert broker.grants.find_active("apps.launch", "app:x") == out.grant_id
    types = [e["type"] for e in broker.events]
    assert types == ["approval.required", "approval.resolved"]
    with pytest.raises(ApprovalError):
        await broker.decide(p["id"], "deny")


async def test_level3_cannot_be_remembered(broker):
    task = asyncio.create_task(_request(broker, Level.EXPLICIT))
    p = await _wait_pending(broker)
    with pytest.raises(ApprovalError):
        await broker.decide(p["id"], "approve", remember_hours=1)
    await broker.decide(p["id"], "deny")
    assert (await task).status == "denied"


async def test_unanswered_approval_expires(broker):
    broker.timeout_s = 0.2
    out = await _request(broker)
    assert out.status == "expired"
    assert broker.get(out.approval_id)["status"] == "expired"


async def test_cancel_all_and_expire_stale(broker, db):
    task = asyncio.create_task(_request(broker))
    await _wait_pending(broker)
    assert await broker.cancel_all("emergency stop") == 1
    assert (await task).status == "cancelled"
    # A pending row left by a crashed process expires on the next start.
    db.execute("INSERT INTO approvals (id, action, level, summary, params_json, requested_by, tainted, status,"
               " created_at, expires_at) VALUES ('apr_old', 'apps.launch', 2, 's', '{}', 'lucifer', 0, 'pending',"
               " '2026-01-01T00:00:00.000+00:00', '2026-01-01T00:02:00.000+00:00')")
    assert broker.expire_stale() == 1
    assert broker.get("apr_old")["status"] == "expired"


# -- what he asks for himself ---------------------------------------------------------------------

def ctx(*sources, **kw):
    return Context(actor="lucifer", tainted=bool(sources), taint_sources=list(sources), **kw)


def test_small_things_he_asks_for_need_no_yes_when_he_switched_that_on(db):
    on = []
    p = Policy(Control(db), Grants(db), lambda: bool(on))
    p.register_check("files.write", lambda _p: Check(True))
    p.register_check("ui.invoke", lambda _p: Check(True))
    p.register_check("shell.run", lambda _p: Check(True, level=Level.EXPLICIT))
    window = {"_facts": {"window": {"process": "notepad.exe"}}}

    def says(action, c, params=None):
        return p.evaluate(action, params or {}, c).decision

    assert says("files.write", ctx()) == says("files.write", ctx(VOICE_TAINT)) == Decision.ASK          # off, as before
    on.append(1)
    assert says("files.write", ctx()) == says("files.write", ctx(VOICE_TAINT)) == Decision.ALLOW
    assert says("ui.invoke", ctx(VOICE_TAINT, "window titles", "window of notepad.exe"), window) == Decision.ALLOW
    for c in (ctx("web page example.com"), ctx(VOICE_TAINT, "email from somebody"), ctx("a voice on the phone nobody verified"),
              ctx(VOICE_TAINT, "window titles", "window of chrome.exe"), Context(actor="lucifer", tainted=True),
              ctx(agent="skill shout"), ctx(VOICE_TAINT, agent="System", task_id="task_1")):
        assert says("files.write", c) == Decision.ASK, c                    # somebody else's words, or not his own request
    assert says("ui.invoke", ctx(VOICE_TAINT, "window titles", "window of chrome.exe"), window) == Decision.ASK
    for action in ("mail.send", "memory.delete", "shell.run"):              # never: what cannot be taken back
        assert says(action, ctx(), {"command": "x"}) == Decision.ASK, action


def test_a_spoken_request_alone_makes_a_page_no_more_dangerous(db):
    p = Policy(Control(db), Grants(db))
    p.register_check("browser.open", lambda _p: Check(True, tainted_level=Level.CONDITIONAL))
    assert p.evaluate("browser.open", {}, ctx(VOICE_TAINT)).decision == Decision.ALLOW
    for c in (ctx(VOICE_TAINT, "web page x"), ctx("a voice on the phone nobody verified"), Context(actor="lucifer", tainted=True)):
        assert p.evaluate("browser.open", {}, c).decision == Decision.ASK
