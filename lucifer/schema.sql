-- The tables the security layer needs. SQLite, WAL mode.

CREATE TABLE IF NOT EXISTS meta (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

-- Audit log: append-only and hash-chained.
CREATE TABLE IF NOT EXISTS audit_log (
  id               INTEGER PRIMARY KEY AUTOINCREMENT,
  ts               TEXT NOT NULL,
  actor            TEXT NOT NULL,
  action           TEXT NOT NULL,
  level            INTEGER,
  decision         TEXT NOT NULL,
  params_json      TEXT,
  result_json      TEXT,
  conversation_id  TEXT,
  approval_id      TEXT,
  prev_hash        TEXT NOT NULL,
  hash             TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log BEGIN
  SELECT RAISE(ABORT, 'audit_log is append-only');
END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log BEGIN
  SELECT RAISE(ABORT, 'audit_log is append-only');
END;

-- Approval requests raised by the security gate.
CREATE TABLE IF NOT EXISTS approvals (
  id               TEXT PRIMARY KEY,
  action           TEXT NOT NULL,
  level            INTEGER NOT NULL,
  summary          TEXT NOT NULL,
  params_json      TEXT NOT NULL,
  scope            TEXT,
  requested_by     TEXT NOT NULL,
  conversation_id  TEXT,
  tainted          INTEGER NOT NULL DEFAULT 0,
  status           TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'denied', 'expired', 'cancelled')),
  created_at       TEXT NOT NULL,
  expires_at       TEXT NOT NULL,
  decided_at       TEXT,
  decided_via      TEXT,
  task_id          TEXT
);

-- Standing approvals for Level 2 actions ("remember for N hours").
CREATE TABLE IF NOT EXISTS grants (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  action      TEXT NOT NULL,
  scope       TEXT NOT NULL,
  created_at  TEXT NOT NULL,
  expires_at  TEXT NOT NULL,
  revoked_at  TEXT
);

-- Pause and emergency stop. One row. Survives restarts on purpose.
CREATE TABLE IF NOT EXISTS control_state (
  id          INTEGER PRIMARY KEY CHECK (id = 1),
  paused      INTEGER NOT NULL DEFAULT 0,
  stopped     INTEGER NOT NULL DEFAULT 0,
  reason      TEXT,
  changed_at  TEXT
);
INSERT OR IGNORE INTO control_state (id, paused, stopped) VALUES (1, 0, 0);
