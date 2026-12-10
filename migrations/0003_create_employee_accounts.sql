CREATE TABLE IF NOT EXISTS employees (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  full_name TEXT NOT NULL,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_salt TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  pay_rate REAL NOT NULL CHECK (pay_rate >= 0),
  active INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL
);
ALTER TABLE employee_time_entries ADD COLUMN employee_id INTEGER;
CREATE INDEX IF NOT EXISTS idx_employee_time_entries_employee_id_new ON employee_time_entries(employee_id, id);
