CREATE TABLE IF NOT EXISTS employee_time_entries (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  employee TEXT NOT NULL,
  action TEXT NOT NULL CHECK (action IN ('Clock In', 'Clock Out')),
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_employee_time_entries_employee_id ON employee_time_entries(employee, id);
