CREATE TABLE IF NOT EXISTS employee_time_off (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  employee_id INTEGER NOT NULL,
  request_type TEXT NOT NULL CHECK (request_type IN ('Vacation', 'Sick Leave', 'Personal')),
  start_date TEXT NOT NULL,
  end_date TEXT NOT NULL,
  reason TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'Pending' CHECK (status IN ('Pending', 'Approved', 'Denied')),
  admin_note TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  reviewed_at TEXT,
  FOREIGN KEY (employee_id) REFERENCES employees(id)
);
CREATE INDEX IF NOT EXISTS idx_employee_time_off_employee ON employee_time_off(employee_id);
CREATE INDEX IF NOT EXISTS idx_employee_time_off_status ON employee_time_off(status);
