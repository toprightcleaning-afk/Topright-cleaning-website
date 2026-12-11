ALTER TABLE quote_requests ADD COLUMN amount_due REAL NOT NULL DEFAULT 0;
ALTER TABLE quote_requests ADD COLUMN payment_url TEXT;
ALTER TABLE quote_requests ADD COLUMN payment_status TEXT NOT NULL DEFAULT 'Unpaid';
ALTER TABLE quote_requests ADD COLUMN paid_amount REAL NOT NULL DEFAULT 0;
ALTER TABLE quote_requests ADD COLUMN paid_at TEXT;
