-- Demo requests from the landing page (D1). No IP address and no user agent are stored.
CREATE TABLE IF NOT EXISTS demo_requests (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at TEXT NOT NULL,
  language TEXT NOT NULL CHECK (language IN ('en', 'tr')),
  email TEXT NOT NULL,
  full_name TEXT NOT NULL DEFAULT '',
  company TEXT NOT NULL DEFAULT '',
  position TEXT NOT NULL DEFAULT '',
  product_updates_consent INTEGER NOT NULL DEFAULT 0 CHECK (product_updates_consent IN (0, 1)),
  consent_text_version TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'new'
);

CREATE INDEX IF NOT EXISTS demo_requests_created_at ON demo_requests (created_at);
