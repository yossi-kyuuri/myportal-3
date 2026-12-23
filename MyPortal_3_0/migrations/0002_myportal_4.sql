-- Apply once to the existing D1 database. Existing links are preserved.
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT,username TEXT NOT NULL UNIQUE COLLATE NOCASE,salt TEXT NOT NULL,password_hash TEXT NOT NULL,blocked INTEGER NOT NULL DEFAULT 0,block_reason TEXT NOT NULL DEFAULT '',created_at TEXT NOT NULL DEFAULT(datetime('now')));
CREATE TABLE IF NOT EXISTS allowed_hosts(hostname TEXT PRIMARY KEY,created_at TEXT NOT NULL DEFAULT(datetime('now')));
CREATE TABLE IF NOT EXISTS link_settings(link_id INTEGER PRIMARY KEY,preview_enabled INTEGER NOT NULL DEFAULT 1,FOREIGN KEY(link_id) REFERENCES links(id) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS auth_attempts(id INTEGER PRIMARY KEY AUTOINCREMENT,ip TEXT NOT NULL,kind TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT(datetime('now')));
CREATE INDEX IF NOT EXISTS idx_auth_attempts ON auth_attempts(ip,kind,created_at);
-- Seed hostnames from existing HTTPS links without changing or deleting link records.
INSERT OR IGNORE INTO allowed_hosts(hostname)
SELECT lower(substr(rest,1,CASE WHEN instr(rest,'/')=0 THEN length(rest) ELSE instr(rest,'/')-1 END))
FROM (SELECT substr(url,9) AS rest FROM links WHERE url LIKE 'https://%');