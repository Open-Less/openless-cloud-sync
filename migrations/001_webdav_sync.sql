CREATE TABLE store_key (proof BLOB NOT NULL) STRICT;
CREATE TABLE tenants (
    github_user_id INTEGER UNIQUE CHECK(github_user_id > 0),
    tenant_id TEXT PRIMARY KEY CHECK(length(tenant_id) = 32),
    created_at INTEGER NOT NULL DEFAULT (unixepoch())
) STRICT;
CREATE TABLE sessions (
    session_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants,
    token_hash BLOB NOT NULL UNIQUE CHECK(length(token_hash) = 32),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
) STRICT;
CREATE INDEX active_sessions ON sessions(tenant_id, expires_at);
CREATE INDEX session_expiry ON sessions(expires_at);
CREATE TABLE rate_events (
    bucket TEXT NOT NULL,
    minute INTEGER NOT NULL,
    hits INTEGER NOT NULL,
    PRIMARY KEY(minute,bucket)
) STRICT;
CREATE TABLE objects (
    tenant_id TEXT NOT NULL REFERENCES tenants,
    path_key BLOB NOT NULL,
    parent_key BLOB,
    sealed_path BLOB NOT NULL,
    sealed_body BLOB,
    size INTEGER NOT NULL CHECK(size >= 0),
    etag TEXT NOT NULL,
    created TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
    modified INTEGER NOT NULL DEFAULT (unixepoch()),
    PRIMARY KEY(tenant_id,path_key),
    FOREIGN KEY(tenant_id,parent_key) REFERENCES objects(tenant_id,path_key)
) WITHOUT ROWID, STRICT;
CREATE INDEX children ON objects(tenant_id,parent_key);
CREATE INDEX sizes ON objects(tenant_id,size);
PRAGMA user_version = 1;
