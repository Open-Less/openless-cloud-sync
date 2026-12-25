CREATE TABLE service_meta_v2 (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
) STRICT;

CREATE TABLE vaults_v2 (
    owner TEXT PRIMARY KEY,
    metadata TEXT NOT NULL,
    snapshot BLOB,
    CHECK (json_extract(metadata, '$.protocolVersion') = 2),
    CHECK (json_extract(metadata, '$.ownerGithubId') = owner)
) STRICT;

CREATE TABLE vault_revisions_v2 (
    owner TEXT NOT NULL,
    revision TEXT NOT NULL,
    parent_sha256 TEXT,
    is_delta INTEGER NOT NULL CHECK (is_delta IN (0, 1)),
    snapshot BLOB NOT NULL,
    CHECK ((is_delta = 0 AND parent_sha256 IS NULL) OR (is_delta = 1 AND parent_sha256 IS NOT NULL)),
    PRIMARY KEY (owner, revision),
    FOREIGN KEY (owner) REFERENCES vaults_v2(owner) ON DELETE CASCADE
) STRICT;

CREATE TABLE operations_v2 (
    owner TEXT NOT NULL,
    operation_id TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    receipt TEXT NOT NULL,
    committed_at INTEGER NOT NULL,
    PRIMARY KEY (owner, operation_id)
) STRICT;
CREATE INDEX operations_v2_expiry ON operations_v2(committed_at);

CREATE TABLE sessions_v2 (
    token_hash TEXT PRIMARY KEY,
    owner TEXT NOT NULL,
    auth_mode TEXT NOT NULL CHECK (auth_mode IN ('github', 'token')),
    expires_at INTEGER NOT NULL
) STRICT;
CREATE INDEX sessions_v2_expiry ON sessions_v2(expires_at);

CREATE TABLE rate_events_v2 (
    bucket TEXT NOT NULL,
    identity TEXT NOT NULL,
    occurred_at INTEGER NOT NULL
) STRICT;
CREATE INDEX rate_events_v2_lookup ON rate_events_v2(bucket, identity, occurred_at);
CREATE INDEX rate_events_v2_expiry ON rate_events_v2(occurred_at);

-- Non-content commitments prevent reuse of vault IDs, key IDs, salts, nonces, and operation IDs.
CREATE TABLE used_values_v2 (
    owner TEXT NOT NULL,
    scope TEXT NOT NULL,
    digest TEXT NOT NULL,
    PRIMARY KEY (owner, scope, digest)
) STRICT;

PRAGMA user_version = 2;
