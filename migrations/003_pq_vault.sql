-- Existing envelopes stay byte-for-byte intact. Their salt is cached on the next write.
ALTER TABLE vaults ADD COLUMN epoch_salt TEXT;

CREATE TABLE pq_vaults (
    owner TEXT PRIMARY KEY,
    metadata TEXT NOT NULL,
    snapshot BLOB,
    has_usage INTEGER NOT NULL CHECK (has_usage IN (0, 1)),
    CHECK (json_extract(metadata, '$.ownerGithubId') = owner),
    CHECK (snapshot IS NOT NULL OR has_usage = 0)
) STRICT;
CREATE TABLE pq_operations (
    owner TEXT NOT NULL,
    operation_id TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    receipt TEXT NOT NULL,
    committed_at INTEGER NOT NULL,
    PRIMARY KEY (owner, operation_id)
) STRICT;
CREATE INDEX pq_operations_expiry ON pq_operations(committed_at);
PRAGMA user_version = 3;
