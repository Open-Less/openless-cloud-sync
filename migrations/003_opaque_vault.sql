CREATE TABLE opaque_operations (
    owner TEXT NOT NULL,
    operation_id TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    receipt TEXT NOT NULL,
    committed_at INTEGER NOT NULL,
    PRIMARY KEY (owner, operation_id)
) STRICT;
CREATE INDEX opaque_operations_expiry ON opaque_operations(committed_at);

CREATE TABLE legacy_vault_salts (
    owner TEXT PRIMARY KEY REFERENCES vaults(owner) ON DELETE CASCADE,
    salt TEXT NOT NULL
) STRICT;
PRAGMA user_version = 3;
