mod pq;
mod usage;

use crate::{
    clock,
    error::{ApiError, Result},
    protocol::{self, DeleteRequest, Metadata, Receipt, Snapshot, UploadKind, WireCiphertext},
};
use axum::http::StatusCode;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::{
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::Semaphore;

#[derive(Clone)]
pub struct Store {
    connection: Arc<Mutex<Connection>>,
    jobs: Arc<Semaphore>,
}

#[derive(Clone)]
pub struct Mutation<B = Vec<u8>> {
    pub owner: String,
    pub method: String,
    pub path: String,
    pub if_match: Option<String>,
    pub operation_id: String,
    pub body: B,
}

impl<B: AsRef<[u8]>> Mutation<B> {
    pub fn new(
        owner: String,
        method: &str,
        path: &str,
        if_match: Option<String>,
        operation_id: String,
        body: B,
    ) -> Self {
        Self {
            owner,
            method: method.into(),
            path: path.into(),
            if_match,
            operation_id,
            body,
        }
    }
    fn fingerprint(&self) -> String {
        use aws_lc_rs::digest::{Context, SHA256};
        let mut digest = Context::new(&SHA256);
        let header = serde_json::to_vec(&(&self.method, &self.path, &self.if_match))
            .expect("fingerprint header");
        digest.update(&header);
        digest.update(&[0]);
        digest.update(self.body.as_ref());
        protocol::digest_hex(digest.finish())
    }
}

impl Store {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let mut db = Connection::open(path)?;
        db.busy_timeout(Duration::from_secs(10))?;
        // DELETE journal and secure_delete avoid retaining old ciphertext in WAL/free pages.
        db.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA secure_delete=ON; PRAGMA foreign_keys=ON;")?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let version: i64 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if !(0..=3).contains(&version) {
            return Err(ApiError::unavailable());
        }
        if version == 0 {
            tx.execute_batch(include_str!("../migrations/001_initial.sql"))?;
        }
        if version < 2 {
            tx.execute_batch(include_str!("../migrations/002_service_usage.sql"))?;
        }
        if version < 3 {
            tx.execute_batch(include_str!("../migrations/003_pq_vault.sql"))?;
        }
        tx.commit()?;
        Ok(Self {
            connection: Arc::new(Mutex::new(db)),
            jobs: Arc::new(Semaphore::new(8)),
        })
    }

    async fn run<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Connection) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let db = self.connection.clone();
        let job = self
            .jobs
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| ApiError::unavailable())?;
        // A cancelled HTTP response cannot cancel a partially executed transaction or free its slot.
        tokio::task::spawn_blocking(move || {
            let _job = job;
            let mut connection = db.lock().map_err(|_| ApiError::unavailable())?;
            f(&mut connection)
        })
        .await
        .map_err(|_| ApiError::unavailable())?
    }

    pub async fn health(&self) -> Result<()> {
        self.run(|db| {
            db.query_row("SELECT 1", [], |_| Ok(()))?;
            Ok(())
        })
        .await
    }

    pub async fn metadata(&self, owner: String) -> Result<Metadata> {
        self.run(move |db| read_metadata(db, &owner)).await
    }

    pub async fn download(&self, owner: String, tag: String) -> Result<Vec<u8>> {
        self.download_vault(owner, tag, OperationRoute::Vault).await
    }

    async fn download_vault(
        &self,
        owner: String,
        tag: String,
        route: OperationRoute,
    ) -> Result<Vec<u8>> {
        self.run(move |db| {
            let tx = db.transaction()?;
            let meta = read_vault_metadata(&tx, &owner, route)?;
            if tag != meta.etag() {
                return Err(ApiError::conflict("revision_conflict", &meta.revision));
            }
            if meta.state != "active" {
                return Err(ApiError::new(
                    StatusCode::NOT_FOUND,
                    if meta.state == "empty" {
                        "vault_empty"
                    } else {
                        "vault_deleted"
                    },
                ));
            }
            let query = match route {
                OperationRoute::Vault => "SELECT snapshot FROM vaults WHERE owner=?1",
                OperationRoute::Pq => "SELECT snapshot FROM pq_vaults WHERE owner=?1",
                OperationRoute::Usage => unreachable!("Usage has its own vault preconditions"),
            };
            let bytes = tx.query_row(query, [&owner], |r| r.get(0))?;
            tx.commit()?;
            Ok(bytes)
        })
        .await
    }

    pub async fn operation(&self, owner: String, id: String) -> Result<Receipt> {
        self.run(move |db| operation(db, OperationRoute::Vault, &owner, &id))
            .await
    }

    pub async fn mutate(
        &self,
        request: Mutation<impl AsRef<[u8]> + Send + 'static>,
    ) -> Result<(Receipt, bool)> {
        self.run(move |db| {
            let limit = if request.method == "PUT" {
                protocol::MAX_BODY
            } else {
                protocol::MAX_CONTROL
            };
            let body = request.body.as_ref();
            if body.len() > limit {
                return Err(ApiError::too_large());
            }
            protocol::uuid(&request.operation_id)?;
            let fingerprint = request.fingerprint();
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let now = clock::now();
            if let Some(prior) = replay(&tx, &request, &fingerprint, now)? {
                return Ok((prior.vault.ok_or_else(ApiError::unavailable)?, true));
            }
            let tag = protocol::etag(request.if_match.as_deref())?;
            let old = read_metadata(&tx, &request.owner)?;
            let timestamp = clock::wire_timestamp(now)?;
            let (meta, receipt, snapshot, salt) =
                match (request.method.as_str(), request.path.as_str()) {
                    ("PUT", "/v1/me/vault/snapshot") => {
                        let upload: Snapshot<WireCiphertext<'_>> =
                            serde_json::from_slice(body).map_err(|_| ApiError::invalid())?;
                        let (meta, receipt) = prepare_vault_upload(
                            &tx, &request, &old, tag, &upload, &timestamp, false,
                        )?;
                        (meta, receipt, Some(body), Some(upload.kdf.salt))
                    }
                    ("DELETE", "/v1/me/vault") => {
                        let delete: DeleteRequest =
                            serde_json::from_slice(body).map_err(|_| ApiError::invalid())?;
                        let (meta, receipt) =
                            prepare_delete(&request.operation_id, &old, tag, delete, timestamp)?;
                        tx.execute("DELETE FROM service_usage WHERE owner=?1", [&request.owner])?;
                        (meta, receipt, None, None)
                    }
                    _ => return Err(ApiError::invalid()),
                };
            write_vault(&tx, &meta, snapshot, salt.as_deref())?;
            write_operation(
                &tx,
                OperationRoute::Vault,
                &request.owner,
                &fingerprint,
                &receipt,
                now,
            )?;
            tx.commit()?;
            Ok((receipt, false))
        })
        .await
    }

    pub async fn issue_session(
        &self,
        owner: String,
        token_hash: String,
        expires_at: i64,
    ) -> Result<()> {
        self.run(move |db| {
            db.execute(
                "INSERT INTO sessions(token_hash,owner,expires_at) VALUES(?1,?2,?3)",
                params![token_hash, owner, expires_at],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn authenticate(&self, token_hash: String) -> Result<String> {
        self.run(move |db| {
            let row: Option<(String, i64)> = db
                .query_row(
                    "SELECT owner,expires_at FROM sessions WHERE token_hash=?1",
                    [token_hash],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            match row {
                Some((owner, expires)) if expires > clock::now() => Ok(owner),
                Some(_) => Err(ApiError::new(StatusCode::UNAUTHORIZED, "session_expired")),
                None => Err(ApiError::new(StatusCode::UNAUTHORIZED, "unauthenticated")),
            }
        })
        .await
    }

    pub async fn revoke(&self, token_hash: String) -> Result<()> {
        self.run(move |db| {
            let changed = db.execute(
                "DELETE FROM sessions WHERE token_hash=?1 AND expires_at>?2",
                params![token_hash, clock::now()],
            )?;
            if changed != 1 {
                return Err(ApiError::new(StatusCode::UNAUTHORIZED, "unauthenticated"));
            }
            Ok(())
        })
        .await
    }

    pub async fn rate(
        &self,
        bucket: &'static str,
        identity: String,
        limit: u32,
        now: i64,
    ) -> Result<()> {
        self.run(move |db| {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute("DELETE FROM rate_events WHERE occurred_at<=?1", [now - 60])?;
            let (count, earliest): (u32, Option<i64>) = tx.query_row(
                "SELECT COUNT(*),MIN(occurred_at) FROM rate_events WHERE bucket=?1 AND identity=?2",
                params![bucket, identity],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            if count >= limit {
                return Err(ApiError::limited(
                    u64::try_from(earliest.unwrap_or(now) + 60 - now).unwrap_or(60),
                ));
            }
            tx.execute(
                "INSERT INTO rate_events(bucket,identity,occurred_at) VALUES(?1,?2,?3)",
                params![bucket, identity, now],
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    pub async fn maintain(&self) -> Result<()> {
        self.run(|db| {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let now = clock::now();
            tx.execute(
                "DELETE FROM operations WHERE committed_at<?1",
                [now - protocol::RETENTION],
            )?;
            tx.execute(
                "DELETE FROM service_usage_operations WHERE committed_at<?1",
                [now - protocol::RETENTION],
            )?;
            tx.execute(
                "DELETE FROM pq_operations WHERE committed_at<?1",
                [now - protocol::RETENTION],
            )?;
            tx.execute("DELETE FROM sessions WHERE expires_at<?1", [now - 900])?;
            tx.execute("DELETE FROM rate_events WHERE occurred_at<=?1", [now - 60])?;
            tx.commit()?;
            Ok(())
        })
        .await
    }
}

fn from_db<T: serde::de::DeserializeOwned>(value: &str) -> Result<T> {
    serde_json::from_str(value).map_err(|_| ApiError::unavailable())
}
fn read_metadata(db: &Connection, owner: &str) -> Result<Metadata> {
    read_vault_metadata(db, owner, OperationRoute::Vault)
}

fn read_vault_metadata(db: &Connection, owner: &str, route: OperationRoute) -> Result<Metadata> {
    let (query, version) = match route {
        OperationRoute::Vault => ("SELECT metadata FROM vaults WHERE owner=?1", 1),
        OperationRoute::Pq => ("SELECT metadata FROM pq_vaults WHERE owner=?1", 2),
        OperationRoute::Usage => unreachable!("Usage has its own vault preconditions"),
    };
    let value: Option<String> = db.query_row(query, [owner], |r| r.get(0)).optional()?;
    value.map(|s| from_db(&s)).unwrap_or_else(|| {
        Ok(Metadata {
            protocol_version: version,
            ..Metadata::empty(owner)
        })
    })
}
fn prepare_delete(
    operation_id: &str,
    old: &Metadata,
    tag: &str,
    delete: DeleteRequest,
    timestamp: String,
) -> Result<(Metadata, Receipt)> {
    if delete.protocol_version != old.protocol_version {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "unsupported_protocol",
        ));
    }
    protocol::uuid(&delete.expected_vault_id)?;
    protocol::uuid(&delete.operation_id)?;
    protocol::revision(&delete.base_revision)?;
    if delete.operation_id != operation_id {
        return Err(ApiError::invalid());
    }
    check_cas(old, tag, &delete.base_revision)?;
    if old.state != "active" {
        return Err(state_conflict(old));
    }
    if old.vault_id.as_ref() != Some(&delete.expected_vault_id) {
        return Err(ApiError::conflict("revision_conflict", &old.revision));
    }
    let next = protocol::revision(&old.revision)?
        .checked_add(1)
        .ok_or_else(|| ApiError::conflict("revision_exhausted", &old.revision))?
        .to_string();
    let meta = Metadata {
        protocol_version: old.protocol_version,
        state: "deleted".into(),
        owner_github_id: old.owner_github_id.clone(),
        revision: next.clone(),
        vault_id: old.vault_id.clone(),
        key_id: None,
        updated_at: Some(timestamp.clone()),
        payload_schema_version: None,
        ciphertext_bytes: 0,
        ciphertext_sha256: None,
        last_operation_id: Some(operation_id.into()),
    };
    let receipt = Receipt {
        operation_id: operation_id.into(),
        status: "committed".into(),
        kind: "delete".into(),
        committed_revision: next,
        committed_at: timestamp,
        vault_id: delete.expected_vault_id,
        ciphertext_sha256: None,
    };
    Ok((meta, receipt))
}
fn check_cas(meta: &Metadata, tag: &str, base: &str) -> Result<()> {
    if tag != meta.etag() || base != meta.revision {
        return Err(ApiError::conflict("revision_conflict", &meta.revision));
    }
    Ok(())
}
fn state_conflict(meta: &Metadata) -> ApiError {
    ApiError::conflict(
        if meta.state == "deleted" {
            "vault_deleted"
        } else {
            "vault_empty"
        },
        &meta.revision,
    )
}
fn remember(
    db: &Connection,
    owner: &str,
    scope: &str,
    value: &str,
    error: &'static str,
) -> Result<()> {
    let changed = db.execute(
        "INSERT OR IGNORE INTO used_values(owner,scope,digest) VALUES(?1,?2,?3)",
        params![owner, scope, protocol::hash(value.as_bytes())],
    )?;
    if changed != 1 {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, error));
    }
    Ok(())
}
fn remember_epoch(
    db: &Connection,
    owner: &str,
    upload: &Snapshot<WireCiphertext<'_>>,
) -> Result<()> {
    remember(db, owner, "key", &upload.key_id, "invalid_crypto_header")?;
    remember(db, owner, "salt", &upload.kdf.salt, "invalid_crypto_header")
}

fn remember_nonce(db: &Connection, owner: &str, key_id: &str, nonce: &str) -> Result<()> {
    remember(
        db,
        owner,
        &format!("nonce:{key_id}"),
        nonce,
        "invalid_crypto_header",
    )
}

// Call within the same write transaction that will persist the snapshots and receipts.
fn prepare_vault_upload(
    tx: &Connection,
    request: &Mutation<impl AsRef<[u8]>>,
    old: &Metadata,
    tag: &str,
    upload: &Snapshot<WireCiphertext<'_>>,
    timestamp: &str,
    rekeys_usage: bool,
) -> Result<(Metadata, Receipt)> {
    let size = upload.validate(&request.owner)?;
    if upload.operation_id != request.operation_id {
        return Err(ApiError::invalid());
    }
    if old.state == "active"
        && upload.kind == UploadKind::Snapshot
        && old.key_id.as_ref() != Some(&upload.key_id)
    {
        return Err(ApiError::conflict("key_epoch_changed", &old.revision));
    }
    check_cas(old, tag, &upload.base_revision)?;
    match upload.kind {
        UploadKind::Create => {
            if old.state == "active" {
                return Err(ApiError::conflict("vault_exists", &old.revision));
            }
            remember(
                tx,
                &request.owner,
                "vault",
                &upload.vault_id,
                "invalid_crypto_header",
            )?;
            remember_epoch(tx, &request.owner, upload)?;
        }
        UploadKind::Snapshot | UploadKind::PasswordChange => {
            if old.state != "active" {
                return Err(state_conflict(old));
            }
            if old.vault_id.as_ref() != Some(&upload.vault_id) {
                return Err(ApiError::conflict("revision_conflict", &old.revision));
            }
            let salt: Option<String> = tx.query_row(
                "SELECT epoch_salt FROM vaults WHERE owner=?1",
                [&request.owner],
                |r| r.get(0),
            )?;
            let salt = match salt {
                Some(salt) => salt,
                None => {
                    // Backfill lazily from the original bytes on the next successful write.
                    let mut statement =
                        tx.prepare_cached("SELECT snapshot FROM vaults WHERE owner=?1")?;
                    let mut rows = statement.query([&request.owner])?;
                    let row = rows.next()?.ok_or_else(ApiError::unavailable)?;
                    let body = row
                        .get_ref(0)?
                        .as_blob()
                        .map_err(|_| ApiError::unavailable())?;
                    let prior: Snapshot<WireCiphertext<'_>> =
                        serde_json::from_slice(body).map_err(|_| ApiError::unavailable())?;
                    prior.kdf.salt
                }
            };
            if upload.kind == UploadKind::Snapshot {
                if upload.kdf.salt != salt {
                    return Err(ApiError::conflict("key_epoch_changed", &old.revision));
                }
            } else {
                if old.key_id.as_ref() == Some(&upload.key_id) || upload.kdf.salt == salt {
                    return Err(ApiError::new(
                        StatusCode::BAD_REQUEST,
                        "invalid_crypto_header",
                    ));
                }
                if !rekeys_usage && usage::has_snapshot(tx, &request.owner)? {
                    return Err(ApiError::conflict("key_epoch_changed", &old.revision));
                }
                remember_epoch(tx, &request.owner, upload)?;
            }
        }
    }
    remember_nonce(tx, &request.owner, &upload.key_id, &upload.nonce)?;
    let meta = Metadata {
        protocol_version: 1,
        state: "active".into(),
        owner_github_id: request.owner.clone(),
        revision: upload.revision.clone(),
        vault_id: Some(upload.vault_id.clone()),
        key_id: Some(upload.key_id.clone()),
        updated_at: Some(timestamp.into()),
        payload_schema_version: Some(1),
        ciphertext_bytes: size,
        ciphertext_sha256: Some(upload.ciphertext_sha256.clone()),
        last_operation_id: Some(request.operation_id.clone()),
    };
    let receipt = Receipt {
        operation_id: request.operation_id.clone(),
        status: "committed".into(),
        kind: upload.kind.as_str().into(),
        committed_revision: upload.revision.clone(),
        committed_at: timestamp.into(),
        vault_id: upload.vault_id.clone(),
        ciphertext_sha256: Some(upload.ciphertext_sha256.clone()),
    };
    Ok((meta, receipt))
}

fn write_vault(
    db: &Connection,
    meta: &Metadata,
    snapshot: Option<&[u8]>,
    salt: Option<&str>,
) -> Result<()> {
    db.execute("INSERT INTO vaults(owner, metadata, epoch_salt, snapshot) VALUES(?1,?2,?3,?4) ON CONFLICT(owner) DO UPDATE SET metadata=excluded.metadata,epoch_salt=excluded.epoch_salt,snapshot=excluded.snapshot",
        params![meta.owner_github_id, to_db(meta)?, salt, snapshot])?;
    Ok(())
}

fn to_db(value: &impl serde::Serialize) -> Result<String> {
    serde_json::to_string(value).map_err(|_| ApiError::unavailable())
}

#[derive(Clone, Copy)]
enum OperationRoute {
    Vault,
    Usage,
    Pq,
}

impl OperationRoute {
    fn table(self) -> &'static str {
        match self {
            Self::Vault => "operations",
            Self::Usage => "service_usage_operations",
            Self::Pq => "pq_operations",
        }
    }
}

fn read_operation(
    db: &Connection,
    route: OperationRoute,
    owner: &str,
    id: &str,
    now: i64,
) -> Result<Option<(String, String)>> {
    let query = format!(
        "SELECT fingerprint, receipt FROM {} WHERE owner=?1 AND operation_id=?2 AND committed_at>=?3",
        route.table()
    );
    Ok(db
        .query_row(
            &query,
            params![owner, id, now - protocol::RETENTION],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?)
}

fn operation(db: &Connection, route: OperationRoute, owner: &str, id: &str) -> Result<Receipt> {
    match read_operation(db, route, owner, id, clock::now())? {
        Some((_, receipt)) => from_db(&receipt),
        None => Err(ApiError::new(StatusCode::NOT_FOUND, "operation_not_found")),
    }
}

struct PriorReceipts {
    vault: Option<Receipt>,
    usage: Option<Receipt>,
}

fn replay(
    db: &Connection,
    request: &Mutation<impl AsRef<[u8]>>,
    fingerprint: &str,
    now: i64,
) -> Result<Option<PriorReceipts>> {
    let vault = replay_operation(db, OperationRoute::Vault, request, fingerprint, now)?;
    let usage = replay_operation(db, OperationRoute::Usage, request, fingerprint, now)?;
    Ok(if vault.is_some() || usage.is_some() {
        Some(PriorReceipts { vault, usage })
    } else {
        None
    })
}

fn replay_operation(
    db: &Connection,
    route: OperationRoute,
    request: &Mutation<impl AsRef<[u8]>>,
    fingerprint: &str,
    now: i64,
) -> Result<Option<Receipt>> {
    match read_operation(db, route, &request.owner, &request.operation_id, now)? {
        Some((original, receipt)) if original == fingerprint => Ok(Some(from_db(&receipt)?)),
        Some(_) => Err(ApiError::new(
            StatusCode::CONFLICT,
            "idempotency_key_reused",
        )),
        None => Ok(None),
    }
}

fn write_operation(
    db: &Connection,
    route: OperationRoute,
    owner: &str,
    fingerprint: &str,
    receipt: &Receipt,
    now: i64,
) -> Result<()> {
    let query = format!(
        "INSERT INTO {}(owner,operation_id,fingerprint,receipt,committed_at) VALUES(?1,?2,?3,?4,?5) ON CONFLICT(owner,operation_id) DO UPDATE SET fingerprint=excluded.fingerprint,receipt=excluded.receipt,committed_at=excluded.committed_at",
        route.table()
    );
    db.execute(
        &query,
        params![
            owner,
            receipt.operation_id,
            fingerprint,
            to_db(receipt)?,
            now
        ],
    )?;
    Ok(())
}
