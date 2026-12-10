use super::{
    Mutation, OperationRoute, Store, check_cas, operation, prepare_delete, read_vault_metadata,
    remember, replay_operation, state_conflict, to_db, write_operation,
};
use crate::{
    clock,
    error::{ApiError, Result},
    pq::{self, Bundle, Kind},
    protocol::{self, DeleteRequest, Metadata, Receipt, WireCiphertext},
};
use axum::body::Bytes;
use rusqlite::{Connection, TransactionBehavior, params};

const ROUTE: OperationRoute = OperationRoute::Pq;

impl Store {
    pub(crate) async fn pq_metadata(&self, owner: String) -> Result<Metadata> {
        self.run(move |db| read_vault_metadata(db, &owner, ROUTE))
            .await
    }

    pub(crate) async fn pq_download(&self, owner: String, tag: String) -> Result<Vec<u8>> {
        self.download_vault(owner, tag, ROUTE).await
    }

    pub(crate) async fn pq_operation(&self, owner: String, id: String) -> Result<Receipt> {
        self.run(move |db| operation(db, ROUTE, &owner, &id)).await
    }

    pub(crate) async fn pq_mutate(&self, request: Mutation<Bytes>) -> Result<(Receipt, bool)> {
        self.run(move |db| {
            let fingerprint = request.fingerprint();
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let now = clock::now();
            if let Some(prior) = replay_operation(&tx, ROUTE, &request, &fingerprint, now)? {
                return Ok((prior, true));
            }
            let tag = pq::etag(request.if_match.as_deref())?;
            let old = read_vault_metadata(&tx, &request.owner, ROUTE)?;
            let timestamp = clock::wire_timestamp(now)?;
            let (meta, receipt, snapshot, has_usage) = if request.method == "PUT" {
                let bundle: Bundle<WireCiphertext<'_>> = serde_json::from_slice(&request.body)
                    .map_err(|_| ApiError::invalid())?;
                let (meta, receipt) = prepare_bundle(&tx, &request, &old, tag, &bundle, timestamp)?;
                (meta, receipt, Some(request.body.as_ref()), bundle.usage.is_some())
            } else {
                let delete: DeleteRequest = serde_json::from_slice(&request.body).map_err(|_| ApiError::invalid())?;
                let (meta, receipt) = prepare_delete(&request.operation_id, &old, tag, delete, timestamp)?;
                (meta, receipt, None, false)
            };
            tx.execute(
                "INSERT INTO pq_vaults(owner,metadata,snapshot,has_usage) VALUES(?1,?2,?3,?4) ON CONFLICT(owner) DO UPDATE SET metadata=excluded.metadata,snapshot=excluded.snapshot,has_usage=excluded.has_usage",
                params![request.owner, to_db(&meta)?, snapshot, has_usage],
            )?;
            write_operation(&tx, ROUTE, &request.owner, &fingerprint, &receipt, now)?;
            tx.commit()?;
            Ok((receipt, false))
        }).await
    }
}

fn prepare_bundle(
    db: &Connection,
    request: &Mutation<Bytes>,
    old: &Metadata,
    tag: &str,
    bundle: &Bundle<WireCiphertext<'_>>,
    timestamp: String,
) -> Result<(Metadata, Receipt)> {
    let size = bundle.validate(&request.owner)?;
    if bundle.operation_id != request.operation_id {
        return Err(ApiError::invalid());
    }
    if old.state == "active"
        && bundle.kind == Kind::Snapshot
        && old.key_id.as_ref() != Some(&bundle.key_id)
    {
        return Err(ApiError::conflict("key_epoch_changed", &old.revision));
    }
    check_cas(old, tag, &bundle.base_revision)?;
    if bundle.kind == Kind::Create {
        if old.state == "active" {
            return Err(ApiError::conflict("vault_exists", &old.revision));
        }
        remember(
            db,
            &request.owner,
            "pq:vault",
            &bundle.vault_id,
            "invalid_crypto_header",
        )?;
    } else {
        if old.state != "active" {
            return Err(state_conflict(old));
        }
        if old.vault_id.as_ref() != Some(&bundle.vault_id) {
            return Err(ApiError::conflict("revision_conflict", &old.revision));
        }
        if bundle.kind == Kind::KeyRotation && old.key_id.as_ref() == Some(&bundle.key_id) {
            return Err(protocol::crypto_error());
        }
        if bundle.usage.is_none() {
            let has_usage: bool = db.query_row(
                "SELECT has_usage FROM pq_vaults WHERE owner=?1",
                [&request.owner],
                |r| r.get(0),
            )?;
            if has_usage {
                return Err(ApiError::conflict("usage_required", &old.revision));
            }
        }
    }
    if bundle.kind != Kind::Snapshot {
        remember(
            db,
            &request.owner,
            "pq:key",
            &bundle.key_id,
            "invalid_crypto_header",
        )?;
    }
    let nonce_scope = format!("pq:nonce:{}", bundle.key_id);
    let owner = &request.owner;
    remember(
        db,
        owner,
        &nonce_scope,
        &bundle.snapshot.nonce,
        "invalid_crypto_header",
    )?;
    if let Some(usage) = &bundle.usage {
        remember(
            db,
            owner,
            &nonce_scope,
            &usage.nonce,
            "invalid_crypto_header",
        )?;
    }
    let meta = Metadata {
        protocol_version: 2,
        state: "active".into(),
        owner_github_id: owner.clone(),
        revision: bundle.revision.clone(),
        vault_id: Some(bundle.vault_id.clone()),
        key_id: Some(bundle.key_id.clone()),
        updated_at: Some(timestamp.clone()),
        payload_schema_version: Some(1),
        ciphertext_bytes: size,
        ciphertext_sha256: Some(bundle.snapshot.ciphertext_sha256.clone()),
        last_operation_id: Some(bundle.operation_id.clone()),
    };
    let receipt = Receipt {
        operation_id: bundle.operation_id.clone(),
        status: "committed".into(),
        kind: bundle.kind.as_str().into(),
        committed_revision: bundle.revision.clone(),
        committed_at: timestamp,
        vault_id: bundle.vault_id.clone(),
        ciphertext_sha256: Some(bundle.snapshot.ciphertext_sha256.clone()),
    };
    Ok((meta, receipt))
}
