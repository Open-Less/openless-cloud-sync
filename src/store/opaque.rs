use super::{
    Mutation, OperationRoute, Store, check_cas, operation, read_metadata, remember, replay,
    require_protocol, state_conflict, usage::read_usage, write_operation, write_vault,
};
use crate::{
    clock,
    error::{ApiError, Result},
    opaque::{HEADER_BYTES, Kind, MAX_BODY, Upload},
    protocol::{self, Metadata, Receipt},
};
use aws_lc_rs::digest::{SHA256, digest};
use rusqlite::TransactionBehavior;

impl Store {
    pub(crate) async fn opaque_metadata(&self, owner: String) -> Result<Metadata> {
        self.run(move |db| read_metadata(db, &owner)).await
    }

    pub(crate) async fn opaque_operation(&self, owner: String, id: String) -> Result<Receipt> {
        self.run(move |db| operation(db, OperationRoute::Opaque, &owner, &id))
            .await
    }

    pub(crate) async fn opaque_mutate(
        &self,
        request: Mutation<impl AsRef<[u8]> + Send + 'static>,
    ) -> Result<(Receipt, bool)> {
        self.run(move |db| {
            let body = request.body.as_ref();
            if body.len() > MAX_BODY {
                return Err(ApiError::too_large());
            }
            // The fixed header and blob digest commit to the exact HTTP body without hashing
            // the large blob twice. This fingerprint is specific to V2 snapshot PUTs.
            let (header, blob) = body.split_at(body.len().min(HEADER_BYTES));
            let blob_digest = digest(&SHA256, blob);
            let fingerprint = request.fingerprint_parts(&[b"OLS2\0", header, blob_digest.as_ref()]);
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let now = clock::now();
            if let Some(prior) = replay(&tx, &request, &fingerprint, now)? {
                return Ok((prior.opaque.ok_or_else(ApiError::unavailable)?, true));
            }
            let tag = protocol::etag(request.if_match.as_deref())?;
            let upload = Upload::read(body, &request.owner, &request.operation_id)?;
            let old = read_metadata(&tx, &request.owner)?;
            check_cas(&old, tag, &upload.base)?;
            if upload.kind == Kind::Create {
                if old.state == "active" {
                    return Err(ApiError::conflict("vault_exists", &old.revision));
                }
                remember(
                    &tx,
                    &request.owner,
                    "vault",
                    &upload.vault,
                    "invalid_crypto_header",
                )?;
            } else {
                require_protocol(&old, if upload.kind == Kind::Upgrade { 1 } else { 2 })?;
                if old.state != "active" {
                    return Err(state_conflict(&old));
                }
                if old.vault_id.as_ref() != Some(&upload.vault) {
                    return Err(ApiError::conflict("revision_conflict", &old.revision));
                }
            }
            if upload.kind == Kind::Snapshot {
                if old.key_id.as_ref() != Some(&upload.key) {
                    return Err(ApiError::conflict("key_epoch_changed", &old.revision));
                }
            } else {
                if old.key_id.as_ref() == Some(&upload.key) {
                    return Err(protocol::crypto_error());
                }
                remember(
                    &tx,
                    &request.owner,
                    "key",
                    &upload.key,
                    "invalid_crypto_header",
                )?;
            }
            if upload.kind == Kind::Upgrade {
                let usage = read_usage(&tx, &old)?;
                if digest(&SHA256, usage.etag().as_bytes()).as_ref() != upload.legacy_usage_digest {
                    return Err(ApiError::conflict("revision_conflict", &usage.revision));
                }
                tx.execute("DELETE FROM service_usage WHERE owner=?1", [&request.owner])?;
                tx.execute(
                    "DELETE FROM legacy_vault_salts WHERE owner=?1",
                    [&request.owner],
                )?;
            }
            let timestamp = clock::wire_timestamp(now)?;
            let sha256 = protocol::hex_digest(blob_digest);
            let meta = Metadata {
                protocol_version: 2,
                state: "active".into(),
                owner_github_id: request.owner.clone(),
                revision: upload.revision.clone(),
                vault_id: Some(upload.vault.clone()),
                key_id: Some(upload.key),
                updated_at: Some(timestamp.clone()),
                payload_schema_version: None,
                ciphertext_bytes: upload.blob.len(),
                ciphertext_sha256: Some(sha256.clone()),
                last_operation_id: Some(request.operation_id.clone()),
            };
            let receipt = Receipt {
                operation_id: request.operation_id.clone(),
                status: "committed".into(),
                kind: upload.kind.as_str().into(),
                committed_revision: upload.revision,
                committed_at: timestamp,
                vault_id: upload.vault,
                ciphertext_sha256: Some(sha256),
            };
            write_vault(&tx, &meta, Some(body))?;
            write_operation(
                &tx,
                OperationRoute::Opaque,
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
}
