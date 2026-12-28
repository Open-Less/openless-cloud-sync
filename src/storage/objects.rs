use super::{Sqlite, accounts::active};
use crate::{
    DENIED, FULL, Failure, INTERNAL, MISSING, Result,
    auth::Grant,
    digest, random,
    webdav::{Action, Conditions, Documents, Meta, Outcome, Path},
};
use axum::http::StatusCode;
use rusqlite::{OptionalExtension, Transaction, params};

const CONFLICT: Failure = Failure(StatusCode::CONFLICT);
const METHOD: Failure = Failure(StatusCode::METHOD_NOT_ALLOWED);
const PATH: u8 = 1;
const BODY: u8 = 2;
fn directory_tag() -> Result<String> {
    Ok(format!("\"{}\"", hex::encode(random::<32>()?)))
}
fn metadata(row: &rusqlite::Row<'_>, path: String) -> rusqlite::Result<Meta> {
    Ok(Meta {
        path,
        directory: row.get(0)?,
        size: row.get::<_, i64>(1)? as u64,
        tag: row.get(2)?,
        created: row.get(3)?,
        modified: row.get::<_, i64>(4)? as u64,
    })
}
impl Sqlite {
    pub(super) fn root(&self, tx: &Transaction<'_>, tenant: &str) -> Result<()> {
        let index = self.keys.index(tenant, "");
        tx.execute(
            "INSERT OR IGNORE INTO objects(tenant_id,path_key,sealed_path,size,etag)
            VALUES(?,?,?,0,?)",
            params![
                tenant,
                index,
                self.keys.seal(&index, PATH, b"")?,
                directory_tag()?
            ],
        )?;
        Ok(())
    }
    fn children(
        &self,
        tx: &Transaction<'_>,
        tenant: &str,
        index: &[u8; 32],
        items: &mut Vec<Meta>,
    ) -> Result<()> {
        let mut stmt = tx.prepare(
            "SELECT sealed_body IS NULL,size,etag,created,modified,path_key,sealed_path
            FROM objects WHERE tenant_id=? AND parent_key=? LIMIT 4096",
        )?;
        let mut rows = stmt.query(params![tenant, index])?;
        while let Some(row) = rows.next()? {
            if items.len() >= 4096 {
                return Err(FULL);
            }
            let key = row.get::<_, [u8; 32]>(5)?;
            let name = self.keys.open(&key, PATH, &row.get::<_, Vec<u8>>(6)?)?;
            let path = String::from_utf8(name).map_err(|_| INTERNAL)?;
            items.push(metadata(row, path)?);
        }
        items[1..].sort_by(|a, b| a.path.cmp(&b.path));
        Ok(())
    }
}
impl Documents for Sqlite {
    fn apply(
        &self,
        grant: Grant,
        path: Path,
        conditions: Conditions,
        action: Action,
    ) -> Result<Outcome> {
        self.transaction(|tx| {
            active(tx, &grant)?;
            self.apply_in_transaction(tx, &grant.tenant, path, conditions, action)
        })
    }
}

impl Sqlite {
    fn apply_in_transaction(
        &self,
        tx: &Transaction<'_>,
        tenant: &str,
        path: Path,
        conditions: Conditions,
        action: Action,
    ) -> Result<Outcome> {
        let name = &path.relative;
        let key = self.keys.index(tenant, name);
        let parent = self
            .keys
            .index(tenant, name.rsplit_once('/').map_or("", |(p, _)| p));
        let current = tx
            .query_row(
                "SELECT sealed_body IS NULL,size,etag,created,modified
                FROM objects WHERE tenant_id=? AND path_key=?",
                params![tenant, key],
                |r| metadata(r, name.clone()),
            )
            .optional()?;
        if path.trailing && current.as_ref().is_some_and(|m| !m.directory) {
            return Err(MISSING);
        }
        if !conditions.check(&action, current.as_ref())? {
            return Ok(Outcome::Unchanged(current.ok_or(MISSING)?.tag));
        }
        let outcome = match action {
            Action::Read { head } => {
                let meta = current.ok_or(MISSING)?;
                if meta.directory {
                    return Err(METHOD);
                }
                let body = if head {
                    Vec::new()
                } else {
                    let sealed: Vec<u8> = tx.query_row(
                        "SELECT sealed_body FROM objects
                            WHERE tenant_id=? AND path_key=?",
                        params![tenant, key],
                        |r| r.get(0),
                    )?;
                    self.keys.open(&key, BODY, &sealed)?
                };
                return Ok(Outcome::Object {
                    tag: meta.tag,
                    size: meta.size,
                    body,
                });
            }
            Action::List { children } => {
                let mut items = vec![current.ok_or(MISSING)?];
                if children && items[0].directory {
                    self.children(tx, tenant, &key, &mut items)?
                }
                return Ok(Outcome::Entries(items));
            }
            Action::Delete => {
                let meta = current.ok_or(MISSING)?;
                if name.is_empty()
                    || (meta.directory
                        && tx.query_row(
                            "SELECT EXISTS(SELECT 1 FROM objects
                            WHERE tenant_id=? AND parent_key=?)",
                            params![tenant, key],
                            |r| r.get::<_, bool>(0),
                        )?)
                {
                    return Err(DENIED);
                }
                tx.execute(
                    "DELETE FROM objects WHERE tenant_id=? AND path_key=?",
                    params![tenant, key],
                )?;
                Outcome::Deleted
            }
            Action::Mkcol | Action::Put(_) => {
                if current
                    .as_ref()
                    .is_some_and(|m| m.directory || matches!(action, Action::Mkcol))
                {
                    return Err(METHOD);
                }
                if !tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM objects WHERE tenant_id=?
                        AND path_key=? AND sealed_body IS NULL)",
                    params![tenant, parent],
                    |r| r.get::<_, bool>(0),
                )? {
                    return Err(CONFLICT);
                }
                let (tag, size, body) = if let Action::Put(bytes) = action {
                    if path.trailing {
                        return Err(CONFLICT);
                    }
                    let used: u64 = tx.query_row(
                        "SELECT coalesce(sum(size),0) FROM objects
                            WHERE tenant_id=?",
                        [tenant],
                        |r| r.get::<_, i64>(0),
                    )? as u64;
                    let size = bytes.len() as u64;
                    if used - current.as_ref().map_or(0, |m| m.size) + size > self.quota {
                        return Err(FULL);
                    }
                    (
                        format!("\"{}\"", hex::encode(digest(&bytes))),
                        size,
                        Some(self.keys.seal(&key, BODY, &bytes)?),
                    )
                } else {
                    (directory_tag()?, 0, None)
                };
                tx.execute("INSERT INTO objects(tenant_id,path_key,parent_key,sealed_path,sealed_body,size,etag)
                        VALUES(?,?,?,?,?,?,?) ON CONFLICT(tenant_id,path_key) DO UPDATE SET
                        sealed_body=excluded.sealed_body,size=excluded.size,etag=excluded.etag,modified=unixepoch()",
                        params![tenant,key,parent,self.keys.seal(&key,PATH,name.as_bytes())?,body,size as i64,tag])?;
                Outcome::Written {
                    created: current.is_none(),
                    tag,
                }
            }
        };
        tx.execute(
            "UPDATE objects SET modified=unixepoch(),etag=?
                WHERE tenant_id=? AND path_key=?",
            params![directory_tag()?, tenant, parent],
        )?;
        Ok(outcome)
    }
}
