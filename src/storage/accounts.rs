use super::Sqlite;
use crate::{
    DENIED, Failure, MISSING, Result, UNAUTHORIZED,
    auth::{Accounts, Grant, Session},
    random,
};
use axum::http::StatusCode;
use rusqlite::{OptionalExtension, Transaction, params};

pub(super) fn active(tx: &Transaction<'_>, grant: &Grant) -> Result<()> {
    if let Some(id) = &grant.session
        && !tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM sessions WHERE session_id=? AND tenant_id=?
                AND expires_at>unixepoch())",
            params![id, grant.tenant],
            |r| r.get::<_, bool>(0),
        )?
    {
        return Err(UNAUTHORIZED);
    }
    Ok(())
}

impl Accounts for Sqlite {
    fn issue(&self, github_id: i64, session: &Session, hash: [u8; 32]) -> Result<String> {
        self.transaction(|tx| {
            tx.execute(
                "INSERT INTO tenants(github_user_id,tenant_id) VALUES(?,?)
                ON CONFLICT(github_user_id) DO NOTHING",
                params![github_id, hex::encode(random::<16>()?)],
            )?;
            let tenant: String = tx.query_row(
                "SELECT tenant_id FROM tenants
                WHERE github_user_id=?",
                [github_id],
                |r| r.get(0),
            )?;
            self.root(tx, &tenant)?;
            tx.execute(
                "INSERT INTO sessions VALUES(?,?,?,?,?)",
                params![
                    session.session_id,
                    tenant,
                    hash,
                    session.created_at,
                    session.expires_at
                ],
            )?;
            Ok(tenant)
        })
    }
    fn provision_static(&self, tenant: &str) -> Result<()> {
        self.transaction(|tx| {
            tx.execute(
                "INSERT OR IGNORE INTO tenants(tenant_id) VALUES(?)",
                [tenant],
            )?;
            if !tx.query_row(
                "SELECT github_user_id IS NULL FROM tenants WHERE tenant_id=?",
                [tenant],
                |r| r.get::<_, bool>(0),
            )? {
                return Err(DENIED);
            }
            self.root(tx, tenant)
        })
    }
    fn authenticate(&self, hash: [u8; 32]) -> Result<Grant> {
        self.transaction(|tx| {
            tx.query_row(
                "SELECT tenant_id,session_id FROM sessions
             WHERE token_hash=? AND expires_at>unixepoch()",
                [hash],
                |r| {
                    Ok(Grant {
                        tenant: r.get(0)?,
                        session: r.get(1)?,
                    })
                },
            )
            .optional()?
            .ok_or(UNAUTHORIZED)
        })
    }
    fn sessions(&self, grant: &Grant) -> Result<Vec<Session>> {
        self.transaction(|tx| {
            active(tx, grant)?;
            let mut query = tx.prepare(
                "SELECT session_id,created_at,expires_at FROM sessions
                WHERE tenant_id=?
                AND expires_at>unixepoch()
                ORDER BY created_at,session_id",
            )?;
            Ok(query
                .query_map([&grant.tenant], |r| {
                    Ok(Session {
                        session_id: r.get(0)?,
                        created_at: r.get(1)?,
                        expires_at: r.get(2)?,
                    })
                })?
                .collect::<rusqlite::Result<_>>()?)
        })
    }
    fn revoke(&self, grant: &Grant, id: &str) -> Result<()> {
        self.transaction(|tx| {
            active(tx, grant)?;
            let owner: String = tx
                .query_row(
                    "SELECT tenant_id FROM sessions WHERE session_id=?",
                    [id],
                    |r| r.get(0),
                )
                .optional()?
                .ok_or(MISSING)?;
            if owner != grant.tenant {
                return Err(DENIED);
            }
            tx.execute("DELETE FROM sessions WHERE session_id=?", [id])?;
            Ok(())
        })
    }
    fn rate(&self, bucket: &str, limit: u32) -> Result<()> {
        self.transaction(|tx| {
            let changed = tx.execute(
                "INSERT INTO rate_events VALUES(?,unixepoch()/60,1)
                ON CONFLICT(minute,bucket) DO UPDATE SET hits=hits+1 WHERE hits<?",
                params![bucket, limit],
            )?;
            if changed == 0 {
                return Err(Failure(StatusCode::TOO_MANY_REQUESTS));
            }
            Ok(())
        })
    }
}
