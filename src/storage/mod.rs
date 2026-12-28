mod accounts;
mod encryption;
mod objects;

use crate::{Failure, INTERNAL, Result};
use encryption::Keys;
use rusqlite::{Connection, Transaction, TransactionBehavior};
use std::{path::Path, sync::Mutex, time::Duration};

impl From<rusqlite::Error> for Failure {
    fn from(_: rusqlite::Error) -> Self {
        INTERNAL
    }
}

pub struct Sqlite {
    connection: Mutex<Connection>,
    keys: Keys,
    quota: u64,
}
impl Sqlite {
    pub fn open(path: &Path, key: &[u8; 32], quota: u64) -> Result<Self> {
        let mut db = Connection::open(path)?;
        db.busy_timeout(Duration::from_secs(5))?;
        db.execute_batch("PRAGMA foreign_keys=ON; PRAGMA temp_store=MEMORY; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;")?;
        let keys = Keys::new(key)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let version: i64 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        let proof = keys.index("database", "key-check");
        match version {
            0 if !tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table')",
                [],
                |r| r.get::<_, bool>(0),
            )? =>
            {
                tx.execute_batch(include_str!("../../migrations/001_webdav_sync.sql"))?;
                tx.execute("INSERT INTO store_key VALUES(?)", [proof])?;
            }
            1 if tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM store_key WHERE proof=?)",
                [proof],
                |r| r.get(0),
            )? => {}
            _ => return Err(INTERNAL),
        }
        tx.commit()?;
        Ok(Self {
            connection: Mutex::new(db),
            keys,
            quota,
        })
    }
    fn transaction<T>(&self, work: impl FnOnce(&Transaction<'_>) -> Result<T>) -> Result<T> {
        let mut db = self.connection.lock().map_err(|_| INTERNAL)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let result = work(&tx)?;
        tx.commit()?;
        Ok(result)
    }
    pub fn prune(&self) -> Result<()> {
        self.transaction(|tx| {
            tx.execute_batch(
                "DELETE FROM sessions WHERE expires_at<=unixepoch();
                              DELETE FROM rate_events WHERE minute<unixepoch()/60;",
            )?;
            Ok(())
        })
    }
}
