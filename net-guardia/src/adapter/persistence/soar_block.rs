use rusqlite::{Error as RusqliteError, params};

use super::Database;
use crate::interface::error::Error;
use crate::interface::response::playbook_data::{ActiveBlockView, PendingUnblock};

fn active_block_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ActiveBlockView> {
    Ok(ActiveBlockView {
        id: row.get::<_, i64>(0)?,
        source_ip: row.get::<_, String>(1)?,
        playbook_id: row.get::<_, i64>(2)?,
        expires_at: row.get::<_, String>(3)?,
    })
}

impl Database {
    pub async fn count_active_soar_blocks(&self) -> Result<u32, Error> {
        self.pool
            .conn_and_then(move |conn| {
                let count: u32 = conn.query_row(
                    "SELECT COUNT(*) FROM soar_block_rules WHERE unblocked_at IS NULL AND expires_at > datetime('now')",
                    [],
                    |row| row.get(0),
                )?;
                Ok(count)
            })
            .await
    }

    pub async fn list_expired_soar_blocks(&self) -> Result<Vec<ActiveBlockView>, Error> {
        self.pool
            .conn_and_then(move |conn| {
                let mut stmt = conn.prepare(
                    "SELECT id, source_ip, playbook_id, expires_at FROM soar_block_rules WHERE expires_at <= datetime('now') AND unblocked_at IS NULL",
                )?;
                let rows = stmt
                    .query_map([], active_block_from_row)?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .await
    }

    pub async fn find_soar_block_by_id(&self, id: i64) -> Result<Option<ActiveBlockView>, Error> {
        self.pool
            .conn_and_then(move |conn| {
                let result = conn.query_row(
                    "SELECT id, source_ip, playbook_id, expires_at FROM soar_block_rules WHERE id = ?1",
                    params![id],
                    active_block_from_row,
                );
                match result {
                    Ok(block) => Ok(Some(block)),
                    Err(RusqliteError::QueryReturnedNoRows) => Ok(None),
                    Err(e) => Err(e.into()),
                }
            })
            .await
    }

    pub async fn mark_soar_block_unblocked(&self, id: i64) -> Result<(), Error> {
        self.pool
            .conn_and_then(move |conn| {
                conn.execute(
                    "UPDATE soar_block_rules SET unblocked_at = datetime('now') WHERE id = ?1",
                    params![id],
                )?;
                Ok(())
            })
            .await
    }

    pub async fn list_active_soar_blocks(&self) -> Result<Vec<ActiveBlockView>, Error> {
        self.pool
            .conn_and_then(move |conn| {
                let mut stmt = conn.prepare(
                    "SELECT id, source_ip, playbook_id, expires_at FROM soar_block_rules WHERE unblocked_at IS NULL AND expires_at > datetime('now')"
                )?;
                let rows = stmt
                    .query_map([], active_block_from_row)?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .await
    }

    pub async fn insert_pending_unblock(&self, source_ip: &str) -> Result<i64, Error> {
        let source_ip = source_ip.to_string();
        self.pool
            .conn_and_then(move |conn| {
                conn.execute(
                    "INSERT INTO pending_unblock (source_ip) VALUES (?1)",
                    params![source_ip],
                )?;
                Ok(conn.last_insert_rowid())
            })
            .await
    }

    pub async fn list_pending_unblocks(&self) -> Result<Vec<PendingUnblock>, Error> {
        self.pool
            .conn_and_then(move |conn| {
                let mut stmt = conn.prepare(
                    "SELECT id, source_ip, retry_count, exhausted_at, last_error
                     FROM pending_unblock ORDER BY id",
                )?;
                let rows = stmt.query_map([], |row| {
                    Ok(PendingUnblock {
                        id: row.get::<_, i64>(0)?,
                        source_ip: row.get::<_, String>(1)?,
                        retry_count: row.get::<_, i64>(2)?,
                        exhausted_at: row.get::<_, Option<String>>(3)?,
                        last_error: row.get::<_, Option<String>>(4)?,
                    })
                })?;
                Ok(rows.collect::<Result<Vec<_>, _>>()?)
            })
            .await
    }

    pub async fn delete_pending_unblock(&self, id: i64) -> Result<(), Error> {
        self.pool
            .conn_and_then(move |conn| {
                conn.execute("DELETE FROM pending_unblock WHERE id = ?1", params![id])?;
                Ok(())
            })
            .await
    }

    pub async fn mark_pending_unblock_exhausted(&self, id: i64, last_error: &str) -> Result<(), Error> {
        let last_error = last_error.to_string();
        self.pool
            .conn_and_then(move |conn| {
                conn.execute(
                    "UPDATE pending_unblock
                     SET exhausted_at = datetime('now'), last_error = ?2
                     WHERE id = ?1",
                    params![id, last_error],
                )?;
                Ok(())
            })
            .await
    }

    pub async fn increment_pending_unblock_retry(&self, id: i64) -> Result<(), Error> {
        self.pool
            .conn_and_then(move |conn| {
                conn.execute(
                    "UPDATE pending_unblock SET retry_count = retry_count + 1 WHERE id = ?1",
                    params![id],
                )?;
                Ok(())
            })
            .await
    }

    pub async fn commit_soar_block_to_db(
        &self,
        source_ip: &str,
        playbook_id: i64,
        expires_at: &str,
    ) -> Result<i64, Error> {
        let source_ip = source_ip.to_string();
        let expires_at = expires_at.to_string();
        self.pool
            .conn_and_then(move |conn| {
                conn.execute(
                    "INSERT INTO soar_block_rules (source_ip, playbook_id, expires_at) VALUES (?1, ?2, ?3)",
                    params![source_ip, playbook_id, expires_at],
                )?;
                Ok(conn.last_insert_rowid())
            })
            .await
    }

    pub async fn is_source_ip_held(&self, source_ip: &str) -> Result<bool, Error> {
        let source_ip = source_ip.to_string();
        self.pool
            .conn_and_then(move |conn| {
                Ok(conn.query_row(
                    "SELECT EXISTS(
                         SELECT 1 FROM acl_rules
                         WHERE direction = 'source' AND list_type = 'blacklist' AND ip_address = ?1 AND port = 0
                     ) OR EXISTS(
                         SELECT 1 FROM soar_block_rules WHERE source_ip = ?1 AND unblocked_at IS NULL
                     )",
                    params![source_ip],
                    |row| row.get(0),
                )?)
            })
            .await
    }
}
