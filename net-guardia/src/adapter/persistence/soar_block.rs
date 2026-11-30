use rusqlite::{Error as RusqliteError, params};

use super::Database;
use crate::interface::error::Error;
use crate::interface::response::playbook_data::ActiveBlockView;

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
}
