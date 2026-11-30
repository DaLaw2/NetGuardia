use async_trait::async_trait;
use rusqlite::params;

use super::Database;
use crate::interface::error::Error;
use crate::interface::response::soar::AdminWhitelistRepo;

impl Database {
    pub async fn list_admin_whitelist(&self) -> Result<Vec<String>, Error> {
        self.pool
            .conn_and_then(move |conn| {
                let mut stmt = conn.prepare("SELECT ip FROM admin_whitelist")?;
                let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
                Ok(rows.collect::<Result<Vec<_>, _>>()?)
            })
            .await
    }

    pub async fn insert_admin_whitelist(&self, ip: &str) -> Result<(), Error> {
        let ip = ip.to_string();
        self.pool
            .conn_and_then(move |conn| {
                conn.execute("INSERT OR IGNORE INTO admin_whitelist (ip) VALUES (?1)", params![ip])?;
                Ok(())
            })
            .await
    }

    pub async fn delete_admin_whitelist(&self, ip: &str) -> Result<(), Error> {
        let ip = ip.to_string();
        self.pool
            .conn_and_then(move |conn| {
                conn.execute("DELETE FROM admin_whitelist WHERE ip = ?1", params![ip])?;
                Ok(())
            })
            .await
    }
}

#[async_trait]
impl AdminWhitelistRepo for Database {
    async fn list_admin_whitelist(&self) -> Result<Vec<String>, Error> {
        self.list_admin_whitelist().await
    }

    async fn insert_admin_whitelist(&self, ip: &str) -> Result<(), Error> {
        self.insert_admin_whitelist(ip).await
    }

    async fn delete_admin_whitelist(&self, ip: &str) -> Result<(), Error> {
        self.delete_admin_whitelist(ip).await
    }
}
