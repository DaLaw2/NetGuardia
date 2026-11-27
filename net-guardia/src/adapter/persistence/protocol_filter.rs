use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;

use async_trait::async_trait;
use net_guardia_abi::model::http_method::HttpMethod;
use rusqlite::params;

use super::Database;
use crate::common::error::database::DatabaseError;
use crate::domain::data_plane::protocol_filter::{ProtocolFilterSnapshot, SshIpList};
use crate::interface::data_plane::protocol_filter_repo::ProtocolFilterRepo;
use crate::interface::error::Error;

const SSH_WHITE_LIST_MODE_ID: i64 = 1;

#[async_trait]
impl ProtocolFilterRepo for Database {
    async fn load_protocol_filters(&self) -> Result<ProtocolFilterSnapshot, Error> {
        self.pool
            .conn_and_then(move |conn| {
                let mut stmt = conn.prepare("SELECT address, methods FROM protocol_http_services")?;
                let http_rows = stmt
                    .query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, u16>(1)?)))?
                    .collect::<Result<Vec<_>, _>>()?;
                let mut stmt = conn.prepare("SELECT address FROM protocol_ssh_services")?;
                let ssh_service_rows = stmt
                    .query_map([], |row| row.get::<_, String>(0))?
                    .collect::<Result<Vec<_>, _>>()?;
                let mut stmt = conn.prepare("SELECT list, ip FROM protocol_ssh_ip_lists")?;
                let ssh_ip_rows = stmt
                    .query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)))?
                    .collect::<Result<Vec<_>, _>>()?;
                let enabled: Option<bool> = conn
                    .query_row(
                        "SELECT enabled FROM protocol_ssh_white_list_mode WHERE id = ?1",
                        params![SSH_WHITE_LIST_MODE_ID],
                        |row| row.get(0),
                    )
                    .map(Some)
                    .or_else(|err| match err {
                        rusqlite::Error::QueryReturnedNoRows => Ok(None),
                        other => Err(other),
                    })?;

                let mut snapshot = ProtocolFilterSnapshot {
                    ssh_white_list_enabled: enabled.unwrap_or(false),
                    ..Default::default()
                };
                for (address, bitmap) in http_rows {
                    let address = parse_persisted("protocol_http_services", "address", &address)?;
                    snapshot
                        .http_services
                        .push((address, HttpMethod::convert_from_bitmap(bitmap)));
                }
                for address in ssh_service_rows {
                    snapshot
                        .ssh_services
                        .push(parse_persisted("protocol_ssh_services", "address", &address)?);
                }
                for (list, ip) in ssh_ip_rows {
                    let list = SshIpList::parse(&list).ok_or_else(|| {
                        DatabaseError::PersistedValueInvalid("protocol_ssh_ip_lists", "list", list.clone())
                    })?;
                    snapshot
                        .ssh_ips
                        .push((list, parse_persisted::<IpAddr>("protocol_ssh_ip_lists", "ip", &ip)?));
                }
                Ok(snapshot)
            })
            .await
    }

    async fn save_http_service(&self, address: SocketAddr, methods: Vec<HttpMethod>) -> Result<(), Error> {
        let bitmap = HttpMethod::convert_to_bitmap(methods);
        self.pool
            .conn_and_then(move |conn| {
                conn.execute(
                    "INSERT OR REPLACE INTO protocol_http_services (address, methods) VALUES (?1, ?2)",
                    params![address.to_string(), bitmap],
                )?;
                Ok(())
            })
            .await
    }

    async fn delete_http_service(&self, address: SocketAddr) -> Result<(), Error> {
        self.pool
            .conn_and_then(move |conn| {
                conn.execute(
                    "DELETE FROM protocol_http_services WHERE address = ?1",
                    params![address.to_string()],
                )?;
                Ok(())
            })
            .await
    }

    async fn insert_ssh_service(&self, address: SocketAddr) -> Result<(), Error> {
        self.pool
            .conn_and_then(move |conn| {
                conn.execute(
                    "INSERT OR IGNORE INTO protocol_ssh_services (address) VALUES (?1)",
                    params![address.to_string()],
                )?;
                Ok(())
            })
            .await
    }

    async fn delete_ssh_service(&self, address: SocketAddr) -> Result<(), Error> {
        self.pool
            .conn_and_then(move |conn| {
                conn.execute(
                    "DELETE FROM protocol_ssh_services WHERE address = ?1",
                    params![address.to_string()],
                )?;
                Ok(())
            })
            .await
    }

    async fn insert_ssh_ip(&self, list: SshIpList, ip: IpAddr) -> Result<(), Error> {
        self.pool
            .conn_and_then(move |conn| {
                conn.execute(
                    "INSERT OR IGNORE INTO protocol_ssh_ip_lists (list, ip) VALUES (?1, ?2)",
                    params![list.as_str(), ip.to_string()],
                )?;
                Ok(())
            })
            .await
    }

    async fn delete_ssh_ip(&self, list: SshIpList, ip: IpAddr) -> Result<(), Error> {
        self.pool
            .conn_and_then(move |conn| {
                conn.execute(
                    "DELETE FROM protocol_ssh_ip_lists WHERE list = ?1 AND ip = ?2",
                    params![list.as_str(), ip.to_string()],
                )?;
                Ok(())
            })
            .await
    }

    async fn set_ssh_white_list_enabled(&self, enabled: bool) -> Result<(), Error> {
        self.pool
            .conn_and_then(move |conn| {
                conn.execute(
                    "INSERT OR REPLACE INTO protocol_ssh_white_list_mode (id, enabled) VALUES (?1, ?2)",
                    params![SSH_WHITE_LIST_MODE_ID, enabled],
                )?;
                Ok(())
            })
            .await
    }
}

fn parse_persisted<T: FromStr>(table: &'static str, column: &'static str, value: &str) -> Result<T, Error> {
    value
        .parse()
        .map_err(|_| DatabaseError::PersistedValueInvalid(table, column, value.to_string()).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn test_db() -> Database {
        Database::new(":memory:").await.expect("create test database")
    }

    #[tokio::test]
    async fn protocol_filters_round_trip() {
        let db = test_db().await;
        let http: SocketAddr = "10.0.0.1:80".parse().expect("socket");
        let ssh: SocketAddr = "[2001:db8::1]:22".parse().expect("socket");
        let allowed: IpAddr = "192.0.2.7".parse().expect("ip");

        db.save_http_service(http, vec![HttpMethod::GET, HttpMethod::POST])
            .await
            .expect("save http");
        db.insert_ssh_service(ssh).await.expect("insert ssh");
        db.insert_ssh_ip(SshIpList::WhiteList, allowed)
            .await
            .expect("insert ip");
        db.set_ssh_white_list_enabled(true).await.expect("enable");

        let snapshot = db.load_protocol_filters().await.expect("load");

        assert_eq!(
            snapshot.http_services,
            vec![(http, vec![HttpMethod::GET, HttpMethod::POST])]
        );
        assert_eq!(snapshot.ssh_services, vec![ssh]);
        assert_eq!(snapshot.ssh_ips, vec![(SshIpList::WhiteList, allowed)]);
        assert!(snapshot.ssh_white_list_enabled);
    }

    #[tokio::test]
    async fn deletes_remove_persisted_rules() {
        let db = test_db().await;
        let http: SocketAddr = "10.0.0.1:80".parse().expect("socket");
        let blocked: IpAddr = "192.0.2.8".parse().expect("ip");

        db.save_http_service(http, vec![HttpMethod::GET])
            .await
            .expect("save http");
        db.insert_ssh_ip(SshIpList::BlackList, blocked)
            .await
            .expect("insert ip");
        db.delete_http_service(http).await.expect("delete http");
        db.delete_ssh_ip(SshIpList::BlackList, blocked)
            .await
            .expect("delete ip");

        let snapshot = db.load_protocol_filters().await.expect("load");

        assert!(snapshot.http_services.is_empty());
        assert!(snapshot.ssh_ips.is_empty());
        assert!(!snapshot.ssh_white_list_enabled);
    }
}
