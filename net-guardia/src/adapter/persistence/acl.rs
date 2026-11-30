use async_trait::async_trait;
use rusqlite::Error as RusqliteError;
use rusqlite::types::Type;
use rusqlite::{OptionalExtension, params};

use super::Database;
use crate::common::error::database::DatabaseError;
use crate::domain::data_plane::acl_rule::AclRuleView;
use crate::domain::data_plane::direction::FlowDirection;
use crate::domain::data_plane::ip_version::IpVersion;
use crate::domain::data_plane::list_type::ListType;
use crate::interface::data_plane::acl::{AclPolicyRecords, AclRepo};
use crate::interface::error::Error;

impl Database {
    pub async fn insert_operator_acl_rule(&self, rule: &AclRuleView) -> Result<bool, Error> {
        let (ip_version, direction, list_type, ip_address, port) = acl_rule_params(rule);
        self.pool
            .conn_and_then(move |conn| {
                let inserted = conn.execute(
                    "INSERT OR IGNORE INTO acl_rules (ip_version, direction, list_type, ip_address, port) VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![ip_version, direction, list_type, ip_address, port],
                )?;
                Ok(inserted > 0)
            })
            .await
    }

    pub async fn delete_operator_acl_rule(&self, rule: &AclRuleView) -> Result<bool, Error> {
        let (ip_version, direction, list_type, ip_address, port) = acl_rule_params(rule);
        self.pool
            .conn_and_then(move |conn| {
                let deleted = conn.execute(
                    "DELETE FROM acl_rules WHERE ip_version = ?1 AND direction = ?2 AND list_type = ?3 AND ip_address = ?4 AND port = ?5",
                    params![ip_version, direction, list_type, ip_address, port],
                )?;
                Ok(deleted > 0)
            })
            .await
    }

    pub async fn list_acl_rules(&self) -> Result<Vec<AclRuleView>, Error> {
        self.pool
            .conn_and_then(move |conn| {
                let mut stmt =
                    conn.prepare("SELECT ip_version, direction, list_type, ip_address, port FROM acl_rules")?;
                let rows = stmt.query_map([], |row| {
                    let raw_ip_version = row.get::<_, u8>(0)?;
                    Ok(AclRuleView {
                        ip_version: IpVersion::try_from(raw_ip_version).map_err(|_| {
                            RusqliteError::FromSqlConversionFailure(
                                0,
                                Type::Integer,
                                Box::new(DatabaseError::PersistedValueInvalid(
                                    "acl_rules",
                                    "ip_version",
                                    raw_ip_version.to_string(),
                                )),
                            )
                        })?,
                        direction: decode_acl_direction(row.get::<_, String>(1)?)?,
                        list_type: decode_acl_list_type(row.get::<_, String>(2)?)?,
                        ip_address: row.get(3)?,
                        port: decode_acl_port(row.get::<_, i64>(4)?)?,
                    })
                })?;
                Ok(rows.collect::<Result<Vec<_>, _>>()?)
            })
            .await
    }

    pub async fn list_unreleased_soar_block_ips(&self) -> Result<Vec<String>, Error> {
        self.pool
            .conn_and_then(move |conn| {
                let mut stmt = conn.prepare("SELECT source_ip FROM soar_block_rules WHERE unblocked_at IS NULL")?;
                let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
                Ok(rows.collect::<Result<Vec<_>, _>>()?)
            })
            .await
    }

    pub async fn insert_soar_block(&self, source_ip: &str, playbook_id: i64, expires_at: &str) -> Result<i64, Error> {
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

    pub async fn delete_soar_block(&self, id: i64) -> Result<(), Error> {
        self.pool
            .conn_and_then(move |conn| {
                conn.execute("DELETE FROM soar_block_rules WHERE id = ?1", params![id])?;
                Ok(())
            })
            .await
    }

    pub async fn release_soar_block(&self, id: i64) -> Result<Option<String>, Error> {
        self.pool
            .conn_and_then(move |conn| {
                let released = conn
                    .query_row(
                        "UPDATE soar_block_rules SET unblocked_at = datetime('now')
                         WHERE id = ?1 AND unblocked_at IS NULL
                         RETURNING source_ip",
                        params![id],
                        |row| row.get::<_, String>(0),
                    )
                    .optional()?;
                Ok(released)
            })
            .await
    }

    pub async fn reactivate_soar_block(&self, id: i64) -> Result<(), Error> {
        self.pool
            .conn_and_then(move |conn| {
                conn.execute(
                    "UPDATE soar_block_rules SET unblocked_at = NULL WHERE id = ?1",
                    params![id],
                )?;
                Ok(())
            })
            .await
    }
}

fn acl_rule_params(rule: &AclRuleView) -> (u8, &'static str, &'static str, String, i64) {
    (
        rule.ip_version.as_u8(),
        rule.direction.as_str(),
        rule.list_type.as_str(),
        rule.ip_address.clone(),
        i64::from(rule.port),
    )
}

fn decode_acl_port(raw_port: i64) -> Result<u16, RusqliteError> {
    u16::try_from(raw_port).map_err(|_| {
        RusqliteError::FromSqlConversionFailure(
            4,
            Type::Integer,
            Box::new(DatabaseError::PersistedValueInvalid(
                "acl_rules",
                "port",
                raw_port.to_string(),
            )),
        )
    })
}

fn decode_acl_direction(raw_direction: String) -> Result<FlowDirection, RusqliteError> {
    raw_direction.parse::<FlowDirection>().map_err(|_| {
        RusqliteError::FromSqlConversionFailure(
            1,
            Type::Text,
            Box::new(DatabaseError::PersistedValueInvalid(
                "acl_rules",
                "direction",
                raw_direction,
            )),
        )
    })
}

fn decode_acl_list_type(raw_list_type: String) -> Result<ListType, RusqliteError> {
    raw_list_type.parse::<ListType>().map_err(|_| {
        RusqliteError::FromSqlConversionFailure(
            2,
            Type::Text,
            Box::new(DatabaseError::PersistedValueInvalid(
                "acl_rules",
                "list_type",
                raw_list_type,
            )),
        )
    })
}

#[async_trait]
impl AclRepo for Database {
    async fn load_acl_policy(&self) -> Result<AclPolicyRecords, Error> {
        Ok(AclPolicyRecords {
            operator_rules: self.list_acl_rules().await?,
            soar_block_ips: self.list_unreleased_soar_block_ips().await?,
        })
    }

    async fn insert_operator_acl_rule(&self, rule: &AclRuleView) -> Result<bool, Error> {
        self.insert_operator_acl_rule(rule).await
    }

    async fn delete_operator_acl_rule(&self, rule: &AclRuleView) -> Result<bool, Error> {
        self.delete_operator_acl_rule(rule).await
    }

    async fn insert_soar_block(&self, source_ip: &str, playbook_id: i64, expires_at: &str) -> Result<i64, Error> {
        self.insert_soar_block(source_ip, playbook_id, expires_at).await
    }

    async fn delete_soar_block(&self, id: i64) -> Result<(), Error> {
        self.delete_soar_block(id).await
    }

    async fn release_soar_block(&self, id: i64) -> Result<Option<String>, Error> {
        self.release_soar_block(id).await
    }

    async fn reactivate_soar_block(&self, id: i64) -> Result<(), Error> {
        self.reactivate_soar_block(id).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SOURCE_IP: &str = "198.51.100.42";
    const ACTIVE_UNTIL: &str = "2999-01-01 00:00:00";

    fn operator_rule(port: u16) -> AclRuleView {
        AclRuleView {
            ip_version: IpVersion::V4,
            direction: FlowDirection::Source,
            list_type: ListType::Black,
            ip_address: SOURCE_IP.to_string(),
            port,
        }
    }

    #[test]
    fn decode_acl_port_rejects_out_of_range_values() {
        assert!(decode_acl_port(-1).is_err());
        assert!(decode_acl_port(65_536).is_err());
    }

    #[test]
    fn decode_acl_port_accepts_valid_bounds() {
        assert_eq!(decode_acl_port(0).unwrap(), 0);
        assert_eq!(decode_acl_port(65_535).unwrap(), u16::MAX);
    }

    #[tokio::test]
    async fn soar_blocks_never_write_operator_rules() {
        let db = Database::new(":memory:").await.expect("database");
        db.insert_operator_acl_rule(&operator_rule(443))
            .await
            .expect("operator rule");
        let block = db
            .insert_soar_block(SOURCE_IP, 1, ACTIVE_UNTIL)
            .await
            .expect("soar block");

        let records = AclRepo::load_acl_policy(&db).await.expect("policy");
        assert_eq!(records.operator_rules, vec![operator_rule(443)]);
        assert_eq!(records.soar_block_ips, vec![SOURCE_IP.to_string()]);

        assert_eq!(
            db.release_soar_block(block).await.expect("release"),
            Some(SOURCE_IP.to_string())
        );
        assert_eq!(db.release_soar_block(block).await.expect("second release"), None);
        let records = AclRepo::load_acl_policy(&db).await.expect("policy after release");
        assert_eq!(records.operator_rules, vec![operator_rule(443)]);
        assert!(records.soar_block_ips.is_empty());

        db.reactivate_soar_block(block).await.expect("reactivate");
        let records = AclRepo::load_acl_policy(&db).await.expect("policy after reactivate");
        assert_eq!(records.soar_block_ips, vec![SOURCE_IP.to_string()]);
    }

    #[tokio::test]
    async fn operator_rule_insert_and_delete_report_changes() {
        let db = Database::new(":memory:").await.expect("database");

        assert!(db.insert_operator_acl_rule(&operator_rule(0)).await.expect("insert"));
        assert!(
            !db.insert_operator_acl_rule(&operator_rule(0))
                .await
                .expect("duplicate insert")
        );
        assert!(db.delete_operator_acl_rule(&operator_rule(0)).await.expect("delete"));
        assert!(
            !db.delete_operator_acl_rule(&operator_rule(0))
                .await
                .expect("missing delete")
        );
    }
}
