use std::net::IpAddr;
use std::sync::Arc;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use macros::log;
use tokio::sync::Mutex;

use crate::common::log::data_plane::DataPlaneLog;
use crate::domain::common::config::AppConfig;
use crate::domain::data_plane::acl_policy::{AclEntry, AclKey, AclPolicy};
use crate::domain::data_plane::acl_rule::AclRuleView;
use crate::domain::data_plane::error::EbpfError;
use crate::domain::data_plane::ip_version::IpVersion;
use crate::interface::data_plane::access_control_admin::AccessControlAdminPort;
use crate::interface::data_plane::acl::AclRepo;
use crate::interface::data_plane::soar_block::SoarBlockPort;
use crate::interface::error::Error;

/// Single writer of the eBPF ACL maps. Every change is committed to the database first, then the
/// affected entry is re-derived from all owners' contributions and written to the map; when the map
/// write fails the database change is compensated so both stay consistent.
pub struct AclPolicyOwner {
    repo: Arc<dyn AclRepo>,
    access_control: Arc<dyn AccessControlAdminPort>,
    config: Arc<ArcSwap<AppConfig>>,
    /// Serializes load-check-commit-project across operator and SOAR writers. The sequence spans
    /// async database I/O and a map write that must observe the committed state, so an atomic
    /// cannot express it; an actor would need its own supervised task for a low-rate write path.
    write_lock: Mutex<()>,
}

impl AclPolicyOwner {
    pub fn new(
        repo: Arc<dyn AclRepo>,
        access_control: Arc<dyn AccessControlAdminPort>,
        config: Arc<ArcSwap<AppConfig>>,
    ) -> Self {
        Self {
            repo,
            access_control,
            config,
            write_lock: Mutex::new(()),
        }
    }

    pub fn access_control(&self) -> &dyn AccessControlAdminPort {
        self.access_control.as_ref()
    }

    /// Rebuilds every ACL map entry from the database. Returns whether all of
    /// them, operator rules and active SOAR blocks alike, reached the maps.
    pub async fn restore(&self) -> bool {
        let _guard = self.write_lock.lock().await;
        let policy = match self.load_policy().await {
            Ok(policy) => policy,
            Err(e) => {
                log!(DataPlaneLog::AclPolicyLoadFailed(e.to_string()));
                return false;
            }
        };
        let mut restored = 0usize;
        let mut complete = true;
        for (key, entry) in policy.entries() {
            match self.access_control.write_entry(&key, Some(&entry)) {
                Ok(()) => restored += 1,
                Err(e) => {
                    complete = false;
                    log!(DataPlaneLog::AclEntryRestoreFailed(key.to_string(), e.to_string()));
                }
            }
        }
        if restored > 0 {
            log!(DataPlaneLog::AclEntriesRestored(restored));
        }
        complete
    }

    pub async fn add_operator_rule(&self, key: AclKey, port: u16) -> Result<(), Error> {
        let _guard = self.write_lock.lock().await;
        let mut policy = self.load_policy().await?;
        policy.check_operator_insert(&key, port, self.soar_reserve())?;

        let rule = operator_rule_view(&key, port);
        if !self.repo.insert_operator_acl_rule(&rule).await? {
            return self.access_control.write_entry(&key, policy.entry(&key).as_ref());
        }
        let before = policy.entry(&key);
        policy.add_operator_rule(key, port);
        if let Err(e) = self.project(&key, before, policy.entry(&key)) {
            if let Err(rollback) = self.repo.delete_operator_acl_rule(&rule).await {
                log!(DataPlaneLog::AclProjectionDiverged(
                    key.to_string(),
                    rollback.to_string()
                ));
            }
            return Err(e);
        }
        Ok(())
    }

    pub async fn remove_operator_rule(&self, key: AclKey, port: u16) -> Result<(), Error> {
        let _guard = self.write_lock.lock().await;
        let mut policy = self.load_policy().await?;
        if !policy.has_operator_rule(&key, port) {
            Err(EbpfError::AclRuleNotFound)?;
        }

        let rule = operator_rule_view(&key, port);
        self.repo.delete_operator_acl_rule(&rule).await?;
        let before = policy.entry(&key);
        policy.remove_operator_rule(&key, port);
        if let Err(e) = self.project(&key, before, policy.entry(&key)) {
            if let Err(rollback) = self.repo.insert_operator_acl_rule(&rule).await {
                log!(DataPlaneLog::AclProjectionDiverged(
                    key.to_string(),
                    rollback.to_string()
                ));
            }
            return Err(e);
        }
        Ok(())
    }

    pub async fn block_soar(&self, source_ip: &str, playbook_id: i64, expires_at: &str) -> Result<i64, Error> {
        let ip = parse_ip(source_ip)?;
        let key = AclKey::soar_block(ip);
        let _guard = self.write_lock.lock().await;
        let mut policy = self.load_policy().await?;
        policy.check_soar_insert(ip)?;

        let id = self.repo.insert_soar_block(source_ip, playbook_id, expires_at).await?;
        let before = policy.entry(&key);
        policy.add_soar_block(ip);
        if let Err(e) = self.project(&key, before, policy.entry(&key)) {
            if let Err(rollback) = self.repo.delete_soar_block(id).await {
                log!(DataPlaneLog::AclProjectionDiverged(
                    key.to_string(),
                    rollback.to_string()
                ));
            }
            return Err(e);
        }
        Ok(id)
    }

    pub async fn release_soar(&self, id: i64) -> Result<bool, Error> {
        let _guard = self.write_lock.lock().await;
        let mut policy = self.load_policy().await?;
        let Some(source_ip) = self.repo.release_soar_block(id).await? else {
            return Ok(false);
        };
        let ip = match parse_ip(&source_ip) {
            Ok(ip) => ip,
            Err(e) => {
                log!(DataPlaneLog::AclAddressParseFailed(source_ip, e.to_string()));
                return Ok(true);
            }
        };

        let key = AclKey::soar_block(ip);
        let before = policy.entry(&key);
        policy.remove_soar_block(ip);
        if let Err(e) = self.project(&key, before, policy.entry(&key)) {
            if let Err(rollback) = self.repo.reactivate_soar_block(id).await {
                log!(DataPlaneLog::AclProjectionDiverged(
                    key.to_string(),
                    rollback.to_string()
                ));
            }
            return Err(e);
        }
        Ok(true)
    }

    async fn load_policy(&self) -> Result<AclPolicy, Error> {
        let records = self.repo.load_acl_policy().await?;
        let mut policy = AclPolicy::default();
        for rule in records.operator_rules {
            match rule_key(&rule) {
                Ok(key) => policy.add_operator_rule(key, rule.port),
                Err(e) => log!(DataPlaneLog::AclAddressParseFailed(rule.ip_address, e.to_string())),
            }
        }
        for source_ip in records.soar_block_ips {
            match parse_ip(&source_ip) {
                Ok(ip) => policy.add_soar_block(ip),
                Err(e) => log!(DataPlaneLog::AclAddressParseFailed(source_ip, e.to_string())),
            }
        }
        Ok(policy)
    }

    fn project(&self, key: &AclKey, before: Option<AclEntry>, after: Option<AclEntry>) -> Result<(), Error> {
        if before == after {
            return Ok(());
        }
        self.access_control.write_entry(key, after.as_ref())
    }

    fn soar_reserve(&self) -> usize {
        usize::try_from(self.config.load().soar.max_auto_block_cap).unwrap_or(usize::MAX)
    }
}

#[async_trait]
impl SoarBlockPort for AclPolicyOwner {
    async fn block(&self, source_ip: &str, playbook_id: i64, expires_at: &str) -> Result<i64, Error> {
        self.block_soar(source_ip, playbook_id, expires_at).await
    }

    async fn release(&self, id: i64) -> Result<bool, Error> {
        self.release_soar(id).await
    }
}

fn parse_ip(ip: &str) -> Result<IpAddr, EbpfError> {
    ip.parse().map_err(|_| EbpfError::InvalidIpAddress(ip.to_string()))
}

fn rule_key(rule: &AclRuleView) -> Result<AclKey, EbpfError> {
    let ip = parse_ip(&rule.ip_address)?;
    let version_matches = match rule.ip_version {
        IpVersion::V4 => ip.is_ipv4(),
        IpVersion::V6 => ip.is_ipv6(),
    };
    if !version_matches {
        return Err(EbpfError::IpVersionMismatch(format!("IPv{}", rule.ip_version.as_u8())));
    }
    Ok(AclKey {
        direction: rule.direction,
        list_type: rule.list_type,
        ip,
    })
}

fn operator_rule_view(key: &AclKey, port: u16) -> AclRuleView {
    AclRuleView {
        ip_version: if key.ip.is_ipv4() { IpVersion::V4 } else { IpVersion::V6 },
        direction: key.direction,
        list_type: key.list_type,
        ip_address: key.ip.to_string(),
        port,
    }
}

#[cfg(test)]
pub mod fake {
    use std::collections::HashMap;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    use net_guardia_abi::model::ip_address::Port;

    use super::*;
    use crate::domain::data_plane::direction::FlowDirection;
    use crate::domain::data_plane::list_type::ListType;

    #[derive(Default)]
    pub struct FakeAccessControl {
        entries: Mutex<HashMap<AclKey, AclEntry>>,
        fail: AtomicBool,
    }

    impl FakeAccessControl {
        pub fn entry(&self, key: &AclKey) -> Option<AclEntry> {
            self.entries.lock().expect("test lock").get(key).cloned()
        }

        pub fn len(&self) -> usize {
            self.entries.lock().expect("test lock").len()
        }

        pub fn fail_writes(&self, fail: bool) {
            self.fail.store(fail, Ordering::SeqCst);
        }
    }

    impl AccessControlAdminPort for FakeAccessControl {
        fn get_ipv4_list(&self, _direction: FlowDirection, _list_type: ListType) -> HashMap<Ipv4Addr, Vec<Port>> {
            HashMap::new()
        }

        fn get_ipv6_list(&self, _direction: FlowDirection, _list_type: ListType) -> HashMap<Ipv6Addr, Vec<Port>> {
            HashMap::new()
        }

        fn write_entry(&self, key: &AclKey, entry: Option<&AclEntry>) -> Result<(), Error> {
            if self.fail.load(Ordering::SeqCst) {
                Err(EbpfError::MapOperationError("forced map failure".to_string()))?;
            }
            let mut entries = self.entries.lock().expect("test lock");
            match entry {
                Some(entry) => entries.insert(*key, entry.clone()),
                None => entries.remove(key),
            };
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use net_guardia_abi::define::setting::MAX_RULES;

    use super::fake::FakeAccessControl;
    use super::*;
    use crate::adapter::persistence::Database;
    use crate::domain::common::config::soar::SoarConfig;
    use crate::domain::data_plane::direction::FlowDirection;
    use crate::domain::data_plane::list_type::ListType;

    const SOURCE_IP: &str = "198.51.100.42";
    const ACTIVE_UNTIL: &str = "2999-01-01 00:00:00";

    struct Fixture {
        db: Arc<Database>,
        map: Arc<FakeAccessControl>,
        owner: AclPolicyOwner,
    }

    async fn fixture_with_cap(cap: u32) -> Fixture {
        let db = Arc::new(Database::new(":memory:").await.expect("database"));
        let map = Arc::new(FakeAccessControl::default());
        let mut config = AppConfig::defaults();
        config.soar = SoarConfig {
            max_auto_block_cap: cap,
            ..SoarConfig::defaults()
        };
        let owner = AclPolicyOwner::new(
            db.clone() as Arc<dyn AclRepo>,
            map.clone(),
            Arc::new(ArcSwap::from_pointee(config)),
        );
        Fixture { db, map, owner }
    }

    async fn fixture() -> Fixture {
        fixture_with_cap(100).await
    }

    fn source_black(ip: &str) -> AclKey {
        AclKey {
            direction: FlowDirection::Source,
            list_type: ListType::Black,
            ip: ip.parse().expect("test ip"),
        }
    }

    #[tokio::test]
    async fn soar_port_zero_block_leaves_operator_port_rule_intact() {
        let f = fixture().await;
        let key = source_black(SOURCE_IP);
        f.owner.add_operator_rule(key, 443).await.expect("operator rule");

        f.owner
            .block_soar(SOURCE_IP, 1, ACTIVE_UNTIL)
            .await
            .expect("soar block");

        assert_eq!(f.map.entry(&key), Some(AclEntry::MatchAll));
        let records = f.db.load_acl_policy().await.expect("records");
        assert_eq!(records.operator_rules.len(), 1);
        assert_eq!(records.operator_rules[0].port, 443);
    }

    #[tokio::test]
    async fn soar_release_restores_operator_rule() {
        let f = fixture().await;
        let key = source_black(SOURCE_IP);
        f.owner.add_operator_rule(key, 443).await.expect("operator rule");
        let block = f
            .owner
            .block_soar(SOURCE_IP, 1, ACTIVE_UNTIL)
            .await
            .expect("soar block");

        assert!(f.owner.release_soar(block).await.expect("release"));

        assert_eq!(f.map.entry(&key), Some(AclEntry::Ports(vec![443])));
        assert!(!f.owner.release_soar(block).await.expect("second release"));
    }

    #[tokio::test]
    async fn soar_release_leaves_operator_match_all_rule() {
        let f = fixture().await;
        let key = source_black(SOURCE_IP);
        let block = f
            .owner
            .block_soar(SOURCE_IP, 1, ACTIVE_UNTIL)
            .await
            .expect("soar block");
        f.owner.add_operator_rule(key, 0).await.expect("operator rule");

        f.owner.release_soar(block).await.expect("release");

        assert_eq!(f.map.entry(&key), Some(AclEntry::MatchAll));
    }

    #[tokio::test]
    async fn operator_delete_leaves_active_soar_block() {
        let f = fixture().await;
        let key = source_black(SOURCE_IP);
        f.owner.add_operator_rule(key, 0).await.expect("operator rule");
        f.owner
            .block_soar(SOURCE_IP, 1, ACTIVE_UNTIL)
            .await
            .expect("soar block");

        f.owner.remove_operator_rule(key, 0).await.expect("operator delete");

        assert_eq!(f.map.entry(&key), Some(AclEntry::MatchAll));
        assert!(f.db.load_acl_policy().await.expect("records").operator_rules.is_empty());
    }

    #[tokio::test]
    async fn operator_delete_of_soar_only_entry_is_not_found() {
        let f = fixture().await;
        let key = source_black(SOURCE_IP);
        f.owner
            .block_soar(SOURCE_IP, 1, ACTIVE_UNTIL)
            .await
            .expect("soar block");

        let err = f
            .owner
            .remove_operator_rule(key, 0)
            .await
            .expect_err("no operator rule");

        assert!(matches!(err, Error::Ebpf(EbpfError::AclRuleNotFound)));
        assert_eq!(f.map.entry(&key), Some(AclEntry::MatchAll));
    }

    #[tokio::test]
    async fn failed_map_write_rolls_back_operator_insert() {
        let f = fixture().await;
        let key = source_black(SOURCE_IP);
        f.map.fail_writes(true);

        assert!(f.owner.add_operator_rule(key, 0).await.is_err());

        assert!(f.db.load_acl_policy().await.expect("records").operator_rules.is_empty());
        assert_eq!(f.map.entry(&key), None);
    }

    #[tokio::test]
    async fn failed_map_write_rolls_back_soar_block() {
        let f = fixture().await;
        f.map.fail_writes(true);

        assert!(f.owner.block_soar(SOURCE_IP, 1, ACTIVE_UNTIL).await.is_err());

        assert!(f.db.load_acl_policy().await.expect("records").soar_block_ips.is_empty());
    }

    #[tokio::test]
    async fn operator_source_blacklist_is_capped_by_soar_reserve() {
        let cap = u32::try_from(MAX_RULES - 2).expect("cap fits u32");
        let f = fixture_with_cap(cap).await;
        f.owner
            .add_operator_rule(source_black("203.0.113.1"), 0)
            .await
            .expect("first");
        f.owner
            .add_operator_rule(source_black("203.0.113.2"), 0)
            .await
            .expect("second");

        let err = f
            .owner
            .add_operator_rule(source_black("203.0.113.3"), 0)
            .await
            .expect_err("quota reached");

        assert!(matches!(err, Error::Ebpf(EbpfError::AclOperatorQuotaExceeded { .. })));
        assert_eq!(f.db.load_acl_policy().await.expect("records").operator_rules.len(), 2);
    }

    #[tokio::test]
    async fn restore_rebuilds_merged_entries_from_database() {
        let f = fixture().await;
        let shared = source_black(SOURCE_IP);
        let soar_only = source_black("203.0.113.9");
        let whitelist = AclKey {
            direction: FlowDirection::Destination,
            list_type: ListType::White,
            ip: "2001:db8::1".parse().expect("test ip"),
        };
        f.owner.add_operator_rule(shared, 22).await.expect("operator port");
        f.owner
            .add_operator_rule(whitelist, 0)
            .await
            .expect("operator whitelist");
        f.owner
            .block_soar(SOURCE_IP, 1, ACTIVE_UNTIL)
            .await
            .expect("shared block");
        f.owner
            .block_soar("203.0.113.9", 1, ACTIVE_UNTIL)
            .await
            .expect("soar-only block");

        let fresh_map = Arc::new(FakeAccessControl::default());
        let restored = AclPolicyOwner::new(
            f.db.clone() as Arc<dyn AclRepo>,
            fresh_map.clone(),
            Arc::new(ArcSwap::from_pointee(AppConfig::defaults())),
        );
        restored.restore().await;

        assert_eq!(fresh_map.len(), 3);
        assert_eq!(fresh_map.entry(&shared), Some(AclEntry::MatchAll));
        assert_eq!(fresh_map.entry(&soar_only), Some(AclEntry::MatchAll));
        assert_eq!(fresh_map.entry(&whitelist), Some(AclEntry::MatchAll));
    }
}
