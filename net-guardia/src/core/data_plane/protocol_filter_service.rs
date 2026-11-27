use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use macros::log;
use net_guardia_abi::model::http_method::HttpMethod;

use crate::common::log::data_plane::DataPlaneLog;
use crate::domain::data_plane::ip_version::IpVersion;
use crate::domain::data_plane::protocol_filter::{SshIpList, ip_version, socket_ip_version};
use crate::interface::data_plane::protocol_filter::{HttpFilterPort, SshFilterPort};
use crate::interface::data_plane::protocol_filter_repo::ProtocolFilterRepo;
use crate::interface::error::Error;

/// Applies HTTP/SSH protocol-filter changes to the eBPF maps and persists the resulting
/// state, rolling the map back when persistence fails so both stay in sync.
pub struct ProtocolFilterService {
    repo: Arc<dyn ProtocolFilterRepo>,
    http: Arc<dyn HttpFilterPort>,
    ssh: Arc<dyn SshFilterPort>,
}

impl ProtocolFilterService {
    pub fn new(repo: Arc<dyn ProtocolFilterRepo>, http: Arc<dyn HttpFilterPort>, ssh: Arc<dyn SshFilterPort>) -> Self {
        Self { repo, http, ssh }
    }

    pub async fn restore(&self) {
        let snapshot = match self.repo.load_protocol_filters().await {
            Ok(snapshot) => snapshot,
            Err(err) => {
                log!(DataPlaneLog::ProtocolFilterLoadFailed(err.to_string()));
                return;
            }
        };

        let mut restored = 0;
        for (address, methods) in snapshot.http_services {
            let result = self.http.add_http_service(socket_ip_version(address), address, methods);
            restored += self.count_restored(result, &address.to_string());
        }
        for address in snapshot.ssh_services {
            let result = self.ssh.add_ssh_service(socket_ip_version(address), address);
            restored += self.count_restored(result, &address.to_string());
        }
        for (list, ip) in snapshot.ssh_ips {
            let result = self.add_ssh_ip_to_map(list, ip_version(ip), ip);
            restored += self.count_restored(result, &ip.to_string());
        }
        if snapshot.ssh_white_list_enabled {
            restored += self.count_restored(self.ssh.enable_ssh_white_list(), "ssh_white_list_enabled");
        }
        if restored > 0 {
            log!(DataPlaneLog::ProtocolFiltersRestored(restored));
        }
    }

    pub fn get_http_services(&self, version: IpVersion) -> HashMap<SocketAddr, Vec<HttpMethod>> {
        self.http.get_http_service(version)
    }

    pub async fn add_http_service(
        &self,
        version: IpVersion,
        address: SocketAddr,
        methods: Vec<HttpMethod>,
    ) -> Result<(), Error> {
        let previous = self.http_methods(version, address);
        self.http.add_http_service(version, address, methods)?;
        self.persist_http_service(version, address, previous).await
    }

    pub async fn remove_http_service(
        &self,
        version: IpVersion,
        address: SocketAddr,
        methods: Vec<HttpMethod>,
    ) -> Result<(), Error> {
        let previous = self.http_methods(version, address);
        self.http.remove_http_service(version, address, methods)?;
        self.persist_http_service(version, address, previous).await
    }

    pub fn get_ssh_services(&self, version: IpVersion) -> Vec<SocketAddr> {
        self.ssh.get_ssh_service(version)
    }

    pub async fn add_ssh_service(&self, version: IpVersion, address: SocketAddr) -> Result<(), Error> {
        let existed = self.ssh.get_ssh_service(version).contains(&address);
        self.ssh.add_ssh_service(version, address)?;
        if let Err(err) = self.repo.insert_ssh_service(address).await {
            if !existed {
                self.rollback(self.ssh.remove_ssh_service(version, address), &address.to_string());
            }
            return Err(err);
        }
        Ok(())
    }

    pub async fn remove_ssh_service(&self, version: IpVersion, address: SocketAddr) -> Result<(), Error> {
        let existed = self.ssh.get_ssh_service(version).contains(&address);
        self.ssh.remove_ssh_service(version, address)?;
        if let Err(err) = self.repo.delete_ssh_service(address).await {
            if existed {
                self.rollback(self.ssh.add_ssh_service(version, address), &address.to_string());
            }
            return Err(err);
        }
        Ok(())
    }

    pub fn is_ssh_white_list_enabled(&self) -> bool {
        self.ssh.is_ssh_white_list_enable()
    }

    pub async fn set_ssh_white_list_enabled(&self, enabled: bool) -> Result<(), Error> {
        let previous = self.ssh.is_ssh_white_list_enable();
        self.set_white_list_mode(enabled)?;
        if let Err(err) = self.repo.set_ssh_white_list_enabled(enabled).await {
            self.rollback(self.set_white_list_mode(previous), "ssh_white_list_enabled");
            return Err(err);
        }
        Ok(())
    }

    pub fn get_ssh_ips(&self, list: SshIpList, version: IpVersion) -> Vec<IpAddr> {
        match list {
            SshIpList::WhiteList => self.ssh.get_ssh_white_list(version),
            SshIpList::BlackList => self.ssh.get_ssh_black_list(version),
        }
    }

    pub async fn add_ssh_ip(&self, list: SshIpList, version: IpVersion, ip: IpAddr) -> Result<(), Error> {
        let existed = self.get_ssh_ips(list, version).contains(&ip);
        self.add_ssh_ip_to_map(list, version, ip)?;
        if let Err(err) = self.repo.insert_ssh_ip(list, ip).await {
            if !existed {
                self.rollback(self.remove_ssh_ip_from_map(list, version, ip), &ip.to_string());
            }
            return Err(err);
        }
        Ok(())
    }

    pub async fn remove_ssh_ip(&self, list: SshIpList, version: IpVersion, ip: IpAddr) -> Result<(), Error> {
        let existed = self.get_ssh_ips(list, version).contains(&ip);
        self.remove_ssh_ip_from_map(list, version, ip)?;
        if let Err(err) = self.repo.delete_ssh_ip(list, ip).await {
            if existed {
                self.rollback(self.add_ssh_ip_to_map(list, version, ip), &ip.to_string());
            }
            return Err(err);
        }
        Ok(())
    }

    fn http_methods(&self, version: IpVersion, address: SocketAddr) -> Option<Vec<HttpMethod>> {
        self.http.get_http_service(version).remove(&address)
    }

    /// Persists whatever the map now enforces for `address`, so merge/removal semantics live
    /// only in the eBPF adapter.
    async fn persist_http_service(
        &self,
        version: IpVersion,
        address: SocketAddr,
        previous: Option<Vec<HttpMethod>>,
    ) -> Result<(), Error> {
        let current = self.http_methods(version, address);
        let persisted = match current.clone() {
            Some(methods) => self.repo.save_http_service(address, methods).await,
            None => self.repo.delete_http_service(address).await,
        };
        if let Err(err) = persisted {
            self.rollback_http_service(version, address, previous, current);
            return Err(err);
        }
        Ok(())
    }

    fn rollback_http_service(
        &self,
        version: IpVersion,
        address: SocketAddr,
        previous: Option<Vec<HttpMethod>>,
        current: Option<Vec<HttpMethod>>,
    ) {
        let result = match (previous, current) {
            (Some(methods), _) => self.http.add_http_service(version, address, methods),
            (None, Some(methods)) => self.http.remove_http_service(version, address, methods),
            (None, None) => Ok(()),
        };
        self.rollback(result, &address.to_string());
    }

    fn set_white_list_mode(&self, enabled: bool) -> Result<(), Error> {
        if enabled {
            self.ssh.enable_ssh_white_list()
        } else {
            self.ssh.disable_ssh_white_list()
        }
    }

    fn add_ssh_ip_to_map(&self, list: SshIpList, version: IpVersion, ip: IpAddr) -> Result<(), Error> {
        match list {
            SshIpList::WhiteList => self.ssh.add_ssh_white_list(version, ip),
            SshIpList::BlackList => self.ssh.add_ssh_black_list(version, ip),
        }
    }

    fn remove_ssh_ip_from_map(&self, list: SshIpList, version: IpVersion, ip: IpAddr) -> Result<(), Error> {
        match list {
            SshIpList::WhiteList => self.ssh.remove_ssh_white_list(version, ip),
            SshIpList::BlackList => self.ssh.remove_ssh_black_list(version, ip),
        }
    }

    fn count_restored(&self, result: Result<(), Error>, entry: &str) -> usize {
        match result {
            Ok(()) => 1,
            Err(err) => {
                log!(DataPlaneLog::ProtocolFilterRestoreFailed(
                    entry.to_string(),
                    err.to_string()
                ));
                0
            }
        }
    }

    fn rollback(&self, result: Result<(), Error>, entry: &str) {
        if let Err(err) = result {
            log!(DataPlaneLog::ProtocolFilterRollbackFailed(
                entry.to_string(),
                err.to_string()
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicBool, Ordering};

    use async_trait::async_trait;
    use parking_lot::Mutex;

    use super::*;
    use crate::adapter::persistence::Database;
    use crate::common::error::database::DatabaseError;
    use crate::domain::data_plane::protocol_filter::ProtocolFilterSnapshot;

    #[derive(Default)]
    struct FakeFilter {
        http: Mutex<HashMap<SocketAddr, Vec<HttpMethod>>>,
        ssh_services: Mutex<HashSet<SocketAddr>>,
        white_list: Mutex<HashSet<IpAddr>>,
        black_list: Mutex<HashSet<IpAddr>>,
        white_list_enabled: AtomicBool,
    }

    impl HttpFilterPort for FakeFilter {
        fn get_http_service(&self, version: IpVersion) -> HashMap<SocketAddr, Vec<HttpMethod>> {
            self.http
                .lock()
                .iter()
                .filter(|(addr, _)| socket_ip_version(**addr) == version)
                .map(|(addr, methods)| (*addr, methods.clone()))
                .collect()
        }

        fn add_http_service(&self, _: IpVersion, address: SocketAddr, methods: Vec<HttpMethod>) -> Result<(), Error> {
            self.http.lock().insert(address, methods);
            Ok(())
        }

        fn remove_http_service(
            &self,
            _: IpVersion,
            address: SocketAddr,
            methods: Vec<HttpMethod>,
        ) -> Result<(), Error> {
            let mut http = self.http.lock();
            if let Some(current) = http.get_mut(&address) {
                current.retain(|method| !methods.contains(method));
                if current.is_empty() {
                    http.remove(&address);
                }
            }
            Ok(())
        }
    }

    impl SshFilterPort for FakeFilter {
        fn is_ssh_white_list_enable(&self) -> bool {
            self.white_list_enabled.load(Ordering::SeqCst)
        }

        fn enable_ssh_white_list(&self) -> Result<(), Error> {
            self.white_list_enabled.store(true, Ordering::SeqCst);
            Ok(())
        }

        fn disable_ssh_white_list(&self) -> Result<(), Error> {
            self.white_list_enabled.store(false, Ordering::SeqCst);
            Ok(())
        }

        fn get_ssh_service(&self, _: IpVersion) -> Vec<SocketAddr> {
            self.ssh_services.lock().iter().copied().collect()
        }

        fn add_ssh_service(&self, _: IpVersion, address: SocketAddr) -> Result<(), Error> {
            self.ssh_services.lock().insert(address);
            Ok(())
        }

        fn remove_ssh_service(&self, _: IpVersion, address: SocketAddr) -> Result<(), Error> {
            self.ssh_services.lock().remove(&address);
            Ok(())
        }

        fn get_ssh_white_list(&self, _: IpVersion) -> Vec<IpAddr> {
            self.white_list.lock().iter().copied().collect()
        }

        fn add_ssh_white_list(&self, _: IpVersion, ip: IpAddr) -> Result<(), Error> {
            self.white_list.lock().insert(ip);
            Ok(())
        }

        fn remove_ssh_white_list(&self, _: IpVersion, ip: IpAddr) -> Result<(), Error> {
            self.white_list.lock().remove(&ip);
            Ok(())
        }

        fn get_ssh_black_list(&self, _: IpVersion) -> Vec<IpAddr> {
            self.black_list.lock().iter().copied().collect()
        }

        fn add_ssh_black_list(&self, _: IpVersion, ip: IpAddr) -> Result<(), Error> {
            self.black_list.lock().insert(ip);
            Ok(())
        }

        fn remove_ssh_black_list(&self, _: IpVersion, ip: IpAddr) -> Result<(), Error> {
            self.black_list.lock().remove(&ip);
            Ok(())
        }
    }

    struct FailingRepo;

    #[async_trait]
    impl ProtocolFilterRepo for FailingRepo {
        async fn load_protocol_filters(&self) -> Result<ProtocolFilterSnapshot, Error> {
            Err(DatabaseError::DatabaseNotReadable)?
        }
        async fn save_http_service(&self, _: SocketAddr, _: Vec<HttpMethod>) -> Result<(), Error> {
            Err(DatabaseError::DatabaseNotReadable)?
        }
        async fn delete_http_service(&self, _: SocketAddr) -> Result<(), Error> {
            Err(DatabaseError::DatabaseNotReadable)?
        }
        async fn insert_ssh_service(&self, _: SocketAddr) -> Result<(), Error> {
            Err(DatabaseError::DatabaseNotReadable)?
        }
        async fn delete_ssh_service(&self, _: SocketAddr) -> Result<(), Error> {
            Err(DatabaseError::DatabaseNotReadable)?
        }
        async fn insert_ssh_ip(&self, _: SshIpList, _: IpAddr) -> Result<(), Error> {
            Err(DatabaseError::DatabaseNotReadable)?
        }
        async fn delete_ssh_ip(&self, _: SshIpList, _: IpAddr) -> Result<(), Error> {
            Err(DatabaseError::DatabaseNotReadable)?
        }
        async fn set_ssh_white_list_enabled(&self, _: bool) -> Result<(), Error> {
            Err(DatabaseError::DatabaseNotReadable)?
        }
    }

    fn service(repo: Arc<dyn ProtocolFilterRepo>, filter: &Arc<FakeFilter>) -> ProtocolFilterService {
        ProtocolFilterService::new(repo, filter.clone(), filter.clone())
    }

    #[tokio::test]
    async fn rules_survive_restart_through_restore() {
        let db: Arc<dyn ProtocolFilterRepo> = Arc::new(Database::new(":memory:").await.expect("db"));
        let http: SocketAddr = "10.0.0.1:80".parse().expect("socket");
        let ssh: SocketAddr = "10.0.0.1:22".parse().expect("socket");
        let blocked: IpAddr = "192.0.2.9".parse().expect("ip");

        let before = Arc::new(FakeFilter::default());
        let running = service(db.clone(), &before);
        running
            .add_http_service(IpVersion::V4, http, vec![HttpMethod::GET, HttpMethod::POST])
            .await
            .expect("add http");
        running
            .remove_http_service(IpVersion::V4, http, vec![HttpMethod::POST])
            .await
            .expect("remove method");
        running.add_ssh_service(IpVersion::V4, ssh).await.expect("add ssh");
        running
            .add_ssh_ip(SshIpList::BlackList, IpVersion::V4, blocked)
            .await
            .expect("add blacklist");
        running.set_ssh_white_list_enabled(true).await.expect("enable");

        let after = Arc::new(FakeFilter::default());
        service(db, &after).restore().await;

        assert_eq!(*after.http.lock(), HashMap::from([(http, vec![HttpMethod::GET])]));
        assert!(after.ssh_services.lock().contains(&ssh));
        assert!(after.black_list.lock().contains(&blocked));
        assert!(after.white_list_enabled.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn removing_every_method_deletes_the_persisted_rule() {
        let db: Arc<dyn ProtocolFilterRepo> = Arc::new(Database::new(":memory:").await.expect("db"));
        let http: SocketAddr = "10.0.0.1:80".parse().expect("socket");
        let filter = Arc::new(FakeFilter::default());
        let svc = service(db.clone(), &filter);

        svc.add_http_service(IpVersion::V4, http, vec![HttpMethod::GET])
            .await
            .expect("add");
        svc.remove_http_service(IpVersion::V4, http, vec![HttpMethod::GET])
            .await
            .expect("remove");

        assert!(db.load_protocol_filters().await.expect("load").http_services.is_empty());
    }

    #[tokio::test]
    async fn persistence_failure_rolls_back_new_entries_only() {
        let filter = Arc::new(FakeFilter::default());
        let existing: IpAddr = "192.0.2.1".parse().expect("ip");
        let fresh: IpAddr = "192.0.2.2".parse().expect("ip");
        filter.white_list.lock().insert(existing);
        let svc = service(Arc::new(FailingRepo), &filter);

        assert!(
            svc.add_ssh_ip(SshIpList::WhiteList, IpVersion::V4, fresh)
                .await
                .is_err()
        );
        assert!(
            svc.add_ssh_ip(SshIpList::WhiteList, IpVersion::V4, existing)
                .await
                .is_err()
        );

        assert_eq!(*filter.white_list.lock(), HashSet::from([existing]));
    }

    #[tokio::test]
    async fn persistence_failure_restores_previous_http_methods() {
        let filter = Arc::new(FakeFilter::default());
        let http: SocketAddr = "10.0.0.1:80".parse().expect("socket");
        filter.http.lock().insert(http, vec![HttpMethod::GET]);
        let svc = service(Arc::new(FailingRepo), &filter);

        assert!(
            svc.add_http_service(IpVersion::V4, http, vec![HttpMethod::PUT])
                .await
                .is_err()
        );

        assert_eq!(*filter.http.lock(), HashMap::from([(http, vec![HttpMethod::GET])]));
    }
}
