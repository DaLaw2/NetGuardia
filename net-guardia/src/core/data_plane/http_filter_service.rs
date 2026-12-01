use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use macros::log;
use net_guardia_abi::model::http_method::HttpMethod;

use crate::common::log::data_plane::DataPlaneLog;
use crate::domain::data_plane::error::EbpfError;
use crate::domain::data_plane::ip_version::IpVersion;
use crate::interface::data_plane::enforcement::HttpFilterEnforcementPort;
use crate::interface::data_plane::protocol_filter::HttpFilterPort;
use crate::interface::error::Error;

pub struct HttpFilterService {
    db: Arc<dyn HttpFilterEnforcementPort>,
    filter: Arc<dyn HttpFilterPort>,
}

impl HttpFilterService {
    pub fn new(db: Arc<dyn HttpFilterEnforcementPort>, filter: Arc<dyn HttpFilterPort>) -> Self {
        Self { db, filter }
    }

    pub async fn restore(&self) {
        let rules = match self.db.load_http_filter_rules().await {
            Ok(rules) => rules,
            Err(_) => return,
        };
        for (address, methods) in &rules {
            let version = if address.is_ipv4() {
                IpVersion::V4
            } else {
                IpVersion::V6
            };
            if let Err(e) = self.filter.add_http_service(version, *address, methods.clone()) {
                log!(DataPlaneLog::HttpFilterRestoreFailed(
                    address.to_string(),
                    e.to_string()
                ));
            }
        }
        if !rules.is_empty() {
            log!(DataPlaneLog::HttpFilterRulesRestored(rules.len()));
        }
    }

    pub fn get_http_service(&self, version: IpVersion) -> HashMap<SocketAddr, Vec<HttpMethod>> {
        self.filter.get_http_service(version)
    }

    pub async fn add_http_service(
        &self,
        version: IpVersion,
        address: SocketAddr,
        methods: Vec<HttpMethod>,
    ) -> Result<(), Error> {
        let previous = self.filter.get_http_service(version).remove(&address);
        self.filter.add_http_service(version, address, methods)?;
        self.persist(version, address, previous).await
    }

    pub async fn remove_http_service(
        &self,
        version: IpVersion,
        address: SocketAddr,
        methods: Vec<HttpMethod>,
    ) -> Result<(), Error> {
        let previous = self.filter.get_http_service(version).remove(&address);
        self.filter.remove_http_service(version, address, methods)?;
        self.persist(version, address, previous).await
    }

    async fn persist(
        &self,
        version: IpVersion,
        address: SocketAddr,
        previous: Option<Vec<HttpMethod>>,
    ) -> Result<(), Error> {
        let current = self.filter.get_http_service(version).remove(&address);
        let result = match &current {
            Some(methods) => self.db.save_http_filter_rule(address, methods).await,
            None => self.db.delete_http_filter_rule(address).await,
        };
        if let Err(e) = result {
            let rollback = match (previous, current) {
                (Some(methods), _) => self.filter.add_http_service(version, address, methods),
                (None, Some(methods)) => self.filter.remove_http_service(version, address, methods),
                (None, None) => Ok(()),
            };
            if let Err(rollback_err) = rollback {
                log!(EbpfError::RollbackFailed(rollback_err));
            }
            return Err(e);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use parking_lot::Mutex;

    use super::*;
    use crate::adapter::persistence::Database;

    #[derive(Default)]
    struct FakeHttpFilter {
        rules: Mutex<HashMap<SocketAddr, Vec<HttpMethod>>>,
    }

    impl HttpFilterPort for FakeHttpFilter {
        fn get_http_service(&self, _: IpVersion) -> HashMap<SocketAddr, Vec<HttpMethod>> {
            self.rules.lock().clone()
        }

        fn add_http_service(&self, _: IpVersion, address: SocketAddr, methods: Vec<HttpMethod>) -> Result<(), Error> {
            self.rules.lock().insert(address, methods);
            Ok(())
        }

        fn remove_http_service(&self, _: IpVersion, address: SocketAddr, _: Vec<HttpMethod>) -> Result<(), Error> {
            self.rules.lock().remove(&address);
            Ok(())
        }
    }

    #[tokio::test]
    async fn persisted_http_filter_rule_is_restored_into_fresh_map() {
        let db = Arc::new(Database::new(":memory:").await.expect("database"));
        let address: SocketAddr = "192.0.2.10:80".parse().expect("address");
        let methods = vec![HttpMethod::GET, HttpMethod::POST];
        HttpFilterService::new(db.clone(), Arc::new(FakeHttpFilter::default()))
            .add_http_service(IpVersion::V4, address, methods.clone())
            .await
            .expect("add rule");

        let fresh = Arc::new(FakeHttpFilter::default());
        HttpFilterService::new(db, fresh.clone()).restore().await;

        assert_eq!(fresh.rules.lock().get(&address), Some(&methods));
    }
}
