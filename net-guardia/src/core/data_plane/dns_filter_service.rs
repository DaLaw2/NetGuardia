use std::collections::HashSet;
use std::sync::Arc;

use macros::log;

use crate::common::log::data_plane::DataPlaneLog;
use crate::domain::data_plane::dns_blacklist::canonical_domain;
use crate::interface::data_plane::dns_filter_api::DnsFilterPort;
use crate::interface::data_plane::enforcement::DnsEnforcementPort;
use crate::interface::error::Error;

pub struct DnsFilterService {
    db: Arc<dyn DnsEnforcementPort>,
    dns_filter: Arc<dyn DnsFilterPort>,
}

impl DnsFilterService {
    pub fn new(db: Arc<dyn DnsEnforcementPort>, dns_filter: Arc<dyn DnsFilterPort>) -> Self {
        Self { db, dns_filter }
    }

    pub async fn restore(&self) {
        let domains = match self.db.load_dns_domains().await {
            Ok(d) => d,
            Err(_) => return,
        };
        for domain in &domains {
            if let Err(e) = self.dns_filter.add_domain(domain) {
                log!(DataPlaneLog::DnsRestoreFailed(domain.clone(), e.to_string()));
            }
        }
        if !domains.is_empty() {
            log!(DataPlaneLog::DnsBlacklistRestored(domains.len()));
        }
    }

    pub fn list_domains(&self) -> Vec<String> {
        self.dns_filter.list_domains()
    }

    pub async fn add_domains(&self, domains: &[String]) -> Result<usize, Error> {
        let domains = self.normalized_domains(domains)?;
        let mut applied: Vec<&String> = Vec::new();
        for domain in &domains {
            if let Err(err) = self.dns_filter.add_domain(domain) {
                self.rollback_added(&applied);
                return Err(err);
            }
            applied.push(domain);
        }
        if let Err(err) = self.db.insert_dns_domains(&domains).await {
            self.rollback_added(&applied);
            return Err(err);
        }
        Ok(domains.len())
    }

    pub async fn remove_domains(&self, domains: &[String]) -> Result<usize, Error> {
        let domains = self.normalized_domains(domains)?;
        let mut applied: Vec<&String> = Vec::new();
        for domain in &domains {
            if let Err(err) = self.dns_filter.remove_domain(domain) {
                self.rollback_removed(&applied);
                return Err(err);
            }
            applied.push(domain);
        }
        if let Err(err) = self.db.delete_dns_domains(&domains).await {
            self.rollback_removed(&applied);
            return Err(err);
        }
        Ok(domains.len())
    }

    fn normalized_domains(&self, domains: &[String]) -> Result<Vec<String>, Error> {
        let mut seen = HashSet::new();
        let mut normalized = Vec::new();
        for domain in domains {
            let domain = canonical_domain(domain);
            self.dns_filter.validate_domain(&domain)?;
            if seen.insert(domain.clone()) {
                normalized.push(domain);
            }
        }
        Ok(normalized)
    }

    fn rollback_added(&self, domains: &[&String]) {
        for domain in domains {
            if let Err(err) = self.dns_filter.remove_domain(domain) {
                log!(DataPlaneLog::DnsRollbackFailed((*domain).clone(), err.to_string()));
            }
        }
    }

    fn rollback_removed(&self, domains: &[&String]) {
        for domain in domains {
            if let Err(err) = self.dns_filter.add_domain(domain) {
                log!(DataPlaneLog::DnsRollbackFailed((*domain).clone(), err.to_string()));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use async_trait::async_trait;

    use super::*;
    use crate::common::error::database::DatabaseError;

    struct FailingDnsRepo {
        fail_insert: bool,
        fail_delete: bool,
        domains: Mutex<Vec<String>>,
    }

    impl FailingDnsRepo {
        fn new(fail_insert: bool, fail_delete: bool) -> Self {
            Self {
                fail_insert,
                fail_delete,
                domains: Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait]
    impl DnsEnforcementPort for FailingDnsRepo {
        async fn load_dns_domains(&self) -> Result<Vec<String>, Error> {
            Ok(self.domains.lock().unwrap().clone())
        }

        async fn insert_dns_domains(&self, domains: &[String]) -> Result<(), Error> {
            if self.fail_insert {
                Err(DatabaseError::QueryFailed("forced insert failure"))?;
            }
            self.domains.lock().unwrap().extend_from_slice(domains);
            Ok(())
        }

        async fn delete_dns_domains(&self, domains: &[String]) -> Result<(), Error> {
            if self.fail_delete {
                Err(DatabaseError::QueryFailed("forced delete failure"))?;
            }
            self.domains.lock().unwrap().retain(|d| !domains.contains(d));
            Ok(())
        }
    }

    #[derive(Default)]
    struct MemoryDnsFilter {
        domains: Mutex<Vec<String>>,
    }

    impl DnsFilterPort for MemoryDnsFilter {
        fn list_domains(&self) -> Vec<String> {
            self.domains.lock().unwrap().clone()
        }

        fn validate_domain(&self, _domain: &str) -> Result<(), Error> {
            Ok(())
        }

        fn add_domain(&self, domain: &str) -> Result<(), Error> {
            self.domains.lock().unwrap().push(domain.to_string());
            Ok(())
        }

        fn remove_domain(&self, domain: &str) -> Result<(), Error> {
            self.domains.lock().unwrap().retain(|listed| listed != domain);
            Ok(())
        }
    }

    #[tokio::test]
    async fn add_domains_rolls_back_runtime_when_db_batch_fails() {
        let filter = Arc::new(MemoryDnsFilter::default());
        let service = DnsFilterService::new(Arc::new(FailingDnsRepo::new(true, false)), filter.clone());

        let result = service.add_domains(&["example.com".to_string()]).await;

        assert!(result.is_err());
        assert!(filter.list_domains().is_empty());
    }
}
