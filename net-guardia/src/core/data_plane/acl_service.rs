use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;

use macros::log;

use crate::common::log::data_plane::DataPlaneLog;
use crate::core::data_plane::acl_policy::AclPolicyOwner;
use crate::domain::data_plane::acl_policy::AclKey;
use crate::domain::data_plane::direction::FlowDirection;
use crate::domain::data_plane::error::EbpfError;
use crate::domain::data_plane::list_type::ListType;
use crate::interface::data_plane::access_control_admin::AccessControlAdminPort;
use crate::interface::data_plane::enforcement::GeoEnforcementPort;
use crate::interface::data_plane::geo_block_api::GeoBlockPort;
use crate::interface::error::Error;

pub struct AclService {
    acl_policy: Arc<AclPolicyOwner>,
    enforcement_repo: Arc<dyn GeoEnforcementPort>,
    geo_block: Arc<dyn GeoBlockPort>,
}

impl AclService {
    pub fn new(
        acl_policy: Arc<AclPolicyOwner>,
        enforcement_repo: Arc<dyn GeoEnforcementPort>,
        geo_block: Arc<dyn GeoBlockPort>,
    ) -> Self {
        Self {
            acl_policy,
            enforcement_repo,
            geo_block,
        }
    }

    pub async fn restore(&self) -> bool {
        self.restore_geo_countries().await;
        self.acl_policy.restore().await
    }

    async fn restore_geo_countries(&self) {
        let countries = match self.enforcement_repo.load_geo_countries().await {
            Ok(c) if !c.is_empty() => c,
            _ => return,
        };
        match self.geo_block.block_countries(&countries) {
            Ok(_) => log!(DataPlaneLog::GeoCountriesRestored(countries.len())),
            Err(e) => log!(DataPlaneLog::GeoRestoreFailed(e.to_string())),
        }
    }

    pub async fn add_rule(
        &self,
        direction: FlowDirection,
        list_type: ListType,
        address: SocketAddr,
    ) -> Result<(), Error> {
        self.acl_policy
            .add_operator_rule(acl_key(direction, list_type, address), address.port())
            .await
    }

    pub async fn remove_rule(
        &self,
        direction: FlowDirection,
        list_type: ListType,
        address: SocketAddr,
    ) -> Result<(), Error> {
        self.acl_policy
            .remove_operator_rule(acl_key(direction, list_type, address), address.port())
            .await
    }

    pub async fn block_geo_countries(&self, codes: &[String]) -> Result<u64, Error> {
        let codes = normalize_geo_codes(codes)?;
        let current = current_geo_set(self.geo_block.as_ref());
        let delta: Vec<String> = codes.iter().filter(|code| !current.contains(*code)).cloned().collect();
        let total = self.geo_block.block_countries(&codes)?;
        if let Err(e) = self.enforcement_repo.insert_geo_countries(&codes).await {
            if let Err(rollback_err) = self.geo_block.unblock_countries(&delta) {
                log!(EbpfError::RollbackFailed(rollback_err));
            }
            return Err(e);
        }
        Ok(total)
    }

    pub async fn unblock_geo_countries(&self, codes: &[String]) -> Result<u64, Error> {
        let codes = normalize_geo_codes(codes)?;
        let current = current_geo_set(self.geo_block.as_ref());
        let delta: Vec<String> = codes.iter().filter(|code| current.contains(*code)).cloned().collect();
        let total = self.geo_block.unblock_countries(&codes)?;
        if let Err(e) = self.enforcement_repo.delete_geo_countries(&codes).await {
            if let Err(rollback_err) = self.geo_block.block_countries(&delta) {
                log!(EbpfError::RollbackFailed(rollback_err));
            }
            return Err(e);
        }
        Ok(total)
    }

    pub fn get_blocked_countries(&self) -> Vec<String> {
        self.geo_block.list_blocked()
    }

    pub fn access_control(&self) -> &dyn AccessControlAdminPort {
        self.acl_policy.access_control()
    }
}

fn current_geo_set(geo_block: &dyn GeoBlockPort) -> HashSet<String> {
    geo_block
        .list_blocked()
        .into_iter()
        .map(|code| code.trim().to_uppercase())
        .collect()
}

fn acl_key(direction: FlowDirection, list_type: ListType, address: SocketAddr) -> AclKey {
    AclKey {
        direction,
        list_type,
        ip: address.ip(),
    }
}

fn normalize_geo_codes(codes: &[String]) -> Result<Vec<String>, Error> {
    let mut normalized = Vec::new();
    let mut seen = HashSet::new();
    for code in codes {
        let upper = code.trim().to_uppercase();
        if upper.len() != 2 || !upper.chars().all(|c| c.is_ascii_alphabetic()) {
            Err(EbpfError::InvalidCountryCode(code.clone()))?;
        }
        if seen.insert(upper.clone()) {
            normalized.push(upper);
        }
    }
    Ok(normalized)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_geo_codes_uppercases_trims_and_deduplicates() {
        let codes = vec![" us ".to_string(), "US".to_string(), "jp".to_string()];

        let normalized = normalize_geo_codes(&codes).expect("valid country codes");

        assert_eq!(normalized, vec!["US".to_string(), "JP".to_string()]);
    }

    #[test]
    fn normalize_geo_codes_rejects_invalid_values() {
        let codes = vec!["usa".to_string(), "1p".to_string()];

        let result = normalize_geo_codes(&codes);

        assert!(result.is_err());
    }
}
