use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use async_trait::async_trait;
use maxminddb::{MaxMindDbError, Reader, geoip2};
use moka::sync::Cache;
use tokio::task;

use crate::domain::data_plane::geolocation::GeoLocation;
use crate::domain::data_plane::ip_classify;
use crate::interface::detection::geo_lookup::GeoLookup;

pub struct GeoIpService {
    reader: Arc<Reader<Vec<u8>>>,
    cache: Cache<IpAddr, Option<GeoLocation>>,
}

impl GeoIpService {
    pub fn with_cache_size<P: AsRef<Path>>(db_path: P, cache_size: usize) -> Result<Self, MaxMindDbError> {
        let reader = Reader::open_readfile(db_path)?;
        let capacity = cache_size.max(1) as u64;

        Ok(Self {
            reader: Arc::new(reader),
            cache: Cache::new(capacity),
        })
    }

    fn lookup_from_db_blocking(reader: &Reader<Vec<u8>>, ip: IpAddr) -> Result<Option<GeoLocation>, MaxMindDbError> {
        let lookup_result = reader.lookup(ip)?;
        let city_option: Option<geoip2::City> = lookup_result.decode()?;

        Ok(city_option.map(|city| {
            let country_name = city.country.names.english.map(|s| s.to_string());

            let country_code = city.country.iso_code.map(|s| s.to_string());

            let city_name = city.city.names.english.map(|s| s.to_string());

            let latitude = city.location.latitude;
            let longitude = city.location.longitude;
            let timezone = city.location.time_zone.map(|s| s.to_string());

            GeoLocation {
                country: country_name,
                country_code,
                city: city_name,
                latitude,
                longitude,
                timezone,
            }
        }))
    }
}

#[async_trait]
impl GeoLookup for GeoIpService {
    async fn lookup(&self, ip: IpAddr) -> Option<GeoLocation> {
        if ip_classify::is_private_ip(&ip) {
            return Some(GeoLocation {
                country: Some("Local IP".into()),
                country_code: Some("Local".into()),
                city: None,
                latitude: None,
                longitude: None,
                timezone: None,
            });
        }

        if let Some(cached) = self.cache.get(&ip) {
            return cached;
        }

        let reader = self.reader.clone();
        let result = match task::spawn_blocking(move || Self::lookup_from_db_blocking(&reader, ip)).await {
            Ok(Ok(loc)) => loc,
            _ => None,
        };

        self.cache.insert(ip, result.clone());
        result
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    const DBIP_CITY_LITE: &str = "static/geo/dbip-city-lite.mmdb";

    fn service() -> Option<GeoIpService> {
        let path = PathBuf::from(DBIP_CITY_LITE);
        if !path.exists() {
            eprintln!("skipping: {DBIP_CITY_LITE} absent");
            return None;
        }
        Some(GeoIpService::with_cache_size(path, 16).unwrap())
    }

    #[tokio::test]
    async fn resolves_country_city_and_location_for_public_ipv4() {
        let Some(service) = service() else { return };

        let location = service.lookup("140.112.1.1".parse().unwrap()).await.unwrap();

        assert_eq!(location.country_code.as_deref(), Some("TW"));
        assert_eq!(location.country.as_deref(), Some("Taiwan"));
        assert!(location.city.is_some());
        assert!(location.latitude.is_some() && location.longitude.is_some());
    }

    #[tokio::test]
    async fn resolves_country_for_public_ipv6() {
        let Some(service) = service() else { return };

        let location = service.lookup("2001:4860:4860::8888".parse().unwrap()).await.unwrap();

        assert!(location.country_code.is_some());
    }

    #[tokio::test]
    async fn returns_none_for_unrouted_address() {
        let Some(service) = service() else { return };

        assert!(service.lookup("203.0.113.5".parse().unwrap()).await.is_none());
    }
}
