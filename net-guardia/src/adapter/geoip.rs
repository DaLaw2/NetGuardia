use std::net::IpAddr;
use std::path::Path;

use async_trait::async_trait;
use maxminddb::{MaxMindDbError, Reader, geoip2};

use crate::domain::data_plane::geolocation::GeoLocation;
use crate::domain::data_plane::ip_classify;
use crate::interface::detection::geo_lookup::GeoLookup;

pub struct GeoIpService {
    reader: Reader<Vec<u8>>,
}

impl GeoIpService {
    pub fn new<P: AsRef<Path>>(db_path: P) -> Result<Self, MaxMindDbError> {
        Ok(Self {
            reader: Reader::open_readfile(db_path)?,
        })
    }

    fn lookup_from_db(&self, ip: IpAddr) -> Result<Option<GeoLocation>, MaxMindDbError> {
        let lookup_result = self.reader.lookup(ip)?;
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

        self.lookup_from_db(ip).ok().flatten()
    }
}
