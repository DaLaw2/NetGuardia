use chrono::NaiveDateTime;
use serde::Serializer;

const SQLITE_DATETIME_FORMAT: &str = "%Y-%m-%d %H:%M:%S";
const RFC3339_UTC_FORMAT: &str = "%Y-%m-%dT%H:%M:%SZ";

pub fn to_rfc3339(value: &str) -> String {
    NaiveDateTime::parse_from_str(value, SQLITE_DATETIME_FORMAT)
        .map(|datetime| datetime.format(RFC3339_UTC_FORMAT).to_string())
        .unwrap_or_else(|_| value.to_string())
}

pub fn serialize<S: Serializer>(value: &str, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&to_rfc3339(value))
}

pub fn serialize_option<S: Serializer>(value: &Option<String>, serializer: S) -> Result<S::Ok, S::Error> {
    match value {
        Some(value) => serialize(value, serializer),
        None => serializer.serialize_none(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlite_utc_datetime_becomes_rfc3339_and_other_values_pass_through() {
        assert_eq!(to_rfc3339("2026-12-05 03:04:05"), "2026-12-05T03:04:05Z");
        assert_eq!(to_rfc3339("2026-12-05T03:04:05Z"), "2026-12-05T03:04:05Z");
        assert_eq!(to_rfc3339(""), "");
    }
}
