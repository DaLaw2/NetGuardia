use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::domain::common::event::DetectionSource;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanonicalAttackType {
    BruteForce,
    PortScan,
    C2Beacon,
    DnsTunnel,
    SqlInjection,
    Xss,
    Exploit,
    LateralMovement,
    Reconnaissance,
    Cryptomining,
    DosDdos,
    BotActivity,
    Unknown,
}

impl CanonicalAttackType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BruteForce => "brute_force",
            Self::PortScan => "port_scan",
            Self::C2Beacon => "c2_beacon",
            Self::DnsTunnel => "dns_tunnel",
            Self::SqlInjection => "sql_injection",
            Self::Xss => "xss",
            Self::Exploit => "exploit",
            Self::LateralMovement => "lateral_movement",
            Self::Reconnaissance => "reconnaissance",
            Self::Cryptomining => "cryptomining",
            Self::DosDdos => "dos_ddos",
            Self::BotActivity => "bot_activity",
            Self::Unknown => "unknown",
        }
    }

    pub const ALL: &'static [Self] = &[
        Self::BruteForce,
        Self::PortScan,
        Self::C2Beacon,
        Self::DnsTunnel,
        Self::SqlInjection,
        Self::Xss,
        Self::Exploit,
        Self::LateralMovement,
        Self::Reconnaissance,
        Self::Cryptomining,
        Self::DosDdos,
        Self::BotActivity,
        Self::Unknown,
    ];
}

impl fmt::Display for CanonicalAttackType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CanonicalAttackType {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL.iter().copied().find(|c| c.as_str() == s).ok_or(())
    }
}

pub fn canonical_from_str(s: &str) -> Option<CanonicalAttackType> {
    s.parse().ok()
}

pub fn translate(source: DetectionSource, raw_label: &str) -> CanonicalAttackType {
    let normalized = raw_label.trim().to_ascii_lowercase();
    match source {
        DetectionSource::ML => translate_ml(&normalized),
        DetectionSource::Beaconing => translate_beaconing(&normalized),
        DetectionSource::Correlation => translate_correlation(&normalized),
        DetectionSource::Suricata => translate_suricata(&normalized),
    }
}

fn translate_ml(label: &str) -> CanonicalAttackType {
    match label {
        "brute force" | "brute_force" | "bruteforce" => CanonicalAttackType::BruteForce,
        "port_scan" | "portscan" => CanonicalAttackType::PortScan,
        "reconnaissance" | "recon" => CanonicalAttackType::Reconnaissance,
        "c2 communication" | "c2" | "c2_beacon" | "command_and_control" => CanonicalAttackType::C2Beacon,
        "dns tunneling" | "dns_tunnel" | "dns tunnel" => CanonicalAttackType::DnsTunnel,
        "sql injection" | "sql_injection" | "sqli" => CanonicalAttackType::SqlInjection,
        "xss" | "cross_site_scripting" => CanonicalAttackType::Xss,
        "web attack" | "web_attack" => CanonicalAttackType::Exploit,
        "exploitation" | "exploit" => CanonicalAttackType::Exploit,
        "dos/ddos" | "dos_ddos" | "ddos" | "dos" => CanonicalAttackType::DosDdos,
        "cryptomining" | "cryptocurrency_mining" | "mining" => CanonicalAttackType::Cryptomining,
        "bot" | "bot_activity" | "botnet" | "malware" => CanonicalAttackType::BotActivity,
        "lateral movement" | "lateral_movement" => CanonicalAttackType::LateralMovement,
        _ => CanonicalAttackType::Unknown,
    }
}

fn translate_beaconing(_label: &str) -> CanonicalAttackType {
    CanonicalAttackType::C2Beacon
}

fn translate_correlation(label: &str) -> CanonicalAttackType {
    match label {
        "scan" | "port_scan" | "reconnaissance" => CanonicalAttackType::PortScan,
        "lateral" | "lateral_movement" => CanonicalAttackType::LateralMovement,
        "botnet" | "bot" | "bot_activity" => CanonicalAttackType::BotActivity,
        _ => CanonicalAttackType::Unknown,
    }
}

/// Suricata's eve.json `alert.category` carries the classtype *description* from
/// `classification.config`, not the short name; descriptions are mapped to the short
/// name first so both forms translate the same way.
const SURICATA_CLASSTYPE_DESCRIPTIONS: &[(&str, &str)] = &[
    ("not suspicious traffic", "not-suspicious"),
    ("unknown traffic", "unknown"),
    ("potentially bad traffic", "bad-unknown"),
    ("attempted information leak", "attempted-recon"),
    ("information leak", "successful-recon-limited"),
    ("large scale information leak", "successful-recon-largescale"),
    ("attempted denial of service", "attempted-dos"),
    ("denial of service", "successful-dos"),
    ("attempted user privilege gain", "attempted-user"),
    ("unsuccessful user privilege gain", "unsuccessful-user"),
    ("successful user privilege gain", "successful-user"),
    ("attempted administrator privilege gain", "attempted-admin"),
    ("successful administrator privilege gain", "successful-admin"),
    ("decode of an rpc query", "rpc-portmap-decode"),
    ("executable code was detected", "shellcode-detect"),
    ("a suspicious string was detected", "string-detect"),
    ("a suspicious filename was detected", "suspicious-filename-detect"),
    (
        "an attempted login using a suspicious username was detected",
        "suspicious-login",
    ),
    ("a system call was detected", "system-call-detect"),
    ("a tcp connection was detected", "tcp-connection"),
    ("a network trojan was detected", "trojan-activity"),
    ("a client was using an unusual port", "unusual-client-port-connection"),
    ("detection of a network scan", "network-scan"),
    ("detection of a denial of service attack", "denial-of-service"),
    ("detection of a non-standard protocol or event", "non-standard-protocol"),
    ("generic protocol command decode", "protocol-command-decode"),
    (
        "access to a potentially vulnerable web application",
        "web-application-activity",
    ),
    ("web application attack", "web-application-attack"),
    ("misc activity", "misc-activity"),
    ("misc attack", "misc-attack"),
    ("generic icmp event", "icmp-event"),
    ("inappropriate content was detected", "inappropriate-content"),
    ("potential corporate privacy violation", "policy-violation"),
    (
        "attempt to login by a default username and password",
        "default-login-attempt",
    ),
    ("targeted malicious activity was detected", "targeted-activity"),
    ("exploit kit activity detected", "exploit-kit"),
    ("device retrieving external ip address detected", "external-ip-check"),
    ("domain observed used for c2 detected", "domain-c2"),
    ("possibly unwanted program detected", "pup-activity"),
    ("successful credential theft detected", "credential-theft"),
    ("possible social engineering attempted", "social-engineering"),
    ("crypto currency mining activity detected", "coin-mining"),
    ("malware command and control activity detected", "command-and-control"),
];

fn suricata_classtype(label: &str) -> &str {
    SURICATA_CLASSTYPE_DESCRIPTIONS
        .iter()
        .find(|(description, _)| *description == label)
        .map_or(label, |(_, classtype)| classtype)
}

fn translate_suricata(label: &str) -> CanonicalAttackType {
    match suricata_classtype(label) {
        "network-scan" => CanonicalAttackType::PortScan,
        "attempted-recon" | "successful-recon-limited" | "successful-recon-largescale" => {
            CanonicalAttackType::Reconnaissance
        }
        "attempted-admin" | "successful-admin" | "attempted-user" | "successful-user" | "shellcode-detect"
        | "attempted-exploit" | "exploit-kit" | "targeted-activity" => CanonicalAttackType::Exploit,
        "web-application-attack" | "web-application-activity" => CanonicalAttackType::Exploit,
        "sql-injection" => CanonicalAttackType::SqlInjection,
        "xss" | "cross-site-scripting" => CanonicalAttackType::Xss,
        "attempted-dos" | "successful-dos" | "denial-of-service" => CanonicalAttackType::DosDdos,
        "trojan-activity" | "malware-cnc" | "command-and-control" | "domain-c2" => CanonicalAttackType::C2Beacon,
        "suspicious-login" | "unsuccessful-user" | "default-login-attempt" | "brute-force" => {
            CanonicalAttackType::BruteForce
        }
        "coin-mining" => CanonicalAttackType::Cryptomining,
        "dns-tunnel" => CanonicalAttackType::DnsTunnel,
        _ => CanonicalAttackType::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_format_roundtrip() {
        for canonical in CanonicalAttackType::ALL {
            let wire = canonical.as_str();
            let round = canonical_from_str(wire).expect("wire format must round-trip");
            assert_eq!(*canonical, round, "roundtrip mismatch for {wire}");
        }
    }

    #[test]
    fn unknown_wire_string_returns_none() {
        assert!(canonical_from_str("this_attack_does_not_exist").is_none());
        assert!(canonical_from_str("").is_none());
    }

    #[test]
    fn ml_v10_class_names_translate() {
        let cases = [
            ("Brute Force", CanonicalAttackType::BruteForce),
            ("Reconnaissance", CanonicalAttackType::Reconnaissance),
            ("C2 Communication", CanonicalAttackType::C2Beacon),
            ("DoS/DDoS", CanonicalAttackType::DosDdos),
            ("Exploitation", CanonicalAttackType::Exploit),
            ("Web Attack", CanonicalAttackType::Exploit),
            ("Bot", CanonicalAttackType::BotActivity),
            ("Malware", CanonicalAttackType::BotActivity),
            ("Cryptomining", CanonicalAttackType::Cryptomining),
        ];
        for (raw, expected) in cases {
            assert_eq!(
                translate(DetectionSource::ML, raw),
                expected,
                "ML class {raw:?} must translate to {expected:?}",
            );
        }
    }

    #[test]
    fn beaconing_always_c2() {
        assert_eq!(
            translate(DetectionSource::Beaconing, "anything"),
            CanonicalAttackType::C2Beacon
        );
        assert_eq!(
            translate(DetectionSource::Beaconing, "c2_beacon"),
            CanonicalAttackType::C2Beacon
        );
    }

    #[test]
    fn correlation_subtypes_split() {
        assert_eq!(
            translate(DetectionSource::Correlation, "scan"),
            CanonicalAttackType::PortScan
        );
        assert_eq!(
            translate(DetectionSource::Correlation, "lateral"),
            CanonicalAttackType::LateralMovement
        );
        assert_eq!(
            translate(DetectionSource::Correlation, "botnet"),
            CanonicalAttackType::BotActivity
        );
    }

    #[test]
    fn suricata_classtype_mapping() {
        let cases = [
            ("attempted-admin", CanonicalAttackType::Exploit),
            ("web-application-attack", CanonicalAttackType::Exploit),
            ("trojan-activity", CanonicalAttackType::C2Beacon),
            ("attempted-recon", CanonicalAttackType::Reconnaissance),
            ("attempted-dos", CanonicalAttackType::DosDdos),
            ("coin-mining", CanonicalAttackType::Cryptomining),
            ("brute-force", CanonicalAttackType::BruteForce),
            ("sql-injection", CanonicalAttackType::SqlInjection),
        ];
        for (raw, expected) in cases {
            assert_eq!(
                translate(DetectionSource::Suricata, raw),
                expected,
                "Suricata classtype {raw:?} must translate to {expected:?}",
            );
        }
    }

    #[test]
    fn suricata_eve_category_descriptions_translate_like_classtypes() {
        let cases = [
            ("A Network Trojan was detected", CanonicalAttackType::C2Beacon),
            ("Attempted Administrator Privilege Gain", CanonicalAttackType::Exploit),
            ("Web Application Attack", CanonicalAttackType::Exploit),
            ("Detection of a Network Scan", CanonicalAttackType::PortScan),
            ("Attempted Information Leak", CanonicalAttackType::Reconnaissance),
            ("Attempted Denial of Service", CanonicalAttackType::DosDdos),
            (
                "Crypto Currency Mining Activity Detected",
                CanonicalAttackType::Cryptomining,
            ),
            (
                "Malware Command and Control Activity Detected",
                CanonicalAttackType::C2Beacon,
            ),
            (
                "An attempted login using a suspicious username was detected",
                CanonicalAttackType::BruteForce,
            ),
        ];
        for (raw, expected) in cases {
            assert_eq!(
                translate(DetectionSource::Suricata, raw),
                expected,
                "Suricata category {raw:?} must translate to {expected:?}",
            );
        }
    }

    #[test]
    fn suricata_informational_categories_are_not_attacks() {
        for raw in [
            "Misc activity",
            "Potential Corporate Privacy Violation",
            "Generic Protocol Command Decode",
            "Not Suspicious Traffic",
        ] {
            assert_eq!(translate(DetectionSource::Suricata, raw), CanonicalAttackType::Unknown);
        }
    }

    #[test]
    fn unknown_label_lands_in_unknown_bucket() {
        for source in [
            DetectionSource::ML,
            DetectionSource::Correlation,
            DetectionSource::Suricata,
        ] {
            assert_eq!(
                translate(source, "this_is_not_a_real_label"),
                CanonicalAttackType::Unknown,
            );
        }
    }

    #[test]
    fn case_insensitive_and_whitespace_tolerant() {
        assert_eq!(
            translate(DetectionSource::ML, "  BRUTE FORCE  "),
            CanonicalAttackType::BruteForce,
        );
        assert_eq!(
            translate(DetectionSource::Suricata, "Attempted-Admin"),
            CanonicalAttackType::Exploit,
        );
    }

    #[test]
    fn dedup_key_non_collision_across_sources() {
        let pairs = [
            (
                translate(DetectionSource::ML, "Brute Force"),
                translate(DetectionSource::Suricata, "brute-force"),
            ),
            (
                translate(DetectionSource::ML, "port_scan"),
                translate(DetectionSource::Correlation, "scan"),
            ),
            (
                translate(DetectionSource::Suricata, "network-scan"),
                translate(DetectionSource::Correlation, "scan"),
            ),
            (
                translate(DetectionSource::ML, "C2 Communication"),
                translate(DetectionSource::Suricata, "trojan-activity"),
            ),
        ];
        for (a, b) in pairs {
            assert_eq!(
                a.as_str(),
                b.as_str(),
                "cross-source dedup key MUST match for the same canonical attack ({a:?} vs {b:?})",
            );
        }
    }

    #[test]
    fn all_canonical_have_unique_wire_strings() {
        use std::collections::HashSet;
        let strings: HashSet<&str> = CanonicalAttackType::ALL.iter().map(|c| c.as_str()).collect();
        assert_eq!(
            strings.len(),
            CanonicalAttackType::ALL.len(),
            "duplicate wire string in CanonicalAttackType::ALL",
        );
    }
}
