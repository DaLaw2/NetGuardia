pub const UNKNOWN_VALUE: &str = "\u{2014}";

pub fn percent_or_unknown(value: Option<f64>) -> String {
    value.map_or_else(|| UNKNOWN_VALUE.to_string(), |value| format!("{value:.1}%"))
}

pub fn escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
