//! Wall-clock helpers: Unix seconds and RFC 3339 timestamps.
//!
//! Timestamps are written in UTC with whole seconds (`2026-12-22T10:00:00Z`)
//! and parsed with any offset and optional fractional seconds.

use time::{format_description::well_known::Rfc3339, OffsetDateTime};

/// Current Unix time in seconds.
pub fn now_unix() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

/// Current time as an RFC 3339 UTC timestamp with whole seconds.
pub fn now_rfc3339() -> String {
    rfc3339(now_unix())
}

/// Format Unix seconds as an RFC 3339 UTC timestamp with whole seconds.
///
/// Returns an empty string outside years 0000-9999, which RFC 3339 cannot
/// express; parsing it back fails, so callers that check it fail closed.
pub fn rfc3339(unix: i64) -> String {
    OffsetDateTime::from_unix_timestamp(unix)
        .ok()
        .and_then(|t| t.format(&Rfc3339).ok())
        .unwrap_or_default()
}

/// Parse an RFC 3339 timestamp to Unix seconds, or `None` if it is invalid.
pub fn parse_rfc3339(s: &str) -> Option<i64> {
    OffsetDateTime::parse(s, &Rfc3339)
        .ok()
        .map(|t| t.unix_timestamp())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_parses_offsets() {
        assert_eq!(rfc3339(1_766_397_600), "2025-12-22T10:00:00Z");
        assert_eq!(parse_rfc3339("2025-12-22T10:00:00Z"), Some(1_766_397_600));
        assert_eq!(
            parse_rfc3339("2025-12-22T12:00:00.5+02:00"),
            Some(1_766_397_600)
        );
        assert_eq!(
            parse_rfc3339(&now_rfc3339()).map(|t| (t - now_unix()).abs() <= 1),
            Some(true)
        );
        assert_eq!(parse_rfc3339("2025-12-22"), None);
        assert_eq!(parse_rfc3339(""), None);
        assert_eq!(rfc3339(i64::MAX), "");
    }
}
