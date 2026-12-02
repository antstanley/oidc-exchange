//! Timestamp helpers shared by every crate.
//!
//! The project keeps time with [`jiff`]. It used `chrono` until chrono was declared
//! unmaintained (RUSTSEC-2026-0543). Every store and every JSON payload written
//! before the switch used chrono's text formats, so this module reproduces them
//! byte-for-byte instead of using jiff's own `Display`:
//!
//! - [`Rfc3339::to_rfc3339`] matches chrono's `DateTime::<Utc>::to_rfc3339()`: a
//!   `+00:00` offset and 0, 3, 6 or 9 fractional digits. `+` sorts below `.` and
//!   below every digit, so strings in this form order lexicographically like the
//!   instants they encode. The SQLite, DynamoDB and Valkey stores rely on that for
//!   their string comparisons, and on old and new rows sharing one format.
//! - [`Rfc3339::to_rfc3339_z`] matches chrono's serde output: the same digits with
//!   a `Z` suffix. [`serde_rfc3339`] applies it to serde fields.
//!
//! jiff's own `Display` trims trailing zeros (`.12` where chrono wrote `.120`), which
//! would break both the byte-for-byte guarantee and the lexicographic ordering.
//! Parsing needs no helper: `str::parse::<Timestamp>()` accepts both the `Z` and the
//! `+00:00` forms.

use std::fmt::Write as _;

pub use jiff::{SignedDuration, Timestamp};

/// chrono-compatible RFC 3339 rendering for [`Timestamp`].
pub trait Rfc3339 {
    /// `2026-08-05T12:34:56.789+00:00` — chrono's `to_rfc3339()` form.
    fn to_rfc3339(&self) -> String;

    /// `2026-08-05T12:34:56.789Z` — chrono's serde form.
    fn to_rfc3339_z(&self) -> String;
}

impl Rfc3339 for Timestamp {
    fn to_rfc3339(&self) -> String {
        render(*self, "+00:00")
    }

    fn to_rfc3339_z(&self) -> String {
        render(*self, "Z")
    }
}

fn render(ts: Timestamp, suffix: &str) -> String {
    let dt = jiff::tz::Offset::UTC.to_datetime(ts);
    let mut out = String::with_capacity(35);
    let year = dt.year();
    // chrono prints a sign and at least four digits outside 0..=9999.
    if (0..=9999).contains(&year) {
        let _ = write!(out, "{year:04}");
    } else {
        let _ = write!(out, "{year:+05}");
    }
    let _ = write!(
        out,
        "-{:02}-{:02}T{:02}:{:02}:{:02}",
        dt.month(),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second()
    );
    // chrono's `SecondsFormat::AutoSi`: the shortest of 0, 3, 6 or 9 digits that is exact.
    let nanos = dt.subsec_nanosecond();
    if nanos == 0 {
        // whole second: no fraction
    } else if nanos % 1_000_000 == 0 {
        let _ = write!(out, ".{:03}", nanos / 1_000_000);
    } else if nanos % 1_000 == 0 {
        let _ = write!(out, ".{:06}", nanos / 1_000);
    } else {
        let _ = write!(out, ".{nanos:09}");
    }
    out.push_str(suffix);
    out
}

/// `#[serde(with = "...")]` adapter that serialises a [`Timestamp`] in chrono's serde
/// form ([`Rfc3339::to_rfc3339_z`]) and accepts any RFC 3339 offset on input.
pub mod serde_rfc3339 {
    use super::{Rfc3339, Timestamp};
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(ts: &Timestamp, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&ts.to_rfc3339_z())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Timestamp, D::Error> {
        Timestamp::deserialize(deserializer)
    }

    /// The same adapter for `Option<Timestamp>`.
    pub mod option {
        use super::{Rfc3339, Timestamp};
        use serde::{Deserialize, Deserializer, Serializer};

        pub fn serialize<S: Serializer>(
            ts: &Option<Timestamp>,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            match ts {
                Some(ts) => serializer.serialize_some(&ts.to_rfc3339_z()),
                None => serializer.serialize_none(),
            }
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Option<Timestamp>, D::Error> {
            Option::<Timestamp>::deserialize(deserializer)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(second: i64, nanos: i32) -> Timestamp {
        Timestamp::new(second, nanos).unwrap()
    }

    // 2026-08-05T12:34:56Z
    const BASE: i64 = 1_785_933_296;

    /// Expected strings are what chrono 0.4.45 produced for the same instants.
    #[test]
    fn matches_chrono_to_rfc3339() {
        let cases = [
            (0, "2026-08-05T12:34:56+00:00"),
            (789_000_000, "2026-08-05T12:34:56.789+00:00"),
            (120_000_000, "2026-08-05T12:34:56.120+00:00"),
            (123_456_000, "2026-08-05T12:34:56.123456+00:00"),
            (100_000, "2026-08-05T12:34:56.000100+00:00"),
            (123_456_789, "2026-08-05T12:34:56.123456789+00:00"),
            (1, "2026-08-05T12:34:56.000000001+00:00"),
        ];
        for (nanos, want) in cases {
            assert_eq!(at(BASE, nanos).to_rfc3339(), want);
        }
        assert_eq!(at(0, 0).to_rfc3339(), "1970-01-01T00:00:00+00:00");
        assert_eq!(
            at(-1, 500_000_000).to_rfc3339(),
            "1969-12-31T23:59:59.500+00:00"
        );
    }

    #[test]
    fn matches_chrono_serde_form() {
        let ts = at(BASE, 120_000_000);
        assert_eq!(ts.to_rfc3339_z(), "2026-08-05T12:34:56.120Z");

        #[derive(serde::Serialize, serde::Deserialize, PartialEq, Debug)]
        struct Row {
            #[serde(with = "serde_rfc3339")]
            at: Timestamp,
            #[serde(with = "serde_rfc3339::option")]
            maybe: Option<Timestamp>,
        }
        let row = Row {
            at: ts,
            maybe: None,
        };
        let json = serde_json::to_string(&row).unwrap();
        assert_eq!(json, r#"{"at":"2026-08-05T12:34:56.120Z","maybe":null}"#);
        assert_eq!(serde_json::from_str::<Row>(&json).unwrap(), row);

        let with_offset =
            r#"{"at":"2026-08-05T12:34:56.120+00:00","maybe":"2026-08-05T12:34:56Z"}"#;
        let parsed: Row = serde_json::from_str(with_offset).unwrap();
        assert_eq!(parsed.at, ts);
        assert_eq!(parsed.maybe, Some(at(BASE, 0)));
    }

    #[test]
    fn both_forms_parse_back() {
        for nanos in [0, 789_000_000, 123_456_000, 1] {
            let ts = at(BASE, nanos);
            assert_eq!(ts.to_rfc3339().parse::<Timestamp>().unwrap(), ts);
            assert_eq!(ts.to_rfc3339_z().parse::<Timestamp>().unwrap(), ts);
        }
    }

    /// The SQL and key-value stores compare these strings directly.
    #[test]
    fn to_rfc3339_sorts_like_the_instant() {
        let mut instants = vec![
            at(BASE, 0),
            at(BASE, 1),
            at(BASE, 100_000),
            at(BASE, 120_000_000),
            at(BASE, 120_000_001),
            at(BASE, 120_001_000),
            at(BASE, 999_999_999),
            at(BASE + 1, 0),
            at(BASE - 1, 500_000_000),
        ];
        instants.sort();
        let rendered: Vec<String> = instants.iter().map(Rfc3339::to_rfc3339).collect();
        let mut sorted = rendered.clone();
        sorted.sort();
        assert_eq!(rendered, sorted);
    }
}
