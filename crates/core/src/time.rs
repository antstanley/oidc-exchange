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
//!
//! Reads go through [`parse_rfc3339`], which accepts exactly RFC 3339 with a `Z` or a
//! numeric `±HH:MM` offset (the two shapes above) and nothing else jiff's general
//! parser would take. Its error never quotes the input.
//!
//! [`saturating_add`] is the overflow-safe way to compute a deadline: jiff's `+`
//! panics past [`Timestamp::MAX`] (the end of year 9999).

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

/// A string that is not an RFC 3339 timestamp in the shape [`parse_rfc3339`] accepts.
///
/// The message is fixed. It deliberately carries neither the input nor jiff's own
/// error, whose text quotes fragments of the input: stored values must not leak into
/// `StoreError` details or logs through a parse failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseTimestampError;

impl std::fmt::Display for ParseTimestampError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("not an RFC 3339 timestamp with a `Z` or `±HH:MM` offset")
    }
}

impl std::error::Error for ParseTimestampError {}

/// Shortest accepted input: `YYYY-MM-DDTHH:MM:SSZ`.
const RFC3339_MIN_LEN: usize = 20;
/// Longest accepted input: `YYYY-MM-DDTHH:MM:SS.nnnnnnnnn+HH:MM`.
const RFC3339_MAX_LEN: usize = 35;
/// Byte length of the `YYYY-MM-DDTHH:MM:SS` prefix.
const RFC3339_SECONDS_END: usize = 19;
/// Byte offset of the two seconds digits within that prefix.
const RFC3339_SECONDS_START: usize = 17;
/// Most fractional-second digits a [`Timestamp`] can hold.
const RFC3339_FRACTION_DIGITS_MAX: usize = 9;

/// Whether `input` has the RFC 3339 shape the project writes:
/// `YYYY-MM-DDTHH:MM:SS[.f{1,9}](Z|±HH:MM)`, with an uppercase `T` and `Z`.
///
/// This checks shape only; field ranges (month 13, hour 25) are left to jiff.
fn has_rfc3339_shape(input: &[u8]) -> bool {
    if input.len() < RFC3339_MIN_LEN || input.len() > RFC3339_MAX_LEN {
        return false;
    }
    let (head, rest) = input.split_at(RFC3339_SECONDS_END);
    let head_ok = head.iter().enumerate().all(|(i, &b)| match i {
        4 | 7 => b == b'-',
        10 => b == b'T',
        13 | 16 => b == b':',
        _ => b.is_ascii_digit(),
    });
    if !head_ok {
        return false;
    }
    let offset = match rest.split_first() {
        Some((b'.', after_dot)) => {
            let digits = after_dot.iter().take_while(|b| b.is_ascii_digit()).count();
            if digits == 0 || digits > RFC3339_FRACTION_DIGITS_MAX {
                return false;
            }
            &after_dot[digits..]
        }
        _ => rest,
    };
    match offset {
        [b'Z'] => true,
        [b'+' | b'-', h1, h2, b':', m1, m2] => [h1, h2, m1, m2].iter().all(|b| b.is_ascii_digit()),
        _ => false,
    }
}

/// Parse a stored or wire timestamp.
///
/// Accepts exactly what chrono's writers produced and [`Rfc3339`] produces now: RFC 3339
/// with an uppercase `T`, whole seconds, an optional fraction of 1 to 9 digits, and a `Z`
/// or numeric `±HH:MM` offset. jiff has no strict RFC 3339 parser (its `FromStr` is the
/// wider Temporal grammar: space separators, missing seconds, basic format, `[Zone]`
/// annotations, comma fractions), so the shape is checked here first and jiff then
/// validates the field ranges. A leap second (`:60`) is rejected rather than clamped.
pub fn parse_rfc3339(input: &str) -> Result<Timestamp, ParseTimestampError> {
    let bytes = input.as_bytes();
    if !has_rfc3339_shape(bytes) {
        return Err(ParseTimestampError);
    }
    if &bytes[RFC3339_SECONDS_START..RFC3339_SECONDS_END] == b"60" {
        return Err(ParseTimestampError);
    }
    input.parse::<Timestamp>().map_err(|_| ParseTimestampError)
}

/// `ts + duration`, clamped to [`Timestamp::MIN`]..=[`Timestamp::MAX`] instead of
/// panicking on overflow as jiff's `+` does.
///
/// Configuration bounds every TTL far below the overflow point, so the clamp is a
/// backstop for values that did not come through config resolution.
pub fn saturating_add(ts: Timestamp, duration: SignedDuration) -> Timestamp {
    let clamp = if duration.is_negative() {
        Timestamp::MIN
    } else {
        Timestamp::MAX
    };
    ts.saturating_add(duration).unwrap_or(clamp)
}

/// `#[serde(with = "...")]` adapter that serialises a [`Timestamp`] in chrono's serde
/// form ([`Rfc3339::to_rfc3339_z`]) and reads through [`parse_rfc3339`], so any numeric
/// RFC 3339 offset is accepted on input.
pub mod serde_rfc3339 {
    use super::{parse_rfc3339, Rfc3339, Timestamp};
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(ts: &Timestamp, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&ts.to_rfc3339_z())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Timestamp, D::Error> {
        let raw = String::deserialize(deserializer)?;
        parse_rfc3339(&raw).map_err(serde::de::Error::custom)
    }

    /// The same adapter for `Option<Timestamp>`.
    pub mod option {
        use super::{parse_rfc3339, Rfc3339, Timestamp};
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
            Option::<String>::deserialize(deserializer)?
                .map(|raw| parse_rfc3339(&raw).map_err(serde::de::Error::custom))
                .transpose()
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
            assert_eq!(parse_rfc3339(&ts.to_rfc3339()), Ok(ts));
            assert_eq!(parse_rfc3339(&ts.to_rfc3339_z()), Ok(ts));
        }
    }

    #[test]
    fn parse_rfc3339_accepts_z_and_numeric_offsets() {
        let whole = at(BASE, 0);
        let cases = [
            ("2026-08-05T12:34:56Z", whole),
            ("2026-08-05T12:34:56+00:00", whole),
            ("2026-08-05T12:34:56-00:00", whole),
            ("2026-08-05T14:34:56+02:00", whole),
            ("2026-08-05T07:04:56-05:30", whole),
            ("2026-08-05T12:34:56.1Z", at(BASE, 100_000_000)),
            ("2026-08-05T12:34:56.120+00:00", at(BASE, 120_000_000)),
            ("2026-08-05T12:34:56.123456789Z", at(BASE, 123_456_789)),
            ("1969-12-31T23:59:59.500+00:00", at(-1, 500_000_000)),
        ];
        for (input, want) in cases {
            assert_eq!(parse_rfc3339(input), Ok(want), "{input}");
        }
    }

    #[test]
    fn parse_rfc3339_rejects_everything_else_jiff_would_take() {
        let rejected = [
            "",
            // no offset
            "2026-08-05T12:34:56",
            // space separator, lowercase designators
            "2026-08-05 12:34:56Z",
            "2026-08-05t12:34:56Z",
            "2026-08-05T12:34:56z",
            // hour-only offset, offset without a colon
            "2026-08-05T12:34:56+00",
            "2026-08-05T12:34:56+0000",
            // no seconds, basic format
            "2026-08-05T12:34Z",
            "20260805T123456Z",
            // RFC 9557 annotations
            "2026-08-05T12:34:56+00:00[UTC]",
            "2026-08-05T12:34:56+02:00[Europe/Paris]",
            // comma fraction, empty fraction, ten fraction digits
            "2026-08-05T12:34:56,5Z",
            "2026-08-05T12:34:56.Z",
            "2026-08-05T12:34:56.1234567891Z",
            // leap second
            "2026-08-05T12:34:60Z",
            // fields out of range
            "2026-13-05T12:34:56Z",
            "2026-08-05T25:34:56Z",
            "2026-08-05T12:34:56+99:00",
            // surrounding or embedded whitespace, named zone
            " 2026-08-05T12:34:56Z",
            "2026-08-05T12:34:56Z ",
            "2026-08-05T12:34:56 +00:00",
            "2026-08-05T12:34:56 UTC",
            // beyond year 9999, non-ASCII tail
            "+10000-01-01T00:00:00+00:00",
            "2026-08-05T12:34:56+00:00é",
        ];
        for input in rejected {
            assert_eq!(parse_rfc3339(input), Err(ParseTimestampError), "{input:?}");
        }
    }

    /// jiff's own parse errors quote the input; ours must not.
    #[test]
    fn parse_error_never_echoes_the_input() {
        let input = "2026-08-05T12:34:56+00:00SENTINEL";
        let jiff_message = input.parse::<Timestamp>().unwrap_err().to_string();
        assert!(jiff_message.contains("SENTINEL"), "{jiff_message}");

        let message = parse_rfc3339(input).unwrap_err().to_string();
        assert!(!message.contains("SENTINEL"), "{message}");
        assert!(!message.contains("2026"), "{message}");

        #[derive(serde::Deserialize, Debug)]
        struct Row {
            #[serde(with = "serde_rfc3339")]
            #[allow(dead_code)]
            at: Timestamp,
        }
        let err = serde_json::from_str::<Row>(&format!(r#"{{"at":"{input}"}}"#)).unwrap_err();
        assert!(!err.to_string().contains("SENTINEL"), "{err}");
    }

    #[test]
    fn serde_rejects_non_rfc3339_shapes() {
        #[derive(serde::Deserialize, Debug)]
        struct Row {
            #[serde(default, with = "serde_rfc3339::option")]
            maybe: Option<Timestamp>,
        }
        for raw in [
            r#"{"maybe":"2026-08-05 12:34:56Z"}"#,
            r#"{"maybe":"2026-08-05T12:34:56+00:00[UTC]"}"#,
            r#"{"maybe":"2026-08-05T12:34Z"}"#,
        ] {
            assert!(serde_json::from_str::<Row>(raw).is_err(), "{raw}");
        }
        let null: Row = serde_json::from_str(r#"{"maybe":null}"#).unwrap();
        assert_eq!(null.maybe, None);
        let missing: Row = serde_json::from_str("{}").unwrap();
        assert_eq!(missing.maybe, None);
    }

    #[test]
    fn saturating_add_clamps_instead_of_panicking() {
        let now = at(BASE, 0);
        assert_eq!(
            saturating_add(now, SignedDuration::from_secs(60)),
            at(BASE + 60, 0)
        );
        assert_eq!(
            saturating_add(now, SignedDuration::from_secs(-60)),
            at(BASE - 60, 0)
        );
        assert_eq!(saturating_add(now, SignedDuration::MAX), Timestamp::MAX);
        assert_eq!(saturating_add(now, SignedDuration::MIN), Timestamp::MIN);
        // 9,999,999 days: representable under chrono, a panic with jiff's `+`.
        let huge = SignedDuration::from_secs(9_999_999 * 86_400);
        assert_eq!(saturating_add(now, huge), Timestamp::MAX);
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
