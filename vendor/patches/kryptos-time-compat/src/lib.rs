//! Stable Arti configuration/persistence formats on maintained Jiff primitives.
//!
//! This is an application adapter, not a general replacement for `humantime`.
//! Jiff owns duration conversion, Gregorian validation and UTC formatting. The
//! boundary preserves Arti's existing unit vocabulary, fixed month/year lengths,
//! nanosecond precision policy, and serialized spellings. See the README for
//! deliberately rejected malformed timestamps.

#![forbid(unsafe_code)]

use jiff::fmt::friendly::{Designator, SpanParser, SpanPrinter};
use std::time::{Duration as StdDuration, UNIX_EPOCH};
use std::{fmt, ops::Deref, str::FromStr, time::SystemTime};

/// Invalid human duration, with byte offsets into the original input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DurationError {
    InvalidCharacter(usize),
    NumberExpected(usize),
    UnknownUnit {
        start: usize,
        end: usize,
        unit: String,
        value: u64,
    },
    NumberOverflow,
    Empty,
}

impl fmt::Display for DurationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCharacter(at) => write!(f, "invalid duration character at byte {at}"),
            Self::NumberExpected(at) => write!(f, "duration number expected at byte {at}"),
            Self::UnknownUnit { unit, .. } => write!(f, "unknown duration unit {unit:?}"),
            Self::NumberOverflow => f.write_str("duration exceeds supported range or precision"),
            Self::Empty => f.write_str("duration is empty"),
        }
    }
}

impl std::error::Error for DurationError {}

/// Invalid UTC timestamp.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimestampError {
    OutOfRange,
    InvalidDigit,
    InvalidFormat,
}

impl fmt::Display for TimestampError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::OutOfRange => "timestamp component is out of range",
            Self::InvalidDigit => "timestamp contains an invalid digit",
            Self::InvalidFormat => "invalid UTC timestamp format",
        })
    }
}

impl std::error::Error for TimestampError {}

/// Read a legacy numeric token, normalizing whitespace between digits.
fn digits(input: &str, position: &mut usize) -> String {
    let mut result = String::new();
    while let Some(c) = input[*position..].chars().next() {
        if c.is_ascii_digit() {
            result.push(c);
        } else if !c.is_whitespace() {
            break;
        }
        *position += c.len_utf8();
    }
    result
}

fn checked_number(s: &str) -> Result<u64, DurationError> {
    s.parse().map_err(|_| DurationError::NumberOverflow)
}

/// Parse the human duration syntax used by Arti and its stored state.
pub fn parse_duration(input: &str) -> Result<StdDuration, DurationError> {
    if input == "0" {
        return Ok(StdDuration::ZERO);
    }
    let mut position = 0;
    let mut total = StdDuration::ZERO;
    let mut any = false;
    while position < input.len() {
        while input[position..].starts_with(char::is_whitespace) {
            position += input[position..].chars().next().unwrap().len_utf8();
        }
        if position == input.len() {
            break;
        }
        if !input.as_bytes()[position].is_ascii_digit() {
            return Err(DurationError::NumberExpected(position));
        }
        let whole = digits(input, &mut position);
        let number = checked_number(&whole)?;
        let fraction = if input.as_bytes().get(position) == Some(&b'.') {
            position += 1;
            let fraction = digits(input, &mut position);
            if fraction.is_empty() {
                return Err(DurationError::InvalidCharacter(position));
            }
            Some(fraction)
        } else {
            None
        };
        let unit_start = position;
        while let Some(c) = input[position..].chars().next() {
            if c.is_ascii_alphabetic() || c == 'µ' {
                position += c.len_utf8();
            } else if c.is_ascii_digit() || c.is_whitespace() {
                break;
            } else {
                return Err(DurationError::InvalidCharacter(position));
            }
        }
        let original_unit = &input[unit_start..position];
        // The fixed calendar approximations below are existing wire semantics.
        // Never apply Jiff calendar month/year arithmetic to a timeout.
        let (unit, scale, subsecond) = match original_unit {
            "ns" | "nsec" | "nanos" => ("ns", 1, true),
            "us" | "usec" | "µs" => ("us", 1_000, true),
            "ms" | "msec" | "millis" => ("ms", 1_000_000, true),
            "s" | "sec" | "secs" | "second" | "seconds" => ("s", 1, false),
            "m" | "min" | "mins" | "minute" | "minutes" => ("m", 60, false),
            "h" | "hr" | "hrs" | "hour" | "hours" => ("h", 3_600, false),
            "d" | "day" | "days" => ("fixed", 86_400, false),
            "w" | "wk" | "wks" | "week" | "weeks" => ("fixed", 604_800, false),
            "M" | "month" | "months" => ("fixed", 2_630_016, false),
            "y" | "yr" | "yrs" | "year" | "years" => ("fixed", 31_557_600, false),
            _ => {
                return Err(DurationError::UnknownUnit {
                    start: unit_start,
                    end: position,
                    unit: original_unit.into(),
                    value: number,
                })
            }
        };
        // Preserve the former accepted range rather than silently truncating
        // fractional nanoseconds or broadening to signed/ISO/clock durations.
        number
            .checked_mul(scale)
            .ok_or(DurationError::NumberOverflow)?;
        let fractional = match fraction.as_deref() {
            None => None,
            Some(s) => {
                let numerator = checked_number(s)?;
                let denominator = 10u64
                    .checked_pow(
                        s.len()
                            .try_into()
                            .map_err(|_| DurationError::NumberOverflow)?,
                    )
                    .ok_or(DurationError::NumberOverflow)?;
                let multiplier = if subsecond {
                    scale
                } else if scale <= 60 {
                    scale * 1_000_000_000
                } else {
                    scale
                };
                let scaled = numerator
                    .checked_mul(multiplier)
                    .ok_or(DurationError::NumberOverflow)?;
                if unit == "ns" || scaled % denominator != 0 {
                    return Err(DurationError::NumberOverflow);
                }
                Some((s, scaled / denominator))
            }
        };
        let canonical = if unit == "fixed" {
            format!(
                "{}s",
                number
                    .checked_mul(scale)
                    .ok_or(DurationError::NumberOverflow)?
            )
        } else {
            format!("{whole}{unit}")
        };
        // Parse one term at a time: legacy inputs allow repeated/out-of-order
        // units, whereas Jiff's multi-term grammar intentionally requires order.
        let mut part = SpanParser::new()
            .parse_unsigned_duration(canonical)
            .map_err(|_| DurationError::NumberOverflow)?;
        if let Some((_, fraction)) = fractional {
            // Convert an exactly representable fraction into an integer unit.
            // This also supports legacy fractions with >9 decimal places when
            // they still represent an exact nanosecond (e.g. 0.0000000001m).
            let suffix = if subsecond || scale <= 60 { "ns" } else { "s" };
            let tail = SpanParser::new()
                .parse_unsigned_duration(format!("{fraction}{suffix}"))
                .map_err(|_| DurationError::NumberOverflow)?;
            part = part
                .checked_add(tail)
                .ok_or(DurationError::NumberOverflow)?;
        }
        total = total
            .checked_add(part)
            .ok_or(DurationError::NumberOverflow)?;
        any = true;
    }
    if any {
        Ok(total)
    } else {
        Err(DurationError::Empty)
    }
}

/// Stable human-readable duration, retaining existing state-file spellings.
#[derive(Clone, Debug)]
pub struct FormattedDuration(StdDuration);

pub fn format_duration(value: StdDuration) -> FormattedDuration {
    FormattedDuration(value)
}

impl FormattedDuration {
    pub fn get_ref(&self) -> &StdDuration {
        &self.0
    }
}

impl fmt::Display for FormattedDuration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut seconds = self.0.as_secs();
        let mut wrote = false;
        for (scale, label) in [(31_557_600, "year"), (2_630_016, "month"), (86_400, "day")] {
            let count = seconds / scale;
            seconds %= scale;
            if count != 0 {
                if wrote {
                    f.write_str(" ")?;
                }
                write!(f, "{count}{label}{}", if count == 1 { "" } else { "s" })?;
                wrote = true;
            }
        }
        let remainder = StdDuration::new(seconds, self.0.subsec_nanos());
        if !remainder.is_zero() || !wrote {
            if wrote {
                f.write_str(" ")?;
            }
            f.write_str(
                &SpanPrinter::new()
                    .designator(Designator::HumanTime)
                    .unsigned_duration_to_string(&remainder),
            )?;
        }
        Ok(())
    }
}

/// Parse an explicitly UTC RFC3339 timestamp.
pub fn parse_rfc3339(input: &str) -> Result<SystemTime, TimestampError> {
    if input.as_bytes().get(10) != Some(&b'T')
        || !(input.ends_with('Z') || input.ends_with("+00:00"))
    {
        return Err(TimestampError::InvalidFormat);
    }
    parse_rfc3339_weak(input)
}

/// Parse the existing human-input syntax: a space or `T`, optional UTC suffix.
pub fn parse_rfc3339_weak(input: &str) -> Result<SystemTime, TimestampError> {
    let bytes = input.as_bytes();
    if bytes.len() < 19
        || !input.is_ascii()
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || !matches!(bytes[10], b'T' | b' ')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return Err(TimestampError::InvalidFormat);
    }
    if (0..19)
        .filter(|i| ![4, 7, 10, 13, 16].contains(i))
        .any(|i| !bytes[i].is_ascii_digit())
    {
        return Err(TimestampError::InvalidDigit);
    }
    let year = input[..4]
        .parse::<u16>()
        .map_err(|_| TimestampError::InvalidDigit)?;
    if year < 1970 {
        return Err(TimestampError::OutOfRange);
    }
    let rest = &input[19..];
    let body = rest
        .strip_suffix("+00:00")
        .or_else(|| rest.strip_suffix('Z'))
        .unwrap_or(rest);
    let fraction = if body.is_empty() {
        ""
    } else {
        let digits = body
            .strip_prefix('.')
            .ok_or(TimestampError::InvalidFormat)?;
        if !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(TimestampError::InvalidDigit);
        }
        &digits[..digits.len().min(9)]
    };
    let mut normalized = input[..19].to_owned();
    normalized.replace_range(10..11, "T");
    // Existing persisted leap-second semantics are saturation to second 59.
    if &input[17..19] == "60" {
        normalized.replace_range(17..19, "59");
    }
    if !fraction.is_empty() {
        normalized.push('.');
        normalized.push_str(fraction);
    }
    // Civil arithmetic is explicitly UTC here and preserves the full old
    // year-9999 range; Jiff Timestamp reserves an offset safety margin there.
    let datetime = normalized
        .parse::<jiff::civil::DateTime>()
        .map_err(|_| TimestampError::OutOfRange)?;
    let duration = datetime.duration_since(jiff::civil::date(1970, 1, 1).at(0, 0, 0, 0));
    #[cfg(all(
        target_pointer_width = "32",
        not(target_os = "windows"),
        not(target_arch = "wasm32")
    ))]
    if duration.as_secs() > i64::from(i32::MAX) {
        return Err(TimestampError::OutOfRange);
    }
    UNIX_EPOCH
        .checked_add(duration.unsigned_abs())
        .ok_or(TimestampError::OutOfRange)
}

#[derive(Clone, Copy, Debug)]
enum Precision {
    Smart,
    Digits(u8),
}

/// UTC timestamp using Arti's existing fixed fractional precision.
#[derive(Clone, Debug)]
pub struct Rfc3339Timestamp(SystemTime, Precision);

pub fn format_rfc3339(time: SystemTime) -> Rfc3339Timestamp {
    Rfc3339Timestamp(time, Precision::Smart)
}
pub fn format_rfc3339_seconds(time: SystemTime) -> Rfc3339Timestamp {
    Rfc3339Timestamp(time, Precision::Digits(0))
}
pub fn format_rfc3339_millis(time: SystemTime) -> Rfc3339Timestamp {
    Rfc3339Timestamp(time, Precision::Digits(3))
}
pub fn format_rfc3339_micros(time: SystemTime) -> Rfc3339Timestamp {
    Rfc3339Timestamp(time, Precision::Digits(6))
}
pub fn format_rfc3339_nanos(time: SystemTime) -> Rfc3339Timestamp {
    Rfc3339Timestamp(time, Precision::Digits(9))
}

impl Rfc3339Timestamp {
    pub fn get_ref(&self) -> &SystemTime {
        &self.0
    }
}

impl fmt::Display for Rfc3339Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let value = self.0.duration_since(UNIX_EPOCH).map_err(|_| fmt::Error)?;
        if value.as_secs() >= 253_402_300_800 {
            return Err(fmt::Error);
        }
        let datetime = jiff::civil::date(1970, 1, 1)
            .at(0, 0, 0, 0)
            .checked_add(value)
            .map_err(|_| fmt::Error)?;
        write!(f, "{}", datetime.strftime("%Y-%m-%dT%H:%M:%S"))?;
        let digits = match self.1 {
            Precision::Smart if value.subsec_nanos() == 0 => 0,
            Precision::Smart => 9,
            Precision::Digits(n) => n,
        };
        if digits != 0 {
            let scaled = value.subsec_nanos() / 10u32.pow(9 - u32::from(digits));
            write!(f, ".{scaled:0width$}", width = usize::from(digits))?;
        }
        f.write_str("Z")
    }
}

/// `FromStr`/`Display` bridge used by Arti errors and configuration.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Duration(StdDuration);
impl Duration {
    pub const fn new(value: StdDuration) -> Self {
        Self(value)
    }
}
impl From<StdDuration> for Duration {
    fn from(value: StdDuration) -> Self {
        Self(value)
    }
}
impl From<Duration> for StdDuration {
    fn from(value: Duration) -> Self {
        value.0
    }
}
impl AsRef<StdDuration> for Duration {
    fn as_ref(&self) -> &StdDuration {
        &self.0
    }
}
impl Deref for Duration {
    type Target = StdDuration;
    fn deref(&self) -> &StdDuration {
        &self.0
    }
}
impl FromStr for Duration {
    type Err = DurationError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parse_duration(s).map(Self)
    }
}
impl fmt::Display for Duration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        format_duration(self.0).fmt(f)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(SystemTime);
impl From<SystemTime> for Timestamp {
    fn from(value: SystemTime) -> Self {
        Self(value)
    }
}
impl From<Timestamp> for SystemTime {
    fn from(value: Timestamp) -> Self {
        value.0
    }
}
impl AsRef<SystemTime> for Timestamp {
    fn as_ref(&self) -> &SystemTime {
        &self.0
    }
}
impl Deref for Timestamp {
    type Target = SystemTime;
    fn deref(&self) -> &SystemTime {
        &self.0
    }
}
impl FromStr for Timestamp {
    type Err = TimestampError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parse_rfc3339_weak(s).map(Self)
    }
}
impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        format_rfc3339(self.0).fmt(f)
    }
}
