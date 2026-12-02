use kryptos_time_compat::*;
use std::time::{Duration as StdDuration, UNIX_EPOCH};

#[test]
fn realistic_arti_configuration_and_repeated_units() {
    for (input, seconds, nanos) in [
        ("0", 0, 0),
        ("0s", 0, 0),
        (" 2 hours 30min ", 9000, 0),
        ("1hr", 3600, 0),
        ("1m30s", 90, 0),
        ("24 hours", 86400, 0),
        ("1week", 604800, 0),
        ("1month", 2630016, 0),
        ("1M", 2630016, 0),
        ("1year", 31557600, 0),
        ("1s 2s 1m", 63, 0),
        ("1 2 h", 43200, 0),
        ("0.5h", 1800, 0),
        ("0.5days", 43200, 0),
        ("3.001us", 0, 3001),
        ("0.0000000001m", 0, 6),
        ("1µs", 0, 1000),
        ("1ns", 0, 1),
    ] {
        assert_eq!(
            parse_duration(input).unwrap(),
            StdDuration::new(seconds, nanos),
            "{input:?}"
        );
    }
}

#[test]
fn legacy_unit_aliases() {
    for (aliases, expected) in [
        ("ns nsec nanos", StdDuration::from_nanos(1)),
        ("us usec µs", StdDuration::from_micros(1)),
        ("ms msec millis", StdDuration::from_millis(1)),
        ("s sec secs second seconds", StdDuration::from_secs(1)),
        ("m min mins minute minutes", StdDuration::from_secs(60)),
        ("h hr hrs hour hours", StdDuration::from_secs(3600)),
        ("d day days", StdDuration::from_secs(86400)),
        ("w wk wks week weeks", StdDuration::from_secs(604800)),
        ("M month months", StdDuration::from_secs(2630016)),
        ("y yr yrs year years", StdDuration::from_secs(31557600)),
    ] {
        for alias in aliases.split_whitespace() {
            assert_eq!(parse_duration(&format!("1{alias}")), Ok(expected));
        }
    }
}

#[test]
fn duration_error_and_overflow_boundaries() {
    for input in [
        "", "   ", "-1s", "+1s", "P1D", "1:00:00", ".5s", "1.s", "1,5s", "1foo", "1S", "12", "0 ",
    ] {
        assert!(parse_duration(input).is_err(), "{input:?}");
    }
    for input in [
        "0.5ns",
        "0.0ns",
        "0.0001us",
        "0.0000000001s",
        "0.0001h",
        "18446744073709551616s",
        "18446744073709551615s 1s",
        "18446744073709551615ms",
        "1.00000000000000000000s",
    ] {
        assert_eq!(
            parse_duration(input),
            Err(DurationError::NumberOverflow),
            "{input:?}"
        );
    }
    assert_eq!(
        parse_duration("18446744073709551615s"),
        Ok(StdDuration::from_secs(u64::MAX))
    );
    assert_eq!(
        parse_duration("18446744073709551615s 999999999ns"),
        Ok(StdDuration::MAX)
    );
    assert_eq!(
        parse_duration("18446744073709551615s 1s"),
        Err(DurationError::NumberOverflow)
    );
    assert_eq!(
        parse_duration("1é"),
        Err(DurationError::InvalidCharacter(1))
    );
}

#[test]
fn exact_persisted_duration_spellings() {
    let vectors = [
        (StdDuration::ZERO, "0s"),
        (StdDuration::from_secs(86400), "1day"),
        (StdDuration::from_secs(172800), "2days"),
        (StdDuration::from_secs(2630016), "1month"),
        (StdDuration::from_secs(31557600), "1year"),
        (
            StdDuration::new(
                2 * 31557600 + 2630016 + 15 * 86400 + 5 * 3600 + 59 * 60 + 1,
                123456789,
            ),
            "2years 1month 15days 5h 59m 1s 123ms 456us 789ns",
        ),
        (StdDuration::new(0, 1000001), "1ms 1ns"),
        (StdDuration::new(9420, 0), "2h 37m"),
    ];
    for (value, encoded) in vectors {
        assert_eq!(format_duration(value).to_string(), encoded);
        assert_eq!(parse_duration(encoded).unwrap(), value);
    }
}

#[test]
fn full_duration_range_and_deterministic_roundtrips() {
    let mut state = 0x1a2b3c4d5e6f7788u64;
    for _ in 0..2048 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let value = StdDuration::new(state, (state % 1_000_000_000) as u32);
        assert_eq!(
            parse_duration(&format_duration(value).to_string()),
            Ok(value)
        );
    }
    assert_eq!(
        parse_duration(&format_duration(StdDuration::MAX).to_string()),
        Ok(StdDuration::MAX)
    );
}

#[test]
fn timestamp_configuration_and_weak_serde_vectors() {
    let expected = UNIX_EPOCH + StdDuration::new(1675944000, 123456789);
    for input in [
        "2023-02-09T12:00:00.123456789Z",
        "2023-02-09T12:00:00.123456789+00:00",
        "2023-02-09 12:00:00.123456789",
        "2023-02-09 12:00:00.123456789Z",
        "2023-02-09T12:00:00.12345678901234567890Z",
    ] {
        assert_eq!(parse_rfc3339_weak(input), Ok(expected), "{input}");
    }
    assert_eq!(
        parse_rfc3339("2023-02-09T12:00:00.123456789Z"),
        Ok(expected)
    );
    assert!(parse_rfc3339("2023-02-09 12:00:00Z").is_err());
    assert!(parse_rfc3339("2023-02-09T12:00:00").is_err());
    assert_eq!(parse_rfc3339_weak("1970-01-01 00:00:00."), Ok(UNIX_EPOCH));
}

#[test]
fn exact_timestamp_precision_spellings() {
    let value = UNIX_EPOCH + StdDuration::new(1675944000, 123400000);
    assert_eq!(
        format_rfc3339(value).to_string(),
        "2023-02-09T12:00:00.123400000Z"
    );
    assert_eq!(
        format_rfc3339_seconds(value).to_string(),
        "2023-02-09T12:00:00Z"
    );
    assert_eq!(
        format_rfc3339_millis(value).to_string(),
        "2023-02-09T12:00:00.123Z"
    );
    assert_eq!(
        format_rfc3339_micros(value).to_string(),
        "2023-02-09T12:00:00.123400Z"
    );
    assert_eq!(
        format_rfc3339_nanos(value).to_string(),
        "2023-02-09T12:00:00.123400000Z"
    );
    assert_eq!(
        format_rfc3339(UNIX_EPOCH).to_string(),
        "1970-01-01T00:00:00Z"
    );
    assert_eq!(
        format_rfc3339_nanos(UNIX_EPOCH).to_string(),
        "1970-01-01T00:00:00.000000000Z"
    );
}

#[test]
fn gregorian_leap_seconds_and_date_limits() {
    let last = parse_rfc3339("2016-12-31T23:59:59Z").unwrap();
    assert_eq!(parse_rfc3339("2016-12-31T23:59:60Z"), Ok(last));
    assert!(parse_rfc3339("2000-02-29T00:00:00Z").is_ok());
    for input in [
        "1900-02-29T00:00:00Z",
        "2100-02-29T00:00:00Z",
        "2023-04-31T00:00:00Z",
        "1969-12-31T23:59:59Z",
        "2023-01-01T24:00:00Z",
        "2023-01-01T00:60:00Z",
        "2023-01-01T00:00:61Z",
    ] {
        assert_eq!(
            parse_rfc3339(input),
            Err(TimestampError::OutOfRange),
            "{input}"
        );
    }
    #[cfg(target_pointer_width = "64")]
    {
        let max = parse_rfc3339("9999-12-31T23:59:59.999999999Z").unwrap();
        assert_eq!(
            format_rfc3339(max).to_string(),
            "9999-12-31T23:59:59.999999999Z"
        );
    }
}

#[test]
fn timestamps_reject_local_offsets_and_malformed_suffixes() {
    for input in [
        "2023-02-09T12:00:00+01:00",
        "2023-02-09T12:00:00-00:00",
        "2023-02-09T12:00:00z",
        "2023-02-09T12:00:00Zjunk",
        "2023-02-09T12:00:00.1+99:99",
        "2023-02-09T12:00:00.1Zjunk",
        "2023-02-09T12:00:00.éZ",
        "",
    ] {
        assert!(parse_rfc3339_weak(input).is_err(), "{input}");
    }
}

#[test]
fn wrappers_and_reference_accessors() {
    let duration: Duration = "1h 5m".parse().unwrap();
    assert_eq!(duration.as_secs(), 3900);
    assert_eq!(duration.to_string(), "1h 5m");
    assert_eq!(format_duration(*duration).get_ref(), duration.as_ref());
    let time: Timestamp = "2023-02-09 12:00:00".parse().unwrap();
    assert_eq!(time.to_string(), "2023-02-09T12:00:00Z");
    assert_eq!(format_rfc3339(*time).get_ref(), time.as_ref());
}
