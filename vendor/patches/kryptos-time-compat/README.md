# Kryptos time compatibility adapter

This application-owned crate replaces the unmaintained `humantime` dependency
in the vendored Arti graph. It uses maintained Jiff, without timezone databases
or additional dependencies. It is not an upstream `humantime` release and does
not reuse that crate's implementation.

Jiff parses and converts each duration term, validates the Gregorian calendar,
and formats UTC timestamps and duration units from hours through nanoseconds.
The adapter enforces the old human-input vocabulary and precision limits,
normalizes repeated or out-of-order units, and preserves the exact historical
state-file spellings. Month/year durations remain **2,630,016 / 31,557,600
seconds**, respectively; they are fixed timeout units, not calendar arithmetic.

UTC timestamp inputs retain the old weak spelling (space or `T`, optional `Z`
or `+00:00`), nanosecond truncation, and leap-second saturation to second 59.
Serialization uses `Z`; nonzero automatic fractions contain nine digits.
Invalid trailing text and malformed non-UTC suffixes are rejected, including
two old parser defects that accepted `...Zjunk` and `....1+99:99` as UTC.
These are not valid historic serialized forms.

Parents keep their Rust import name and declare a Cargo package alias:

```toml
[dependencies.humantime]
package = "kryptos-time-compat"
version = "=0.1.0"
```

The application supplies the reviewed path with a root crates.io patch:

```toml
[patch.crates-io]
kryptos-time-compat = { path = "vendor/patches/kryptos-time-compat" }
```

The maintenance snapshot must install the same adapter source and dependency
aliases. No advisory ignores or package-identity disguises are used.

Run the adapter regressions offline:

```sh
cargo test --manifest-path vendor/patches/kryptos-time-compat/Cargo.toml \
  --locked --offline --target-dir target/time-compat-regressions
```

Tests cover exact duration/timestamp state-file bytes, all supported unit
aliases, fractional precision, full `std::time::Duration` range, deterministic
round trips, Gregorian/leap/date boundaries, wrapper APIs, UTC restrictions,
and malformed-input rejection. Integration through `humantime-serde` and Arti
must also be tested by the application.
