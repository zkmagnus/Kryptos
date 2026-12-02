# Kryptos maintenance scope

This vendored serde_with 3.24.0 removes the optional chrono and chrono_0_4
features and their dependency. Neither feature is enabled by any Kryptos
workspace feature or target; Jiff and time integrations remain available.
Chrono implementation source remains as historical upstream material behind
`cfg(any())` and is not compiled. This is a local integration patch, not an
upstream serde_with release.
