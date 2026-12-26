# Changelog

All notable changes to [`bells`](https://crates.io/crates/bells) will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this crate adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `Signature::verify_batch`, which verifies signatures with one weighted pairing check and gives each item the result of
  Verify.
- `util::batch`, which verifies batches of signatures over any pairing and of secret key shares over any group. It needs
  none of the curves of this crate.

### Changed

- **`Signature::aggregate` returns `PointAtInfinity` for a signature or a sum at infinity.**
- **`Signature::fast_aggregate_verify` returns `PointAtInfinity` for a key at infinity.**

## [0.1.0-beta] - 2026-12-18

- Initial release.

[unreleased]: https://github.com/dashpay/base-sdk/compare/bells-0.1.0-beta...HEAD
[0.1.0-beta]: https://github.com/dashpay/base-sdk/releases/tag/bells-0.1.0-beta
