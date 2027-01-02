# Changelog

All notable changes to [`bells`](https://crates.io/crates/bells) will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this crate adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.1-beta] - 2027-01-01

### Added

- The `portable` feature, which builds the curves for hosts below the system requirements.

### Changed

- **Builds of `p509` without `portable` require x86-64-v3, ADX and AES on x86_64, and NEON and AES on AArch64.**
- The base field of BLS24-509 runs in assembly on x86_64 and AArch64, which speeds up every operation of the curve.
- Inverses and square tests of the base field take division steps in constant time, which speeds up hashing and signing.

## [0.2.0-beta] - 2026-12-28

### Added

- `Signature::verify_batch`, which verifies signatures with one weighted pairing check and gives each item the result of
  Verify. It returns the failure of its random source.
- `util::batch`, which verifies batches of signatures over any pairing and of secret key shares over any group. It needs
  none of the curves of this crate.
- `scheme::Verifier`, which verifies many signatures over one curve with the pairing lines of the generator prepared
  once.
- `util::MultiScalarMul`, the trait of groups that sum products of public points and scalars in variable time.
- `util::threshold::interpolate_vartime` and `util::threshold::eval_poly_vartime`, which recover and derive shares by
  one sum of products in variable time, for public points in the prime-order subgroup.

### Changed

- **`Signature::aggregate` returns `PointAtInfinity` for a signature or a sum at infinity.**
- **`Signature::fast_aggregate_verify` returns `PointAtInfinity` for a key at infinity.**
- **`Signature::recover` and `PublicKey::derive_share` require `util::MultiScalarMul` of the group of the shares.** Code
  generic over the curve replaces its `Group` bound, and `p509` meets the new one.

## [0.1.0-beta] - 2026-12-18

- Initial release.

[unreleased]: https://github.com/dashpay/base-sdk/compare/bells-0.2.1-beta...HEAD
[0.2.1-beta]: https://github.com/dashpay/base-sdk/compare/bells-0.2.0-beta...bells-0.2.1-beta
[0.2.0-beta]: https://github.com/dashpay/base-sdk/compare/bells-0.1.0-beta...bells-0.2.0-beta
[0.1.0-beta]: https://github.com/dashpay/base-sdk/releases/tag/bells-0.1.0-beta
