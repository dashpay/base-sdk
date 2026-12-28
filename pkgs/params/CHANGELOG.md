# Changelog

All notable changes to [`dash-params`](https://crates.io/crates/dash-params) will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this crate adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `ConsensusParams::is_llmq_enabled` and `ConsensusParams::is_llmq_rotating`, which tell when quorum types run and
  rotate.
- `ConsensusParams::drops_removed_members`, which tells whether a rotation cycle still draws from members that left the
  masternode list.
- `LlmqParams::is_mining_height`, which tells when a block may carry a commitment.
- `LlmqType::WORK_BLOCK_DEPTH` and `LlmqType::SIGN_HEIGHT_OFFSET`.

### Changed

- **`ConsensusParams` has two more fields**, `legacy_rotation_cycles` for the cycles of testnet that draw members by the
  legacy walk, and `removed_members_height` for the rule of `ConsensusParams::drops_removed_members`.
- Mainnet and testnet have the minimum chain work, assumed-valid block, checkpoint and transaction statistics of the
  reference implementation v24.1.0-rc.4.

## [0.2.0-beta] - 2026-12-28

### Added

- **`BuriedDeployment::V24` and `ConsensusParams::v24_height`**, the height of the v24 hard fork, 2588544 on mainnet,
  1578000 on testnet and 432 on regtest.
- `Bip9Deployments::relay_fee` and `Bip9Deployments::pqai`, on version bits 15 and 16.

### Changed

- **`Bip9Deployments::v24` is removed.** The deployment is now buried, see `BuriedDeployment::V24`.
- The BIP9 warning floor of mainnet and testnet moves up to the end of the first window after `v24`.
- Mainnet and testnet have the minimum chain work, assumed-valid block, checkpoint and transaction statistics of the
  reference implementation v24.1.0-rc.3.

## [0.1.1-beta] - 2026-12-20

### Changed

- Updated to `dash-num` 0.3.1.

## [0.1.0-beta] - 2026-11-07

- Initial release.

[unreleased]: https://github.com/dashpay/base-sdk/compare/dash-params-0.2.0-beta...HEAD
[0.2.0-beta]: https://github.com/dashpay/base-sdk/compare/dash-params-0.1.1-beta...dash-params-0.2.0-beta
[0.1.1-beta]: https://github.com/dashpay/base-sdk/compare/dash-params-0.1.0-beta...dash-params-0.1.1-beta
[0.1.0-beta]: https://github.com/dashpay/base-sdk/releases/tag/dash-params-0.1.0-beta
