# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.0](https://github.com/worldcoin/oblivious-gateway-rs/compare/v0.3.1...v0.4.0) - 2026-12-07

### Added

- add opt-in `forwarding.follow_redirects` with per-hop allowlist check ([#22](https://github.com/worldcoin/oblivious-gateway-rs/pull/22))
- optionally log forbidden target hosts with `forwarding.log_forbidden_targets` ([#23](https://github.com/worldcoin/oblivious-gateway-rs/pull/23))

### Fixed

- stop following target redirects by default; a target's 3xx now goes back to the client ([#22](https://github.com/worldcoin/oblivious-gateway-rs/pull/22))
- bump curve25519-dalek to 5.1.0 for RUSTSEC-2026-0620 and pin-project-lite to 0.2.19 ([#28](https://github.com/worldcoin/oblivious-gateway-rs/pull/28))
- bump url to 2.5.9 for RUSTSEC-2026-0592 ([#24](https://github.com/worldcoin/oblivious-gateway-rs/pull/24))

### Other

- bump the Docker build image to Rust 1.100.0 ([#27](https://github.com/worldcoin/oblivious-gateway-rs/pull/27))
- run PR title validation on `pull_request` ([#26](https://github.com/worldcoin/oblivious-gateway-rs/pull/26))
- update Backstage catalog ([#25](https://github.com/worldcoin/oblivious-gateway-rs/pull/25))
- add CODEOWNERS ([#19](https://github.com/worldcoin/oblivious-gateway-rs/pull/19))
- pin the Relyance action to a SHA ([#18](https://github.com/worldcoin/oblivious-gateway-rs/pull/18))
