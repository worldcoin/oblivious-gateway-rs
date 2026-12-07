# Development and releases

## Build and test

Use a Rust toolchain supporting edition 2024 and the locked dependencies,
plus a C/C++ toolchain and CMake for `aws-lc-rs`. The Dockerfile pins its
toolchain and installs native dependencies. Install `cargo-deny` separately
for dependency checks.

```sh
cargo build --locked && cargo test --locked
cargo fmt --all -- --check && cargo clippy --all-targets -- -D warnings
cargo deny check licenses && cargo deny check bans sources && cargo deny check advisories
```

Tests use local targets and TLS fixtures, not external services. Coverage
includes Go-compatible X25519 derivation, both KEMs, config validation,
forwarding, rotation, telemetry and TLS acceptance.

## Nix development environment

The flake provides a reproducible dev shell: the Rust toolchain pinned in
`rust-toolchain.toml` (via rust-overlay) plus CMake, Clang and pkg-config for
`aws-lc-rs`. Requires Nix with flakes enabled.

```sh
nix develop                          # enter the dev shell
nix develop -c cargo test --locked   # run tests without an interactive shell
```

`flake.lock` pins the flake inputs (`nixpkgs`, `rust-overlay`). The flake is a
dev environment only, not a package of the gateway. CI installs the same native
dependencies directly and tracks the latest stable Rust.

## Load tests

The manual [load-test workflow](../.github/workflows/load-test.yml) runs
X25519 and X-Wing against nginx at 1, 10, 100, 1,000 and 10,000 requests/sec,
defaulting to 30 seconds per rate. Artifacts include a direct-target baseline,
probe results, gateway metrics and environment details. It uses maintainer
runners and a published OHTTP probe image; adapt those for other environments.

Compare achieved throughput with offered load. Processes share a runner;
latency includes client crypto and target time. The probe checks decryption
and inner HTTP success, not body correctness. These short, small-response
tests establish neither maximum capacity nor production readiness. Validate
realistic payloads, TLS/relay paths, sustained load, overload and rolling
deployments separately. No throughput or latency target is guaranteed.

## Maintainer image releases

The [release workflow](../.github/workflows/ecr-release.yaml) is specific to
the maintainers' infrastructure. It publishes `linux/amd64` images to private
ECR (`oblivious-gateway-rs`, `eu-central-1`), not GHCR or a public registry.
Building and running the gateway does not require AWS access.

[release-plz](https://release-plz.dev) sets the version. The
[release-plz workflow](../.github/workflows/release-plz.yml) runs on every
push to `main` and keeps a release PR open. That PR bumps `version` in
`Cargo.toml` and adds a `CHANGELOG.md` section, both derived from the
conventional commit messages since the last `vX.Y.Z` tag: `feat` bumps the
minor version, `fix` and other types bump the patch version, and a breaking
change (`!`) bumps the minor version while the major version is 0. See
[release-plz.toml](../release-plz.toml).

1. Review the release PR and wait for CI to pass. You can edit its
   changelog or version, but release-plz rewrites the PR after each merge to
   `main`.
2. Merge the release PR. release-plz then tags the merge commit `vX.Y.Z` and
   publishes a GitHub Release from the changelog section. The published
   release starts the release workflow. Do not create releases or `v*` tags
   by hand: the version in `Cargo.toml` must match the tag.
3. Wait for **Release private image** to succeed. Its job summary records
   the image URI, digest and source commit. Runner access and AWS permissions
   are required; creating the release alone does not prove publication.
   Use a new version instead of overwriting an existing image tag.
4. Deploy separately. Publishing an image does not update running gateways
   or client configurations.
