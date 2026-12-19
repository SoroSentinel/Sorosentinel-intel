# Changelog

All notable changes to this repository. Versions follow [Semantic Versioning](https://semver.org/); until 1.0, minor versions may change schemas additively and patch versions fix bugs.

## [Unreleased]

- Docs site: measurements page updated with the effects coverage after Guard added DEX offers and claimable balances (mainnet `NC-OPERATION-EFFECTS` 68% → 41%).
- Docs site: "Check in SoroSentinel links" page documenting the playground link format, `sorosentinel link` and `checkUrl()` (BUILD_PLAN_SOLID S5 step 1).
- Snapshot publishing implemented: `cmd/snapshot-verify` (offline verification against a pinned key) and `scripts/publish-snapshot.sh` (verify, compare version with the live release asset, upload only if higher, refuse CI), per the runbook's contract (BUILD_PLAN_SOLID S1 step 2; host and token still gated by G2/G3).
- Runbook for publishing the signed snapshot: key generation, rotation with a two-pin overlap, key revocation, and the client states when publishing stops (`docs/runbooks/snapshot-publishing.md`; BUILD_PLAN_SOLID S1 step 1, deployment decisions G1–G3 still open).
- SEP-41 allowance projection and `GET /v1/allowances/{account}`: approve events from every ingested ledger, exact i128 amounts, coverage window, and revocations kept but never listed (BUILD_PLAN #9; new schema `sorosentinel.allowances/1`, additive endpoint).
- `cmd/toml-lint`: SEP-1 `stellar.toml` linter for asset issuers (fetcher reuse, TOML subset reader in `internal/tomldoc`, issuer `home_domain` cross-check via Stellar RPC). JSON-only output until a wording template exists.
- `cmd/intel-ingest -batch-size` (1-200, default 10): the number of ledgers fetched per `getLedgers` call, so a backfill can be throttled. It is the same setting as `-page-size`, which still works; giving both different values, or any value outside 1-200, exits 2 before a source is built. `TestIngestBatchSizeValidationAndChunking` pins the validation and the chunking of a ledger range (#199).
- Docs site: comparison with existing Stellar tools (StellarExpert, Assay, Stellar Agent Guard, contract scanners, transaction explainers).
- Protocol 30 upgrade script, staged until `go-stellar-sdk` v0.8.0 clears the 14-day dependency rule on 2026-11-03 (#37).
- Code of conduct and changelog.
- README and CONTRIBUTING: removed dead community links.

## [0.1.0] - 2026-11-01

First release. The Phase 1 exit test passed on testnet on 2026-10-28.

- Stellar RPC ingestion with checkpoints, gap detection and a per-network single-writer lock. Halts on unknown XDR and on protocols above 29.
- Detectors: asset look-alike codes and home-domain mismatch (SEP-1, via the isolated fetcher).
- Postgres evidence store; rule-table verdicts that are reproducible for the same evidence, `as_of` and ruleset.
- `ScanReport` ingestion as evidence (#50).
- `intel-worker` publishes an Ed25519-signed snapshot; `intel-api` serves read-only lookups.
- Shared schemas and canonical-key vectors used by Guard and Scan.
- Fail-closed wording renderer with a blocklist lint. All templates are drafts awaiting counsel review.
- Alert classification and on-call runbooks.
- `make demo`: the full testnet flow in Docker.

[Unreleased]: https://github.com/SoroSentinel/Sorosentinel-intel/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/SoroSentinel/Sorosentinel-intel/releases/tag/v0.1.0
