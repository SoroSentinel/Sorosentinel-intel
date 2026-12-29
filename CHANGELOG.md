# Changelog

All notable changes to this repository. Versions follow [Semantic Versioning](https://semver.org/); until 1.0, minor versions may change schemas additively and patch versions fix bugs.

## [Unreleased]

- Fixed: a full rate-limit table no longer refuses every new client of the read API, nor scans all 100,000 entries for each of them. The client seen longest ago makes room.
- Fixed: `intel-worker` no longer signs a snapshot with the current time while its data is old or empty. It publishes once the newest ingested ledger closed at most five minutes ago, tries again every 10 seconds until then, and logs `snapshot not published` meanwhile, so Guard clients see the last snapshot go stale instead of trusting old data.
- Fixed: an issuer with more than 1,000 look-alike assets no longer stops the worker, and slow `home_domain` servers no longer hold up ingestion. An issuer's assets share one `stellar.toml` fetch per ledger, home-domain checks use at most half of the time between ledgers, and an asset gets at most one home-domain mismatch a day unless a human reviewed it in between. A check that does not fit runs at the asset's next trustline.
- Fixed: an entity with more than 10,000 evidence rows no longer stops the worker. A verdict is decided from the newest 1,000 rows of each detector, which decide exactly as all rows would.
- Security: Go 1.27.5 (was 1.27.1 in `go.mod`, 1.27.2 in the Docker images) and `github.com/klauspost/compress` v1.20.2 (was v1.18.7), clearing every `govulncheck` finding that reached our code.
- Fixed: `ValidateDatabaseURL` judged the host written in the URL, but the driver connects to a `?host=` parameter or `PGHOST` when one is set, so a remote database could pass as local and be used without verified TLS. It now checks every host the driver will dial.
- Fixed: `intel-worker` refuses a `-start-ledger` or `-page-size` over 32 bits instead of silently wrapping it.
- The `stellar.toml` fetcher also refuses the local-use NAT64 range `64:ff9b:1::/48`.
- Runbooks and code comments describe the current XDR pin (v0.8.0, Protocol 30) and say that the read API does its own rate limiting.
- Tests: the committed `deploy/monitoring` files must match the generator byte for byte (`TestMonitoringConfigsInSync`, #228); a snapshot holds no plaintext account, asset, contract or domain (#229); snapshot files are replaced atomically, now through `snapshot.WriteFileAtomic` (moved from `internal/pipeline`, behavior unchanged apart from skipping the directory sync on Windows), with a concurrent-reader test (#230); and the demo tools refuse any network but testnet (#231).
- Docker build context: `.dockerignore` now drops `.env*` and `*.pem` files at any depth, not only at the repo root; `deploy/docker` tests check every image runs as a non-root `USER`, pins its base images by digest and copies no secrets (#235).
- Monitoring: `SNAPSHOT_AGE_HALF_MAX_AGE` pages when no snapshot has been published for half of the Guard clients' max age (1800 s at the 3600 s default), with its runbook section and regenerated `deploy/monitoring/` files (BUILD_PLAN_SOLID S1, #233).
- `scripts/upgrade-p30.sh --dry-run`: prints the cooldown state and each step the Protocol 30 upgrade would run, executes none, changes no file and exits 0 (also before the cooldown has elapsed); unknown arguments exit 2; `--help` added. Documented in `docs/runbooks/protocol-upgrade.md` (#196).
- Read API errors use one envelope, `{"error":{"code","message","request_id"}}`, on every handler, with each code's fixed message in one catalog and every code documented as `ErrorCode` in `intel.v1.yaml`. Every response carries an `X-Request-Id` header that matches the error's `request_id` and the request's log line. **Breaking for clients that read `error` as a string;** the codes themselves are unchanged (#262).
- `scripts/sync-docs.sh --check` prints a diff summary for every drifted copy (lines to add and remove and the start of the diff) and a final count, and is covered by tests that prove it writes nothing (#256).
- `go test ./deploy/` validates `deploy/docker-compose.yml`: env-var placeholders for every credential, required variables fail closed, no secret-shaped value, testnet only, loopback-only port, pinned images; `docs/runbooks/local-demo.md` documents every variable (#263).
- Docs site: Intel API quickstart with `curl` examples for entity lookups, `batchGet`, allowances and errors, replayed against the API by a test (#257).
- Docs site: measurements page updated with the effects coverage after Guard added DEX offers and claimable balances (mainnet `NC-OPERATION-EFFECTS` 68% → 41%).
- Docs site: "Check in SoroSentinel links" page documenting the playground link format, `sorosentinel link` and `checkUrl()` (BUILD_PLAN_SOLID S5 step 1).
- Snapshot publishing implemented: `cmd/snapshot-verify` (offline verification against a pinned key) and `scripts/publish-snapshot.sh` (verify, compare version with the live release asset, upload only if higher, refuse CI), per the runbook's contract (BUILD_PLAN_SOLID S1 step 2; host and token still gated by G2/G3).
- Runbook for publishing the signed snapshot: key generation, rotation with a two-pin overlap, key revocation, and the client states when publishing stops (`docs/runbooks/snapshot-publishing.md`; BUILD_PLAN_SOLID S1 step 1, deployment decisions G1–G3 still open).
- SEP-41 allowance projection and `GET /v1/allowances/{account}`: approve events from every ingested ledger, exact i128 amounts, coverage window, and revocations kept but never listed (BUILD_PLAN #9; new schema `sorosentinel.allowances/1`, additive endpoint).
- `cmd/toml-lint`: SEP-1 `stellar.toml` linter for asset issuers (fetcher reuse, TOML subset reader in `internal/tomldoc`, issuer `home_domain` cross-check via Stellar RPC). JSON-only output until a wording template exists.
- `cmd/intel-ingest -batch-size` (1-200, default 10): the number of ledgers fetched per `getLedgers` call, so a backfill can be throttled. It is the same setting as `-page-size`, which still works; giving both different values, or any value outside 1-200, exits 2 before a source is built. `TestIngestBatchSizeValidationAndChunking` pins the validation and the chunking of a ledger range (#199).
- Docs site: comparison with existing Stellar tools (StellarExpert, Assay, Stellar Agent Guard, contract scanners, transaction explainers).
- Protocol 30 upgrade script, staged until `go-stellar-sdk` v0.8.0 clears the 14-day dependency rule on 2026-11-03 (#37).
- `xdrtest` operation builders for Payment, PathPaymentStrictReceive/Send, CreateAccount, ChangeTrust, SetOptions, AccountMerge and InvokeHostFunction, plus `OperationBase64`, with `TestXDRTestBuildersRoundTrip` (valid base64, byte-exact round trip, field values kept, damaged encodings refused, accepted by `xdrcompat.ContractAndWasm`) (#197).
- Code of conduct and changelog.
- README and CONTRIBUTING: removed dead community links.
- Fixed: ingestion projected facts from transactions that did not succeed. The apply metadata of a failed transaction (home-domain change, trustline, contract write, `approve` event) is no longer read; fee processing still is. `TestFailedTxIgnoredByProjection` pins it for `Decode` and `Modules` (#198).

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
