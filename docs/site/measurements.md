---
title: Measurements
---

# Measurements

Numbers from running Guard over real Stellar traffic, with the commands to
reproduce them. They are counts, not judgments. No transaction here is
labelled, so a finding that fires is a finding that fired. It is not a
confirmed problem and not a false positive. Precision against the labelled
corpus is a separate, later measurement (see [What is not measured yet](#what-is-not-measured-yet)).

## The runs

| | Mainnet | Testnet |
|---|---|---|
| Transactions | 12,000 | 11,518 |
| Exported | 2026-10-28 | 2026-12-03 13:57 UTC |
| Source | Stellar RPC `getTransactions`, recent ledgers | Stellar RPC `getTransactions`, the latest ~500 ledgers (`soroban-testnet.stellar.org`) |
| `asOf` passed to `analyze()` | 2026-10-28T19:24:00Z | 2026-12-03T13:57:44Z |
| Guard version | `main` at `429a01c`, plus the `--analyze` replay mode (Guard PR "measure finding rates on real traffic") | same |
| Snapshot | none: counterparty checks did not run | none |

The exact ledger range of the testnet export was not recorded. Each run's
summary includes it from now on.

## Decoding

| | Mainnet | Testnet |
|---|---|---|
| Decoded | 12,000 (100%) | 11,518 (100%) |
| `unanalyzable` | 0 | 0 |
| Fee-bump envelopes | 4,919 (41%) | 734 (6%) |
| Transactions with an operation Guard decodes but does not derive effects for (`NC-OPERATION-EFFECTS`) | 8,181 (68%) | 9,694 (84%) |

On mainnet, most of that 68% was DEX offers and claimable balances. At the
time of these runs Guard decoded and listed them but did not compute their
balance effects. On testnet, it is mostly contract invocations, which need
simulation.

**Update, 2026-12-03:** Guard now derives effects for sell, passive sell and
buy offers and for creating a claimable balance (Guard PR "derive effects for
DEX offers and createClaimableBalance"). Re-running the same 12,000 mainnet
transactions with the same `asOf`, transactions with `NC-OPERATION-EFFECTS`
fall from 8,181 (68%) to 4,910 (41%). Of those, 4,714 contain a contract call
that needs simulation, and only 196 still contain an operation without derived
effects. On testnet the count falls from 9,694 to 9,177. Finding counts did not
change.

## How often each finding fires

Every transaction was analyzed offline: no snapshot, no RPC. So every result is
`partial`, by design. A run without counterparty data can't be
`no_issues_found`.

| Finding | Mainnet transactions | Testnet transactions |
|---|---|---|
| `G-NO-EXPIRY` | 5,685 (47.4%) | 1,351 (11.7%) |
| `G-ACCOUNT-CONTROL` | 4 (0.03%) | 29 (0.25%) |
| `G-SIGNER-ADDED` | 3 (0.03%) | 29 (0.25%) |
| Any finding | 5,688 (47.4%) | 1,400 (12.2%) |

The counterparty findings (`G-DEST-FLAGGED`, `G-TRUST-FLAGGED`,
`G-CONTRACT-FLAGGED`) need a snapshot and did not run.
`G-NETWORK-UNKNOWN` cannot fire on these known networks. `G-MEMO-REQUIRED` needs RPC.

| Not checked | Mainnet | Testnet |
|---|---|---|
| `NC-COUNTERPARTY-SIGNALS` | 12,000 | 11,518 |
| `NC-EXECUTION-TIME` | 12,000 | 11,518 |
| `NC-OPERATION-EFFECTS` | 8,181 | 9,694 |
| `NC-SIMULATION` | 4,714 | 7,351 |
| `NC-MEMO-REQUIRED` | 2,799 | 853 |

## What the numbers say

**`G-NO-EXPIRY` is too loud as configured.** It fires on nearly half of mainnet
transactions. Those are signed transactions that went on-ledger with no upper
time bound, or one more than seven days after `asOf`. That is common practice
for automated traffic. A finding that fires on half of everything trains users
to ignore it. Options, each needing owner approval because they change a
finding:
- lower its severity from `medium`;
- show it only next to account-control or large-value operations;
- keep it as it is, but group it separately from the other findings in hosts.

The rule itself is correct: such a transaction does stay valid until its
sequence number is used.

**Account-control changes are rare.** Signer and threshold changes appear in 3
to 4 of 12,000 mainnet transactions and 29 of 11,518 testnet ones. That rarity
is what lets `G-ACCOUNT-CONTROL` and `G-SIGNER-ADDED` be `critical` and `high`
without crying wolf.

**Effects coverage was the main gap.** With offers and claimable balances
covered, most of what remains on mainnet is contract calls, which an offline
check can't resolve without simulation. Claiming a claimable balance and
liquidity-pool operations are still uncovered: their amounts live in the
ledger.

## Latency

Wall time of `analyze()` per transaction, offline, on one laptop (Apple
silicon, Node 26):

| | p50 | p95 | p99 | max |
|---|---|---|---|---|
| Mainnet | 0.087 ms | 0.32 ms | 1.3 ms | 12.0 ms |
| Testnet | 0.12 ms | 0.77 ms | 1.1 ms | 2.0 ms |

The PRD target for the local-snapshot path is p95 under 100 ms, and these runs
are far below it. With simulation configured, the network round trip dominates
(target: p95 under 800 ms end to end); see
`docs/runbooks/guard-latency-baseline-2026-10.md`.

## Reproduce

From a Guard checkout:

```bash
node packages/core/scripts/export-rpc-txs.ts --url https://soroban-testnet.stellar.org --count 12000
node packages/core/scripts/replay.ts replay/rpc-txs.jsonl --analyze --as-of 2026-12-03T13:57:44Z
```

The export writes public envelope XDR into the gitignored `replay/` folder;
transaction files are never committed. The replay prints aggregate counts only,
never an address, hash or envelope. RPC keeps about seven days of history, so a
later run sees different transactions and its counts will differ.

## What is not measured yet

- **Precision and recall per detector.** These need the labelled corpus, which
  has no entries yet. When it does, this page will add a per-detector table:
  true positives, false positives, benign false warnings, corpus size and date.
  Detectors with fewer than 30 labelled entities will show "n too small".
- **Counterparty findings on real traffic.** These need a published snapshot.
- **Results with simulation**, which need an RPC endpoint per run.
