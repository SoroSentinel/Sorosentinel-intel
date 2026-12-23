---
title: Intel API quickstart
---

# Intel API quickstart

Copy-paste `curl` requests for the Intel read API, with the responses it returns. The contract
is [`schemas/openapi/intel.v1.yaml`](https://github.com/SoroSentinel/Sorosentinel-intel/blob/main/schemas/openapi/intel.v1.yaml);
every response below is the exact output of the API handler for the example data, and a test
(`TestSiteQuickstartExamplesMatchAPI` in `internal/api`) replays each request on every
`make verify` and fails if a response here drifts from what the API returns.

## Before you start

There is no hosted endpoint yet. Run the local testnet stack and keep it up:

```sh
DEMO_KEEP_STACK=1 make demo
export INTEL_API=http://127.0.0.1:18080
```

The read API binds to `127.0.0.1` only ([local demo runbook](https://github.com/SoroSentinel/Sorosentinel-intel/blob/main/docs/runbooks/local-demo.md)).
The accounts and assets below are testnet example keys from the API's own test data, so on your
stack the same requests return `no_signals` until ingestion has observed something about them.

Conventions for every endpoint:

- `network` is `public` or `testnet`. Entity lookups require it; allowances default to `public`.
- Entity types are `account`, `asset` (`CODE:ISSUER`), `contract`, `wasm` and `domain`, with the
  key in canonical form. A muxed `M...` account is resolved to its `G...` account.
- Responses are JSON. Amounts are exact integers in decimal strings, never floating point.
- Every response carries an `X-Request-Id` header.

## Look up one entity

```bash
curl -s "$INTEL_API/v1/entities/account/GAEQSCIJBEEQSCIJBEEQSCIJBEEQSCIJBEEQSCIJBEEQSCIJBEEQSH7S?network=testnet"
```

```json
{
  "entity": {
    "network": "testnet",
    "type": "account",
    "key": "GAEQSCIJBEEQSCIJBEEQSCIJBEEQSCIJBEEQSCIJBEEQSCIJBEEQSH7S"
  },
  "signal_level": "no_signals",
  "as_of": "2026-10-28T12:00:00Z",
  "facts": {},
  "statements": []
}
```

### Reading a `no_signals` result

> **`no_signals` is not an assurance.** It says that no risk signal was observed for this entity
> as of `as_of`. It can equally mean that little or no data exists for it yet. Show it as "no
> signals observed as of <time>", never as a green check or a statement about the entity.

The attribution travels with every signal:

| Field | What it tells the reader |
|---|---|
| `signal_level` | One of `consistent`, `no_signals`, `caution`, `high_caution` ([what each means](reference/intel-signals.html)). |
| `as_of` | When the underlying data was checked. For `no_signals` this is the time of the lookup. |
| `ruleset_version` | The verdict rule table that produced a signal. Absent when no verdict exists, as here. |
| `facts` | The observed values behind a signal. Empty when nothing was observed. |
| `statements` | Rendered sentences, each with its own `attribution` ("an indicator, not a determination of intent or wrongdoing"), `method`, `methodology_url` and `review_url`. |

`statements` is empty in every example on this page. Text comes only from reviewed templates, and
until a template is approved the renderer fails closed: the response has the facts and no prose.
Build your display from `signal_level`, `as_of` and `facts`, and treat `statements` as optional.

## Look up an asset with a signal

```bash
curl -s "$INTEL_API/v1/entities/asset/USDC:GABAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEJXA?network=testnet"
```

```json
{
  "entity": {
    "network": "testnet",
    "type": "asset",
    "key": "USDC:GABAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEJXA"
  },
  "signal_level": "caution",
  "as_of": "2026-10-28T09:30:15Z",
  "ruleset_version": "2026.10.1",
  "disputed": false,
  "facts": {
    "as_of": "2026-10-28T09:30:15Z",
    "asset": "USDC:GABAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEJXA",
    "home_domain": "issuer.example",
    "issuer": "GABAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEJXA",
    "known_asset": "USDC:GAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQDZ7H",
    "known_issuer": "GAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQDZ7H"
  },
  "statements": []
}
```

`caution` says that observed signals are worth checking; the facts are what was observed: this
asset uses the code `USDC` from an issuer other than the one of `known_asset`, and its issuer's
`home_domain` is `issuer.example`. It is not a finding that anyone acted wrongly.

## Look up several entities at once

`POST /v1/entities:batchGet` takes 1 to 100 entities and returns one result per entity, in request
order. A batch costs more of the rate budget than a single lookup.

```bash
curl -s -X POST "$INTEL_API/v1/entities:batchGet" \
  -H 'Content-Type: application/json' \
  -d '{"entities":[{"network":"testnet","type":"asset","key":"USDC:GABAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEJXA"},{"network":"testnet","type":"account","key":"GAEQSCIJBEEQSCIJBEEQSCIJBEEQSCIJBEEQSCIJBEEQSCIJBEEQSH7S"}]}'
```

```json
{
  "results": [
    {
      "entity": {
        "network": "testnet",
        "type": "asset",
        "key": "USDC:GABAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEJXA"
      },
      "signal_level": "caution",
      "as_of": "2026-10-28T09:30:15Z",
      "ruleset_version": "2026.10.1",
      "disputed": false,
      "facts": {
        "as_of": "2026-10-28T09:30:15Z",
        "asset": "USDC:GABAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEJXA",
        "home_domain": "issuer.example",
        "issuer": "GABAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEJXA",
        "known_asset": "USDC:GAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQDZ7H",
        "known_issuer": "GAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQDZ7H"
      },
      "statements": []
    },
    {
      "entity": {
        "network": "testnet",
        "type": "account",
        "key": "GAEQSCIJBEEQSCIJBEEQSCIJBEEQSCIJBEEQSCIJBEEQSCIJBEEQSH7S"
      },
      "signal_level": "no_signals",
      "as_of": "2026-10-28T12:00:00Z",
      "facts": {},
      "statements": []
    }
  ]
}
```

If any entity in the batch is malformed, the whole request is rejected with an error and no
results; a failed lookup is never reported as `no_signals`.

## List an account's allowances

`GET /v1/allowances/{account}` returns the live SEP-41 allowances projected from `approve` events.

```bash
curl -s "$INTEL_API/v1/allowances/GAEQSCIJBEEQSCIJBEEQSCIJBEEQSCIJBEEQSCIJBEEQSCIJBEEQSH7S?network=testnet"
```

```json
{
  "schema": "sorosentinel.allowances/1",
  "network": "testnet",
  "account": "GAEQSCIJBEEQSCIJBEEQSCIJBEEQSCIJBEEQSCIJBEEQSCIJBEEQSH7S",
  "latest_ledger": 812400,
  "covered_from_ledger": 800000,
  "covered_to_ledger": 812400,
  "allowances": [
    {
      "token": "CACQKBIFAUCQKBIFAUCQKBIFAUCQKBIFAUCQKBIFAUCQKBIFAUCQLC2U",
      "spender": "GABQGAYDAMBQGAYDAMBQGAYDAMBQGAYDAMBQGAYDAMBQGAYDAMBQHGPC",
      "amount": "250000000",
      "expiration_ledger": 900000,
      "expired": false,
      "last_event_ledger": 811000
    }
  ]
}
```

- `amount` is the exact `i128` amount in the token's base units, as a string.
- `expiration_ledger` is SEP-41's `live_until_ledger`; `0` means the allowance never expires.
- The list covers only ledgers `covered_from_ledger` to `covered_to_ledger`. When those fields
  are `null` the projection has not run, and the empty list means "not checked", not "no
  allowances exist". Say so to the user.

## Errors

Every error is the same envelope, with a code to branch on, a fixed message, and the request ID
(also in the `X-Request-Id` header):

```bash
curl -s "$INTEL_API/v1/entities/account/GNOTAKEY?network=testnet"
```

```json
{
  "error": {
    "code": "invalid_key",
    "message": "The entity key is not a valid canonical key for its type.",
    "request_id": "5c1f0e9a2b7d4386"
  }
}
```

Send a single `X-Request-Id` of 16 lowercase hexadecimal characters to correlate
a request with its response and server logs. Missing, repeated or malformed
values get a fresh ID. The full list of codes is the `ErrorCode` enum in the
OpenAPI document. The ones an integrator sees most:

| HTTP | `code` | Meaning |
|---|---|---|
| 400 | `invalid_key`, `invalid_query`, `invalid_body`, `too_many_entities` | Fix the request; retrying it unchanged fails again. |
| 404 | `not_found` | No such path, or no snapshot with that version. |
| 413 | `body_too_large` | The batch body exceeds the size limit. |
| 415 | `unsupported_media_type` | Send `Content-Type: application/json`. |
| 429 | `rate_limited` | Wait for `Retry-After` seconds, then retry. |
| 500, 503 | `internal`, `unavailable` | The lookup did not happen. Report the entity as not checked, never as `no_signals`. |

## Snapshots

The same data is published as an Ed25519-signed snapshot (`GET /v1/snapshots/latest?network=testnet`),
which a wallet can verify and query offline. See [Verifying a snapshot yourself](verifying-snapshots.html).
