# schemas

The contracts between Intel, Scan and Guard live here and nowhere else.
Consumers pin a git tag of this repo and never hand-edit their copies.

## Compatibility rules

- SemVer. Within a major version, changes are **additive only**: new optional
  fields, new enum values only where consumers already treat unknown values as
  `partial`/`unanalyzable`.
- A breaking change needs a new `/v2` and a dual-run period.
- Public schemas are allowlists (`additionalProperties: false`). Internal
  verdict fields (level, rationale, analyst notes) never appear here, so the
  internal `Verdict`/`Evidence` models are deliberately not shared schemas.
- Amounts are integer stroops encoded as decimal strings (`common.json#/$defs/stroops`).

## Changes

| Date | Schema | Change |
|---|---|---|
| 2026-10-27 | `Snapshot` | Signed bytes defined in `snapshot-signing.md` (format version 1). Approved by the owner. |
| 2026-10-27 | `AnalysisResult` | `effects[].delta_max` may be `null`, meaning no upper bound. Approved by the owner. Allowed before the first tagged release because no consumer had pinned the schema yet. |
| 2026-12-03 | `Allowances` (new) | `sorosentinel.allowances/1` for `GET /v1/allowances/{account}`: additive. Ledger fields are nullable, meaning "no coverage yet"; amounts are i128 decimal strings. Approved by the owner (ADR 0007). |

## Contents

| Path | What |
|---|---|
| `jsonschema/` | JSON Schema 2020-12, `$id` = `urn:sorosentinel:schema:v1:<Name>` |
| `openapi/intel.v1.yaml` | REST API (OpenAPI 3.1) |
| `canonical-key.md` | Canonical entity-key encoding spec (**draft**) |
| `snapshot-signing.md` | Exact bytes the snapshot signature covers (format version 1, approved) |
| `vectors/` | Test vectors every repo's CI must pass |
| `generated/` | Codegen output (gitignored; generator not chosen yet) |
