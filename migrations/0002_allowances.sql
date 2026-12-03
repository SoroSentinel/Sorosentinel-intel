-- 0002_allowances: SEP-41 allowance projection for GET /v1/allowances/{account}
-- (BUILD_PLAN #9). Additive and forward-only.
--
-- One row per (network, owner, token, spender). The row holds the newest
-- approve event seen for that key; amount 0 is a revocation and keeps its row,
-- so the read path can report history coverage without resurrecting old
-- amounts. Amounts are SEP-41 i128 base units, stored as an exact integer
-- NUMERIC, never floating point. expiration_ledger 0 means "no expiration"
-- in SEP-41.
CREATE TABLE allowance (
  network           TEXT   NOT NULL CHECK (network IN ('public', 'testnet')),
  owner             TEXT   NOT NULL CHECK (owner ~ '^G[A-Z2-7]{55}$'),
  token             TEXT   NOT NULL CHECK (token ~ '^C[A-Z2-7]{55}$'),
  spender           TEXT   NOT NULL CHECK (spender ~ '^G[A-Z2-7]{55}$'),
  amount            NUMERIC NOT NULL CHECK (amount >= 0 AND amount = trunc(amount)),
  expiration_ledger BIGINT NOT NULL CHECK (expiration_ledger BETWEEN 0 AND 4294967295),
  last_event_ledger BIGINT NOT NULL CHECK (last_event_ledger > 0),
  updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (network, owner, token, spender)
);

-- The read endpoint looks up one owner at a time.
CREATE INDEX allowance_owner ON allowance (network, owner);

-- Ledger span the projection has processed for a network. The read path reports
-- these as covered_from_ledger / covered_to_ledger; both are NULL when the
-- projection has never run. covered_from_ledger is the first ledger the
-- projection saw, covered_to_ledger the last one it fully applied.
CREATE TABLE allowance_coverage (
  network             TEXT   PRIMARY KEY CHECK (network IN ('public', 'testnet')),
  covered_from_ledger BIGINT NOT NULL CHECK (covered_from_ledger > 0),
  covered_to_ledger   BIGINT NOT NULL CHECK (covered_to_ledger >= covered_from_ledger),
  updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
