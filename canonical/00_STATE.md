# Verifiable Research Harness: State

Bound deliverable: verifiable-research-harness-v0.1
TTL lease: 14 days, dead-man enforced (see contracts/ttl_lease.json)

## Rules of this file

- Hard ceiling: all canonical/*.md together stay at or under 4,000 tokens.
- Timestamps are ISO-8601 UTC with a trailing Z and never go backwards.
- Any result claim needs an adjacent ledger-backed tag such as
  `[EXECUTED_ARTIFACT:CLM-...]` or `[PRIMARY_SOURCE:CLM-...]`.
- Harvesters read this file; only signed ledger appends change settled memory.

## Log

- 2026-12-07T19:25:00Z: TTL lease activated.
- 2026-12-10T22:40:00Z: SEAM-01 opened on feat/seam-01-linters (bootstrapper,
  contracts, ten fail-closed linters, cross-harness instruction files).

## Open items

- Premises in canonical/premises.yaml are operator-supplied and stay
  CANNOT_VERIFY until primary-source receipts exist.
- SEAM-02 (MCP server, memory transaction commit) is built in a separate
  worktree and lands after SEAM-01.
- The evidence ledger is empty; no claim in canonical/ is settled yet.
