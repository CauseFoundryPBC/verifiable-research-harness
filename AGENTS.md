# AGENTS.md: Verifiable Research Harness

Instructions for any coding agent working in this repository. `CLAUDE.md` and `GEMINI.md`
carry the same guardrail block; `tests/test_seam01_linters.py` fails if they drift.

<!-- VRH-GUARDRAILS:BEGIN (keep identical in AGENTS.md, CLAUDE.md, GEMINI.md) -->
## Guardrails (all harnesses)

1. **$0 API spend.** `billing_mode: subscription_and_local_only`, `max_daily_api_spend_usd: 0.00`.
   `scripts/run_epistemic_linters.py` fails if `ANTHROPIC_API_KEY`, `GEMINI_API_KEY` or `XAI_API_KEY`
   is exported unless `--allow-paid-api` is passed. `OPENAI_API_KEY` always fails.
2. **Allowed model families only:** anthropic, google, xai, alibaba_qwen, meta_llama, local_open.
   No OpenAI/ChatGPT models. Never route to retired model slugs.
3. **MCP 2026-07-28 stateless core only.** Pins: `mcp==2.3.0`, `a2a-sdk==1.4.1`, `proofbundle==6.6.1`. No session-id
   headers, no legacy streaming transport, no dynamic client registration, no token passthrough.
   OAuth 2.1 tokens must have `iss`/`aud`/`exp` checked and handles bound to
   `(user_id, scope_fingerprint, handle)`.
4. **Evidence honesty.** Tag results you actually ran `[EXECUTED_ARTIFACT:CLM-...]` and cite a
   signed receipt in `evidence_ledger/receipts.jsonl`. If a command cannot run, write
   `BLOCKED_NO_EXECUTION_ACCESS`; never simulate output.
5. **Cross-family critic.** The critic's model family differs from the author's, the critic has no
   write tools, and its input is blinded (no vendor or model names).
6. **Protected paths** need human review: `contracts/**`, `.github/**`, `tests/golden/**`,
   `canaries/**`, `legal/**`. Harvesters never write `canonical/` or `evidence_ledger/`;
   the ledger is append-only and every appended line is signed.
7. **Canonical ceiling.** `canonical/*.md` totals at most 4,000 tokens, with monotonic ISO-8601 UTC
   timestamps and no duplicate H2/H3 headers.
8. **TTL dead-man.** The lease in `contracts/ttl_lease.json` spans at most 14 days; after expiry
   every gate fails until a human renews it.

Run the full gate: `uv run python scripts/run_epistemic_linters.py`
Run the tests: `uv run pytest -q --cov=scripts --cov-fail-under=90`
<!-- VRH-GUARDRAILS:END -->

## Layout

- `contracts/`: receipt schema, team contract, TTL lease (protected).
- `canonical/`: settled, size-capped project memory.
- `evidence_ledger/`: append-only signed receipts and Merkle checkpoints.
- `scratch/`: raw logs, daily drafts, quarantine (not settled memory).
- `scripts/`: workspace bootstrapper and the ten fail-closed linters.
