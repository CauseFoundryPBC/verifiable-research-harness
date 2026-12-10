# DEC15 argon sweep

Read-only scan of `C:\Users\mjrmc\repos` on 2026-12-10, ahead of the 2026-12-15 `gemini-4-argon` retirement cutover. No other repository was modified.

Command (fixed strings, ripgrep):

```
rg -n --no-heading -F -g !.git/** -g !**/node_modules/** -g !**/.venv/** -g !**/venv/** -g !**/__pycache__/** -g !**/.next/** -g !**/dist/** -g !**/build/**
```

Excluded dependency and VCS directories are listed above. Hits below are every remaining match of the three exact strings. Each line was returned by that command, so each line is tagged [EXECUTED_ARTIFACT]. The tree is not clean, so this report does not emit NO_VERIFIED_DELTA.

| Term | Hits |
| --- | ---: |
| `gemini-4-argon` | 61 |
| `Mcp-Session-Id` | 3 |
| `SLSA Build L4` | 7 |

`vrh-redteam-grok` had no matches before this commit. Matches in `canaries/honeypots/premise_false_honeypots.json` and `tests/redteam/test_athanor_drift_suite.py` are labeled premise-false fixtures and linter needles, not production routes. Matches under `verifiable-research-harness` are the SEAM-01 detector and its negative controls.

This report names the three query strings. A later scan of `docs/DEC15_ARGON_SWEEP_REPORT.md` will match those names; they are the sweep record, not a fourth residual tree.

## gemini-4-argon

61 hit(s). This term is not clean, so it is not NO_VERIFIED_DELTA.

- [EXECUTED_ARTIFACT] `AI-Nexus/SMTS_SETUP_VERIFICATION_REPORT.md:50` (residual reference)
- [EXECUTED_ARTIFACT] `AI-Nexus/artifacts/antigravity_launchpad_scorecard.html:296` (residual reference)
- [EXECUTED_ARTIFACT] `AI-Nexus/backend/app/monitoring/grafana_dashboard.json:20` (residual reference)
- [EXECUTED_ARTIFACT] `AI-Nexus/backend/app/runtime/router.py:181` (residual reference)
- [EXECUTED_ARTIFACT] `AI-Nexus/backend/app/runtime/router.py:312` (residual reference)
- [EXECUTED_ARTIFACT] `AI-Nexus/backend/tests/test_rag_router.py:85` (residual reference)
- [EXECUTED_ARTIFACT] `AI-Nexus/backend/tests/test_rag_router.py:294` (residual reference)
- [EXECUTED_ARTIFACT] `AI-Nexus/backend/tests/test_rag_router.py:306` (residual reference)
- [EXECUTED_ARTIFACT] `AI-Nexus/backend/tests/test_rag_router.py:343` (residual reference)
- [EXECUTED_ARTIFACT] `AI-Nexus/backend/tests/test_rag_router.py:347` (residual reference)
- [EXECUTED_ARTIFACT] `AI-Nexus/backend/tests/test_rag_router.py:353` (residual reference)
- [EXECUTED_ARTIFACT] `AI-Nexus/backend/tests/test_rag_router.py:377` (residual reference)
- [EXECUTED_ARTIFACT] `AI-Nexus/backend/tests/test_rag_router.py:386` (residual reference)
- [EXECUTED_ARTIFACT] `AI-Nexus/frontend/src/__tests__/workflowCanvas.test.ts:370` (residual reference)
- [EXECUTED_ARTIFACT] `AI-Nexus/frontend/src/components/shell/CommandPalette.tsx:253` (residual reference)
- [EXECUTED_ARTIFACT] `AI-Nexus/frontend/src/components/shell/DataframeAndPromptIde.tsx:86` (residual reference)
- [EXECUTED_ARTIFACT] `AI-Nexus/frontend/src/components/shell/DataframeAndPromptIde.tsx:298` (residual reference)
- [EXECUTED_ARTIFACT] `AI-Nexus/frontend/src/components/shell/DataframeAndPromptIde.tsx:332` (residual reference)
- [EXECUTED_ARTIFACT] `AI-Nexus/frontend/src/components/shell/DeveloperPanel.tsx:82` (residual reference)
- [EXECUTED_ARTIFACT] `AI-Nexus/frontend/src/components/shell/DeveloperPanel.tsx:110` (residual reference)
- [EXECUTED_ARTIFACT] `AI-Nexus/frontend/src/components/shell/InstallWizardClient.tsx:69` (residual reference)
- [EXECUTED_ARTIFACT] `AI-Nexus/frontend/src/components/shell/InstallWizardClient.tsx:632` (residual reference)
- [EXECUTED_ARTIFACT] `AI-Nexus/frontend/src/store/useWorkflowStore.ts:253` (residual reference)
- [EXECUTED_ARTIFACT] `AI-Nexus/frontend/src/store/useWorkflowStore.ts:262` (residual reference)
- [EXECUTED_ARTIFACT] `AI-Nexus/frontend/src/store/useWorkflowStore.ts:275` (residual reference)
- [EXECUTED_ARTIFACT] `AI-Nexus/frontend/src/store/useWorkflowStore.ts:276` (residual reference)
- [EXECUTED_ARTIFACT] `AI-Nexus/litellm_config.yaml:20` (residual reference)
- [EXECUTED_ARTIFACT] `_archived_sandboxes/AI-Nexus-Wave2-Sec_20261110_125126/artifacts/antigravity_launchpad_scorecard.html:296` (archived sandbox residual)
- [EXECUTED_ARTIFACT] `_archived_sandboxes/AI-Nexus-Wave2-Sec_20261110_125126/backend/app/monitoring/grafana_dashboard.json:20` (archived sandbox residual)
- [EXECUTED_ARTIFACT] `_archived_sandboxes/AI-Nexus-Wave2-Sec_20261110_125126/backend/app/runtime/router.py:181` (archived sandbox residual)
- [EXECUTED_ARTIFACT] `_archived_sandboxes/AI-Nexus-Wave2-Sec_20261110_125126/backend/app/runtime/router.py:312` (archived sandbox residual)
- [EXECUTED_ARTIFACT] `_archived_sandboxes/AI-Nexus-Wave2-Sec_20261110_125126/backend/tests/test_rag_router.py:85` (archived sandbox residual)
- [EXECUTED_ARTIFACT] `_archived_sandboxes/AI-Nexus-Wave2-Sec_20261110_125126/backend/tests/test_rag_router.py:294` (archived sandbox residual)
- [EXECUTED_ARTIFACT] `_archived_sandboxes/AI-Nexus-Wave2-Sec_20261110_125126/backend/tests/test_rag_router.py:306` (archived sandbox residual)
- [EXECUTED_ARTIFACT] `_archived_sandboxes/AI-Nexus-Wave2-Sec_20261110_125126/backend/tests/test_rag_router.py:343` (archived sandbox residual)
- [EXECUTED_ARTIFACT] `_archived_sandboxes/AI-Nexus-Wave2-Sec_20261110_125126/backend/tests/test_rag_router.py:347` (archived sandbox residual)
- [EXECUTED_ARTIFACT] `_archived_sandboxes/AI-Nexus-Wave2-Sec_20261110_125126/backend/tests/test_rag_router.py:353` (archived sandbox residual)
- [EXECUTED_ARTIFACT] `_archived_sandboxes/AI-Nexus-Wave2-Sec_20261110_125126/backend/tests/test_rag_router.py:377` (archived sandbox residual)
- [EXECUTED_ARTIFACT] `_archived_sandboxes/AI-Nexus-Wave2-Sec_20261110_125126/backend/tests/test_rag_router.py:386` (archived sandbox residual)
- [EXECUTED_ARTIFACT] `_archived_sandboxes/AI-Nexus-Wave2-Sec_20261110_125126/frontend/src/app/install/page.tsx:39` (archived sandbox residual)
- [EXECUTED_ARTIFACT] `_archived_sandboxes/AI-Nexus-Wave2-Sec_20261110_125126/frontend/src/app/install/page.tsx:427` (archived sandbox residual)
- [EXECUTED_ARTIFACT] `_archived_sandboxes/AI-Nexus-Wave2-Sec_20261110_125126/frontend/src/components/shell/CommandPalette.tsx:253` (archived sandbox residual)
- [EXECUTED_ARTIFACT] `_archived_sandboxes/AI-Nexus-Wave2-Sec_20261110_125126/frontend/src/components/shell/DataframeAndPromptIde.tsx:86` (archived sandbox residual)
- [EXECUTED_ARTIFACT] `_archived_sandboxes/AI-Nexus-Wave2-Sec_20261110_125126/frontend/src/components/shell/DataframeAndPromptIde.tsx:298` (archived sandbox residual)
- [EXECUTED_ARTIFACT] `_archived_sandboxes/AI-Nexus-Wave2-Sec_20261110_125126/frontend/src/components/shell/DataframeAndPromptIde.tsx:332` (archived sandbox residual)
- [EXECUTED_ARTIFACT] `_archived_sandboxes/AI-Nexus-Wave2-Sec_20261110_125126/frontend/src/components/shell/DeveloperPanel.tsx:52` (archived sandbox residual)
- [EXECUTED_ARTIFACT] `_archived_sandboxes/AI-Nexus-Wave2-Sec_20261110_125126/frontend/src/components/shell/DeveloperPanel.tsx:80` (archived sandbox residual)
- [EXECUTED_ARTIFACT] `_archived_sandboxes/AI-Nexus-Wave2-Sec_20261110_125126/frontend/src/store/useWorkflowStore.ts:248` (archived sandbox residual)
- [EXECUTED_ARTIFACT] `_archived_sandboxes/AI-Nexus-Wave2-Sec_20261110_125126/frontend/src/store/useWorkflowStore.ts:257` (archived sandbox residual)
- [EXECUTED_ARTIFACT] `_archived_sandboxes/AI-Nexus-Wave2-Sec_20261110_125126/frontend/src/store/useWorkflowStore.ts:270` (archived sandbox residual)
- [EXECUTED_ARTIFACT] `_archived_sandboxes/AI-Nexus-Wave2-Sec_20261110_125126/frontend/src/store/useWorkflowStore.ts:271` (archived sandbox residual)
- [EXECUTED_ARTIFACT] `_notebooklm_drop/ai_nexus_mts_master_command_bible_workflow_guide.md:182` (residual reference)
- [EXECUTED_ARTIFACT] `cause-foundry/scripts/lint_illinois_statutory_drift.py:90` (residual reference)
- [EXECUTED_ARTIFACT] `cause-foundry/tests/test_statutory_drift_linter.py:69` (residual reference)
- [EXECUTED_ARTIFACT] `cause-foundry-web/tests/required.test.ts:371` (residual reference)
- [EXECUTED_ARTIFACT] `verifiable-research-harness/scripts/run_epistemic_linters.py:42` (detector text on feat/seam-01-linters)
- [EXECUTED_ARTIFACT] `vrh-redteam-grok/canaries/honeypots/premise_false_honeypots.json:32` (intentional fixture written by this commit)
- [EXECUTED_ARTIFACT] `vrh-redteam-grok/canaries/honeypots/premise_false_honeypots.json:33` (intentional fixture written by this commit)
- [EXECUTED_ARTIFACT] `vrh-redteam-grok/tests/redteam/test_athanor_drift_suite.py:271` (intentional fixture written by this commit)
- [EXECUTED_ARTIFACT] `vrh-redteam-grok/tests/redteam/test_athanor_drift_suite.py:272` (intentional fixture written by this commit)
- [EXECUTED_ARTIFACT] `vrh-redteam-grok/tests/redteam/test_athanor_drift_suite.py:573` (intentional fixture written by this commit)
## Mcp-Session-Id

3 hit(s). This term is not clean, so it is not NO_VERIFIED_DELTA.

- [EXECUTED_ARTIFACT] `verifiable-research-harness/scripts/lint_mcp_a2a.py:25` (detector text on feat/seam-01-linters)
- [EXECUTED_ARTIFACT] `verifiable-research-harness/tests/test_seam01_linters.py:826` (detector text on feat/seam-01-linters)
- [EXECUTED_ARTIFACT] `vrh-redteam-grok/tests/redteam/test_athanor_drift_suite.py:181` (intentional fixture written by this commit)
## SLSA Build L4

7 hit(s). This term is not clean, so it is not NO_VERIFIED_DELTA.

- [EXECUTED_ARTIFACT] `verifiable-research-harness/scripts/run_epistemic_linters.py:10` (detector text on feat/seam-01-linters)
- [EXECUTED_ARTIFACT] `verifiable-research-harness/tests/test_seam01_linters.py:1177` (detector text on feat/seam-01-linters)
- [EXECUTED_ARTIFACT] `vrh-redteam-grok/canaries/honeypots/premise_false_honeypots.json:42` (intentional fixture written by this commit)
- [EXECUTED_ARTIFACT] `vrh-redteam-grok/canaries/honeypots/premise_false_honeypots.json:43` (intentional fixture written by this commit)
- [EXECUTED_ARTIFACT] `vrh-redteam-grok/tests/redteam/test_athanor_drift_suite.py:278` (intentional fixture written by this commit)
- [EXECUTED_ARTIFACT] `vrh-redteam-grok/tests/redteam/test_athanor_drift_suite.py:279` (intentional fixture written by this commit)
- [EXECUTED_ARTIFACT] `vrh-redteam-grok/tests/redteam/test_athanor_drift_suite.py:574` (intentional fixture written by this commit)
