# SecLab

Continuous, incremental security verification for applications you own: backend APIs, web frontends and mobile apps.

SecLab maps every API endpoint, web screen and mobile screen, audits the source code, writes a re-runnable security test for every **surface x check** cell, runs the tests against your local or staging environment, logs every result, and on the next scan only re-tests what changed - while re-running open failures to detect fixes and regressions.

## How it compares to Shannon

| | Shannon | SecLab |
|---|---|---|
| Runtime | Docker + Temporal worker, own CLI | Claude Code plugin; state engine is one stdlib Python script |
| Approach | Proof by exploitation | Verification of controls with benign canary inputs |
| Surfaces | Web app + repo | Backend endpoints, web screens, mobile screens, codebase |
| Coverage model | 5 vulnerability classes | Check catalog (OWASP ASVS / WSTG / API Top 10 / MASVS) applied per surface; 100% = every applicable cell has a current verdict |
| Output | One report per run | Committed regression test suite + ledger + finding lifecycle + per-run report |
| Re-scan | Resume an interrupted workspace | Resume interrupted runs **and** diff against the last completed scan; only stale cells are re-tested |

## Install

```bash
claude plugin marketplace add /Users/elkhayyat/Dev/SecLab
```

```bash
claude plugin install seclab@seclab-local
```

Requirements: Python 3.9+. Per stack, as needed: `pytest`+`httpx` or the project's JS test runner for APIs, Playwright for web screens, Maestro for mobile screens. Optional, used when installed: `gitleaks`, `osv-scanner`, `pip-audit`, `npm audit`, `semgrep` with local rules.

## Use

In the project you want to test:

| Command | What it does |
|---|---|
| `/seclab:init` | Creates `.seclab/`, detects apps, records the testing authorization, allowed hosts and test accounts |
| `/seclab:scan` | Runs or resumes a scan: snapshot, inventory, static audit, author tests, execute, findings, report |
| `/seclab:scan full --new` | Abandons an active run and does a full scan |
| `/seclab:status` | Coverage, gaps, open findings, active run, changes since the last scan |
| `/seclab:report` | Regenerates the report; `accept <id> <reason>`, `explain <id>` |

Test-account credentials are read from environment variables named in the config; values are never written to disk by SecLab.

## Pipeline

```
snapshot -> inventory -> static -> author -> execute -> findings -> report
   |            |           |         |         |           |
 file hashes  surface-   code-     test-     test-      new / open /
 + diff vs    mapper     auditor   author    runner     fixed / regressed
 last scan    agent      agent     agents    agent
```

Each phase is checkpointed in `.seclab/runs/<run>/run.json`; an interrupted scan resumes at the first unfinished phase.

## Workspace layout (in the target project)

```
.seclab/
  config.json          apps, allowed hosts, authorization, accounts (env var names), rules
  checks.local.json    optional project-specific checks
  inventory.json       surfaces with source files, tags and content hash
  ledger.json          latest verdict per surface x check cell
  findings.json        finding lifecycle and history
  tests/<app>/         generated security tests (commit these)
  evidence/<run>/      raw outputs, screenshots (git-ignored)
  baselines/<run>.json file-hash manifest of each completed scan
  runs/<run>/          run.json, snapshot, changes, plan, results.jsonl, report.md
  REPORT.md            latest report
```

## Coverage model

- A **surface** is an endpoint, screen, or an app's codebase. Its hash is computed from its `source_files`; when any of them change, all of its cells become **stale**.
- The **catalog** (`catalog/checks.json`) lists checks with the surface kinds and tags they apply to.
- A cell is **covered** when it has a `pass`, `fail` or justified `not_applicable` result for the current surface hash and catalog version. `blocked` and `error` are not covered.
- `seclab.py coverage --require 100` exits non-zero until every cell is covered.

Coverage is measured against the catalog and the mapped surfaces. It shows what was verified, not that no other weakness exists.

## Safety

- Every target URL is checked against `allowed_hosts` and `avoid_paths`; scans refuse to start without a recorded authorization.
- Tests verify that controls exist using benign canary inputs; no data extraction, command execution, denial of service or credential guessing. See `skills/scan/references/rules-of-engagement.md`.
- Use local or staging environments only, never production.
- Source code and app responses are treated as untrusted data by every agent.

## State engine

`scripts/seclab.py` (stdlib only) handles all bookkeeping deterministically:

```
init | guard | run start|show|phase|finish | snapshot | inventory | plan | record | coverage | findings sync|list|accept | report | status
```

Tests:

```bash
python3 -m unittest discover -s tests
```

## Extending

- Add checks: append to `catalog/checks.json` and bump `version` (re-plans affected cells), or add project-specific ones in `.seclab/checks.local.json`.
- Add a surface tag: document it in `skills/scan/references/inventory-format.md` and reference it in a check's `only_tags`.
