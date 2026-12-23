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
claude plugin marketplace add DevLab-Technologies/SecLab
```

```bash
claude plugin install seclab@devlab
```

To update later, run `claude plugin update seclab@devlab`.

To work on the plugin itself, add your clone as the marketplace instead: `claude plugin marketplace add ./SecLab`.

Requirements: Python 3.9+. Per stack, as needed: `pytest`+`httpx` or the project's JS test runner for APIs, Playwright for web screens, Maestro for mobile screens. Recommended: `semgrep` (`pip install semgrep` or `brew install semgrep`) for the rule-based static pass; without it the scan still runs, with `CODE-SAST` cells left blocked. Optional, used when installed: `gitleaks`, `osv-scanner`, `pip-audit`, `npm audit`.

## Use

In the project you want to test:

| Command | What it does |
|---|---|
| `/seclab:init` | Creates `.seclab/`, detects apps, records the testing authorization, allowed hosts and test accounts |
| `/seclab:scan` | Runs or resumes a scan: snapshot, inventory, static analysis and audit, author tests, execute, findings, report |
| `/seclab:scan full --new` | Abandons an active run and does a full scan |
| `/seclab:status` | Coverage, gaps, open findings, active run, changes since the last scan |
| `/seclab:dashboard` | Opens a live, read-only status page for the scan: issues per severity with their details, coverage, running batches, failures, blockers and token usage |
| `/seclab:report` | Regenerates the report; `accept <id> <reason>`, `explain <id>` |

Test-account credentials are read from environment variables named in the config; values are never written to disk by SecLab.

## Pipeline

```
snapshot -> inventory -> sast -> [ static -> author -> execute ] x N batches -> findings -> report
   |            |           |          |         |         |                    |
 file hashes  one surface-  semgrep   code-     test-     test-              new / open /
 + diff vs    mapper per    + semsec  auditor   author    runner             fixed / regressed
 last scan    app (parallel) rules
```

Each phase is checkpointed in `.seclab/runs/<run>/run.json`; an interrupted scan resumes at the first unfinished phase.

## Static analysis

Before the agents audit code, `seclab.py sast` runs [semgrep](https://semgrep.dev) offline with the [semsec](https://github.com/RobustaStudio/semsec) rules bundled in `rules/semsec/` (MIT, pinned commit in `SOURCE.json`) - injection taint rules for Python, JavaScript, Java and PHP, access control, ORM misuse, client-side XSS, webhooks, serverless and secrets.

- Each hit is routed to a surface x check cell: by rule (`catalog/sast-map.json`), else by its CWE against the `cwe` lists in the catalog. A hit in an endpoint's or screen's source file goes to that surface; anything else goes to the app's codebase surface, and hits no check covers go to `CODE-SAST`.
- The code auditor gets the hits with its assignment and must confirm or dismiss each one with a reason before a static verdict is accepted. A confirmed hit fails the cell. For dynamic checks the hits steer the test author to the flagged parameter.
- A new hit on a cell that already has a result (for example after a rules update) makes that cell stale, so it is re-verified.
- Only changed files are rescanned; matched source text is never stored. Add your own rules as local paths in `rules.semgrep_configs`; registry ids and URLs are refused.
- Without semgrep the scan still runs, and `CODE-SAST` cells stay blocked until it is installed.

Maintainers refresh the rules with `scripts/sync-semsec.sh [ref]`.

## Parallel execution

The plan is split into batches of whole surfaces, and each batch moves through static audit, test authoring and execution on its own, so one batch can execute while others are still being audited or authored. `seclab.py batches next` hands out work within these limits from `rules` in `config.json`:

| Setting | Default | Effect |
|---|---|---|
| `max_parallel_agents` | 4 | Agents working at once, across all stages |
| `max_parallel_execute` | same as agents | Runners hitting the apps at once; also capped at `max_requests_per_second`, which is split evenly between them |
| `mobile_devices` | 1 | Mobile runners at once (one per simulator/emulator) |

Ordering is kept only where it is needed:
- Each app's shared test harness is written once, before that app's tests are authored.
- Checks that disturb shared test accounts (lockout, rate limiting, session revocation; `"isolation": "exclusive"` in the catalog) run after all other batches, one app at a time.
- A stage only counts as finished when its results are in the ledger. A failed agent's work goes back in the queue, up to 3 attempts.
- Every command that writes holds a workspace lock, so parallel agents never lose each other's results.

Set `max_parallel_execute` to 1 if the app allows one session per account or tests share mutable state.

## Live dashboard

While a scan runs, `/seclab:dashboard` shows live progress in the browser. The page refreshes every 3 seconds and shows:

- open issues per severity, the change since the last scan, and the open issues after each scan; failures of a running scan are included as soon as they are recorded
- a list of all issues with filters for severity, status, app and text
- run phases, batch stages, running and failed batches of the current batch generation
- overall coverage, with the same numbers as `seclab.py coverage`, and a breakdown per app
- blocked cells grouped by reason, and the latest results
- token usage of the scan per pass, stage, app and batch, and a projection for the stages still pending

A click on an issue opens its details: what was found, how to reproduce it (with the recorded test), the recommended fix, evidence, source files and history. Agents record the steps for each issue they find; for an issue without its own steps the page shows the general ones of the check from `catalog/guidance.json`, and says so.

It can also be started by hand from the project root:

```bash
python3 <plugin>/scripts/dashboard/server.py --root . --port 5190
```

If the port is busy it uses the next free one up to 5199. The server listens on 127.0.0.1 only, never writes to `.seclab/`, and loads nothing from the network. Tokens, keys, email addresses and phone numbers are redacted from result texts by pattern before they are served.

Token usage is read from the local session transcripts of the project (`~/.claude/projects/`). Only the usage numbers, message ids, timestamps and the assignment sentence of each agent prompt are used; transcript text is never served or logged.

## Workspace layout (in the target project)

```
.seclab/
  config.json          apps, allowed hosts, authorization, accounts (env var names), rules
  checks.local.json    optional project-specific checks
  inventory.json       surfaces with source files, tags and content hash
  ledger.json          latest verdict per surface x check cell
  findings.json        finding lifecycle and history
  sast.json            latest static-analysis hits (rule, file, line; no source text)
  tests/<app>/         generated security tests (commit these)
  evidence/<run>/      raw outputs, screenshots (git-ignored)
  baselines/<run>.json file-hash manifest of each completed scan
  runs/<run>/          run.json, snapshot, changes, sast.json, plan, batches.json, results.jsonl, report.md
  runs/<run>/batches/  per-batch assignment files and agent outputs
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
init | guard | run start|show|phase|finish | snapshot | inventory | sast | plan | record
batches create|next|done|release|status | coverage | findings sync|list|accept | report | status
```

Tests:

```bash
python3 -m unittest discover -s tests
```

## Extending

- Add checks: append to `catalog/checks.json` and bump `version` (re-plans affected cells), or add project-specific ones in `.seclab/checks.local.json`.
- Describe how to reproduce and fix a check's failures: edit `catalog/guidance.json` (no version bump needed); a check in `.seclab/checks.local.json` has its own `reproduce` and `fix` lists.
- Route static-analysis hits: give a check a `cwe` list in the catalog, or map a rule id to checks in `catalog/sast-map.json`.
- Add a surface tag: document it in `skills/scan/references/inventory-format.md` and reference it in a check's `only_tags`.

## License

MIT, see [LICENSE](LICENSE). The rules in `rules/semsec/` are from [semsec](https://github.com/RobustaStudio/semsec) by Robusta Studio, MIT licensed; their licence is in `rules/semsec/LICENSE` and the upstream commit in `rules/semsec/SOURCE.json`.
