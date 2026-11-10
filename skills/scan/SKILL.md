---
name: scan
description: Run a SecLab security scan of this project - map every API endpoint, web screen and mobile screen, audit the code, write security test cases for every surface x check cell, execute them, log results, and track changes since the last scan. Resumes an interrupted scan automatically. Use for "security scan", "pentest my app", "run seclab", "re-scan after my changes".
argument-hint: "[full|incremental] [--new]"
---

# SecLab scan

You orchestrate one scan run. The state engine `python3 "${CLAUDE_PLUGIN_ROOT}/scripts/seclab.py"` (call it `SECLAB` below; run it from the project root) owns all bookkeeping. You and the specialist agents own the reasoning. Never edit files under `.seclab/` by hand except `config.json`, `checks.local.json` and files under `.seclab/tests/` and `.seclab/evidence/`.

Read these before starting:
- `${CLAUDE_PLUGIN_ROOT}/skills/scan/references/rules-of-engagement.md` - binding safety rules for every probe
- `${CLAUDE_PLUGIN_ROOT}/skills/scan/references/inventory-format.md` - surface schema and tags
- `${CLAUDE_PLUGIN_ROOT}/skills/scan/references/test-recipes.md` - how to write tests per stack

## 0. Preconditions

1. `SECLAB status`. If `initialized` is false, run the `seclab:init` skill first and stop until the user has filled in the config.
2. `SECLAB guard`. If `allowed` is false, show `problems` to the user and stop. Do not proceed without a recorded authorization.
3. `SECLAB run start [--mode full|incremental] [--new]` (from `$ARGUMENTS`). If `resumed` is true, tell the user which run you resume and jump to `next_phase`. Phases already `done` are never redone.

Mark each phase `running` when you start it and `done` when finished:
`SECLAB run phase --phase <name> --status running|done|skipped|failed --note "<short note>"`

## 1. snapshot

`SECLAB snapshot`. It hashes the tree and writes `changes.json` (added/modified/removed vs. the last completed scan). On the first scan everything is "added".

## 2. inventory

Dispatch the `seclab:surface-mapper` agent. Give it: the run directory, `changes.json`, the previous `.seclab/inventory.json` (if any), and the app list from config. On an incremental run, instruct it to re-map only apps/areas touched by changed files and carry the rest forward unchanged from the previous inventory (it must still output the complete list - omitted surfaces are treated as removed).

It writes `.seclab/runs/<run>/inventory.candidate.json`. Then:
`SECLAB inventory --file .seclab/runs/<run>/inventory.candidate.json`
If rejected, send the errors back to the agent and retry (max 3 times). Report the new/changed/removed counts to the user.

For large codebases with several apps, dispatch one surface-mapper per app in parallel, each writing `inventory.<app>.json`, then concatenate the lists before calling `inventory`.

## 3. static

`SECLAB plan`, then read `plan.json`. Dispatch the `seclab:code-auditor` agent for the work items whose `method` is `static` or `both`, grouped by app (parallel agents for different apps are fine). The auditor records results for `static` checks directly with `SECLAB record`, and writes notes for `both` checks into `.seclab/runs/<run>/static-notes/<surface-slug>.md` so the test author can target the dynamic test.

## 4. author

`SECLAB plan` again (static results changed it). For every item with `action: author` and `method` of `dynamic` or `both`, dispatch `seclab:test-author` agents. Batch by surface: one agent gets one or a few surfaces and all their checks. Run up to 4 agents in parallel; never give two agents the same surface. Each agent writes tests under `.seclab/tests/<app>/` and returns the list of (surface, check, test_file) it produced, plus any cells it judged not applicable with a concrete reason.

Before dispatching, confirm the apps are running: for each app with a `base_url`, run `SECLAB guard --url <base_url>` and a plain GET. If an app is down, ask the user to start it (or start it yourself if the project has an obvious dev command and the user agrees). Mobile apps need a simulator/emulator; see test-recipes.md.

## 5. execute

Dispatch `seclab:test-runner` with the full current plan (`action: rerun` items plus everything just authored). It executes the tests, stores raw output under `.seclab/evidence/<run>/`, and records every result through `SECLAB record --file`. Then:

`SECLAB coverage --require 100`

If the exit code is non-zero, read the gaps:
- `missing` / `stale` cells -> back to step 4 for those cells only.
- `retry` cells (blocked/error) -> fix the cause (app down, missing test account, flaky selector) and rerun. If a cell is truly blocked by something only the user can provide (an account, a device, a feature flag), leave it `blocked` with the reason and tell the user.

Loop at most 3 times. 100% means every cell has a current pass, fail or justified not_applicable. Never mark a cell not_applicable to reach 100%; the reason must say why the check cannot apply to that surface.

## 6. findings

`SECLAB findings sync`. This opens new findings, closes fixed ones and flags regressions.

For every new or regressed finding of severity critical or high, re-run its test once more to confirm it is reproducible before reporting it. If it does not reproduce, re-record the cell as `error` with reason `not reproducible` and re-sync.

## 7. report

`SECLAB report`, then `SECLAB run finish`. Show the user:
- coverage percent and cells, and any remaining blocked cells with what is needed from them
- new / regressed / fixed findings since the last scan (counts and the top critical/high ones with surface and one-line summary)
- path to `.seclab/REPORT.md` and `.seclab/runs/<run>/report.md`

Do not propose code fixes unless the user asks; offer to.

## Scaling notes

- An incremental scan only authors tests for stale/missing cells and re-runs open failures, so the cost scales with the change, not the codebase.
- Changing the check catalog version, or adding `.seclab/checks.local.json`, re-plans the affected cells automatically.
- `SECLAB run start --new` abandons a stuck run; the next run diffs against the last *completed* run.
