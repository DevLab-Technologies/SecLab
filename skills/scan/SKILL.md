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

Dispatch one `seclab:surface-mapper` agent **per app, all in the same message** so they run in parallel. Give each: the run directory, its app (name, kind, path), `changes.json`, the previous `.seclab/inventory.json` (if any), and its output path `.seclab/runs/<run>/inventory.<app>.json`. On an incremental run, an app with no changed files under its path does not need an agent: write its surfaces from the previous inventory to its file yourself (drop `hash`, `status`, `first_seen`, `last_seen`). Instruct mappers to re-map only areas touched by changed files and carry the rest forward (each must output the complete list for its app - omitted surfaces are treated as removed).

When all have finished:
`SECLAB inventory --file .seclab/runs/<run>/inventory.api.json --file .seclab/runs/<run>/inventory.web.json ...`
If rejected, send each error back to the mapper of that app and retry (max 3 times). Report the new/changed/removed counts to the user.

## 3-5. static, author, execute (parallel batches)

These three phases run together as a pipeline of batches. Mark `static`, `author` and `execute` as `running` when the loop starts and `done` when it ends.

### Before the loop

1. `SECLAB sast`. It runs semgrep offline with the bundled semsec rules (plus any local rule paths in `rules.semgrep_configs`), rescans only files changed since its last result, and routes every hit to a surface x check cell. If it reports `status: unavailable`, tell the user once that installing semgrep (`pip install semgrep`) adds rule-based coverage and that `CODE-SAST` cells stay blocked without it, then continue. Report the hit counts by check.
2. `SECLAB plan`, then `SECLAB batches create`. If it says batches are still in progress (resumed run), skip `create` and go straight to the loop.
3. Confirm the apps are running: for each app with a `base_url`, `SECLAB guard --url <base_url>` and a plain GET. If an app is down, ask the user to start it (or start it yourself if the project has an obvious dev command and the user agrees). Mobile apps need a simulator/emulator; see test-recipes.md. Static and author work does not need running apps, so you can start the loop while waiting for the user.

`batches create` splits the plan into batches of whole surfaces (a surface is never split, so two agents never write the same test file) and adds:
- `h-<app>`: writes the app's shared test harness once, before any author stage of that app.
- `x-<app>`: runs the checks marked `isolation: exclusive` (lockout, rate limiting, session revocation). They disturb shared test accounts, so they run after every other batch has finished, one app at a time.

### The loop

While the scan runs, `/seclab:dashboard` shows live progress. Tell the user once when the loop starts.

```
repeat:
  SECLAB batches next                 # claims work within the limits
  for each claimed item, in ONE message:
      dispatch its `agent` in the background with the prompt below
  wait for any agent to finish, then:
      success -> SECLAB batches done --batch <id> --stage <stage>
                 exit 2 = the stage is not finished: send `problems` back to the
                 SAME agent (SendMessage) and call `done` again when it replies
      agent failed or gave up -> SECLAB batches release --batch <id> --stage <stage> --note "<why>"
  call `batches next` again after every `done`/`release`, so freed slots are refilled immediately
until `batches next` returns complete: true and nothing is running
```

Rules:
- Never dispatch a batch that `batches next` did not claim, and never run two agents on the same claim. The scheduler enforces `rules.max_parallel_agents`, the execute slots that divide `max_requests_per_second` between runners, `rules.mobile_devices` and the exclusive batches.
- Agent prompt: `Work on SecLab assignment <assignment path> (run <run>, batch <id>, stage <stage>). Read the assignment file first; it lists your items and where to write output.` Add the app's `base_url` for execute stages. Keep the first sentence exactly as written, with the values filled in, at the start of the agent's first prompt: the dashboard uses it to assign token usage to batches and stages.
- `release` puts a stage back in the queue. After 3 attempts the stage and the rest of its batch fail, and their cells remain coverage gaps; tell the user which ones and why.
- If the session is interrupted, `run start` on resume releases the claimed batches automatically; continue with `batches next`.

### Coverage loop

When the batches are complete: `SECLAB coverage --require 100`. If the exit code is non-zero, read the gaps:
- `missing` / `stale` cells (a cell also turns stale when static analysis reports a hit its result did not account for), or `retry` cells (blocked/error) whose cause you fixed (app started, account added, broken selector reported back): `SECLAB plan`, `SECLAB batches create`, run the loop again. Only the gap cells are planned.
- If a cell is truly blocked by something only the user can provide (an account, a device, a feature flag), leave it `blocked` with the reason and tell the user.

Loop at most 3 times. 100% means every cell has a current pass, fail or justified not_applicable. Never mark a cell not_applicable to reach 100%; the reason must say why the check cannot apply to that surface.

## 6. findings

`SECLAB findings sync`. This opens new findings, closes fixed ones and flags regressions.

For every new or regressed finding of severity critical or high, re-run its test once more to confirm it is reproducible before reporting it. Confirm independent findings in parallel (one `seclab:test-runner` per app, all in one message), but run findings from `isolation: exclusive` checks one at a time after the others. If a finding does not reproduce, re-record the cell as `error` with reason `not reproducible` and re-sync.

## 7. report

`SECLAB report`, then `SECLAB run finish`. Show the user:
- coverage percent and cells, and any remaining blocked cells with what is needed from them
- new / regressed / fixed findings since the last scan (counts and the top critical/high ones with surface and one-line summary)
- path to `.seclab/REPORT.md` and `.seclab/runs/<run>/report.md`

Do not propose code fixes unless the user asks; offer to.

## Scaling notes

- Parallelism is set in `.seclab/config.json` `rules`: `max_parallel_agents` (default 4), `max_parallel_execute` (default: same as agents, but never more than `max_requests_per_second`, so each runner gets at least 1 request/second), and `mobile_devices` (default 1: one simulator/emulator). Set `max_parallel_execute: 1` if the app allows only one session per account or tests share mutable state.
- `SECLAB batches create --size <n>` sets the target number of cells per batch (default 12). Smaller batches spread work across more agents; larger ones mean fewer agent start-ups.
- Every `SECLAB` command that writes takes a lock on the workspace, so agents can record results at the same time.

- An incremental scan only authors tests for stale/missing cells and re-runs open failures, so the cost scales with the change, not the codebase.
- Changing the check catalog version, or adding `.seclab/checks.local.json`, re-plans the affected cells automatically.
- `SECLAB run start --new` abandons a stuck run; the next run diffs against the last *completed* run.
