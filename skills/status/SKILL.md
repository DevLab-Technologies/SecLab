---
name: status
description: Show SecLab state for this project - coverage percent, gaps, open findings by severity, the active or last run, and what changed in the code since the last completed scan.
---

# SecLab status

Read-only. `SECLAB` = `python3 "${CLAUDE_PLUGIN_ROOT}/scripts/seclab.py"`, run from the project root.

1. `SECLAB status`. If not initialized, tell the user to run `/seclab:init`.
2. `SECLAB coverage --limit 20` for gap details, and `SECLAB findings list --status open` plus `--status regressed`.
3. To show what changed since the last completed scan without starting a run, compare the current tree with `git diff --stat <git_head of the last run's snapshot.json>` when git is available.
4. Present a short summary: coverage percent and cells, gaps grouped by state (missing / stale / retry), open findings by severity with the top five, the active run and its next phase (offer to resume with `/seclab:scan`), and how many files changed since the last scan.
