---
name: init
description: Set up SecLab in the current project - create the .seclab/ workspace, detect the backend, web and mobile apps, and fill in the config with targets, test accounts and the testing authorization. Use before the first security scan.
---

# SecLab init

`SECLAB` = `python3 "${CLAUDE_PLUGIN_ROOT}/scripts/seclab.py"`, run from the project root.

1. `SECLAB init`. It creates `.seclab/` with `config.json`, `state.json`, `tests/`, `evidence/`, `runs/`, `baselines/`. It never overwrites an existing config.
2. Detect the apps in the repo (monorepo folders, manifests, mobile projects). For each, determine `name`, `kind` (`backend` | `web` | `mobile`), `path` (repo-relative), and for backend/web the local `base_url` from dev scripts, docker-compose, `.env.example` or framework defaults. Replace the template `apps` in `.seclab/config.json` with what you found.
3. Ask the user, in one message, for what you cannot infer:
   - Confirmation that they own the targets or have written permission to test them, and that the targets are not production. Record `authorization.owner`, `authorization.confirmed_by` (their name) and `authorization.confirmed_at` (today's date) **only after they confirm**. Never fill these in yourself.
   - Any staging hosts to allow beyond localhost (add to `allowed_hosts`; a host should look like a test environment, for example `staging.` or `dev.`).
   - Test accounts: at least two users of the same role (for object-level authorization checks) and one per higher role. Credentials stay in env vars; write only the env var names to config. Suggest they put them in a git-ignored `.env.seclab` and `source` it.
   - Whether tests may create data (`rules.allow_state_changes`) and any paths to avoid.
4. Check `semgrep --version`. If it is missing, tell the user that `pip install semgrep` enables the rule-based static pass (bundled semsec rules, runs offline) and that `CODE-SAST` cells stay blocked without it. If the project already keeps its own semgrep rules, add their local paths to `rules.semgrep_configs`.
5. `SECLAB guard` must report `allowed: true`. Fix anything listed in `problems`.
6. Suggest adding `.seclab/evidence/` to the project's ignore file (already in `.seclab/.gitignore`), and committing `.seclab/tests/`, `config.json`, `inventory.json`, `ledger.json`, `findings.json`, `sast.json` and `runs/` so the scan history is tracked with the code.
7. Tell the user they can now run `/seclab:scan`.

Optional: project-specific checks go in `.seclab/checks.local.json` using the same schema as `${CLAUDE_PLUGIN_ROOT}/catalog/checks.json` (`{"checks": [...]}`, ids must not clash with built-ins).
