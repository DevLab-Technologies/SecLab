---
name: report
description: Regenerate and present the SecLab report for the latest (or a given) run, manage findings (list, accept a risk with a reason), and explain any finding in depth with its test and evidence.
argument-hint: "[run-id] | accept <finding-id> <reason> | explain <finding-id>"
---

# SecLab report

`SECLAB` = `python3 "${CLAUDE_PLUGIN_ROOT}/scripts/seclab.py"`, run from the project root.

Based on `$ARGUMENTS`:

- empty or a run id: `SECLAB report [--run <id>]`, then read the generated `report.md` and present the summary, the open critical/high findings and the coverage gaps. Give the file path.
- `accept <finding-id> <reason>`: confirm with the user that they accept this risk, then `SECLAB findings accept --id <id> --reason "<reason>"`. Accepted findings stay accepted on future scans unless the user re-opens them by deleting the acceptance (tell them how).
- `explain <finding-id>`: `SECLAB findings list` to find it, then read its test file, the evidence and the surface's source files. Explain the missing control, where in the code it should be, and the fix options. Do not apply a fix unless the user asks; after a fix, suggest `/seclab:scan` to verify (the finding moves to `fixed` when its test passes).
