---
name: dashboard
description: Open a live, read-only status page for the SecLab scan of this project - issues per severity with details, steps to reproduce and recommended fixes, coverage, running batches, failures, what blocks coverage, and token usage per stage and batch. Use for "dashboard", "live status", "show scan progress", "watch the scan", "show the issues", "issues by severity".
---

# SecLab dashboard

Read-only: the dashboard never writes to `.seclab/`, listens on 127.0.0.1 only and loads nothing from the network. Run everything from the project root.

`SECLAB` = `python3 "${CLAUDE_PLUGIN_ROOT}/scripts/seclab.py"`
`DASHBOARD` = `python3 "${CLAUDE_PLUGIN_ROOT}/scripts/dashboard/server.py" --root .`

1. `SECLAB status`. If `initialized` is false, tell the user to run `/seclab:init` and stop.
2. `DASHBOARD --check`. If it prints a URL, a dashboard for this project is already running: do not start another one, go to step 4 with that URL. (Exit code 1 means none is running. Another project's dashboard does not count.) If it reports another version of this dashboard, that server was started before a plugin update and shows outdated numbers: stop it if this session started it, otherwise give the user its URL and process id and ask them to stop it. Then continue with step 3.
3. Start it:
   - **Desktop app with a browser pane:** in `.claude/launch.json`, add the entry below to `configurations` (create the file as `{"version": "0.0.1", "configurations": []}` if it does not exist). If a `seclab-dashboard` entry exists, update it: the script path changes with every plugin version. Leave the other entries alone. Then start `seclab-dashboard` with the preview tool.

     ```json
     {
       "name": "seclab-dashboard",
       "runtimeExecutable": "python3",
       "runtimeArgs": ["${CLAUDE_PLUGIN_ROOT}/scripts/dashboard/server.py", "--root", ".", "--port", "5190"],
       "port": 5190
     }
     ```

     Write the script path as an absolute path; variables are not expanded in this file.
   - **Elsewhere:** run `DASHBOARD` as a background process.

   The server prints the URL it bound. If port 5190 was busy it uses the next free port up to 5199, so always take the URL from its output; if the port differs from the one in `launch.json`, open the printed URL in the browser pane. If it exits with an error, show the message to the user.
4. Open the URL in the browser pane if there is one, and tell the user:
   - the URL, and that the page refreshes itself every 3 seconds
   - that a severity tile filters the issue list, and a click on an issue shows its details, how to reproduce it and the recommended fix
   - how to stop it: stop the `seclab-dashboard` preview, or the background task you started (outside this session, Ctrl+C in its terminal or end the `dashboard/server.py` process)

The page shows token counts, not cost. Do not add price estimates.
