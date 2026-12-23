"""Tests for scripts/dashboard/server.py. Run: python3 -m unittest discover -s tests"""
import http.client
import json
import re
import socket
import sys
import threading
import time
import unittest
import unittest.mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts" / "dashboard"))
import server  # noqa: E402
from test_seclab import Base, call, seclab  # noqa: E402

ORDERS, ME = "api:GET /orders/{id}", "api:GET /me"


def tree(root):
    return {str(p.relative_to(root)): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()}


class DashboardBase(Base):
    def setUp(self):
        super().setUp()
        self.projects = self.side / "projects"
        self.dashboard = server.Dashboard(self.root, self.projects)

    def start_scan(self):
        """A run with a real inventory, plan and batches made by the engine."""
        self.configure()
        self.run_id = call(self.root, "run", "start")[1]["run"]["id"]
        call(self.root, "snapshot")
        call(self.root, "inventory", "--file", self.write_inventory(self.SURFACES))
        call(self.root, "plan")
        code, out = call(self.root, "batches", "create", "--size", "1")
        self.assertEqual(code, 0, out)
        self.run_dir = self.root / ".seclab" / "runs" / self.run_id

    def record(self, *results):
        path = self.side / "results.json"
        path.write_text(json.dumps([{"surface": s, "check": c, "status": st, "test_file": "t.py::x", **extra}
                                    for s, c, st, extra in results]))
        code, out = call(self.root, "record", "--file", str(path))
        self.assertEqual(code, 0, out)

    def checks(self, surface):
        plan = json.loads((self.run_dir / "plan.json").read_text())
        return [i["check"] for i in plan["queue"] if i["surface"] == surface]


class State(DashboardBase):
    def test_without_workspace_or_run(self):
        state = self.dashboard.state()
        self.assertEqual(state["run"], {})
        self.assertFalse(state["tokens"]["available"])

    def test_counts_match_the_engine(self):
        self.start_scan()
        checks = self.checks(ORDERS)
        self.record((ORDERS, checks[0], "fail", {"severity": "low", "summary": "minor"}),
                    (ORDERS, checks[1], "fail", {"severity": "critical", "summary": "major"}),
                    (ORDERS, checks[2], "pass", {}),
                    (ORDERS, checks[3], "blocked", {"reason": "target down: GET /orders/12 failed"}),
                    (ORDERS, checks[4], "blocked", {"reason": "target down: GET /orders/99 failed"}),
                    (ORDERS, checks[5], "error", {"reason": "crashed"}))
        call(self.root, "batches", "next")
        before = tree(self.root)
        state = self.dashboard.state()
        self.assertEqual(tree(self.root), before, "the dashboard must not write")
        self.assertEqual(state["stale"], [])

        _, engine = call(self.root, "coverage")
        cov = state["coverage"]
        for key in ("percent", "total_cells", "covered_cells", "by_state", "by_status", "surfaces"):
            self.assertEqual(cov[key], engine[key], key)
        self.assertEqual(cov["retry_by_status"], {"blocked": 2, "error": 1})
        self.assertEqual(cov["apps"]["api"]["total"], engine["total_cells"])
        self.assertEqual(cov["apps"]["api"]["statuses"], {"fail": 2, "pass": 1, "blocked": 2, "error": 1})
        self.assertEqual([(g["reason"], g["count"]) for g in cov["blocked"]], [("target down: <request> failed", 2)])

        self.assertEqual(state["issues"]["open"], {"critical": 1, "high": 0, "medium": 0, "low": 1, "info": 0})
        self.assertEqual([r["severity"] for r in self.dashboard.issues()["rows"]], ["critical", "low"])
        self.assertEqual(state["results"]["cells"], 6)
        self.assertEqual(state["results"]["recent"][0]["check"], checks[5])
        self.assertEqual(set(state["results"]["recent"][0]),
                         {"surface", "check", "status", "severity", "summary", "at", "issue"})

        _, batches = call(self.root, "batches", "status")
        self.assertEqual(state["batches"]["generation"], 1)
        self.assertEqual(state["batches"]["total"], batches["batches"])
        flat = {f"{s}:{k}": n for s, counts in state["batches"]["stages"].items() for k, n in counts.items()}
        self.assertEqual(flat, batches["stages"])
        self.assertEqual({(r["batch"], r["stage"]) for r in state["batches"]["running"]},
                         {(r["batch"], r["stage"]) for r in batches["running"]})
        self.assertTrue(state["batches"]["running"])

    def test_second_batch_generation_replaces_the_first(self):
        self.start_scan()
        first = self.dashboard.state()["batches"]
        self.record(*((ME, c, "pass", {}) for c in self.checks(ME)))
        call(self.root, "plan")
        call(self.root, "batches", "create", "--replace", "--size", "1")
        second = self.dashboard.state()["batches"]
        self.assertEqual((first["generation"], second["generation"]), (1, 2))
        self.assertLess(second["total"], first["total"])

    def test_half_written_and_missing_files_keep_the_last_good_state(self):
        self.start_scan()
        self.record((ORDERS, self.checks(ORDERS)[0], "pass", {}))
        good = self.dashboard.state()
        ledger = self.root / ".seclab" / "ledger.json"
        content = ledger.read_bytes()
        ledger.write_bytes(content[: len(content) // 2])
        (self.run_dir / "batches.json").unlink()
        with (self.run_dir / "results.jsonl").open("a") as fh:
            fh.write('{"surface": "half')
        state = self.dashboard.state()
        self.assertEqual(state["coverage"], good["coverage"])
        self.assertEqual(state["results"], good["results"])
        self.assertEqual(state["batches"]["total"], good["batches"]["total"])
        self.assertEqual(state["stale"], ["batches.json", "ledger.json"])

        # A dashboard started while the files are broken still answers.
        self.assertIn("ledger.json", server.Dashboard(self.root, self.projects).state()["stale"])

        ledger.write_bytes(content)
        self.assertEqual(self.dashboard.state()["stale"], ["batches.json"])

    def test_secrets_never_reach_the_state(self):
        self.start_scan()
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N"
        secrets = [jwt, "omar@example.com", "+966 55 123 4567", "0551234567", "hunter2pass",
                   "sk_live_abcdefghij0123456789", "Zx81kQp0vB7nM2tR5yLw", "9f86d081884c7d659a2feaa0c55ad015"]
        text = (f"token {jwt} of {secrets[1]} phone {secrets[2]} / {secrets[3]}, password={secrets[4]}, "
                f"key {secrets[5]}, opaque {secrets[6]}, digest {secrets[7]}")
        checks = self.checks(ORDERS)
        self.record((ORDERS, checks[0], "fail", {"summary": text, "reproduce": [text], "fix": text, "evidence": text}),
                    (ORDERS, checks[1], "blocked", {"reason": text}))
        served = json.dumps([self.dashboard.state(), self.dashboard.issues(),
                             *(self.dashboard.issue(r["id"]) for r in self.dashboard.issues()["rows"])])
        for secret in secrets:
            self.assertNotIn(secret, served)

    def test_redacts_labelled_and_bare_secrets(self):
        for text, secret in (
                ("CLIENT_SECRET=foo", "foo"), (".env exposes DB_PASSWORD=foo", "foo"), ("userPassword=foo", "foo"),
                ("accessToken=foo", "foo"), ("AWS_SECRET_ACCESS_KEY=foo", "foo"), ("new_password: hunter2", "hunter2"),
                ("login with password: correcthorse failed", "correcthorse"), ("api_key: abcdefghijkl", "abcdefghijkl"),
                ("Authorization: Bearer abcdefghijklmnop", "abcdefghijklmnop"),
                ('{"Authorization": "Bearer abcdef"}', "abcdef"),
                ("Cookie: theme=dark; session=abc got 200", "abc"), ("password='two words'", "words"),
                ("key wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY leaked", "K7MDENG"),
                ("found aB3-dE5_gH7-jK9_mN1-pQ3 in the page", "gH7")):
            out = server.scrub(text)
            self.assertNotIn(secret, out, text)
            self.assertIn("[redacted]", out, text)

    def test_long_text_is_cut_before_redaction(self):
        began = time.monotonic()
        for text in ("a" * 200_000, "a." * 100_000, "x_" * 100_000, "a-" * 100_000):
            server.scrub(text)
            server.scrub_id(text)
        self.assertLess(time.monotonic() - began, 5)
        # A secret at the cut is dropped, not shown in half.
        filler = "word " * ((server.SCRUB_LIMIT - 10) // 5)
        with unittest.mock.patch.object(server, "TEXT_LIMIT", 10 ** 6):
            self.assertNotIn("sk_live", server.scrub(filler + "sk_live_abcdefghij0123456789"))

    def test_redaction_keeps_ordinary_text(self):
        for text in ("Deferred on 2026-12-22 until 14:00, see test_AUTHZ_04_reads_other_users_order",
                     "admin.qaTools.getMizaCalendarStatus on 127.0.0.1:5001 returned HTTP 401",
                     "needs SECLAB_INVESTOR_A_INSTALL_ID; token was rejected (401)",
                     "apps/backend/devops/helm/values-stage.yaml:209 (qa-tools.service.ts:1234-1250)",
                     "sent as a bearer credential; reset token (auth.service.ts:120) expires (2026-12-22)",
                     "link-local metadata (169.254.169.254) is refused",
                     "the mapping: 12 of 14, takes no password: it only reads the session",
                     ".seclab/runs/20261222T122236Z/static-notes/b001",
                     "src/App2/UserControllerV2/getOrder is public"):
            self.assertEqual(server.scrub(text), text)
        self.assertEqual(server.scrub("on 2026-12-22 0551234567"), "on 2026-12-22 [redacted]")


class Issues(DashboardBase):
    def fail(self, check="AUTHZ-01", **extra):
        self.record((ORDERS, check, "fail", {"summary": "B can read A's order", **extra}))
        return seclab.finding_id(ORDERS, check)

    def test_live_issues_equal_the_next_sync(self):
        self.start_scan()
        fid = self.fail()
        row = self.dashboard.issues()["rows"][0]
        self.assertEqual((row["id"], row["severity"], row["status"], row["app"]), (fid, "critical", "open", "api"))
        self.assertFalse(self.dashboard.issue(fid)["synced"])
        self.assertEqual(self.dashboard.state()["results"]["recent"][0]["issue"], fid)

        call(self.root, "findings", "sync")
        self.assertTrue(self.dashboard.issue(fid)["synced"])
        self.record((ORDERS, "AUTHZ-01", "pass", {}))
        live = self.dashboard.state()["issues"]
        self.assertEqual((live["open"]["critical"], live["by_status"]), (0, {"fixed": 1}))
        call(self.root, "findings", "sync")
        self.assertEqual(self.dashboard.state()["issues"]["by_status"], live["by_status"])

    def test_the_version_changes_only_with_the_issues(self):
        self.start_scan()
        version = self.dashboard.state()["issues"]["version"]
        self.assertEqual(self.dashboard.state()["issues"]["version"], version)
        self.assertEqual(self.dashboard.issues()["version"], version)
        self.fail()
        self.assertNotEqual(self.dashboard.state()["issues"]["version"], version)

    def test_details_use_recorded_steps_and_fall_back_to_the_check(self):
        self.start_scan()
        fid = self.fail(evidence=".seclab/evidence/a.xml; backend/orders.py:1-2, backend/users.py:3")
        issue = self.dashboard.issue(fid)
        self.assertFalse(issue["reproduce"]["specific"] or issue["fix"]["specific"])
        self.assertTrue(issue["reproduce"]["steps"] and issue["fix"]["steps"])
        self.assertEqual(issue["evidence"], [".seclab/evidence/a.xml", "backend/orders.py:1-2", "backend/users.py:3"])
        self.assertEqual(issue["source_files"], ["backend/orders.py"])
        self.assertEqual(issue["test"]["commands"], ["export SECLAB_BASE_URL_API=http://localhost:8000", "pytest t.py::x"])

        long_step = "word " * 200
        self.fail(reproduce=["Log in as user_b", long_step], fix="Filter by owner in `get_order`")
        issue = self.dashboard.issue(fid)
        self.assertEqual(issue["reproduce"], {"specific": True, "steps": ["Log in as user_b", long_step.strip()]})
        self.assertEqual(issue["fix"], {"specific": True, "steps": ["Filter by owner in `get_order`"]})
        self.assertIsNone(self.dashboard.issue("F-0000000000"))

    def test_redaction_keeps_the_guidance(self):
        for check, guidance in json.loads(seclab.GUIDANCE_PATH.read_text()).items():
            for step in guidance["reproduce"] + guidance["fix"]:
                self.assertEqual(server.scrub_text(step, server.DETAIL_LIMIT), step, check)

    def test_commands_only_for_runners_the_file_reveals(self):
        self.assertEqual(server.test_commands("flows/a.yaml", None, None), ["maestro test flows/a.yaml"])
        self.assertEqual(server.test_commands("t.py::x[$(id)]", "my-app", "http://localhost"),
                         ["export SECLAB_BASE_URL_MY_APP=http://localhost", "pytest 't.py::x[$(id)]'"])
        for name in ("a.test.ts::GET /me > AUTHN-01", "a.py::x, b.py::y"):
            self.assertEqual(server.test_commands(name, "api", "http://localhost"), [])

    def test_trend_replays_the_history(self):
        runs = [("R1", "2026-12-01T00:00:00+00:00"), ("R2", "2026-12-02T00:00:00+00:00"), ("R3", "2026-12-03T00:00:00+00:00")]
        opened, fixed = {"event": "opened", "run": "R1"}, {"event": "fixed", "run": "R2"}
        findings = {
            "a": {"severity": "high", "status": "open", "history": [opened]},
            "b": {"severity": "high", "status": "regressed", "history": [opened, fixed, {"event": "regressed", "run": "R3"}]},
            "c": {"severity": "low", "status": "accepted",
                  "history": [opened, {"event": "accepted", "at": "2026-12-02T10:00:00+00:00"}]},
        }
        trend = server.issue_trend(findings, runs)
        self.assertEqual([(t["severity"]["high"], t["severity"]["low"], t["opened"], t["closed"]) for t in trend],
                         [(2, 1, 3, 0), (1, 0, 0, 2), (2, 0, 1, 0)])
        self.assertEqual(server.issue_trend(findings, []), [])


class Tokens(DashboardBase):
    BATCHES = {
        "b001": {"app": "api", "stages": {"static": {"status": "done"}, "author": {"status": "running"},
                                          "execute": {"status": "pending"}}},
        "b002": {"app": "admin", "stages": {"static": {"status": "pending"}, "author": {"status": "pending"}}},
    }
    CREATED = "2026-12-23T10:00:00+00:00"

    def setUp(self):
        super().setUp()
        self.projects.mkdir()
        self.usage = server.TokenUsage(self.projects, server.JsonFiles())

    @staticmethod
    def message(mid, at, tokens, **extra):
        usage = dict(zip(("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens", "output_tokens"), tokens))
        return {"type": "assistant", "timestamp": at, "message": {
            "id": mid, "usage": usage, "content": [{"type": "text", "text": "PRIVATE-REPLY"}]}, **extra}

    def write(self, path, records):
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a") as fh:
            fh.writelines(json.dumps(r) + "\n" for r in records)

    def agent(self, name, batch, stage, at, messages, run="R1", finished=True, session="s1"):
        path = self.projects / session / "subagents" / f"agent-{name}.jsonl"
        prompt = (f"Work on SecLab assignment .seclab/runs/{run}/batches/{batch}.json "
                  f"(run {run}, batch {batch}, stage {stage}). PRIVATE-PROMPT")
        self.write(path, [{"type": "user", "timestamp": at, "message": {"content": prompt}}, *messages])
        path.with_name(f"agent-{name}.meta.json").write_text(json.dumps({"agentType": "x", "finished": finished}))
        return path

    def build(self):
        return self.usage.build("R1", self.CREATED, self.BATCHES)

    def test_totals_with_a_streamed_message_written_twice(self):
        early, late = "2026-12-23T09:00:00.000Z", "2026-12-23T10:30:00.000Z"
        self.agent("a", "b001", "static", early, [
            self.message("m1", early, (1, 10, 100, 2)),
            self.message("m1", early, (1, 10, 100, 5)),   # the same message, streamed further
            self.message("m2", early, (2, 0, 200, 5))])
        running = self.agent("b", "b001", "author", late, [self.message("m3", late, (3, 0, 0, 7))], finished=False)
        self.agent("other", "b001", "static", late, [self.message("m4", late, (9, 9, 9, 9))], run="R0", session="s2")
        self.write(self.projects / "s1.jsonl", [
            self.message("o1", early, (0, 0, 50, 1)), self.message("o1", early, (0, 0, 50, 1)),
            self.message("m3", late, (3, 0, 0, 7), isSidechain=True)])
        self.write(self.projects / "s2.jsonl", [self.message("o2", early, (0, 0, 999, 0))])

        t = self.build()
        self.assertEqual(t["agents"], {"input": 6, "cache_write": 10, "cache_read": 300, "output": 17, "total": 333})
        self.assertEqual(t["orchestrator"]["total"], 51)
        self.assertEqual((t["scan_total"], t["output"]), (384, 18))
        self.assertEqual((t["passes"]["earlier"]["total"], t["passes"]["current"]["total"]), (323, 10))
        self.assertEqual((t["runs"], t["running"]), (2, 1))
        self.assertEqual(t["by_stage"]["static"]["average"], 323)
        self.assertEqual({k: v["total"] for k, v in t["by_app"].items()}, {"api": 10, "unknown (earlier pass)": 323})
        self.assertEqual([(b["batch"], b["pass"], b["total"], b["running"]) for b in t["batches"]],
                         [("b001", "earlier", 323, False), ("b001", "current", 10, True)])
        # One finished static run (323), one static stage left; author and execute have no finished run.
        self.assertEqual(t["projection"]["static"], {"pending": 1, "average": 323, "projected": 323})
        self.assertEqual(t["projection"]["execute"], {"pending": 1, "average": None, "projected": None})
        self.assertEqual(t["projected"], 323)
        self.assertNotIn("PRIVATE", json.dumps(t))

        # New lines are added to what was read before; an unfinished line waits.
        line = json.dumps(self.message("m5", late, (0, 0, 0, 90))) + "\n"
        with running.open("a") as fh:
            fh.write(line[:40])
        self.assertEqual(self.build()["agents"]["total"], 333)
        with running.open("a") as fh:
            fh.write(line[40:])
        self.assertEqual(self.build()["agents"]["total"], 423)

    def test_only_new_bytes_are_read(self):
        at = "2026-12-23T10:30:00.000Z"
        path = self.agent("a", "b001", "static", at, [self.message("m1", at, (1, 1, 1, 1))])
        self.build()
        size = path.stat().st_size
        self.assertEqual(self.usage._transcripts[path].offset, size)
        handled = []
        self.usage._transcripts[path].handle = handled.append
        self.build()
        self.assertEqual(handled, [])
        self.write(path, [self.message("m2", at, (1, 1, 1, 1))])
        self.build()
        self.assertEqual(len(handled), 1)

    def test_an_abandoned_agent_is_not_running(self):
        at = "2026-12-23T10:30:00.000Z"
        self.agent("lost", "b001", "author", at, [], finished=False)
        self.agent("lost2", "b001", "static", at, [], finished=False)  # its stage is done
        self.agent("new", "b001", "author", "2026-12-23T10:40:00.000Z", [], finished=False)
        self.assertEqual(self.build()["running"], 1)

    def test_scan_skill_keeps_the_sentence_the_parser_matches(self):
        skill = (Path(server.__file__).resolve().parents[2] / "skills" / "scan" / "SKILL.md").read_text()
        template = re.search(r"SecLab assignment <assignment path> \(run <run>, batch <id>, stage <stage>\)", skill)
        self.assertIsNotNone(template)
        prompt = (template.group().replace("<assignment path>", "a/b.json").replace("<run>", "R1")
                  .replace("<id>", "x-brain-api").replace("<stage>", "execute"))
        self.assertEqual(server.ASSIGNMENT.search(prompt).groups(), ("R1", "x-brain-api", "execute"))

    def test_app_names_and_paths_with_spaces(self):
        at = "2026-12-23T10:30:00.000Z"
        self.agent("a", "h-my app", "harness", at, [self.message("m1", at, (1, 1, 1, 1))])
        t = self.build()
        self.assertEqual((t["agents"]["total"], list(t["by_app"])), (4, ["my app"]))
        prompt = "Work on SecLab assignment My App/b.json (run R1, batch x-a & b, stage execute). Read"
        self.assertEqual(server.ASSIGNMENT.search(prompt).groups(), ("R1", "x-a & b", "execute"))


class Server(DashboardBase):
    def serve(self, port=0):
        srv = server.bind(self.dashboard, port)
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return srv.server_address

    def get(self, port, path, host=None):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        self.addCleanup(conn.close)
        conn.request("GET", path, headers={"Host": host} if host else {})
        res = conn.getresponse()
        return res.status, res.read()

    def test_refuses_any_address_but_loopback(self):
        for host in ("0.0.0.0", "", "::", "localhost", "192.168.1.10"):
            with self.assertRaises(ValueError):
                server.DashboardServer(self.dashboard, 0, host=host)
        self.assertEqual(self.serve()[0], "127.0.0.1")

    def test_serves_page_and_state_and_rejects_foreign_hosts(self):
        self.start_scan()
        _, port = self.serve()
        status, page = self.get(port, "/")
        self.assertEqual(status, 200)
        self.assertNotRegex(page.decode(), r"(?:src|href)=\"(?:https?:)?//")
        status, body = self.get(port, "/api/state")
        self.assertEqual((status, json.loads(body)["run"]["id"]), (200, self.run_id))
        self.record((ORDERS, "AUTHZ-01", "fail", {"summary": "x"}))
        issue_id = json.loads(self.get(port, "/api/issues")[1])["rows"][0]["id"]
        self.assertEqual(json.loads(self.get(port, f"/api/issue?id={issue_id}")[1])["id"], issue_id)
        for bad in ("", "?id=", "?id=../x", "?id=F-0000000000"):
            self.assertEqual(self.get(port, "/api/issue" + bad)[0], 404)
        for path in ("/api/state", "/api/issues", f"/api/issue?id={issue_id}"):
            self.assertEqual(self.get(port, path, host=f"evil.example:{port}")[0], 403)
        self.assertEqual(self.get(port, "/../server.py")[0], 404)

    def test_busy_port_moves_to_the_next_one(self):
        with socket.socket() as busy:
            busy.bind(("127.0.0.1", 0))
            busy.listen()
            port = busy.getsockname()[1]
            with unittest.mock.patch.object(server, "LAST_PORT", port + 20):
                self.assertGreater(self.serve(port)[1], port)
            with unittest.mock.patch.object(server, "LAST_PORT", port), self.assertRaises(OSError):
                server.bind(self.dashboard, port)

    def test_does_not_take_a_port_from_a_server_on_all_addresses(self):
        with socket.socket() as busy:
            busy.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            busy.bind(("0.0.0.0", 0))
            busy.listen()
            port = busy.getsockname()[1]
            with unittest.mock.patch.object(server, "LAST_PORT", port + 20):
                self.assertGreater(self.serve(port)[1], port)

    def test_finds_a_running_dashboard_of_the_same_project_only(self):
        _, port = self.serve()
        url = f"http://127.0.0.1:{port}"
        self.assertEqual(server.find_running(self.root.resolve(), port), (url, []))
        self.assertEqual(server.find_running(self.side.resolve(), port), (None, []))

    def test_a_dashboard_of_another_version_is_not_reused(self):
        _, port = self.serve()
        health = json.loads(self.get(port, "/api/health")[1])
        self.assertEqual(health["build"], server.BUILD_ID)
        with unittest.mock.patch.object(server.Handler, "_send_json", lambda h, data: h._send(
                json.dumps({**data, "build": "0.0.1 /old"}).encode(), "application/json")):
            url, outdated = server.find_running(self.root.resolve(), port)
        self.assertIsNone(url)
        self.assertEqual(len(outdated), 1)
        self.assertIn(f":{port} (process ", outdated[0])


if __name__ == "__main__":
    unittest.main()
