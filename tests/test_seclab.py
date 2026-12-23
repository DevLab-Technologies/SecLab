"""Lifecycle tests for scripts/seclab.py. Run: python3 -m unittest discover -s tests"""
import contextlib
import io
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "seclab.py"
sys.path.insert(0, str(SCRIPT.parent))
import seclab  # noqa: E402


def call(root, *argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = seclab.main(["--root", str(root), *argv])
    text = out.getvalue() or err.getvalue()
    return code, json.loads(text)


class Base(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.side = Path(tempfile.mkdtemp())  # scratch files outside the scanned tree
        (self.root / "backend").mkdir()
        (self.root / "backend" / "orders.py").write_text("def get_order(id): ...\n")
        (self.root / "backend" / "users.py").write_text("def me(): ...\n")

    def tearDown(self):
        shutil.rmtree(self.root)
        shutil.rmtree(self.side)

    def configure(self):
        call(self.root, "init")
        cfg_path = self.root / ".seclab" / "config.json"
        cfg = json.loads(cfg_path.read_text())
        cfg["authorization"].update(owner="Acme", confirmed_by="Tester", confirmed_at="2026-11-10")
        cfg["apps"] = [{"name": "api", "kind": "backend", "path": "backend", "base_url": "http://localhost:8000"}]
        cfg_path.write_text(json.dumps(cfg))

    def write_inventory(self, surfaces):
        p = self.side / "inv.json"
        p.write_text(json.dumps(surfaces))
        return str(p)

    SURFACES = [
        {"id": "api:GET /orders/{id}", "kind": "api_endpoint", "app": "api", "name": "get order",
         "source_files": ["backend/orders.py"], "tags": ["object-access"]},
        {"id": "api:GET /me", "kind": "api_endpoint", "app": "api", "name": "me",
         "source_files": ["backend/users.py"], "tags": []},
    ]

    def pass_everything(self, fail=None):
        _, plan = call(self.root, "plan")
        queue = json.loads(Path(plan["plan_file"]).read_text())["queue"]
        results = []
        for item in queue:
            key = (item["surface"], item["check"])
            if fail and key == fail:
                results.append({**dict(surface=key[0], check=key[1]), "status": "fail",
                                "test_file": "t.py::x", "summary": "B can read A's order"})
            else:
                results.append({"surface": key[0], "check": key[1], "status": "pass", "test_file": "t.py::x"})
        p = self.side / "res.json"
        p.write_text(json.dumps(results))
        code, out = call(self.root, "record", "--file", str(p))
        self.assertEqual(code, 0, out)
        return len(queue)

    def finish_all_phases(self):
        for ph in seclab.PHASES:
            call(self.root, "run", "phase", "--phase", ph, "--status", "done")
        return call(self.root, "run", "finish")


class Guidance(Base):
    def test_every_check_has_steps_to_reproduce_and_fix(self):
        checks = {c["id"]: c for c in seclab.load_catalog()["checks"]}
        self.assertEqual(set(json.loads(seclab.GUIDANCE_PATH.read_text())), set(checks))
        for cid, check in checks.items():
            guidance = seclab.check_guidance(check)
            self.assertTrue(guidance["reproduce"] and guidance["fix"], cid)
        self.assertEqual(seclab.check_guidance({"id": "LOCAL-1", "fix": "Do it"}), {"reproduce": [], "fix": ["Do it"]})

    def test_findings_take_over_the_latest_result(self):
        self.configure()
        call(self.root, "run", "start")
        call(self.root, "snapshot")
        call(self.root, "inventory", "--file", self.write_inventory(self.SURFACES))
        path = self.side / "r.json"

        def record(**extra):
            path.write_text(json.dumps([{"surface": "api:GET /me", "check": "AUTHN-01", "status": "fail",
                                         "test_file": "t.py::x", "summary": "first", **extra}]))
            return call(self.root, "record", "--file", str(path))

        self.assertEqual(record(fix=[1])[0], 2)
        self.assertEqual(record()[0], 0)
        call(self.root, "findings", "sync")
        self.assertEqual(record(summary="second", severity="low", reproduce=["a", " "], fix="b")[0], 0)
        call(self.root, "findings", "sync")
        finding = call(self.root, "findings", "list")[1]["findings"][0]
        self.assertEqual([finding[k] for k in ("summary", "severity", "reproduce", "fix", "status")],
                         ["second", "low", ["a"], ["b"], "open"])


class Lifecycle(Base):
    def test_guard_requires_authorization_and_allowed_host(self):
        call(self.root, "init")
        code, out = call(self.root, "guard")
        self.assertEqual(code, 3)
        self.assertTrue(any("authorization" in p for p in out["problems"]))
        self.configure()
        self.assertEqual(call(self.root, "guard", "--url", "http://localhost:8000/x")[0], 0)
        code, out = call(self.root, "guard", "--url", "https://api.example.com/")
        self.assertEqual(code, 3)
        self.assertFalse(out["host_allowed"])
        code, out = call(self.root, "guard", "--url", "http://localhost:8000/logout")
        self.assertEqual(code, 3)
        self.assertEqual(out["avoided_by"], ["/logout"])

    def test_run_start_refuses_without_authorization(self):
        call(self.root, "init")
        code, out = call(self.root, "run", "start")
        self.assertEqual(code, 1)
        self.assertIn("authorization", out["error"])

    def test_full_then_incremental_lifecycle(self):
        self.configure()
        code, run = call(self.root, "run", "start")
        self.assertEqual(run["run"]["mode"], "full")
        # Resume returns the same run.
        _, again = call(self.root, "run", "start")
        self.assertTrue(again["resumed"])
        self.assertEqual(again["run"]["id"], run["run"]["id"])

        _, snap = call(self.root, "snapshot")
        self.assertTrue(snap["first_scan"])
        self.assertEqual(snap["added"], 2)

        code, inv = call(self.root, "inventory", "--file", self.write_inventory(self.SURFACES))
        self.assertEqual(code, 0, inv)
        self.assertEqual(inv["active_surfaces"], 3)  # + codebase:api

        code, cov = call(self.root, "coverage", "--require", "100")
        self.assertEqual(code, 4)
        self.assertEqual(cov["covered_cells"], 0)

        n = self.pass_everything(fail=("api:GET /orders/{id}", "AUTHZ-01"))
        code, cov = call(self.root, "coverage", "--require", "100")
        self.assertEqual(code, 0, cov)
        self.assertEqual(cov["total_cells"], n)

        _, f = call(self.root, "findings", "sync")
        self.assertEqual(f["new"], 1)
        code, rep = call(self.root, "report")
        self.assertEqual(rep["open_findings"], 1)
        code, fin = self.finish_all_phases()
        self.assertEqual(fin["status"], "completed")

        # --- second scan: change orders.py only
        (self.root / "backend" / "orders.py").write_text("def get_order(id, user): check(user)\n")
        _, run2 = call(self.root, "run", "start")
        self.assertEqual(run2["run"]["mode"], "incremental")
        _, snap = call(self.root, "snapshot")
        self.assertEqual((snap["added"], snap["modified"], snap["removed"]), (0, 1, 0))
        _, inv = call(self.root, "inventory", "--file", self.write_inventory(self.SURFACES))
        self.assertEqual(inv["changed"], 2)    # orders + codebase:api
        self.assertEqual(inv["unchanged"], 1)  # /me untouched

        _, plan = call(self.root, "plan")
        queue = json.loads(Path(plan["plan_file"]).read_text())["queue"]
        self.assertTrue(queue)
        self.assertFalse(any(i["surface"] == "api:GET /me" for i in queue),
                         "unchanged surface must not be re-planned")

        self.pass_everything()
        _, f = call(self.root, "findings", "sync")
        self.assertEqual(f["fixed"], 1)
        self.finish_all_phases()

        # --- third scan: regression on the same cell
        (self.root / "backend" / "orders.py").write_text("def get_order(id): ...  # check removed\n")
        call(self.root, "run", "start")
        call(self.root, "snapshot")
        call(self.root, "inventory", "--file", self.write_inventory(self.SURFACES))
        self.pass_everything(fail=("api:GET /orders/{id}", "AUTHZ-01"))
        _, f = call(self.root, "findings", "sync")
        self.assertEqual(f["regressed"], 1)

    def test_record_validation(self):
        self.configure()
        call(self.root, "run", "start")
        call(self.root, "snapshot")
        call(self.root, "inventory", "--file", self.write_inventory(self.SURFACES))
        bad = [
            {"surface": "api:GET /me", "check": "AUTHZ-01", "status": "pass", "test_file": "x"},  # tag missing
            {"surface": "api:GET /me", "check": "AUTHN-01", "status": "not_applicable"},          # no reason
            {"surface": "api:GET /me", "check": "AUTHN-01", "status": "fail", "test_file": "x"},  # no summary
            {"surface": "api:GET /nope", "check": "AUTHN-01", "status": "pass", "test_file": "x"},
            {"surface": "api:GET /me", "check": "AUTHN-01", "status": "pass"},                    # no test/evidence
        ]
        p = self.side / "bad.json"
        p.write_text(json.dumps(bad))
        code, out = call(self.root, "record", "--file", str(p))
        self.assertEqual(code, 2)
        self.assertEqual(out["accepted"], 0)
        self.assertEqual(len(out["rejected"]), 5)

    def test_removed_surface_leaves_coverage_and_obsoletes_finding(self):
        self.configure()
        call(self.root, "run", "start")
        call(self.root, "snapshot")
        call(self.root, "inventory", "--file", self.write_inventory(self.SURFACES))
        self.pass_everything(fail=("api:GET /orders/{id}", "AUTHZ-01"))
        call(self.root, "findings", "sync")
        self.finish_all_phases()
        call(self.root, "run", "start")
        call(self.root, "snapshot")
        _, inv = call(self.root, "inventory", "--file", self.write_inventory(self.SURFACES[1:]))
        self.assertEqual(inv["removed"], 1)
        _, f = call(self.root, "findings", "sync")
        self.assertEqual(f["obsolete"], 1)
        code, cov = call(self.root, "coverage", "--require", "100")
        self.assertEqual(code, 0, cov)

    def test_host_allowed_patterns(self):
        self.assertTrue(seclab.host_allowed("api.test", ["*.test"]))
        self.assertTrue(seclab.host_allowed("::1", ["::1"]))
        self.assertFalse(seclab.host_allowed("evil-test", ["*.test"]))
        self.assertFalse(seclab.host_allowed("localhost.evil.com", ["localhost"]))


class Parallel(Base):
    """Batch scheduling and concurrent writers."""

    SURFACES = Base.SURFACES + [
        {"id": "api:POST /login", "kind": "api_endpoint", "app": "api", "name": "login",
         "source_files": ["backend/users.py"], "tags": ["auth-flow", "accepts-body", "accepts-input"]},
    ]

    def setUp(self):
        super().setUp()
        self.configure()
        call(self.root, "run", "start")
        call(self.root, "snapshot")
        call(self.root, "inventory", "--file", self.write_inventory(self.SURFACES))
        call(self.root, "plan")

    def batches(self):
        return json.loads((self.root / ".seclab" / "runs" / self.run_id() / "batches.json").read_text())

    def run_id(self):
        return json.loads((self.root / ".seclab" / "state.json").read_text())["active_run"]

    def assignment(self, claim):
        return json.loads((self.root / claim["assignment"]).read_text())

    def complete(self, claim, author_na=False):
        """Do what the agent for this claim would do, then report it done."""
        a = self.assignment(claim)
        bid, stage = claim["batch"], claim["stage"]
        if stage == "harness":
            d = self.root / ".seclab" / "tests" / a["app"]
            d.mkdir(parents=True, exist_ok=True)
            (d / "seclab_harness.py").write_text("")
            return call(self.root, "batches", "done", "--batch", bid, "--stage", stage)
        if stage == "author":
            if author_na:
                out = {"not_applicable": [{"surface": i["surface"], "check": i["check"],
                                           "reason": "no such control on this surface"} for i in a["items"]]}
            else:
                out = {"authored": [{"surface": i["surface"], "check": i["check"],
                                     "test_file": f"t.py::{i['check']}"} for i in a["items"]]}
            (self.root / a["output_file"]).write_text(json.dumps(out))
            return call(self.root, "batches", "done", "--batch", bid, "--stage", stage)
        items = [i for i in a["items"] if stage == "execute" or i["method"] == "static"]
        res = [{"surface": i["surface"], "check": i["check"], "status": "pass",
                "evidence" if stage == "static" else "test_file": "x"} for i in items]
        p = self.side / f"{bid}-{stage}.json"
        p.write_text(json.dumps(res))
        if res:
            self.assertEqual(call(self.root, "record", "--file", str(p))[0], 0)
        return call(self.root, "batches", "done", "--batch", bid, "--stage", stage)

    def test_batches_cover_plan_without_splitting_surfaces(self):
        _, out = call(self.root, "batches", "create", "--size", "5")
        self.assertGreater(out["regular"], 1)
        data = self.batches()
        owner = {}
        for b in data["batches"].values():
            if b["kind"] == "surfaces":
                for sid in b["surfaces"]:
                    self.assertNotIn(sid, owner, "a surface must belong to exactly one batch")
                    owner[sid] = b["id"]
        plan = json.loads((self.root / ".seclab" / "runs" / self.run_id() / "plan.json").read_text())
        in_batches = {(i["surface"], i["check"]) for b in data["batches"].values()
                      if b["kind"] == "surfaces" for i in b["items"]}
        self.assertEqual(in_batches, {(i["surface"], i["check"]) for i in plan["queue"]})
        x = data["batches"]["x-api"]
        self.assertEqual({i["check"] for i in x["items"]}, {"AUTHN-03", "SESS-02", "RATE-01"})
        # A second create while work is pending is refused.
        self.assertEqual(call(self.root, "batches", "create")[0], 1)

    def drain(self, author_na=False):
        _, nxt = call(self.root, "batches", "next")
        rounds = 0
        while not nxt["complete"]:
            rounds += 1
            self.assertLess(rounds, 50)
            self.assertTrue(nxt["claimed"] or nxt["running"], "scheduler stalled with nothing running")
            for claim in nxt["claimed"]:
                code, done = self.complete(claim, author_na)
                self.assertEqual(code, 0, done)
            _, nxt = call(self.root, "batches", "next")

    def test_empty_execute_stages_do_not_stall(self):
        call(self.root, "batches", "create", "--size", "4")
        self.drain(author_na=True)
        notes = [s["note"] for b in self.batches()["batches"].values()
                 for st, s in b["stages"].items() if st == "execute"]
        self.assertIn("nothing to execute", notes)
        self.assertEqual(call(self.root, "coverage", "--require", "100")[0], 0)

    def test_scheduler_respects_limits_and_reaches_full_coverage(self):
        call(self.root, "batches", "create", "--size", "4")
        _, nxt = call(self.root, "batches", "next")
        stages = [c["stage"] for c in nxt["claimed"]]
        self.assertIn("harness", stages)
        self.assertNotIn("author", stages, "authors wait for the harness")
        self.assertLessEqual(len(nxt["claimed"]), 4)
        seen_exclusive_with_others = False
        rounds = 0
        while not nxt["complete"]:
            rounds += 1
            self.assertLess(rounds, 50)
            self.assertTrue(nxt["claimed"] or nxt["running"], "scheduler stalled with nothing running")
            data = self.batches()
            running = [(b["id"], st) for b in data["batches"].values()
                       for st, s in b["stages"].items() if s["status"] == "running"]
            execs = [r for r in running if r[1] == "execute"]
            self.assertLessEqual(len(running), 4)
            self.assertLessEqual(len(execs), 4)
            if any(r[0].startswith("x-") for r in execs) and len(execs) > 1:
                seen_exclusive_with_others = True
            for claim in nxt["claimed"]:
                code, done = self.complete(claim)
                self.assertEqual(code, 0, done)
            _, nxt = call(self.root, "batches", "next")
        self.assertFalse(seen_exclusive_with_others)
        code, cov = call(self.root, "coverage", "--require", "100")
        self.assertEqual(code, 0, cov)

    def test_done_is_verified_against_the_ledger(self):
        call(self.root, "batches", "create", "--size", "100")
        _, nxt = call(self.root, "batches", "next")
        static = next(c for c in nxt["claimed"] if c["stage"] == "static")
        code, out = call(self.root, "batches", "done", "--batch", static["batch"], "--stage", "static")
        self.assertEqual(code, 2)
        self.assertFalse(out["accepted"])
        self.complete(next(c for c in nxt["claimed"] if c["stage"] == "harness"))
        self.complete(static)
        _, nxt = call(self.root, "batches", "next")
        author = next(c for c in nxt["claimed"] if c["stage"] == "author")
        items = self.assignment(author)["items"]
        partial = {"authored": [{"surface": items[0]["surface"], "check": items[0]["check"], "test_file": "t.py::a"}],
                   "not_applicable": [{"surface": items[1]["surface"], "check": items[1]["check"],
                                       "reason": "endpoint has no request body"}]}
        p = self.side / "partial.json"
        p.write_text(json.dumps(partial))
        code, out = call(self.root, "batches", "done", "--batch", author["batch"], "--stage", "author", "--file", str(p))
        self.assertEqual(code, 2)
        self.assertEqual(out["problem_count"], len(items) - 2)

    def test_resume_and_release(self):
        call(self.root, "batches", "create")
        _, nxt = call(self.root, "batches", "next")
        self.assertTrue(nxt["claimed"])
        _, again = call(self.root, "run", "start")
        self.assertEqual(again["released_batches"], len(nxt["claimed"]))
        _, nxt = call(self.root, "batches", "next")
        claim = next(c for c in nxt["claimed"] if c["stage"] == "static")
        for attempt in range(1, 4):
            _, rel = call(self.root, "batches", "release", "--batch", claim["batch"],
                          "--stage", "static", "--note", "agent crashed")
            self.assertEqual(rel["attempts"], attempt)
            if attempt < 3:
                _, nxt = call(self.root, "batches", "next")
        self.assertEqual(rel["status"], "failed")
        stages = self.batches()["batches"][claim["batch"]]["stages"]
        self.assertTrue(all(s["status"] == "failed" for s in stages.values()))

    def test_concurrent_records_are_not_lost(self):
        _, plan = call(self.root, "plan")
        queue = json.loads(Path(plan["plan_file"]).read_text())["queue"]
        procs = []
        for n, item in enumerate(queue):
            p = self.side / f"r{n}.json"
            p.write_text(json.dumps([{"surface": item["surface"], "check": item["check"],
                                      "status": "pass", "test_file": "t.py::x"}]))
            procs.append(subprocess.Popen([sys.executable, str(SCRIPT), "--root", str(self.root),
                                           "record", "--file", str(p)], stdout=subprocess.DEVNULL))
        self.assertTrue(all(pr.wait() == 0 for pr in procs))
        ledger = json.loads((self.root / ".seclab" / "ledger.json").read_text())
        self.assertEqual(len(ledger["cells"]), len(queue))
        self.assertEqual(sorted(c["seq"] for c in ledger["cells"].values()), list(range(1, len(queue) + 1)))


FAKE_SEMGREP = r'''#!/usr/bin/env python3
"""Stands in for semgrep: reports one hit per line containing a marker."""
import json, sys
if "--version" in sys.argv:
    print("0.0-fake"); sys.exit(0)
files = sys.argv[sys.argv.index("--") + 1:]
marks = {"SQLI": ("robusta-py-sqli-taint-django", ["CWE-89"]),
         "SECRET": ("robusta-secrets-aws-access-key", ["CWE-798"]),
         "PROMPT": ("robusta-vibe-llm-prompt-injection", ["CWE-74"])}
results = []
for f in files:
    with open(f) as fh:
        for n, line in enumerate(fh, 1):
            for mark, (rule, cwe) in marks.items():
                if mark in line:
                    results.append({"check_id": "rules.semsec." + rule, "path": f,
                                    "start": {"line": n}, "end": {"line": n},
                                    "extra": {"message": "found " + line.strip(), "severity": "ERROR",
                                              "lines": line, "metadata": {"cwe": cwe, "confidence": "HIGH"}}})
with open(sys.argv[0] + ".calls", "a") as log:
    log.write(" ".join(files) + "\n")
print(json.dumps({"results": results, "errors": []}))
'''


class Sast(Base):
    def setUp(self):
        super().setUp()
        self.fake = self.side / "semgrep"
        self.fake.write_text(FAKE_SEMGREP)
        self.fake.chmod(0o755)
        self.env = unittest.mock.patch.dict("os.environ", {"SECLAB_SEMGREP": str(self.fake)})
        self.env.start()
        (self.root / "backend" / "orders.py").write_text("def get_order(id):\n    q = SQLI\n")
        (self.root / "backend" / "settings.py").write_text("KEY = 'SECRET-AKIAXXXXXXXXXXXXXXXX'\nPROMPT\n")
        self.configure()
        call(self.root, "run", "start")
        call(self.root, "snapshot")
        call(self.root, "inventory", "--file", self.write_inventory(self.SURFACES))

    def tearDown(self):
        self.env.stop()
        super().tearDown()

    def calls(self):
        p = Path(str(self.fake) + ".calls")
        return p.read_text().splitlines() if p.exists() else []

    def plan_items(self):
        _, plan = call(self.root, "plan")
        return {(i["surface"], i["check"]): i for i in json.loads(Path(plan["plan_file"]).read_text())["queue"]}

    def test_hits_are_routed_to_cells_and_source_text_is_not_stored(self):
        code, out = call(self.root, "sast")
        self.assertEqual(code, 0, out)
        self.assertEqual(out["hits"], 3)
        self.assertEqual(out["routed_by_check"], {"CODE-SAST": 1, "CODE-SECRETS": 1, "INPUT-02": 1})
        stored = (self.root / ".seclab" / "sast.json").read_text()
        self.assertNotIn("AKIAXXXX", stored)
        items = self.plan_items()
        # The endpoint is not tagged accepts-input, so INPUT-02 lands on the codebase surface.
        self.assertEqual([h["rule"] for h in items[("codebase:api", "INPUT-02")]["sast"]],
                         ["robusta-py-sqli-taint-django"])
        self.assertEqual(len(items[("codebase:api", "CODE-SECRETS")]["sast"]), 1)
        self.assertEqual(len(items[("codebase:api", "CODE-SAST")]["sast"]), 1)
        self.assertEqual(items[("codebase:api", "CODE-CRYPTO")]["sast"], [])

    def test_static_verdict_must_triage_every_hit(self):
        call(self.root, "sast")
        hit = self.plan_items()[("codebase:api", "CODE-SECRETS")]["sast"][0]
        base = {"surface": "codebase:api", "check": "CODE-SECRETS", "evidence": "backend/settings.py:1"}

        def record(**kw):
            p = self.side / "r.json"
            p.write_text(json.dumps([{**base, **kw}]))
            return call(self.root, "record", "--file", str(p))

        code, out = record(status="pass")
        self.assertEqual(code, 2)
        self.assertIn(hit["id"], out["rejected"][0]["error"])
        code, out = record(status="pass", sast=[{"id": hit["id"], "verdict": "dismissed"}])
        self.assertIn("reason", out["rejected"][0]["error"])
        code, out = record(status="pass", sast=[{"id": hit["id"], "verdict": "confirmed", "reason": "real key"}])
        self.assertIn("fail", out["rejected"][0]["error"])
        code, out = record(status="fail", summary="AWS key in settings",
                           sast=[{"id": hit["id"], "verdict": "confirmed", "reason": "real key"}])
        self.assertEqual(code, 0, out)
        cell = json.loads((self.root / ".seclab" / "ledger.json").read_text())["cells"]["codebase:api::CODE-SECRETS"]
        self.assertEqual(cell["sast_ids"], [hit["id"]])
        self.assertEqual(self.plan_items()[("codebase:api", "CODE-SECRETS")]["action"], "rerun")

    def test_new_hit_on_current_cell_makes_it_stale_and_rescan_is_incremental(self):
        call(self.root, "sast")
        self.assertEqual(len(self.calls()), 1)
        p = self.side / "r.json"
        p.write_text(json.dumps([{"surface": "codebase:api", "check": "CODE-CRYPTO", "status": "pass",
                                  "evidence": "grep"}]))
        call(self.root, "record", "--file", str(p))
        self.assertNotIn(("codebase:api", "CODE-CRYPTO"), self.plan_items())

        # Unchanged tree: the result is reused, semgrep is not called again.
        code, out = call(self.root, "sast")
        self.assertTrue(out.get("reused"))
        self.assertEqual(len(self.calls()), 1)

        # Only the changed file is rescanned; hits in unchanged files carry forward.
        (self.root / "backend" / "users.py").write_text("def me():\n    SQLI\n")
        call(self.root, "snapshot")
        call(self.root, "inventory", "--file", self.write_inventory(self.SURFACES))
        code, out = call(self.root, "sast")
        self.assertEqual(self.calls()[-1].split(), ["backend/users.py"])
        self.assertEqual(out["carried_forward"], 3)
        self.assertEqual(out["hits"], 4)

    def test_missing_semgrep_is_reported_not_fatal(self):
        with unittest.mock.patch.dict("os.environ", {"SECLAB_SEMGREP": str(self.side / "nope")}):
            with unittest.mock.patch("shutil.which", return_value=None):
                code, out = call(self.root, "sast")
        self.assertEqual(code, 0, out)
        self.assertEqual(out["status"], "unavailable")
        self.assertTrue(all(not i["sast"] for i in self.plan_items().values()))

    def test_remote_rule_configs_are_refused(self):
        cfg_path = self.root / ".seclab" / "config.json"
        cfg = json.loads(cfg_path.read_text())
        cfg["rules"]["semgrep_configs"] = ["p/default"]
        cfg_path.write_text(json.dumps(cfg))
        code, out = call(self.root, "sast")
        self.assertEqual(code, 1)
        self.assertIn("not a local file", out["error"])

    def test_bundled_rules_and_catalog_routing_are_consistent(self):
        catalog = seclab.load_catalog()
        ids = {c["id"] for c in catalog["checks"]}
        smap = seclab.load_sast_map()
        self.assertIn(smap["fallback"], ids)
        for rule, checks in smap["rules"].items():
            self.assertTrue(set(checks) <= ids, rule)
        self.assertTrue(list(seclab.SEMSEC_DIR.glob("*.yaml")))


if __name__ == "__main__":
    unittest.main()
