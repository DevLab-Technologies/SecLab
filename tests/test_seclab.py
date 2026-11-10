"""Lifecycle tests for scripts/seclab.py. Run: python3 -m unittest discover -s tests"""
import contextlib
import io
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import seclab  # noqa: E402


def call(root, *argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = seclab.main(["--root", str(root), *argv])
    text = out.getvalue() or err.getvalue()
    return code, json.loads(text)


class Lifecycle(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()
