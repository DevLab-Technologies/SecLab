#!/usr/bin/env python3
"""SecLab state engine.

Deterministic bookkeeping for incremental security scans. The agents do the
reasoning (mapping surfaces, auditing code, writing and running tests); this
script owns everything that must be exact and repeatable:

  init        create the .seclab/ workspace and config template
  guard       check a URL against the allowed-host list before touching it
  run         start / resume / checkpoint / finish a scan run
  snapshot    hash the source tree and diff it against the last completed scan
  inventory   validate and merge the surface inventory, mark changed surfaces
  sast        run the bundled semgrep rules offline and route hits to cells
  plan        build the work queue that brings coverage to 100%
  record      append test results to the ledger
  batches     split the plan into parallel work batches and schedule them
  coverage    compute the coverage matrix and list gaps
  findings    update finding lifecycle (new / open / fixed / regressed)
  report      write the markdown report for a run
  status      one-screen summary

Python 3.9+, standard library only. All writes are atomic (temp file + rename),
and every command that writes holds an exclusive lock on the workspace, so
parallel agents can call it at the same time without losing updates.
"""
from __future__ import annotations

import argparse
import contextlib
import datetime as _dt
import fnmatch
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional
from urllib.parse import urlparse

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
CATALOG_PATH = PLUGIN_ROOT / "catalog" / "checks.json"
GUIDANCE_PATH = PLUGIN_ROOT / "catalog" / "guidance.json"
SAST_MAP_PATH = PLUGIN_ROOT / "catalog" / "sast-map.json"
SEMSEC_DIR = PLUGIN_ROOT / "rules" / "semsec"
WS_NAME = ".seclab"

PHASES = ["snapshot", "inventory", "static", "author", "execute", "findings", "report"]
STATUSES = {"pass", "fail", "not_applicable", "blocked", "error"}
COVERED = {"pass", "fail", "not_applicable"}
NEEDS_REASON = {"not_applicable", "blocked", "error"}
OPEN_FINDINGS = ("open", "regressed")
STEP_FIELDS = ("reproduce", "fix")
# What a finding takes over from the latest failing result of its cell.
RESULT_FIELDS = ("severity", "summary", "test_file", "evidence", *STEP_FIELDS)
SEVERITIES = ["critical", "high", "medium", "low", "info"]
SURFACE_KINDS = {"api_endpoint", "web_screen", "mobile_screen", "codebase"}
APP_KINDS = {"backend", "web", "mobile"}

DEFAULT_IGNORES = [
    ".git/*", ".seclab/*", "node_modules/*", "*/node_modules/*", "vendor/*",
    ".venv/*", "venv/*", "*/__pycache__/*", "__pycache__/*", "dist/*", "build/*",
    "*/build/*", ".next/*", "coverage/*", "Pods/*", "*/Pods/*", ".dart_tool/*",
    "*.min.js", "*.map", "*.lock", "*.png", "*.jpg", "*.jpeg", "*.gif", "*.svg",
    "*.ico", "*.pdf", "*.zip", "*.woff", "*.woff2", "*.ttf",
]


class SeclabError(Exception):
    """Expected, user-facing failure. Printed without a traceback."""


# --------------------------------------------------------------------------- io

def now_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat()


def read_json(path: Path, default: Any = None) -> Any:
    if not path.exists():
        return default
    try:
        with path.open("r", encoding="utf-8") as fh:
            return json.load(fh)
    except json.JSONDecodeError as exc:
        raise SeclabError(f"{path} is not valid JSON: {exc}") from exc


def write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
            fh.write("\n")
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def append_jsonl(path: Path, record: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, sort_keys=True) + "\n")
        fh.flush()
        os.fsync(fh.fileno())


def read_jsonl(path: Path) -> List[Dict[str, Any]]:
    if not path.exists():
        return []
    out = []
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                out.append(json.loads(line))
    return out


def emit(data: Any) -> None:
    print(json.dumps(data, indent=2, sort_keys=True))


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@contextlib.contextmanager
def workspace_lock(lock_path: Path) -> Iterator[None]:
    """Exclusive inter-process lock. Every writing command runs inside it, so
    read-modify-write cycles on ledger/findings/batches never interleave."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a+") as fh:
        try:
            import fcntl
        except ImportError:  # Windows
            import msvcrt
            import time
            for _ in range(600):
                try:
                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except OSError:
                    time.sleep(0.1)
            else:
                raise SeclabError(f"Timed out waiting for {lock_path}")
            try:
                yield
            finally:
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


# -------------------------------------------------------------------- workspace

class Workspace:
    def __init__(self, root: Path):
        self.root = root.resolve()
        self.dir = self.root / WS_NAME

    # paths
    @property
    def config_path(self) -> Path: return self.dir / "config.json"
    @property
    def state_path(self) -> Path: return self.dir / "state.json"
    @property
    def inventory_path(self) -> Path: return self.dir / "inventory.json"
    @property
    def ledger_path(self) -> Path: return self.dir / "ledger.json"
    @property
    def sast_path(self) -> Path: return self.dir / "sast.json"
    @property
    def findings_path(self) -> Path: return self.dir / "findings.json"
    @property
    def runs_dir(self) -> Path: return self.dir / "runs"
    @property
    def baselines_dir(self) -> Path: return self.dir / "baselines"
    @property
    def lock_path(self) -> Path: return self.dir / ".lock"

    def run_dir(self, run_id: str) -> Path:
        return self.runs_dir / run_id

    def require(self) -> "Workspace":
        if not self.config_path.exists():
            raise SeclabError(f"No SecLab workspace at {self.dir}. Run `seclab.py init` first.")
        return self

    def config(self) -> Dict[str, Any]:
        return read_json(self.config_path, {})

    def state(self) -> Dict[str, Any]:
        return read_json(self.state_path, {"active_run": None, "last_completed_run": None, "runs": []})

    def save_state(self, state: Dict[str, Any]) -> None:
        write_json(self.state_path, state)

    def inventory(self) -> Dict[str, Any]:
        return read_json(self.inventory_path, {"surfaces": {}})

    def ledger(self) -> Dict[str, Any]:
        return read_json(self.ledger_path, {"cells": {}})

    def findings(self) -> Dict[str, Any]:
        return read_json(self.findings_path, {"findings": {}})


def load_catalog(path: Path = CATALOG_PATH) -> Dict[str, Any]:
    catalog = read_json(path)
    if not catalog:
        raise SeclabError(f"Check catalog missing at {path}")
    return catalog


def catalog_with_extras(ws: Workspace) -> Dict[str, Any]:
    """Built-in catalog plus project-specific checks from .seclab/checks.local.json."""
    catalog = load_catalog()
    extra = read_json(ws.dir / "checks.local.json", {"checks": []})
    ids = {c["id"] for c in catalog["checks"]}
    for check in extra.get("checks", []):
        if check["id"] in ids:
            raise SeclabError(f"checks.local.json redefines built-in check {check['id']}")
        catalog["checks"].append(check)
    return catalog


def check_guidance(check: Dict[str, Any]) -> Dict[str, List[str]]:
    """General steps to reproduce and fix a failure of this check, used when a
    result has none of its own. A project-specific check brings its own
    `reproduce` and `fix`. The texts are not part of the catalog version:
    editing them never makes a result stale."""
    general = (read_json(GUIDANCE_PATH, {}) or {}).get(check.get("id"), {})
    return {k: step_list(check.get(k) or general.get(k)) or [] for k in STEP_FIELDS}


def step_list(value: Any) -> Optional[List[str]]:
    """Steps given as one text or as a list, as a list of non-empty texts."""
    steps = [value] if isinstance(value, str) else value or []
    return [s.strip() for s in steps if s.strip()] or None


# ------------------------------------------------------------------------ init

CONFIG_TEMPLATE: Dict[str, Any] = {
    "authorization": {
        "owner": "",
        "confirmed_by": "",
        "confirmed_at": "",
        "scope_note": "I own these systems or have written permission to test them. Targets are local or staging, never production."
    },
    "apps": [
        {"name": "api", "kind": "backend", "path": "backend", "base_url": "http://localhost:8000"},
        {"name": "web", "kind": "web", "path": "frontend", "base_url": "http://localhost:3000"},
        {"name": "mobile", "kind": "mobile", "path": "mobile", "platform": "ios|android|flutter|react-native"}
    ],
    "allowed_hosts": ["localhost", "127.0.0.1", "::1", "*.localhost", "*.test"],
    "accounts": [
        {"role": "user", "label": "user_a", "username_env": "SECLAB_USER_A_USERNAME", "password_env": "SECLAB_USER_A_PASSWORD"},
        {"role": "user", "label": "user_b", "username_env": "SECLAB_USER_B_USERNAME", "password_env": "SECLAB_USER_B_PASSWORD"},
        {"role": "admin", "label": "admin", "username_env": "SECLAB_ADMIN_USERNAME", "password_env": "SECLAB_ADMIN_PASSWORD"}
    ],
    "rules": {
        "max_requests_per_second": 5,
        "max_parallel_agents": 4,
        "max_parallel_execute": None,
        "mobile_devices": 1,
        "allow_state_changes": False,
        "avoid_paths": ["/logout"],
        "ignore_globs": [],
        "semgrep_configs": [],
        "notes": ""
    }
}


def cmd_init(ws: Workspace, args: argparse.Namespace) -> Dict[str, Any]:
    created = []
    ws.dir.mkdir(exist_ok=True)
    for sub in ("runs", "baselines", "tests", "evidence"):
        (ws.dir / sub).mkdir(exist_ok=True)
    if not ws.config_path.exists():
        write_json(ws.config_path, CONFIG_TEMPLATE)
        created.append(str(ws.config_path))
    if not ws.state_path.exists():
        ws.save_state({"active_run": None, "last_completed_run": None, "runs": []})
        created.append(str(ws.state_path))
    gi = ws.dir / ".gitignore"
    if not gi.exists():
        gi.write_text("evidence/\nruns/*/scratch/\n.lock\n", encoding="utf-8")
        created.append(str(gi))
    return {"workspace": str(ws.dir), "created": created, "config": str(ws.config_path)}


# ----------------------------------------------------------------------- guard

def host_allowed(host: str, patterns: Iterable[str]) -> bool:
    host = host.lower().strip("[]")
    for pat in patterns:
        pat = pat.lower().strip()
        if not pat:
            continue
        if pat.startswith("*.") and (host.endswith(pat[1:]) or host == pat[2:]):
            return True
        if host == pat:
            return True
    return False


def validate_config(cfg: Dict[str, Any]) -> List[str]:
    problems = []
    auth = cfg.get("authorization") or {}
    for key in ("owner", "confirmed_by", "confirmed_at"):
        if not str(auth.get(key, "")).strip():
            problems.append(f"authorization.{key} is empty: record who authorized testing and when")
    apps = cfg.get("apps") or []
    if not apps:
        problems.append("apps is empty")
    names = set()
    for app in apps:
        if app.get("kind") not in APP_KINDS:
            problems.append(f"app {app.get('name')!r}: kind must be one of {sorted(APP_KINDS)}")
        if app.get("name") in names:
            problems.append(f"duplicate app name {app.get('name')!r}")
        names.add(app.get("name"))
        url = app.get("base_url")
        if url:
            host = urlparse(url).hostname or ""
            if not host_allowed(host, cfg.get("allowed_hosts", [])):
                problems.append(f"app {app.get('name')!r}: base_url host {host!r} is not in allowed_hosts")
    if not cfg.get("allowed_hosts"):
        problems.append("allowed_hosts is empty")
    rules = cfg.get("rules") or {}
    for key in ("max_parallel_agents", "max_parallel_execute", "mobile_devices"):
        val = rules.get(key)
        if val is not None and (not isinstance(val, int) or isinstance(val, bool) or val < 1):
            problems.append(f"rules.{key} must be a positive integer or null")
    rps = rules.get("max_requests_per_second")
    if rps is not None and (not isinstance(rps, (int, float)) or isinstance(rps, bool) or rps <= 0):
        problems.append("rules.max_requests_per_second must be a positive number")
    return problems


def cmd_guard(ws: Workspace, args: argparse.Namespace) -> Dict[str, Any]:
    cfg = ws.require().config()
    problems = validate_config(cfg)
    result: Dict[str, Any] = {"config_ok": not problems, "problems": problems}
    if args.url:
        parsed = urlparse(args.url)
        host = parsed.hostname or ""
        ok_host = host_allowed(host, cfg.get("allowed_hosts", []))
        avoided = [p for p in cfg.get("rules", {}).get("avoid_paths", [])
                   if parsed.path == p or parsed.path.startswith(p.rstrip("/") + "/")]
        result.update({"url": args.url, "host": host, "host_allowed": ok_host, "avoided_by": avoided})
        result["allowed"] = ok_host and not avoided and not problems
    else:
        result["allowed"] = not problems
    if not result["allowed"]:
        result["exit"] = 3
    return result


# ------------------------------------------------------------------------ runs

def new_run_id() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def cmd_run(ws: Workspace, args: argparse.Namespace) -> Dict[str, Any]:
    ws.require()
    state = ws.state()
    action = args.action

    if action == "start":
        problems = validate_config(ws.config())
        if problems:
            raise SeclabError("Config is not ready:\n  - " + "\n  - ".join(problems))
        active = state.get("active_run")
        if active and not args.new:
            run = read_json(ws.run_dir(active) / "run.json")
            # The agents of the interrupted session are gone; hand their
            # batches back to the scheduler without counting it as a failure.
            released = release_interrupted(ws, active)
            return {"resumed": True, "run": run, "next_phase": next_phase(run),
                    "released_batches": released}
        if active and args.new:
            old = read_json(ws.run_dir(active) / "run.json")
            old["status"] = "abandoned"
            old["finished_at"] = now_iso()
            write_json(ws.run_dir(active) / "run.json", old)
        run_id = new_run_id()
        while ws.run_dir(run_id).exists():
            run_id += "x"
        mode = args.mode or ("incremental" if state.get("last_completed_run") else "full")
        run = {
            "id": run_id, "mode": mode, "status": "running", "started_at": now_iso(),
            "finished_at": None, "base_run": state.get("last_completed_run"),
            "phases": {p: {"status": "pending", "at": None, "note": None} for p in PHASES},
        }
        write_json(ws.run_dir(run_id) / "run.json", run)
        state["active_run"] = run_id
        state.setdefault("runs", []).append(run_id)
        ws.save_state(state)
        return {"resumed": False, "run": run, "next_phase": next_phase(run)}

    run_id = args.run or state.get("active_run")
    if not run_id:
        raise SeclabError("No active run. Start one with `run start`.")
    run_path = ws.run_dir(run_id) / "run.json"
    run = read_json(run_path)
    if run is None:
        raise SeclabError(f"Run {run_id} not found")

    if action == "show":
        return {"run": run, "next_phase": next_phase(run)}

    if action == "phase":
        if args.phase not in PHASES:
            raise SeclabError(f"Unknown phase {args.phase!r}; expected one of {PHASES}")
        if args.status not in ("running", "done", "skipped", "failed"):
            raise SeclabError("--status must be running, done, skipped or failed")
        run["phases"][args.phase] = {"status": args.status, "at": now_iso(), "note": args.note}
        write_json(run_path, run)
        return {"run": run_id, "phase": args.phase, "status": args.status, "next_phase": next_phase(run)}

    if action == "finish":
        pending = [p for p in PHASES if run["phases"][p]["status"] not in ("done", "skipped")]
        if pending and not args.force:
            raise SeclabError(f"Phases not complete: {pending}. Finish them or pass --force.")
        run["status"] = "completed" if not pending else "partial"
        run["finished_at"] = now_iso()
        cov = compute_coverage(ws)
        run["coverage"] = {k: cov[k] for k in ("percent", "total_cells", "covered_cells")}
        write_json(run_path, run)
        snap = ws.run_dir(run_id) / "snapshot.json"
        if snap.exists():
            # The baseline for the next incremental scan is the tree as it was
            # when this run took its snapshot, not the tree at finish time:
            # files edited mid-run must show up as changed next time.
            write_json(ws.baselines_dir / f"{run_id}.json", read_json(snap)["manifest_after"])
            state["last_completed_run"] = run_id
        state["active_run"] = None
        ws.save_state(state)
        return {"run": run_id, "status": run["status"], "coverage": run["coverage"]}

    raise SeclabError(f"Unknown run action {action}")


def next_phase(run: Dict[str, Any]) -> Optional[str]:
    for p in PHASES:
        if run["phases"][p]["status"] not in ("done", "skipped"):
            return p
    return None


def active_run_id(ws: Workspace, explicit: Optional[str]) -> str:
    run_id = explicit or ws.state().get("active_run")
    if not run_id:
        raise SeclabError("No active run. Start one with `run start` or pass --run.")
    return run_id


# -------------------------------------------------------------------- snapshot

def list_files(root: Path, ignores: List[str]) -> List[str]:
    files: List[str] = []
    try:
        out = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
            capture_output=True, check=True,
        ).stdout
        files = [f for f in out.decode("utf-8", "surrogateescape").split("\0") if f]
    except (OSError, subprocess.CalledProcessError):
        for dirpath, dirnames, filenames in os.walk(root):
            rel_dir = os.path.relpath(dirpath, root)
            dirnames[:] = [d for d in dirnames
                           if not is_ignored(os.path.normpath(os.path.join(rel_dir, d)) + "/x", ignores)]
            for name in filenames:
                files.append(os.path.normpath(os.path.join(rel_dir, name)))
    return sorted(f for f in files if not is_ignored(f, ignores) and (root / f).is_file())


def is_ignored(rel: str, ignores: List[str]) -> bool:
    rel = rel.replace(os.sep, "/")
    while rel.startswith("./"):
        rel = rel[2:]
    return any(fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(os.path.basename(rel), pat) for pat in ignores)


def _hash_file(path: Path) -> Optional[str]:
    h = hashlib.sha256()
    try:
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
    except OSError:
        return None
    return h.hexdigest()


def hash_tree(root: Path, ignores: List[str]) -> Dict[str, str]:
    files = list_files(root, ignores)
    workers = min(32, (os.cpu_count() or 4) * 2)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        digests = pool.map(lambda rel: _hash_file(root / rel), files)
    return {rel: d for rel, d in zip(files, digests) if d is not None}


def git_head(root: Path) -> Optional[str]:
    try:
        return subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"],
                              capture_output=True, check=True, text=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return None


def diff_manifests(old: Dict[str, str], new: Dict[str, str]) -> Dict[str, List[str]]:
    return {
        "added": sorted(set(new) - set(old)),
        "removed": sorted(set(old) - set(new)),
        "modified": sorted(f for f in set(new) & set(old) if new[f] != old[f]),
    }


def cmd_snapshot(ws: Workspace, args: argparse.Namespace) -> Dict[str, Any]:
    ws.require()
    run_id = active_run_id(ws, args.run)
    cfg = ws.config()
    ignores = DEFAULT_IGNORES + cfg.get("rules", {}).get("ignore_globs", [])
    manifest = hash_tree(ws.root, ignores)
    base_run = ws.state().get("last_completed_run")
    base = read_json(ws.baselines_dir / f"{base_run}.json", {}) if base_run else {}
    diff = diff_manifests(base, manifest)
    changed = diff["added"] + diff["modified"] + diff["removed"]
    snap = {
        "run": run_id, "taken_at": now_iso(), "git_head": git_head(ws.root),
        "base_run": base_run, "file_count": len(manifest), "diff": diff,
        "changed_count": len(changed), "manifest_after": manifest,
    }
    write_json(ws.run_dir(run_id) / "snapshot.json", snap)
    # A short, readable list for the agents; the full manifest stays on disk.
    write_json(ws.run_dir(run_id) / "changes.json", {"base_run": base_run, **diff})
    return {"run": run_id, "base_run": base_run, "file_count": len(manifest),
            "added": len(diff["added"]), "modified": len(diff["modified"]),
            "removed": len(diff["removed"]), "changes_file": str(ws.run_dir(run_id) / "changes.json"),
            "first_scan": base_run is None}


# ------------------------------------------------------------------- inventory

def surface_hash(source_files: List[str], manifest: Dict[str, str]) -> str:
    parts = [f"{f}:{manifest.get(f, 'missing')}" for f in sorted(set(source_files))]
    return sha256_bytes("\n".join(parts).encode("utf-8"))


def validate_surface(s: Dict[str, Any], app_names: set) -> List[str]:
    errs = []
    sid = s.get("id", "<no id>")
    for key in ("id", "kind", "app", "name", "source_files"):
        if not s.get(key):
            errs.append(f"{sid}: missing {key}")
    if s.get("kind") and s["kind"] not in SURFACE_KINDS:
        errs.append(f"{sid}: kind {s['kind']!r} not in {sorted(SURFACE_KINDS)}")
    if s.get("app") and s["app"] not in app_names:
        errs.append(f"{sid}: app {s['app']!r} not declared in config.apps")
    if not isinstance(s.get("source_files", []), list):
        errs.append(f"{sid}: source_files must be a list")
    if not isinstance(s.get("tags", []), list):
        errs.append(f"{sid}: tags must be a list")
    return errs


def cmd_inventory(ws: Workspace, args: argparse.Namespace) -> Dict[str, Any]:
    ws.require()
    run_id = active_run_id(ws, args.run)
    snap = read_json(ws.run_dir(run_id) / "snapshot.json")
    if not snap:
        raise SeclabError("Run `snapshot` before `inventory`.")
    manifest = snap["manifest_after"]
    cfg = ws.config()
    apps = {a["name"]: a for a in cfg.get("apps", [])}

    # One file per surface-mapper; parallel mappers each write their own.
    incoming: List[Dict[str, Any]] = []
    for name in args.file:
        part = read_json(Path(name))
        if isinstance(part, dict):
            part = part.get("surfaces", [])
        if not isinstance(part, list):
            raise SeclabError(f"{name} must be a list of surfaces or {{\"surfaces\": [...]}}")
        incoming.extend(part)

    # Every app always has a codebase surface so code-level checks are planned.
    for name, app in apps.items():
        sid = f"codebase:{name}"
        if not any(s.get("id") == sid for s in incoming):
            prefix = (app.get("path") or "").rstrip("/")
            files = [f for f in manifest if not prefix or f == prefix or f.startswith(prefix + "/")]
            incoming.append({"id": sid, "kind": "codebase", "app": name,
                             "name": f"{name} codebase", "source_files": files, "tags": []})

    errors = []
    for s in incoming:
        errors.extend(validate_surface(s, set(apps)))
    ids = [s.get("id") for s in incoming]
    dupes = sorted({i for i in ids if ids.count(i) > 1})
    if dupes:
        errors.append(f"duplicate surface ids: {dupes}")
    missing_files = sorted({f for s in incoming for f in s.get("source_files", []) if f not in manifest})
    if errors:
        raise SeclabError("Inventory rejected:\n  - " + "\n  - ".join(errors))

    inv = ws.inventory()
    old = inv.get("surfaces", {})
    merged: Dict[str, Any] = {}
    stats = {"new": [], "changed": [], "unchanged": [], "removed": []}
    for s in incoming:
        tags = set(s.get("tags", []))
        app_kind = apps[s["app"]]["kind"]
        if s["kind"] == "codebase":
            tags.add("codebase")
            if app_kind == "mobile":
                tags.add("mobile")
        h = surface_hash(s["source_files"], manifest)
        prev = old.get(s["id"])
        if prev is None or prev.get("status") == "removed":
            stats["new"].append(s["id"])
            first_seen = run_id
        else:
            first_seen = prev.get("first_seen", run_id)
            (stats["changed"] if prev.get("hash") != h else stats["unchanged"]).append(s["id"])
        merged[s["id"]] = {**s, "tags": sorted(tags), "hash": h, "status": "active",
                           "first_seen": first_seen, "last_seen": run_id}
    for sid, prev in old.items():
        if sid not in merged:
            if prev.get("status") != "removed":
                stats["removed"].append(sid)
            merged[sid] = {**prev, "status": "removed"}

    write_json(ws.inventory_path, {"updated_at": now_iso(), "run": run_id, "surfaces": merged})
    write_json(ws.run_dir(run_id) / "inventory-diff.json", stats)
    return {"run": run_id, "active_surfaces": sum(1 for s in merged.values() if s["status"] == "active"),
            **{k: len(v) for k, v in stats.items()},
            "unknown_source_files": missing_files[:50],
            "diff_file": str(ws.run_dir(run_id) / "inventory-diff.json")}


# ------------------------------------------------------------------------ sast

SAST_CHUNK = 400          # files per semgrep invocation (keeps argv well under ARG_MAX)
SAST_TIMEOUT = 1800       # seconds per invocation
TRIAGE_VERDICTS = {"confirmed", "dismissed"}


def sast_rule_files(cfg: Dict[str, Any], root: Path) -> List[Path]:
    """Bundled semsec rules plus local rule files/dirs from rules.semgrep_configs.
    Only local paths are accepted, so a scan never pulls rules from a registry."""
    files = sorted(SEMSEC_DIR.glob("*.yaml"))
    for entry in cfg.get("rules", {}).get("semgrep_configs", []) or []:
        path = (root / entry).resolve()
        if not path.exists():
            raise SeclabError(f"rules.semgrep_configs: {entry!r} is not a local file or directory")
        files.extend(sorted(path.rglob("*.y*ml")) if path.is_dir() else [path])
    return files


def rules_digest(files: List[Path]) -> str:
    h = hashlib.sha256()
    for f in files:
        h.update(f.name.encode() + b"\0" + f.read_bytes() + b"\0")
    return h.hexdigest()


def find_semgrep(cfg: Dict[str, Any]) -> Optional[str]:
    configured = os.environ.get("SECLAB_SEMGREP") or cfg.get("rules", {}).get("semgrep_bin")
    if configured:
        return configured if Path(configured).exists() else shutil.which(configured)
    return shutil.which("semgrep")


def app_files(cfg: Dict[str, Any], manifest: Dict[str, str]) -> List[str]:
    prefixes = [(a.get("path") or "").rstrip("/") for a in cfg.get("apps", [])]
    if any(not p or p == "." for p in prefixes):
        return sorted(manifest)
    return sorted(f for f in manifest if any(f == p or f.startswith(p + "/") for p in prefixes))


def hit_id(rule: str, path: str, line: int) -> str:
    return sha256_bytes(f"{rule}|{path}|{line}".encode())[:12]


def redact(message: str, matched: str) -> str:
    """Rule messages can interpolate metavariables; strip any long token of
    the matched source from the message so a secret cannot leak through it."""
    for token in sorted(set(re.findall(r"[^\s'\"=:,;()\[\]{}<>]{8,}", matched)), key=len, reverse=True):
        message = message.replace(token, "[redacted]")
    return message


def parse_semgrep(output: str, scanned: set) -> Any:
    """Keep rule, location and metadata only. The matched source text
    (`extra.lines`) is dropped so secrets never reach the workspace."""
    data = json.loads(output or "{}")
    hits = []
    for r in data.get("results", []):
        path = os.path.normpath(r.get("path", "")).replace(os.sep, "/")
        if path not in scanned:
            continue
        extra = r.get("extra", {})
        meta = extra.get("metadata", {}) or {}
        cwe = meta.get("cwe") or []
        cwe = [cwe] if isinstance(cwe, str) else cwe
        rule = r.get("check_id", "").rsplit(".", 1)[-1]
        line = int(r.get("start", {}).get("line", 0))
        hits.append({
            "id": hit_id(rule, path, line), "rule": rule, "file": path, "line": line,
            "end_line": int(r.get("end", {}).get("line", line)),
            "severity": extra.get("severity"), "confidence": meta.get("confidence"),
            "cwe": sorted({str(c).split(":")[0].strip() for c in cwe if c}),
            "message": redact(" ".join((extra.get("message") or "").split()), extra.get("lines") or "")[:400],
        })
    errors = [" ".join(str(e.get("message", e)).split())[:300] for e in data.get("errors", [])]
    return hits, errors


def run_semgrep(binary: str, rule_files: List[Path], targets: List[str], root: Path) -> Any:
    hits: List[Dict[str, Any]] = []
    errors: List[str] = []
    base = [binary, "scan", "--metrics=off", "--disable-version-check", "--json", "--quiet",
            "--timeout", "30"]
    for f in rule_files:
        base += ["--config", str(f)]
    scanned = set(targets)
    for i in range(0, len(targets), SAST_CHUNK):
        chunk = targets[i:i + SAST_CHUNK]
        try:
            proc = subprocess.run(base + ["--"] + chunk, cwd=str(root), capture_output=True,
                                  text=True, timeout=SAST_TIMEOUT)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise SeclabError(f"semgrep failed to run: {exc}")
        try:
            h, e = parse_semgrep(proc.stdout, scanned)
        except json.JSONDecodeError:
            raise SeclabError(f"semgrep exited {proc.returncode} without JSON output: "
                              f"{(proc.stderr or '').strip()[-500:]}")
        hits.extend(h)
        errors.extend(e)
    return hits, errors


def semgrep_version(binary: str) -> Optional[str]:
    try:
        return subprocess.run([binary, "--version", "--disable-version-check"], capture_output=True,
                              text=True, timeout=60).stdout.strip() or None
    except (OSError, subprocess.TimeoutExpired):
        return None


def cmd_sast(ws: Workspace, args: argparse.Namespace) -> Dict[str, Any]:
    """Runs outside the workspace lock (semgrep can take minutes) and takes the
    lock only to write the result."""
    ws.require()
    run_id = active_run_id(ws, args.run)
    snap = read_json(ws.run_dir(run_id) / "snapshot.json")
    if not snap:
        raise SeclabError("Run `snapshot` before `sast`.")
    cfg = ws.config()
    manifest = snap["manifest_after"]
    rule_files = sast_rule_files(cfg, ws.root)
    digest = rules_digest(rule_files)
    source = read_json(SEMSEC_DIR / "SOURCE.json", {}) or {}
    prev = read_json(ws.sast_path, {}) or {}
    targets_all = app_files(cfg, manifest)
    files = {f: manifest[f] for f in targets_all}

    if prev.get("run") == run_id and prev.get("status") == "ok" and prev.get("files") == files \
            and prev.get("rules_digest") == digest and not args.force:
        return {"run": run_id, "status": "ok", "reused": True, "hits": len(prev.get("hits", [])),
                "sast_file": str(ws.sast_path)}

    binary = find_semgrep(cfg)
    doc: Dict[str, Any] = {
        "run": run_id, "at": now_iso(), "tool": "semgrep",
        "rules": {"semsec_commit": source.get("commit"), "files": len(rule_files)},
        "rules_digest": digest,
    }
    if not binary:
        doc.update(status="unavailable", reason="semgrep is not installed (pip install semgrep), "
                   "or set rules.semgrep_bin", hits=[], files={}, errors=[])
    else:
        incremental = (prev.get("status") == "ok" and prev.get("rules_digest") == digest and not args.force)
        old_files = prev.get("files", {}) if incremental else {}
        todo = [f for f in targets_all if old_files.get(f) != files[f]]
        kept = [h for h in prev.get("hits", []) if incremental and h["file"] in files
                and old_files.get(h["file"]) == files[h["file"]]]
        new_hits, errors = run_semgrep(binary, rule_files, todo, ws.root) if todo else ([], [])
        hits = sorted({h["id"]: h for h in kept + new_hits}.values(),
                      key=lambda h: (h["file"], h["line"], h["rule"]))
        doc.update(status="ok", version=semgrep_version(binary), scanned=len(todo),
                   carried_forward=len(kept), files=files, hits=hits, errors=errors)

    with workspace_lock(ws.lock_path):
        write_json(ws.sast_path, doc)
        write_json(ws.run_dir(run_id) / "sast.json", {k: v for k, v in doc.items() if k != "files"})
    surfaces = active_surfaces(ws)
    routes, unrouted = route_hits(doc.get("hits", []), surfaces, catalog_with_extras(ws))
    by_check: Dict[str, int] = {}
    for key, hs in routes.items():
        check = key.split("::", 1)[1]
        by_check[check] = by_check.get(check, 0) + len(hs)
    out = {"run": run_id, "status": doc["status"], "hits": len(doc.get("hits", [])),
           "routed_by_check": dict(sorted(by_check.items())), "unrouted": len(unrouted),
           "sast_file": str(ws.sast_path)}
    for k in ("reason", "scanned", "carried_forward", "version"):
        if k in doc:
            out[k] = doc[k]
    if doc.get("errors"):
        out["errors"] = doc["errors"][:10]
    return out


def active_surfaces(ws: Workspace) -> Dict[str, Any]:
    return {k: v for k, v in ws.inventory().get("surfaces", {}).items() if v.get("status") == "active"}


def load_sast_map() -> Dict[str, Any]:
    return read_json(SAST_MAP_PATH, {"fallback": "CODE-SAST", "rules": {}}) or {}


def route_hits(hits: List[Dict[str, Any]], surfaces: Dict[str, Any], catalog: Dict[str, Any]) -> Any:
    """Assign every hit to surface x check cells.

    Candidates come from sast-map.json for the rule, else from the CWE ids of
    the hit matched against each check's `cwe` list (catalog order). The hit
    goes to every endpoint/screen surface listing the file for which a
    candidate applies; if there is none, to the codebase surface of the app
    owning the file, with the fallback check when no candidate applies there."""
    smap = load_sast_map()
    fallback = smap.get("fallback", "CODE-SAST")
    by_cwe: Dict[str, List[str]] = {}
    for c in catalog["checks"]:
        for w in c.get("cwe", []):
            by_cwe.setdefault(w, []).append(c["id"])
    by_file: Dict[str, List[str]] = {}
    for sid, s in surfaces.items():
        for f in s.get("source_files", []):
            by_file.setdefault(f, []).append(sid)
    applicable = {sid: {c["id"] for c in applicable_checks(s, catalog)} for sid, s in surfaces.items()}

    routes: Dict[str, List[Dict[str, Any]]] = {}
    unrouted: List[Dict[str, Any]] = []
    for hit in hits:
        candidates = list(smap.get("rules", {}).get(hit["rule"]) or [])
        if not candidates:
            for w in hit.get("cwe", []):
                candidates += [c for c in by_cwe.get(w, []) if c not in candidates]
        owners = sorted(by_file.get(hit["file"], []))
        targets = []
        for sid in owners:
            if surfaces[sid]["kind"] == "codebase":
                continue
            check = next((c for c in candidates if c in applicable[sid]), None)
            if check:
                targets.append((sid, check))
        if not targets:
            for sid in owners:
                if surfaces[sid]["kind"] != "codebase":
                    continue
                check = next((c for c in candidates + [fallback] if c in applicable[sid]), None)
                if check:
                    targets.append((sid, check))
        if not targets:
            unrouted.append(hit)
        for sid, check in targets:
            routes.setdefault(cell_key(sid, check), []).append(hit)
    return routes, unrouted


def current_sast_routes(ws: Workspace, surfaces: Dict[str, Any], catalog: Dict[str, Any]) -> Dict[str, List[Dict[str, Any]]]:
    doc = read_json(ws.sast_path, {}) or {}
    if doc.get("status") != "ok":
        return {}
    return route_hits(doc.get("hits", []), surfaces, catalog)[0]


def hit_brief(h: Dict[str, Any]) -> Dict[str, Any]:
    return {k: h[k] for k in ("id", "rule", "file", "line", "end_line", "cwe", "confidence", "message") if k in h}


# ------------------------------------------------------------------ plan/cover

def applicable_checks(surface: Dict[str, Any], catalog: Dict[str, Any]) -> List[Dict[str, Any]]:
    tags = set(surface.get("tags", []))
    out = []
    for c in catalog["checks"]:
        if surface["kind"] not in c["applies_to"]:
            continue
        only = c.get("only_tags")
        if only and not (tags & set(only)):
            continue
        out.append(c)
    return out


def cell_key(surface_id: str, check_id: str) -> str:
    return f"{surface_id}::{check_id}"


def cell_state(cell: Optional[Dict[str, Any]], surface: Dict[str, Any], catalog_version: str,
               sast_hits: Optional[List[Dict[str, Any]]] = None) -> str:
    """Classify one coverage cell.

    current  - result exists for the surface as it is now
    stale    - surface code changed (or catalog changed) since the result, or
               static analysis reports a hit for the cell that the result
               did not take into account (for example after a rules update)
    missing  - never tested
    retry    - tested but blocked/error, must be attempted again
    """
    if cell is None:
        return "missing"
    if cell.get("surface_hash") != surface["hash"] or cell.get("catalog_version") != catalog_version:
        return "stale"
    if sast_hits and not {h["id"] for h in sast_hits} <= set(cell.get("sast_ids") or []):
        return "stale"
    if cell["status"] not in COVERED:
        return "retry"
    return "current"


def compute_coverage(ws: Workspace) -> Dict[str, Any]:
    catalog = catalog_with_extras(ws)
    surfaces = active_surfaces(ws)
    cells = ws.ledger().get("cells", {})
    routes = current_sast_routes(ws, surfaces, catalog)
    total = covered = 0
    by_state: Dict[str, int] = {"current": 0, "stale": 0, "missing": 0, "retry": 0}
    by_status: Dict[str, int] = {s: 0 for s in STATUSES}
    gaps: List[Dict[str, str]] = []
    per_surface: Dict[str, Dict[str, int]] = {}
    for sid, surface in sorted(surfaces.items()):
        ps = per_surface.setdefault(sid, {"total": 0, "covered": 0})
        for check in applicable_checks(surface, catalog):
            total += 1
            ps["total"] += 1
            key = cell_key(sid, check["id"])
            cell = cells.get(key)
            st = cell_state(cell, surface, catalog["version"], routes.get(key))
            by_state[st] += 1
            if st == "current":
                covered += 1
                ps["covered"] += 1
                by_status[cell["status"]] += 1
            else:
                gaps.append({"surface": sid, "check": check["id"], "state": st})
    percent = round(100.0 * covered / total, 2) if total else 0.0
    return {"percent": percent, "total_cells": total, "covered_cells": covered,
            "by_state": by_state, "by_status": by_status, "gaps": gaps,
            "surfaces": len(surfaces), "per_surface": per_surface}


def cmd_plan(ws: Workspace, args: argparse.Namespace) -> Dict[str, Any]:
    ws.require()
    run_id = active_run_id(ws, args.run)
    catalog = catalog_with_extras(ws)
    surfaces = active_surfaces(ws)
    cells = ws.ledger().get("cells", {})
    routes = current_sast_routes(ws, surfaces, catalog)
    queue: List[Dict[str, Any]] = []
    for sid, surface in sorted(surfaces.items()):
        for check in applicable_checks(surface, catalog):
            key = cell_key(sid, check["id"])
            cell = cells.get(key)
            st = cell_state(cell, surface, catalog["version"], routes.get(key))
            if st == "current" and not (args.recheck_failures and cell["status"] == "fail"):
                continue
            if st == "current":
                action = "rerun"           # open finding: re-execute the existing test to detect the fix
            elif st == "retry" and cell.get("test_file"):
                action = "rerun"
            else:
                action = "author"          # missing, stale, or retry without a test
            queue.append({
                "surface": sid, "kind": surface["kind"], "app": surface["app"],
                "check": check["id"], "check_title": check["title"], "method": check["method"],
                "severity": check["severity"], "isolation": check.get("isolation", "shared"),
                "state": st, "action": action,
                "previous_status": cell["status"] if cell else None,
                "test_file": cell.get("test_file") if cell else None,
                "sast": [hit_brief(h) for h in routes.get(key, [])],
            })
    plan = {"run": run_id, "created_at": now_iso(), "catalog_version": catalog["version"],
            "count": len(queue), "sast_status": (read_json(ws.sast_path, {}) or {}).get("status", "not_run"),
            "queue": queue}
    write_json(ws.run_dir(run_id) / "plan.json", plan)
    summary: Dict[str, int] = {}
    for item in queue:
        summary[f"{item['action']}:{item['state']}"] = summary.get(f"{item['action']}:{item['state']}", 0) + 1
    by_surface: Dict[str, int] = {}
    for item in queue:
        by_surface[item["surface"]] = by_surface.get(item["surface"], 0) + 1
    return {"run": run_id, "work_items": len(queue), "summary": summary,
            "items_with_sast_hits": sum(1 for i in queue if i["sast"]), "sast_status": plan["sast_status"],
            "surfaces_with_work": len(by_surface), "plan_file": str(ws.run_dir(run_id) / "plan.json")}


def cmd_record(ws: Workspace, args: argparse.Namespace) -> Dict[str, Any]:
    ws.require()
    run_id = active_run_id(ws, args.run)
    records: List[Dict[str, Any]]
    if args.file:
        data = read_json(Path(args.file))
        records = data if isinstance(data, list) else data.get("results", [])
    else:
        records = [{"surface": args.surface, "check": args.check, "status": args.status,
                    "reason": args.reason, "test_file": args.test_file, "evidence": args.evidence,
                    "severity": args.severity, "summary": args.summary}]

    accepted, rejected = apply_records(ws, run_id, records)
    out = {"run": run_id, "accepted": accepted, "rejected": rejected}
    if rejected:
        out["exit"] = 2
    return out


def apply_records(ws: Workspace, run_id: str, records: List[Dict[str, Any]]) -> Any:
    """Validate and store results. Each accepted entry gets a ledger sequence
    number, so the scheduler can tell results recorded after a batch
    generation was created from older ones in the same run."""
    catalog = catalog_with_extras(ws)
    checks = {c["id"]: c for c in catalog["checks"]}
    surfaces = ws.inventory().get("surfaces", {})
    routes = current_sast_routes(ws, active_surfaces(ws), catalog)
    ledger = ws.ledger()
    cells = ledger.setdefault("cells", {})
    accepted, rejected = 0, []
    for r in records:
        hits = routes.get(cell_key(str(r.get("surface")), str(r.get("check"))), [])
        err = validate_record(r, surfaces, checks) or validate_triage(r, hits, checks[r["check"]])
        if err:
            rejected.append({"record": r, "error": err})
            continue
        surface = surfaces[r["surface"]]
        ledger["seq"] = ledger.get("seq", 0) + 1
        entry = {
            "surface": r["surface"], "check": r["check"], "status": r["status"],
            "reason": r.get("reason"), "summary": r.get("summary"),
            "test_file": r.get("test_file"), "evidence": r.get("evidence"),
            "severity": r.get("severity") or checks[r["check"]]["severity"],
            **{k: step_list(r.get(k)) for k in STEP_FIELDS},
            "surface_hash": surface["hash"], "catalog_version": catalog["version"],
            "sast_ids": sorted(h["id"] for h in hits), "sast_triage": r.get("sast") or None,
            "run": run_id, "at": now_iso(), "seq": ledger["seq"],
        }
        cells[cell_key(r["surface"], r["check"])] = entry
        append_jsonl(ws.run_dir(run_id) / "results.jsonl", entry)
        accepted += 1
    if accepted:
        ledger["updated_at"] = now_iso()
        write_json(ws.ledger_path, ledger)
    return accepted, rejected


def validate_record(r: Dict[str, Any], surfaces: Dict[str, Any], checks: Dict[str, Any]) -> Optional[str]:
    if r.get("surface") not in surfaces or surfaces[r["surface"]].get("status") != "active":
        return f"unknown or removed surface {r.get('surface')!r}"
    if r.get("check") not in checks:
        return f"unknown check {r.get('check')!r}"
    if r["check"] not in [c["id"] for c in applicable_checks(surfaces[r["surface"]], {"checks": list(checks.values())})]:
        return f"check {r['check']} does not apply to {r['surface']} (adjust surface tags if it should)"
    if r.get("status") not in STATUSES:
        return f"status must be one of {sorted(STATUSES)}"
    if r["status"] in NEEDS_REASON and not (r.get("reason") or "").strip():
        return f"status {r['status']} requires a reason"
    if r["status"] in ("pass", "fail") and not r.get("test_file") and not r.get("evidence"):
        return "pass/fail results need a test_file or evidence so they can be re-verified"
    if r["status"] == "fail" and not (r.get("summary") or "").strip():
        return "fail results need a summary of the defect"
    if r.get("severity") and r["severity"] not in SEVERITIES:
        return f"severity must be one of {SEVERITIES}"
    for field in STEP_FIELDS:
        value = r.get(field)
        if value is not None and not isinstance(value, str) and not (
                isinstance(value, list) and all(isinstance(step, str) for step in value)):
            return f"{field} must be a list of texts, one per step"
    return None


def validate_triage(r: Dict[str, Any], hits: List[Dict[str, Any]], check: Dict[str, Any]) -> Optional[str]:
    """A static verdict must account for every static-analysis hit routed to
    its cell: each is confirmed (then the cell fails) or dismissed with a reason."""
    if not hits or check["method"] != "static" or r["status"] not in COVERED:
        return None
    triage = r.get("sast")
    if not isinstance(triage, list):
        return (f"{len(hits)} static-analysis hit(s) are routed to this cell; add `sast`: "
                f"[{{id, verdict: confirmed|dismissed, reason}}] for ids {[h['id'] for h in hits]}")
    want = {h["id"] for h in hits}
    seen = {}
    for t in triage:
        if not isinstance(t, dict) or t.get("id") not in want:
            return f"sast triage entry {t!r} does not match a hit for this cell ({sorted(want)})"
        if t.get("verdict") not in TRIAGE_VERDICTS:
            return f"sast triage {t['id']}: verdict must be one of {sorted(TRIAGE_VERDICTS)}"
        if not (t.get("reason") or "").strip():
            return f"sast triage {t['id']}: reason is required"
        seen[t["id"]] = t["verdict"]
    if want - set(seen):
        return f"sast triage missing for hit ids {sorted(want - set(seen))}"
    if "confirmed" in seen.values() and r["status"] != "fail":
        return "a confirmed static-analysis hit means the cell fails; record status fail"
    return None


def cmd_coverage(ws: Workspace, args: argparse.Namespace) -> Dict[str, Any]:
    ws.require()
    cov = compute_coverage(ws)
    out = {k: v for k, v in cov.items() if k not in ("gaps", "per_surface")}
    out["gap_count"] = len(cov["gaps"])
    out["gaps"] = cov["gaps"][: args.limit]
    if args.require is not None and cov["percent"] < args.require:
        out["exit"] = 4
    return out


# ---------------------------------------------------------------------- batches
#
# The plan is split into batches that agents work on in parallel. A batch
# holds whole surfaces of one app (a surface is never split, so two agents
# never write the same test file) and moves through its own stages:
#
#   static  -> code-auditor  (method static, and `both` cells being authored)
#   author  -> test-author   (dynamic/both cells that need a new or updated test)
#   execute -> test-runner   (every dynamic/both cell of the batch)
#
# Batches do not wait for each other: batch 2 can be authoring while batch 1
# executes. Two synthetic batch kinds add the only ordering that is needed:
#
#   h-<app>  writes the app's shared test harness once, before any author
#            stage of that app, so parallel authors never race on it.
#   x-<app>  executes the app's `isolation: exclusive` checks (lockout, rate
#            limiting, session revocation) after every other batch finished,
#            one app at a time, because they disturb shared test accounts.
#
# `batches next` claims work within the configured limits and `batches done`
# verifies it against the ledger before a stage counts as finished.

STAGES = ["harness", "static", "author", "execute"]
STAGE_AGENT = {"harness": "seclab:test-author", "static": "seclab:code-auditor",
               "author": "seclab:test-author", "execute": "seclab:test-runner"}
# Later stages first, so in-flight batches finish and results land early.
STAGE_PRIORITY = {"harness": 0, "execute": 1, "author": 2, "static": 3}
TERMINAL = ("done", "failed")
MAX_ATTEMPTS = 3


def in_static(item: Dict[str, Any]) -> bool:
    return item["method"] == "static" or (item["method"] == "both" and item["action"] == "author")


def in_author(item: Dict[str, Any]) -> bool:
    return item["method"] in ("dynamic", "both") and item["action"] == "author"


def in_execute(item: Dict[str, Any]) -> bool:
    return item["method"] in ("dynamic", "both")


def is_exclusive(item: Dict[str, Any]) -> bool:
    return item.get("isolation") == "exclusive"


def item_key(item: Dict[str, Any]) -> str:
    return cell_key(item["surface"], item["check"])


def batches_path(ws: Workspace, run_id: str) -> Path:
    return ws.run_dir(run_id) / "batches.json"


def load_batches(ws: Workspace, run_id: str) -> Dict[str, Any]:
    data = read_json(batches_path(ws, run_id))
    if not data:
        raise SeclabError("No batches for this run. Run `plan` then `batches create`.")
    return data


def batch_limits(cfg: Dict[str, Any]) -> Dict[str, Any]:
    rules = cfg.get("rules") or {}
    agents = rules.get("max_parallel_agents") or 4
    rps = float(rules.get("max_requests_per_second") or 5)
    # Every concurrent runner gets an equal share of the request budget, and
    # never less than one request per second.
    execute = min(agents, rules.get("max_parallel_execute") or agents, max(1, int(rps)))
    return {"max_parallel_agents": agents, "execute_slots": execute,
            "mobile_execute_slots": rules.get("mobile_devices") or 1,
            "rps_per_runner": round(rps / execute, 2), "rps_exclusive": rps}


def new_stage() -> Dict[str, Any]:
    return {"status": "pending", "attempts": 0, "at": None, "note": None}


def cmd_batches(ws: Workspace, args: argparse.Namespace) -> Dict[str, Any]:
    ws.require()
    run_id = active_run_id(ws, args.run)
    action = args.action
    if action == "create":
        return batches_create(ws, run_id, args)
    data = load_batches(ws, run_id)
    if action == "status":
        return batches_status(ws, data)
    if action == "next":
        return batches_next(ws, run_id, data)
    if not args.batch or not args.stage:
        raise SeclabError(f"`batches {action}` needs --batch and --stage")
    batch = data["batches"].get(args.batch)
    if batch is None:
        raise SeclabError(f"Unknown batch {args.batch}")
    stage = batch["stages"].get(args.stage)
    if stage is None:
        raise SeclabError(f"Batch {args.batch} has no {args.stage} stage; it has {list(batch['stages'])}")
    if stage["status"] != "running":
        raise SeclabError(f"{args.batch}/{args.stage} is {stage['status']}, not running; claim it with `batches next`")
    if action == "done":
        return batches_done(ws, run_id, data, batch, args)
    if action == "release":
        return batches_release(ws, run_id, data, batch, args)
    raise SeclabError(f"Unknown batches action {action}")


def batches_create(ws: Workspace, run_id: str, args: argparse.Namespace) -> Dict[str, Any]:
    plan = read_json(ws.run_dir(run_id) / "plan.json")
    if not plan:
        raise SeclabError("Run `plan` before `batches create`.")
    old = read_json(batches_path(ws, run_id))
    if old and not args.replace and not batches_complete(old):
        raise SeclabError("Batches of this run are still in progress. Continue with `batches next`, "
                          "or pass --replace to discard them.")
    apps = {a["name"]: a for a in ws.config().get("apps", [])}
    size = max(1, args.size)

    by_surface: Dict[str, List[Dict[str, Any]]] = {}
    for item in plan["queue"]:
        by_surface.setdefault(item["surface"], []).append(item)

    batches: Dict[str, Dict[str, Any]] = {}
    order: List[str] = []
    regular: List[str] = []

    def add(batch: Dict[str, Any]) -> None:
        batches[batch["id"]] = batch
        order.append(batch["id"])

    # Bin-pack whole surfaces per app; a surface larger than `size` gets its own batch.
    groups: Dict[str, List[List[str]]] = {}
    for app in sorted({i["app"] for i in plan["queue"]}):
        current: List[str] = []
        count = 0
        for sid in sorted(s for s, items in by_surface.items() if items[0]["app"] == app):
            n = len(by_surface[sid])
            if current and count + n > size:
                groups.setdefault(app, []).append(current)
                current, count = [], 0
            current.append(sid)
            count += n
        if current:
            groups.setdefault(app, []).append(current)

    tests: Dict[str, str] = {}
    for item in plan["queue"]:
        if item["action"] == "rerun" and item.get("test_file"):
            tests[item_key(item)] = item["test_file"]

    n = 0
    for app, surface_groups in groups.items():
        app_items = [i for sids in surface_groups for s in sids for i in by_surface[s]]
        harness_id = None
        if any(in_author(i) for i in app_items):
            harness_id = f"h-{app}"
            add({"id": harness_id, "kind": "harness", "app": app,
                 "app_kind": apps.get(app, {}).get("kind"), "surfaces": [], "items": [],
                 "stages": {"harness": new_stage()}, "after": {}})
        for sids in surface_groups:
            n += 1
            items = [i for s in sids for i in by_surface[s]]
            stages = {st: new_stage() for st, pred in (
                ("static", in_static), ("author", in_author),
                ("execute", lambda i: in_execute(i) and not is_exclusive(i))) if any(pred(i) for i in items)}
            if not stages:
                continue
            bid = f"b{n:03d}"
            regular.append(bid)
            add({"id": bid, "kind": "surfaces", "app": app, "app_kind": apps.get(app, {}).get("kind"),
                 "surfaces": sids, "items": items, "stages": stages,
                 "after": {"author": [harness_id]} if harness_id and "author" in stages else {}})

    previous_x: Optional[str] = None
    for app in groups:
        items = [i for i in plan["queue"] if i["app"] == app and in_execute(i) and is_exclusive(i)]
        if not items:
            continue
        xid = f"x-{app}"
        after = [b for b in order if not b.startswith("x-")] + ([previous_x] if previous_x else [])
        add({"id": xid, "kind": "exclusive", "app": app, "app_kind": apps.get(app, {}).get("kind"),
             "surfaces": sorted({i["surface"] for i in items}), "items": items,
             "stages": {"execute": new_stage()}, "after": {"execute": after}})
        previous_x = xid

    data = {
        "run": run_id, "generation": (old or {}).get("generation", 0) + 1,
        "created_at": now_iso(), "plan_created_at": plan["created_at"],
        "ledger_seq": ws.ledger().get("seq", 0), "batch_size": size,
        "tests": tests, "skipped": {}, "order": order, "batches": batches,
    }
    write_json(batches_path(ws, run_id), data)
    return {"run": run_id, "generation": data["generation"], "batches": len(order),
            "regular": len(regular), "harness": sum(1 for b in order if b.startswith("h-")),
            "exclusive": sum(1 for b in order if b.startswith("x-")),
            "work_items": len(plan["queue"]), "limits": batch_limits(ws.config()),
            "batches_file": str(batches_path(ws, run_id))}


def batch_stage_order(batch: Dict[str, Any]) -> List[str]:
    return [s for s in STAGES if s in batch["stages"]]


def current_stage(batch: Dict[str, Any]) -> Optional[str]:
    for st in batch_stage_order(batch):
        if batch["stages"][st]["status"] not in TERMINAL:
            return st
    return None


def batch_finished(batch: Dict[str, Any]) -> bool:
    return current_stage(batch) is None


def batches_complete(data: Dict[str, Any]) -> bool:
    return all(batch_finished(b) for b in data["batches"].values())


def deps_met(data: Dict[str, Any], batch: Dict[str, Any], stage: str) -> bool:
    return all(batch_finished(data["batches"][d]) for d in batch.get("after", {}).get(stage, []))


def unrecorded(ws: Workspace, data: Dict[str, Any], keys: List[str]) -> List[str]:
    """Keys without a result stored after this batch generation was created
    for the surface as it is now."""
    cells = ws.ledger().get("cells", {})
    surfaces = ws.inventory().get("surfaces", {})
    out = []
    for key in keys:
        cell = cells.get(key)
        surface = surfaces.get(key.split("::", 1)[0], {})
        if not cell or cell.get("seq", 0) <= data["ledger_seq"] or cell.get("surface_hash") != surface.get("hash"):
            out.append(key)
    return out


def execute_items(data: Dict[str, Any], batch: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Cells a runner must execute: excludes cells the author recorded as not
    applicable or blocked, and cells whose test was never written (their
    author stage failed; coverage reports them as gaps)."""
    exclusive_batch = batch["kind"] == "exclusive"
    out = []
    for item in batch["items"]:
        if not in_execute(item) or is_exclusive(item) != exclusive_batch:
            continue
        key = item_key(item)
        if key in data["skipped"] or key not in data["tests"]:
            continue
        out.append({**item, "test_file": data["tests"][key]})
    return out


def write_assignment(ws: Workspace, run_id: str, data: Dict[str, Any], batch: Dict[str, Any],
                     stage: str, limits: Dict[str, Any]) -> Path:
    base = ws.run_dir(run_id)
    rel = lambda p: os.path.relpath(p, ws.root)  # noqa: E731
    bid = batch["id"]
    doc: Dict[str, Any] = {"run": run_id, "batch": bid, "stage": stage, "app": batch["app"],
                           "app_kind": batch["app_kind"], "surfaces": batch["surfaces"]}
    if stage == "harness":
        doc["instructions"] = (f"Create or update the shared harness in .seclab/tests/{batch['app']}/ "
                               "only. Do not write surface tests.")
    elif stage == "static":
        doc["items"] = [i for i in batch["items"] if in_static(i)]
        doc["sast_file"] = rel(ws.sast_path)
        doc["static_notes_dir"] = rel(base / "static-notes")
        doc["results_file"] = rel(base / "batches" / f"{bid}.static-results.json")
    elif stage == "author":
        doc["items"] = [i for i in batch["items"] if in_author(i)]
        doc["static_notes_dir"] = rel(base / "static-notes")
        doc["output_file"] = rel(base / "batches" / f"{bid}.authored.json")
    else:
        doc["items"] = execute_items(data, batch)
        doc["max_requests_per_second"] = (limits["rps_exclusive"] if batch["kind"] == "exclusive"
                                          else limits["rps_per_runner"])
        doc["junit_dir"] = rel(ws.dir / "evidence" / run_id / bid)
        doc["results_file"] = rel(base / "batches" / f"{bid}.results.json")
    path = base / "batches" / f"{bid}.{stage}.json"
    write_json(path, doc)
    return path


def batches_next(ws: Workspace, run_id: str, data: Dict[str, Any]) -> Dict[str, Any]:
    limits = batch_limits(ws.config())
    running = [(b, b["stages"][st]) for b in data["batches"].values()
               for st in b["stages"] if b["stages"][st]["status"] == "running"]
    running_exec = [b for b, _ in running if b["stages"].get("execute", {}).get("status") == "running"]
    free = limits["max_parallel_agents"] - len(running)
    exec_free = limits["execute_slots"] - len(running_exec)
    mobile_free = limits["mobile_execute_slots"] - sum(1 for b in running_exec if b["app_kind"] == "mobile")
    exclusive_running = any(b["kind"] == "exclusive" for b in running_exec)

    claimed: List[Dict[str, Any]] = []
    progressed = True
    while progressed:
        # Auto-completing an empty execute stage can unblock other batches,
        # so scan again until a pass changes nothing.
        progressed = False
        candidates = []
        for pos, bid in enumerate(data["order"]):
            batch = data["batches"][bid]
            st = current_stage(batch)
            if st is None or batch["stages"][st]["status"] == "running" or not deps_met(data, batch, st):
                continue
            candidates.append((STAGE_PRIORITY[st], pos, batch, st))
        candidates.sort(key=lambda c: (c[0], c[1]))

        for _, _, batch, st in candidates:
            if st == "execute" and not execute_items(data, batch):
                # Every cell was recorded by the author (not_applicable/blocked)
                # or lost its test; nothing to run, so no agent is needed.
                batch["stages"][st].update(status="done", at=now_iso(), note="nothing to execute")
                progressed = True
                continue
            if free <= 0:
                break
            if st == "execute":
                if exclusive_running or exec_free <= 0:
                    continue
                if batch["kind"] == "exclusive":
                    if running_exec or claimed_exec(claimed):
                        continue
                    exclusive_running = True
                if batch["app_kind"] == "mobile":
                    if mobile_free <= 0:
                        continue
                    mobile_free -= 1
                exec_free -= 1
            batch["stages"][st].update(status="running", at=now_iso())
            path = write_assignment(ws, run_id, data, batch, st, limits)
            claimed.append({"batch": batch["id"], "stage": st, "agent": STAGE_AGENT[st], "app": batch["app"],
                            "assignment": os.path.relpath(path, ws.root),
                            "attempt": batch["stages"][st]["attempts"] + 1})
            free -= 1
    write_json(batches_path(ws, run_id), data)
    status = batches_status(ws, data)
    return {"claimed": claimed, "running": status["running"], "waiting": status["waiting"],
            "complete": status["complete"], "limits": limits}


def claimed_exec(claimed: List[Dict[str, Any]]) -> bool:
    return any(c["stage"] == "execute" for c in claimed)


def batches_done(ws: Workspace, run_id: str, data: Dict[str, Any], batch: Dict[str, Any],
                 args: argparse.Namespace) -> Dict[str, Any]:
    st = args.stage
    problems: List[str] = []
    recorded = 0
    if st == "harness":
        if not list((ws.dir / "tests" / batch["app"]).glob("seclab_harness.*")):
            problems.append(f".seclab/tests/{batch['app']}/seclab_harness.* does not exist")
    elif st == "static":
        keys = [item_key(i) for i in batch["items"] if i["method"] == "static"]
        problems += [f"no static result recorded for {k}" for k in unrecorded(ws, data, keys)]
    elif st == "author":
        path = Path(args.file) if args.file else ws.run_dir(run_id) / "batches" / f"{batch['id']}.authored.json"
        out = read_json(path)
        if not isinstance(out, dict):
            raise SeclabError(f"Author output {path} is missing or not a JSON object")
        expected = {item_key(i) for i in batch["items"] if in_author(i)}
        tests: Dict[str, str] = {}
        skipped: List[Dict[str, Any]] = []
        for a in out.get("authored", []):
            k = cell_key(a.get("surface", ""), a.get("check", ""))
            if k not in expected:
                problems.append(f"authored {k} is not assigned to {batch['id']}")
            elif not a.get("test_file"):
                problems.append(f"authored {k} has no test_file")
            else:
                tests[k] = a["test_file"]
        for status in ("not_applicable", "blocked"):
            for a in out.get(status, []):
                k = cell_key(a.get("surface", ""), a.get("check", ""))
                if k not in expected:
                    problems.append(f"{status} {k} is not assigned to {batch['id']}")
                else:
                    skipped.append({"surface": a["surface"], "check": a["check"],
                                    "status": status, "reason": a.get("reason")})
        missing = sorted(expected - set(tests) - {cell_key(s["surface"], s["check"]) for s in skipped})
        problems += [f"no test, not_applicable or blocked entry for {k}" for k in missing]
        if not problems and skipped:
            recorded, rejected = apply_records(ws, run_id, skipped)
            problems += [f"{r['record']['surface']}::{r['record']['check']}: {r['error']}" for r in rejected]
        if not problems:
            data["tests"].update(tests)
            for s in skipped:
                data["skipped"][cell_key(s["surface"], s["check"])] = s["status"]
    else:
        keys = [item_key(i) for i in execute_items(data, batch)]
        problems += [f"no result recorded for {k}" for k in unrecorded(ws, data, keys)]

    if problems:
        return {"batch": batch["id"], "stage": st, "accepted": False, "problems": problems[:100],
                "problem_count": len(problems), "exit": 2}
    batch["stages"][st].update(status="done", at=now_iso(), note=args.note)
    write_json(batches_path(ws, run_id), data)
    return {"batch": batch["id"], "stage": st, "accepted": True, "recorded": recorded,
            "next_stage": current_stage(batch), "complete": batches_complete(data)}


def batches_release(ws: Workspace, run_id: str, data: Dict[str, Any], batch: Dict[str, Any],
                    args: argparse.Namespace) -> Dict[str, Any]:
    """Hand a claimed stage back after its agent failed. After MAX_ATTEMPTS the
    stage and every later stage of the batch fail, so the scan can finish;
    their cells stay as coverage gaps."""
    stage = batch["stages"][args.stage]
    stage["attempts"] += 1
    stage["note"] = args.note
    stage["at"] = now_iso()
    if stage["attempts"] >= MAX_ATTEMPTS:
        stages = batch_stage_order(batch)
        for later in stages[stages.index(args.stage):]:
            batch["stages"][later].update(status="failed", note=args.note if later == args.stage
                                          else f"skipped: {args.stage} failed")
    else:
        stage["status"] = "pending"
    write_json(batches_path(ws, run_id), data)
    return {"batch": batch["id"], "stage": args.stage, "status": stage["status"],
            "attempts": stage["attempts"], "complete": batches_complete(data)}


def release_interrupted(ws: Workspace, run_id: str) -> int:
    data = read_json(batches_path(ws, run_id))
    if not data:
        return 0
    released = 0
    for batch in data["batches"].values():
        for stage in batch["stages"].values():
            if stage["status"] == "running":
                stage.update(status="pending", note="released on resume")
                released += 1
    if released:
        write_json(batches_path(ws, run_id), data)
    return released


def batches_status(ws: Workspace, data: Dict[str, Any]) -> Dict[str, Any]:
    counts: Dict[str, int] = {}
    running, waiting, failed = [], [], []
    for bid in data["order"]:
        batch = data["batches"][bid]
        for st in batch_stage_order(batch):
            s = batch["stages"][st]
            counts[f"{st}:{s['status']}"] = counts.get(f"{st}:{s['status']}", 0) + 1
            if s["status"] == "running":
                running.append({"batch": bid, "stage": st, "since": s["at"]})
            elif s["status"] == "failed":
                failed.append({"batch": bid, "stage": st, "note": s["note"]})
        st = current_stage(batch)
        if st and batch["stages"][st]["status"] == "pending" and not deps_met(data, batch, st):
            waiting.append({"batch": bid, "stage": st, "after": batch["after"][st]})
    return {"generation": data["generation"], "batches": len(data["order"]), "stages": counts,
            "running": running, "waiting": len(waiting), "failed": failed,
            "complete": batches_complete(data)}


# --------------------------------------------------------------------- findings

def finding_id(surface: str, check: str) -> str:
    return "F-" + sha256_bytes(f"{surface}::{check}".encode())[:10]


def reconcile_findings(findings: Dict[str, Any], surfaces: Dict[str, Any], cells: Dict[str, Any],
                       run_id: Optional[str]) -> Dict[str, List[str]]:
    """Bring `findings` in line with the ledger, in place, and return the ids
    by kind of change. Also used by the dashboard, on a copy, to show the
    results recorded since the last `findings sync`."""
    changes: Dict[str, List[str]] = {"new": [], "regressed": [], "fixed": [], "still_open": [], "obsolete": []}
    for cell in cells.values():
        fid = finding_id(cell["surface"], cell["check"])
        existing = findings.get(fid)
        surface = surfaces.get(cell["surface"], {})
        if surface.get("status") != "active":
            if existing and existing["status"] in OPEN_FINDINGS:
                existing["status"] = "obsolete"
                existing["history"].append({"at": now_iso(), "run": run_id, "event": "surface removed"})
                changes["obsolete"].append(fid)
            continue
        if cell["status"] == "fail":
            if existing is None:
                findings[fid] = {
                    "id": fid, "surface": cell["surface"], "check": cell["check"],
                    **{k: cell.get(k) for k in RESULT_FIELDS},
                    "status": "open", "first_seen": cell["run"], "last_seen": cell["run"],
                    "history": [{"at": now_iso(), "run": cell["run"], "event": "opened"}],
                }
                changes["new"].append(fid)
                continue
            if existing["status"] == "accepted":
                continue  # accepted findings stay accepted
            existing.update({k: cell[k] for k in RESULT_FIELDS if cell.get(k)}, last_seen=cell["run"])
            if existing["status"] in OPEN_FINDINGS:
                changes["still_open"].append(fid)
            else:
                existing["status"] = "regressed"
                existing["history"].append({"at": now_iso(), "run": cell["run"], "event": "regressed"})
                changes["regressed"].append(fid)
        elif cell["status"] in ("pass", "not_applicable") and existing and existing["status"] in OPEN_FINDINGS:
            existing["status"] = "fixed"
            existing["fixed_in"] = cell["run"]
            existing["history"].append({"at": now_iso(), "run": cell["run"], "event": "fixed"})
            changes["fixed"].append(fid)
    return changes


def cmd_findings(ws: Workspace, args: argparse.Namespace) -> Dict[str, Any]:
    ws.require()
    if args.action == "list":
        f = ws.findings().get("findings", {})
        items = [v for v in f.values() if args.status is None or v["status"] == args.status]
        items.sort(key=lambda x: (SEVERITIES.index(x["severity"]), x["id"]))
        return {"count": len(items), "findings": items}

    if args.action == "accept":
        data = ws.findings()
        item = data.get("findings", {}).get(args.id)
        if not item:
            raise SeclabError(f"Unknown finding {args.id}")
        if not (args.reason or "").strip():
            raise SeclabError("accept requires --reason")
        item["status"] = "accepted"
        item["history"].append({"at": now_iso(), "event": "accepted", "reason": args.reason})
        write_json(ws.findings_path, data)
        return {"id": args.id, "status": "accepted"}

    # sync
    run_id = active_run_id(ws, args.run)
    data = ws.findings()
    findings = data.setdefault("findings", {})
    changes = reconcile_findings(findings, ws.inventory().get("surfaces", {}), ws.ledger().get("cells", {}), run_id)
    data["updated_at"] = now_iso()
    write_json(ws.findings_path, data)
    write_json(ws.run_dir(run_id) / "findings-diff.json", changes)
    counts: Dict[str, int] = {}
    for f in findings.values():
        counts[f["status"]] = counts.get(f["status"], 0) + 1
    return {"run": run_id, **{k: len(v) for k, v in changes.items()}, "totals": counts}


# ----------------------------------------------------------------------- report

def cmd_report(ws: Workspace, args: argparse.Namespace) -> Dict[str, Any]:
    ws.require()
    run_id = args.run or ws.state().get("active_run") or ws.state().get("last_completed_run")
    if not run_id:
        raise SeclabError("No run to report on.")
    run = read_json(ws.run_dir(run_id) / "run.json")
    if run is None:
        raise SeclabError(f"Run {run_id} not found")
    cfg = ws.config()
    snap = read_json(ws.run_dir(run_id) / "snapshot.json", {}) or {}
    inv_diff = read_json(ws.run_dir(run_id) / "inventory-diff.json", {}) or {}
    f_diff = read_json(ws.run_dir(run_id) / "findings-diff.json", {}) or {}
    results = read_jsonl(ws.run_dir(run_id) / "results.jsonl")
    cov = compute_coverage(ws)
    findings = ws.findings().get("findings", {})
    open_f = sorted([f for f in findings.values() if f["status"] in ("open", "regressed")],
                    key=lambda x: (SEVERITIES.index(x["severity"]), x["surface"]))
    checks = {c["id"]: c for c in catalog_with_extras(ws)["checks"]}

    L: List[str] = []
    L.append(f"# Security Verification Report - run {run_id}")
    L.append("")
    L.append(f"- Mode: **{run['mode']}**  |  Started: {run['started_at']}  |  Base run: {run.get('base_run') or 'none (first scan)'}")
    L.append(f"- Commit: `{snap.get('git_head') or 'n/a'}`  |  Authorized by: {cfg.get('authorization', {}).get('confirmed_by', '?')} on {cfg.get('authorization', {}).get('confirmed_at', '?')}")
    L.append(f"- Coverage: **{cov['percent']}%** ({cov['covered_cells']}/{cov['total_cells']} surface x check cells) across {cov['surfaces']} surfaces")
    L.append("")
    L.append("## Summary")
    L.append("")
    sev_counts = {s: sum(1 for f in open_f if f["severity"] == s) for s in SEVERITIES}
    L.append("| Open findings | " + " | ".join(SEVERITIES) + " |")
    L.append("|---|" + "---|" * len(SEVERITIES))
    L.append(f"| {len(open_f)} | " + " | ".join(str(sev_counts[s]) for s in SEVERITIES) + " |")
    L.append("")
    L.append("| Since last scan | Count |")
    L.append("|---|---|")
    d = snap.get("diff", {})
    for label, val in [("Files added", len(d.get("added", []))), ("Files modified", len(d.get("modified", []))),
                       ("Files removed", len(d.get("removed", []))),
                       ("Surfaces new", len(inv_diff.get("new", []))), ("Surfaces changed", len(inv_diff.get("changed", []))),
                       ("Surfaces removed", len(inv_diff.get("removed", []))),
                       ("Findings new", len(f_diff.get("new", []))), ("Findings regressed", len(f_diff.get("regressed", []))),
                       ("Findings fixed", len(f_diff.get("fixed", []))), ("Tests executed this run", len(results))]:
        L.append(f"| {label} | {val} |")
    L.append("")
    L.append("## Open findings")
    L.append("")
    if not open_f:
        L.append("None.")
    for f in open_f:
        c = checks.get(f["check"], {})
        flag = " (REGRESSED)" if f["status"] == "regressed" else ""
        L.append(f"### {f['id']} [{f['severity'].upper()}] {c.get('title', f['check'])}{flag}")
        L.append("")
        L.append(f"- Surface: `{f['surface']}`")
        L.append(f"- Check: {f['check']} ({', '.join(c.get('refs', []))})")
        L.append(f"- First seen: {f['first_seen']}  |  Last seen: {f['last_seen']}")
        if f.get("test_file"):
            L.append(f"- Reproduce: `{f['test_file']}`")
        if f.get("evidence"):
            L.append(f"- Evidence: `{f['evidence']}`")
        L.append("")
        L.append(f.get("summary") or "")
        L.append("")
    if f_diff.get("fixed"):
        L.append("## Fixed since last scan")
        L.append("")
        for fid in f_diff["fixed"]:
            f = findings.get(fid, {})
            L.append(f"- {fid} `{f.get('surface')}` {f.get('check')}")
        L.append("")
    L.extend(sast_report_lines(ws, run_id, checks))
    L.append("## Coverage gaps")
    L.append("")
    if not cov["gaps"]:
        L.append("None. Every applicable check has a current result for every active surface.")
    else:
        L.append("| Surface | Check | State |")
        L.append("|---|---|---|")
        for g in cov["gaps"][:200]:
            L.append(f"| `{g['surface']}` | {g['check']} | {g['state']} |")
        if len(cov["gaps"]) > 200:
            L.append(f"| ... | {len(cov['gaps']) - 200} more | |")
    L.append("")
    na = [r for r in results if r["status"] == "not_applicable"]
    if na:
        L.append("## Marked not applicable this run")
        L.append("")
        for r in na:
            L.append(f"- `{r['surface']}` {r['check']}: {r.get('reason')}")
        L.append("")
    L.append("## Coverage by surface")
    L.append("")
    L.append("| Surface | Covered | Total |")
    L.append("|---|---|---|")
    for sid, ps in sorted(cov["per_surface"].items()):
        L.append(f"| `{sid}` | {ps['covered']} | {ps['total']} |")
    L.append("")
    L.append("> Coverage measures the SecLab check catalog against the mapped surfaces. It is evidence of what was verified, not proof that no other weakness exists. Review every finding before acting on it.")
    out_path = ws.run_dir(run_id) / "report.md"
    out_path.write_text("\n".join(L) + "\n", encoding="utf-8")
    latest = ws.dir / "REPORT.md"
    latest.write_text("\n".join(L) + "\n", encoding="utf-8")
    return {"run": run_id, "report": str(out_path), "latest": str(latest),
            "open_findings": len(open_f), "coverage": cov["percent"]}


def sast_report_lines(ws: Workspace, run_id: str, checks: Dict[str, Any]) -> List[str]:
    doc = read_json(ws.run_dir(run_id) / "sast.json")
    if not doc:
        return []
    L = ["## Static analysis", ""]
    if doc["status"] != "ok":
        return L + [f"Not run: {doc.get('reason')}. Cells that depend on it stay open.", ""]
    commit = (doc.get("rules", {}).get("semsec_commit") or "?")[:12]
    L.append(f"- semgrep {doc.get('version') or ''} with semsec rules `{commit}` "
             f"({doc['rules'].get('files')} rule files): {len(doc['hits'])} hits, "
             f"{doc.get('scanned', 0)} files scanned, {doc.get('carried_forward', 0)} hits carried forward")
    triage: Dict[str, int] = {"confirmed": 0, "dismissed": 0}
    for cell in ws.ledger().get("cells", {}).values():
        for t in cell.get("sast_triage") or []:
            if t.get("verdict") in triage:
                triage[t["verdict"]] += 1
    L.append(f"- Triage recorded: {triage['confirmed']} confirmed, {triage['dismissed']} dismissed")
    if doc.get("errors"):
        L.append(f"- semgrep reported {len(doc['errors'])} errors (files it could not parse)")
    routes, unrouted = route_hits(doc["hits"], active_surfaces(ws), catalog_with_extras(ws))
    by_check: Dict[str, int] = {}
    for key, hs in routes.items():
        by_check[key.split("::", 1)[1]] = by_check.get(key.split("::", 1)[1], 0) + len(hs)
    if by_check:
        L += ["", "| Check | Hits |", "|---|---|"]
        L += [f"| {c} {checks.get(c, {}).get('title', '')[:70]} | {n} |" for c, n in sorted(by_check.items())]
    if unrouted:
        L.append(f"\n{len(unrouted)} hits are in files that belong to no surface.")
    return L + [""]


# ----------------------------------------------------------------------- status

def cmd_status(ws: Workspace, args: argparse.Namespace) -> Dict[str, Any]:
    if not ws.config_path.exists():
        return {"initialized": False, "workspace": str(ws.dir)}
    state = ws.state()
    cov = compute_coverage(ws)
    findings = ws.findings().get("findings", {})
    counts: Dict[str, int] = {}
    for f in findings.values():
        key = f"{f['status']}:{f['severity']}"
        counts[key] = counts.get(key, 0) + 1
    active = state.get("active_run")
    run = read_json(ws.run_dir(active) / "run.json") if active else None
    return {
        "initialized": True, "workspace": str(ws.dir),
        "config_problems": validate_config(ws.config()),
        "active_run": active, "active_next_phase": next_phase(run) if run else None,
        "last_completed_run": state.get("last_completed_run"),
        "runs": len(state.get("runs", [])),
        "coverage_percent": cov["percent"], "cells": f"{cov['covered_cells']}/{cov['total_cells']}",
        "surfaces": cov["surfaces"], "gap_states": cov["by_state"], "findings": counts,
        "sast": {k: v for k, v in (read_json(ws.sast_path, {}) or {}).items()
                 if k in ("status", "run", "at", "reason")} or None,
    }


# ------------------------------------------------------------------------- main

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="seclab.py", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--root", default=".", help="project root containing .seclab/ (default: cwd)")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("init")

    g = sub.add_parser("guard")
    g.add_argument("--url")

    r = sub.add_parser("run")
    r.add_argument("action", choices=["start", "show", "phase", "finish"])
    r.add_argument("--mode", choices=["full", "incremental"])
    r.add_argument("--new", action="store_true", help="abandon the active run and start fresh")
    r.add_argument("--run")
    r.add_argument("--phase")
    r.add_argument("--status", default="done")
    r.add_argument("--note")
    r.add_argument("--force", action="store_true")

    s = sub.add_parser("snapshot")
    s.add_argument("--run")

    i = sub.add_parser("inventory")
    i.add_argument("--file", required=True, action="append",
                   help="surface list; repeat for one file per app/mapper")
    i.add_argument("--run")

    sa = sub.add_parser("sast")
    sa.add_argument("--run")
    sa.add_argument("--force", action="store_true", help="rescan every file, ignoring earlier results")

    pl = sub.add_parser("plan")
    pl.add_argument("--run")
    pl.add_argument("--recheck-failures", action="store_true", default=True)
    pl.add_argument("--no-recheck-failures", dest="recheck_failures", action="store_false")

    rc = sub.add_parser("record")
    rc.add_argument("--run")
    rc.add_argument("--file", help="JSON list of results (or {\"results\": [...]})")
    rc.add_argument("--surface")
    rc.add_argument("--check")
    rc.add_argument("--status")
    rc.add_argument("--reason")
    rc.add_argument("--test-file")
    rc.add_argument("--evidence")
    rc.add_argument("--severity")
    rc.add_argument("--summary")

    b = sub.add_parser("batches")
    b.add_argument("action", choices=["create", "next", "done", "release", "status"])
    b.add_argument("--run")
    b.add_argument("--size", type=int, default=12, help="target cells per batch (create)")
    b.add_argument("--replace", action="store_true", help="discard unfinished batches (create)")
    b.add_argument("--batch")
    b.add_argument("--stage", choices=STAGES)
    b.add_argument("--file", help="author output JSON (done --stage author)")
    b.add_argument("--note")

    c = sub.add_parser("coverage")
    c.add_argument("--require", type=float)
    c.add_argument("--limit", type=int, default=50)

    f = sub.add_parser("findings")
    f.add_argument("action", choices=["sync", "list", "accept"])
    f.add_argument("--run")
    f.add_argument("--status")
    f.add_argument("--id")
    f.add_argument("--reason")

    rp = sub.add_parser("report")
    rp.add_argument("--run")

    sub.add_parser("status")
    return p


HANDLERS = {
    "init": cmd_init, "guard": cmd_guard, "run": cmd_run, "snapshot": cmd_snapshot,
    "inventory": cmd_inventory, "sast": cmd_sast, "plan": cmd_plan, "record": cmd_record, "batches": cmd_batches,
    "coverage": cmd_coverage, "findings": cmd_findings, "report": cmd_report, "status": cmd_status,
}


READ_ONLY = {"guard", "coverage", "status"}
SELF_LOCKING = {"sast"}  # long-running; takes the lock only around its writes


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    ws = Workspace(Path(args.root))
    try:
        if args.cmd in READ_ONLY | SELF_LOCKING or (args.cmd != "init" and not ws.dir.exists()):
            result = HANDLERS[args.cmd](ws, args)
        else:
            with workspace_lock(ws.lock_path):
                result = HANDLERS[args.cmd](ws, args)
    except SeclabError as exc:
        print(json.dumps({"error": str(exc)}, indent=2), file=sys.stderr)
        return 1
    code = result.pop("exit", 0) if isinstance(result, dict) else 0
    emit(result)
    return code


if __name__ == "__main__":
    sys.exit(main())
