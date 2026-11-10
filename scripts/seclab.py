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
  plan        build the work queue that brings coverage to 100%
  record      append one test result to the ledger
  coverage    compute the coverage matrix and list gaps
  findings    update finding lifecycle (new / open / fixed / regressed)
  report      write the markdown report for a run
  status      one-screen summary

Python 3.9+, standard library only. All writes are atomic (temp file + rename).
"""
from __future__ import annotations

import argparse
import datetime as _dt
import fnmatch
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlparse

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
CATALOG_PATH = PLUGIN_ROOT / "catalog" / "checks.json"
WS_NAME = ".seclab"

PHASES = ["snapshot", "inventory", "static", "author", "execute", "findings", "report"]
STATUSES = {"pass", "fail", "not_applicable", "blocked", "error"}
COVERED = {"pass", "fail", "not_applicable"}
NEEDS_REASON = {"not_applicable", "blocked", "error"}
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
    def findings_path(self) -> Path: return self.dir / "findings.json"
    @property
    def runs_dir(self) -> Path: return self.dir / "runs"
    @property
    def baselines_dir(self) -> Path: return self.dir / "baselines"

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
        "allow_state_changes": False,
        "avoid_paths": ["/logout"],
        "ignore_globs": [],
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
        gi.write_text("evidence/\nruns/*/scratch/\n", encoding="utf-8")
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
            return {"resumed": True, "run": run, "next_phase": next_phase(run)}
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


def hash_tree(root: Path, ignores: List[str]) -> Dict[str, str]:
    manifest = {}
    for rel in list_files(root, ignores):
        try:
            manifest[rel] = sha256_bytes((root / rel).read_bytes())
        except OSError:
            continue
    return manifest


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

    incoming = read_json(Path(args.file))
    if isinstance(incoming, dict):
        incoming = incoming.get("surfaces", [])
    if not isinstance(incoming, list):
        raise SeclabError("Inventory file must be a list of surfaces or {\"surfaces\": [...]}")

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


def cell_state(cell: Optional[Dict[str, Any]], surface: Dict[str, Any], catalog_version: str) -> str:
    """Classify one coverage cell.

    current  - result exists for the surface as it is now
    stale    - surface code changed (or catalog changed) since the result
    missing  - never tested
    retry    - tested but blocked/error, must be attempted again
    """
    if cell is None:
        return "missing"
    if cell.get("surface_hash") != surface["hash"] or cell.get("catalog_version") != catalog_version:
        return "stale"
    if cell["status"] not in COVERED:
        return "retry"
    return "current"


def compute_coverage(ws: Workspace) -> Dict[str, Any]:
    catalog = catalog_with_extras(ws)
    surfaces = {k: v for k, v in ws.inventory().get("surfaces", {}).items() if v.get("status") == "active"}
    cells = ws.ledger().get("cells", {})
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
            cell = cells.get(cell_key(sid, check["id"]))
            st = cell_state(cell, surface, catalog["version"])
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
    surfaces = {k: v for k, v in ws.inventory().get("surfaces", {}).items() if v.get("status") == "active"}
    cells = ws.ledger().get("cells", {})
    queue: List[Dict[str, Any]] = []
    for sid, surface in sorted(surfaces.items()):
        for check in applicable_checks(surface, catalog):
            cell = cells.get(cell_key(sid, check["id"]))
            st = cell_state(cell, surface, catalog["version"])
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
                "severity": check["severity"], "state": st, "action": action,
                "previous_status": cell["status"] if cell else None,
                "test_file": cell.get("test_file") if cell else None,
            })
    plan = {"run": run_id, "created_at": now_iso(), "catalog_version": catalog["version"],
            "count": len(queue), "queue": queue}
    write_json(ws.run_dir(run_id) / "plan.json", plan)
    summary: Dict[str, int] = {}
    for item in queue:
        summary[f"{item['action']}:{item['state']}"] = summary.get(f"{item['action']}:{item['state']}", 0) + 1
    by_surface: Dict[str, int] = {}
    for item in queue:
        by_surface[item["surface"]] = by_surface.get(item["surface"], 0) + 1
    return {"run": run_id, "work_items": len(queue), "summary": summary,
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

    catalog = catalog_with_extras(ws)
    checks = {c["id"]: c for c in catalog["checks"]}
    surfaces = ws.inventory().get("surfaces", {})
    ledger = ws.ledger()
    cells = ledger.setdefault("cells", {})
    accepted, rejected = 0, []
    for r in records:
        err = validate_record(r, surfaces, checks)
        if err:
            rejected.append({"record": r, "error": err})
            continue
        surface = surfaces[r["surface"]]
        entry = {
            "surface": r["surface"], "check": r["check"], "status": r["status"],
            "reason": r.get("reason"), "summary": r.get("summary"),
            "test_file": r.get("test_file"), "evidence": r.get("evidence"),
            "severity": r.get("severity") or checks[r["check"]]["severity"],
            "surface_hash": surface["hash"], "catalog_version": catalog["version"],
            "run": run_id, "at": now_iso(),
        }
        cells[cell_key(r["surface"], r["check"])] = entry
        append_jsonl(ws.run_dir(run_id) / "results.jsonl", entry)
        accepted += 1
    ledger["updated_at"] = now_iso()
    write_json(ws.ledger_path, ledger)
    out = {"run": run_id, "accepted": accepted, "rejected": rejected}
    if rejected:
        out["exit"] = 2
    return out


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


# --------------------------------------------------------------------- findings

def finding_id(surface: str, check: str) -> str:
    return "F-" + sha256_bytes(f"{surface}::{check}".encode())[:10]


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
    surfaces = ws.inventory().get("surfaces", {})
    cells = ws.ledger().get("cells", {})
    changes = {"new": [], "regressed": [], "fixed": [], "still_open": [], "obsolete": []}
    for key, cell in cells.items():
        fid = finding_id(cell["surface"], cell["check"])
        existing = findings.get(fid)
        surface = surfaces.get(cell["surface"], {})
        if surface.get("status") != "active":
            if existing and existing["status"] in ("open", "regressed"):
                existing["status"] = "obsolete"
                existing["history"].append({"at": now_iso(), "run": run_id, "event": "surface removed"})
                changes["obsolete"].append(fid)
            continue
        if cell["status"] == "fail":
            if existing is None:
                findings[fid] = {
                    "id": fid, "surface": cell["surface"], "check": cell["check"],
                    "severity": cell["severity"], "summary": cell.get("summary"),
                    "status": "open", "first_seen": cell["run"], "last_seen": cell["run"],
                    "test_file": cell.get("test_file"), "evidence": cell.get("evidence"),
                    "history": [{"at": now_iso(), "run": cell["run"], "event": "opened"}],
                }
                changes["new"].append(fid)
            elif existing["status"] in ("fixed", "obsolete"):
                existing.update({"status": "regressed", "last_seen": cell["run"],
                                 "summary": cell.get("summary") or existing["summary"],
                                 "severity": cell["severity"], "evidence": cell.get("evidence")})
                existing["history"].append({"at": now_iso(), "run": cell["run"], "event": "regressed"})
                changes["regressed"].append(fid)
            elif existing["status"] in ("open", "regressed"):
                if existing["last_seen"] != cell["run"]:
                    existing["last_seen"] = cell["run"]
                    existing["evidence"] = cell.get("evidence") or existing.get("evidence")
                changes["still_open"].append(fid)
            # accepted findings stay accepted
        elif cell["status"] in ("pass", "not_applicable") and existing and existing["status"] in ("open", "regressed"):
            existing["status"] = "fixed"
            existing["fixed_in"] = cell["run"]
            existing["history"].append({"at": now_iso(), "run": cell["run"], "event": "fixed"})
            changes["fixed"].append(fid)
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
    i.add_argument("--file", required=True)
    i.add_argument("--run")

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
    "inventory": cmd_inventory, "plan": cmd_plan, "record": cmd_record,
    "coverage": cmd_coverage, "findings": cmd_findings, "report": cmd_report, "status": cmd_status,
}


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    ws = Workspace(Path(args.root))
    try:
        result = HANDLERS[args.cmd](ws, args)
    except SeclabError as exc:
        print(json.dumps({"error": str(exc)}, indent=2), file=sys.stderr)
        return 1
    code = result.pop("exit", 0) if isinstance(result, dict) else 0
    emit(result)
    return code


if __name__ == "__main__":
    sys.exit(main())
