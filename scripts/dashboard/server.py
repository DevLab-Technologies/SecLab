#!/usr/bin/env python3
"""Live, read-only status page for a SecLab scan.

Listens on 127.0.0.1 only and never writes to `.seclab/`. Every request
rebuilds the state from the workspace files; parsed files are kept in memory
and only read again when they change, so frequent polling stays cheap.

  /            the page
  /api/state   everything the page polls, as JSON
  /api/issues  one row per issue; read again when the version in the state changes
  /api/issue   ?id=<issue>: details, how to reproduce it and how to fix it
  /api/health  which project this dashboard serves (used to find a running one)

Usage: server.py [--root <project root>] [--port 5190] [--check]

Python 3.9+, standard library only.
"""
from __future__ import annotations

import argparse
import copy
import datetime as _dt
import errno
import hashlib
import http.client
import json
import os
import re
import shlex
import socket
import sys
import threading
from collections import Counter
from functools import lru_cache
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
from urllib.parse import parse_qs

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import seclab  # noqa: E402

APP_ID = "seclab-dashboard"
HOST = "127.0.0.1"
DEFAULT_PORT = 5190
LAST_PORT = 5199
PAGE = Path(__file__).with_name("index.html")


def _build_id() -> str:
    """Identifies the code this process runs: the plugin version and folder.
    Read once at import, so a server that outlives an update keeps its old id."""
    root = Path(__file__).resolve().parents[2]
    try:
        version = json.loads((root / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))["version"]
    except (OSError, ValueError, KeyError, TypeError):
        version = "unknown"
    return f"{version} {root}"


BUILD_ID = _build_id()

SEVERITY_RANK = {s: i for i, s in enumerate(seclab.SEVERITIES)}
UNCOVERED = ("blocked", "error")
RECENT_LIMIT = 20
BLOCKED_GROUPS = 15
BATCH_ROWS = 400
TREND_RUNS = 12
TEXT_LIMIT = 400
SCRUB_LIMIT = 4000
DETAIL_LIMIT = SCRUB_LIMIT + 200  # redaction can make a text a little longer


# ------------------------------------------------------------------- redaction

REDACTED = "[redacted]"

# Every repetition that can start anywhere in a word is bounded, so the time
# needed grows with the length of the text and not with its square.

# Shapes that are never legitimate in a status page, whatever the field.
_CREDENTIALS = [(re.compile(p, flags), repl) for p, flags, repl in (
    (r"-----BEGIN [A-Z ]{0,40}PRIVATE KEY-----.*?(?:-----END [A-Z ]{0,40}PRIVATE KEY-----|$)", re.S, REDACTED),
    (r"\beyJ[\w-]+(?:\.[\w-]*){0,4}", 0, REDACTED),
    (r"(?<=://)[^\s/@]+@", 0, REDACTED + "@"),
    (r"[\w.+%-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63})+", 0, REDACTED),
    (r"\b(?:sk|pk|rk|whsec|gh[pousr]|github_pat|glpat|xox[a-z]|shp[a-z]{2})[_-][\w-]{10,}|\bnpm_\w{30,}", 0, REDACTED),
    (r"\b(?:AKIA|ASIA)[A-Z0-9]{12,}|\bAIza[\w-]{20,}", 0, REDACTED),
)]
# Names of secrets, alone or at the end of a longer name such as DB_PASSWORD,
# accessToken or x-api-key. The short ones must be a word of their own, or
# "mapping" would count as a pin.
_SECRET_NAME = (r"(?:(?<![\w-])[\w-]{0,80}?(?:pass(?:word|wd|code|phrase)|secret|token|"
                r"(?:api|access|private|secret|encryption|signing)[_-]?key|authorization|cookie|"
                r"session[_-]?id|signature)|(?<![A-Za-z0-9])(?:pwd|otp|pin))")
_QUOTED = r"\"[^\"]*(?:\"|$)|'[^']*(?:'|$)|`[^`]*(?:`|$)"
# Words that continue a sentence after "takes no password:" and are no secret.
_PROSE = (r"(?:an?|the|this|that|these|it|its|is|are|was|no|not|none|null|only|with|without|and|or|but|so|in|on|at|by|"
          r"for|from|to|all|any|every|each|both|when|if)(?=[\s,;]|$)")
# Free text only: these would mangle identifiers such as endpoint names.
_FREE_TEXT = [(re.compile(p, re.I), repl) for p, repl in (
    (r"(authorization[\"']?\s*[:=]\s*[\"']?(?:(?:bearer|basic|digest|token)\s+)?)[^\s\"',;)]+", r"\1" + REDACTED),
    (r"(cookie[\"']?\s*:\s*[\"']?)[\w.-]+=[^\s;,\"']*(?:;\s*[\w.-]+(?:=[^\s;,\"']*)?)*", r"\1" + REDACTED),
    (r"\b(bearer|basic)\s+(?=[\w.~+/=-]*\d|[\w.~+/=-]{20})[\w.~+/=-]{8,}", r"\1 " + REDACTED),
    # name=value and name: value hide any value, "the token is x" only one with a digit.
    (r"(" + _SECRET_NAME + r")([\"']?\s*[=:]\s*)"
     r"(?!(?:(?:bearer|basic|digest|token)\s+)?\[redacted\]|" + _PROSE + r")"
     r"(?:" + _QUOTED + r"|[^\s,;)]+)", r"\1\2" + REDACTED),
    (r"(" + _SECRET_NAME + r")(\s+(?:is\s+|was\s+)?)"
     r"(?:" + _QUOTED + r"|(?![(\[])(?=[^\s,;)]*\d)[^\s,;)]{4,})", r"\1\2" + REDACTED),
    (r"\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b", REDACTED),
    (r"\b[0-9a-f]{32,}\b", REDACTED),
)]
_LONG_WORD = re.compile(r"[\w+/=~-]{20,}")
_WORD_PIECE = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+")
_PHONE = re.compile(r"(?<![\w.])(?:\+|00)?\(?\d(?:[\s().-]{0,2}\d){7,14}(?!\w)")
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}(?!\d)")
_IPV4 = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}")
_LINE_RANGE = re.compile(r"(\d{2,6})-(\d{2,6})")


def _phone(m: "re.Match[str]") -> str:
    """Redact unless the digits are a date, an IPv4 address or a line range."""
    text = m.group()
    digits = text.lstrip("(")
    if _IPV4.fullmatch(digits):
        return text
    if _DATE.match(digits):
        end = len(text) - len(digits) + 10
        return text[:end] + _PHONE.sub(_phone, text[end:])
    lines = _LINE_RANGE.fullmatch(digits)
    if lines and 0 <= int(lines.group(2)) - int(lines.group(1)) < 1000:
        return text
    return REDACTED


def _long_word(m: "re.Match[str]") -> str:
    """Redact random-looking strings. Paths and snake_case, kebab-case or
    camelCase names consist of words; in a random key the kind of character
    changes every few letters."""
    text = m.group()
    for name in text.split("/"):
        for part in re.split(r"[_-]", name) if len(name) >= 20 else ():
            if len(part) >= 16 and re.search(r"\d", part) and re.search(r"[A-Za-z]", part):
                return REDACTED
    pieces = _WORD_PIECE.findall(text)
    mixed = all(re.search(kind, text) for kind in ("[a-z]", "[A-Z]", "[0-9]"))
    if mixed and sum(map(len, pieces)) < 3.3 * len(pieces):
        return REDACTED
    return text


def scrub_id(value: Any) -> Optional[str]:
    """Redact credentials from an identifier (surface, check, batch)."""
    if value is None:
        return None
    text = str(value)
    for pattern, repl in _CREDENTIALS:
        text = pattern.sub(repl, text)
    return text


@lru_cache(maxsize=50000)
def scrub(text: Optional[str], limit: Optional[int] = None) -> Optional[str]:
    """Redact credentials and personal data from free text, then shorten it.
    Shortening comes last so that a cut can never hide half a secret."""
    if text is None:
        return None
    if len(text) > SCRUB_LIMIT:
        # Drop the word at the cut: half a secret may no longer look like one.
        text = re.sub(r"\S+\Z", "", text[:SCRUB_LIMIT]) + "..."
    text = scrub_id(text) or ""
    for pattern, repl in _FREE_TEXT:
        text = pattern.sub(repl, text)
    text = _LONG_WORD.sub(_long_word, text)
    text = _PHONE.sub(_phone, text)
    limit = limit or TEXT_LIMIT
    return text if len(text) <= limit else text[:limit - 3].rstrip() + "..."


def scrub_text(value: Any, limit: Optional[int] = None) -> Optional[str]:
    return None if value is None else scrub(value if isinstance(value, str) else json.dumps(value), limit)


_NORMALIZE = [(re.compile(p, flags), repl) for p, flags, repl in (
    (r"https?://\S+", re.I, "<url>"),
    (r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+/\S*", 0, "<request>"),
    (r"(?<![\w<])/[\w.{}:-]+(?:/[\w.{}:-]*)*", 0, "<path>"),
    (r"\b[A-Za-z_]\w*(?:\.[A-Za-z_]\w*){2,}", 0, "<name>"),
    (r"\"[^\"]*\"|`[^`]*`", 0, "<value>"),
    (r"\b\d{4}-\d{2}-\d{2}\b", 0, "<date>"),
    (r"\d+", 0, "N"),
    (r"\s+", 0, " "),
)]


@lru_cache(maxsize=50000)
def normalize_reason(reason: Optional[str]) -> str:
    """The part of a reason shared by cells blocked for the same cause:
    request paths, names, quoted values and numbers are replaced."""
    text = scrub(reason) or "no reason recorded"
    for pattern, repl in _NORMALIZE:
        text = pattern.sub(repl, text)
    text = text.strip(" .;:")
    return text if len(text) <= 160 else text[:160].rsplit(" ", 1)[0] + "..."


# ----------------------------------------------------------------- file reading

def parse_time(value: Any) -> Optional[_dt.datetime]:
    try:
        t = _dt.datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=_dt.timezone.utc)


class JsonFiles:
    """JSON files parsed once per change. When a file is missing or
    half-written, the last good content is returned and the path is listed in
    `stale` until it can be read again."""

    def __init__(self) -> None:
        self._cache: Dict[Path, Tuple[Any, Any]] = {}
        self.stale: Set[Path] = set()

    def load(self, path: Path, default: Any = None) -> Any:
        signature, data = self._cache.get(path, (None, default))
        try:
            st = path.stat()
            current = (st.st_mtime_ns, st.st_size, st.st_ino)
            if current != signature:
                parsed = json.loads(path.read_text(encoding="utf-8"))
                if not isinstance(parsed, dict):
                    raise ValueError("expected a JSON object")
                self._cache[path] = (current, parsed)
                data = parsed
        except (OSError, ValueError):
            if path in self._cache or path.exists():
                self.stale.add(path)
            return data
        self.stale.discard(path)
        return data

    def signature(self, path: Path) -> Any:
        return self._cache.get(path, (None, None))[0]


class JsonLines:
    """Tail of an append-only JSON-lines file: only complete new lines are
    read, and a file that was replaced or truncated is read from the start."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.inode: Optional[int] = None
        self.offset = 0
        self.reset()

    def reset(self) -> None:
        """Forget everything derived from the file."""

    def handle(self, raw: bytes) -> None:
        raise NotImplementedError

    def update(self) -> None:
        try:
            with self.path.open("rb") as fh:
                st = os.fstat(fh.fileno())
                if st.st_ino != self.inode or st.st_size < self.offset:
                    self.inode, self.offset = st.st_ino, 0
                    self.reset()
                if st.st_size == self.offset:
                    return
                fh.seek(self.offset)
                for raw in fh:
                    if not raw.endswith(b"\n"):
                        break  # still being written; read it next time
                    self.offset += len(raw)
                    self.handle(raw)
        except OSError:
            return


class Results(JsonLines):
    """results.jsonl of one run: the latest result per cell and the newest rows."""

    def reset(self) -> None:
        self.latest: Dict[Tuple[Any, Any], Dict[str, Any]] = {}
        self.recent: List[Dict[str, Any]] = []

    def handle(self, raw: bytes) -> None:
        try:
            r = json.loads(raw)
        except ValueError:
            return
        if isinstance(r, dict):
            row = {k: r.get(k) for k in ("surface", "check", "status", "severity", "at")}
            row["text"] = r.get("summary") or r.get("reason")
            self.latest[(row["surface"], row["check"])] = row
            self.recent = self.recent[1 - RECENT_LIMIT:] + [row]


# ---------------------------------------------------------------------- tokens
#
# Usage comes from the session transcripts. They can hold test credentials and
# personal data, so only the `usage` numbers, message ids, timestamps and the
# assignment sentence of the first prompt are kept; nothing else is stored,
# logged or served.

ASSIGNMENT = re.compile(r"SecLab assignment [^\n]{1,1000}? \(run ([^\s,]+), batch ([^\n]{1,200}?), stage (\w+)\)")
USAGE_FIELDS = (("input", "input_tokens"), ("cache_write", "cache_creation_input_tokens"),
                ("cache_read", "cache_read_input_tokens"), ("output", "output_tokens"))


class Transcript(JsonLines):
    """Token usage of one transcript, counted once per message id because a
    streamed message is written several times."""

    def __init__(self, path: Path, agent: bool) -> None:
        self.agent = agent
        super().__init__(path)

    def reset(self) -> None:
        self.usage: Dict[str, Tuple[int, ...]] = {}
        self.sums = [0] * len(USAGE_FIELDS)
        self.started: Optional[_dt.datetime] = None        # first usage record
        self.prompted: Optional[_dt.datetime] = None       # first prompt
        self.assignment: Optional[Tuple[str, ...]] = None  # () = not a SecLab agent

    def update_for(self, run_id: str) -> bool:
        """Read new lines if this agent works for `run_id`."""
        if self.assignment is None or self.assignment[:1] == (run_id,):
            self.update()
        return bool(self.assignment) and self.assignment[0] == run_id

    def handle(self, raw: bytes) -> None:
        first_prompt = self.agent and self.assignment is None and b'"user"' in raw
        if not first_prompt and b'"usage"' not in raw:
            return
        try:
            record = json.loads(raw)
        except ValueError:
            return
        message = record.get("message") if isinstance(record, dict) else None
        if not isinstance(message, dict):
            return
        if first_prompt and record.get("type") == "user":
            self.prompted = parse_time(record.get("timestamp"))
            content = message.get("content")
            if isinstance(content, list):
                content = " ".join(str(c.get("text") or "") for c in content if isinstance(c, dict))
            match = ASSIGNMENT.search(content if isinstance(content, str) else "")
            self.assignment = match.groups() if match else ()
            return
        usage = message.get("usage")
        if record.get("type") != "assistant" or not isinstance(usage, dict) or not message.get("id"):
            return
        if not self.agent and record.get("isSidechain"):
            return  # an agent's message, counted from its own transcript
        row = tuple(int(usage.get(key) or 0) for _, key in USAGE_FIELDS)
        previous = self.usage.get(message["id"])
        self.usage[message["id"]] = row
        for i, value in enumerate(row):
            self.sums[i] += value - (previous[i] if previous else 0)
        if self.started is None:
            self.started = parse_time(record.get("timestamp"))

    def totals(self) -> Dict[str, int]:
        return token_totals(self.sums)


def token_totals(sums: Any) -> Dict[str, int]:
    out = {name: sums[i] for i, (name, _) in enumerate(USAGE_FIELDS)}
    out["total"] = sum(sums)
    return out


def add_tokens(acc: Dict[str, int], tokens: Dict[str, int]) -> None:
    for k, v in tokens.items():
        acc[k] = acc.get(k, 0) + v


def default_projects_dir(root: Path) -> Path:
    base = Path(os.environ.get("CLAUDE_CONFIG_DIR") or Path.home() / ".claude")
    return base / "projects" / re.sub(r"[^A-Za-z0-9]", "-", str(root))


class TokenUsage:
    def __init__(self, projects_dir: Path, files: JsonFiles) -> None:
        self.dir = projects_dir
        self.files = files
        self._transcripts: Dict[Path, Transcript] = {}

    def _transcript(self, path: Path, agent: bool) -> Transcript:
        if path not in self._transcripts:
            self._transcripts[path] = Transcript(path, agent)
        return self._transcripts[path]

    def _agents(self, run_id: str, created_at: Any, batches: Dict[str, Any]) -> List[Dict[str, Any]]:
        pass_started = parse_time(created_at)
        agents = []
        for path in self.dir.glob("*/subagents/agent-*.jsonl"):
            t = self._transcript(path, agent=True)
            if not t.update_for(run_id):
                continue
            _, batch_id, stage = t.assignment
            began = t.started or t.prompted
            current = not (pass_started and began) or began >= pass_started
            # Batch ids are reused by the next pass. Only harness and exclusive
            # ids name their app, so other batches of earlier passes have none.
            app = (batches.get(batch_id) or {}).get("app") if current else None
            if app is None and batch_id[:2] in ("h-", "x-"):
                app = batch_id[2:]
            meta = self.files.load(path.with_name(path.stem + ".meta.json"), {})
            agents.append({"batch": batch_id, "stage": stage, "app": app, "current": current,
                           "session": path.parent.parent.name, "finished": bool(meta.get("finished")),
                           "began": began, "running": False, "tokens": t.totals()})
        self._mark_running(agents, batches)
        return agents

    @staticmethod
    def _mark_running(agents: List[Dict[str, Any]], batches: Dict[str, Any]) -> None:
        """An agent lost with its session never gets `finished`, so it only
        counts as running while the scheduler has its stage claimed, and only
        the newest agent of a claim does."""
        newest: Dict[Tuple[str, str], Dict[str, Any]] = {}
        floor = _dt.datetime.min.replace(tzinfo=_dt.timezone.utc)
        for a in agents:
            stage = ((batches.get(a["batch"]) or {}).get("stages") or {}).get(a["stage"]) or {}
            if a["current"] and not a["finished"] and stage.get("status") == "running":
                key = (a["batch"], a["stage"])
                if key not in newest or (a["began"] or floor) > (newest[key]["began"] or floor):
                    newest[key] = a
        for a in newest.values():
            a["running"] = True

    def _orchestrator(self, sessions: Set[str]) -> Dict[str, int]:
        # A resumed session starts with a copy of the earlier messages, so
        # message ids are also counted once across sessions.
        merged: Dict[str, Tuple[int, ...]] = {}
        for session in sorted(sessions):
            t = self._transcript(self.dir / f"{session}.jsonl", agent=False)
            t.update()
            merged.update(t.usage)
        return token_totals([sum(col) for col in zip(*merged.values())] or [0] * len(USAGE_FIELDS))

    def build(self, run_id: Optional[str], created_at: Any, batches: Dict[str, Any]) -> Dict[str, Any]:
        if not run_id:
            return {"available": False, "reason": "No scan run yet."}
        if not self.dir.is_dir():
            return {"available": False, "reason": "No session transcripts found for this project."}
        agents = self._agents(run_id, created_at, batches)
        orchestrator = self._orchestrator({a["session"] for a in agents})

        zero = token_totals([0] * len(USAGE_FIELDS))
        total, by_pass = dict(zero), {"current": dict(zero), "earlier": dict(zero)}
        by_stage: Dict[str, Any] = {}
        by_app: Dict[str, Dict[str, int]] = {}
        by_batch: Dict[Tuple[bool, str], Dict[str, Any]] = {}
        for a in agents:
            tokens = a["tokens"]
            pass_name = "current" if a["current"] else "earlier"
            add_tokens(total, tokens)
            add_tokens(by_pass[pass_name], tokens)
            add_tokens(by_app.setdefault(a["app"] or "unknown (earlier pass)", dict(zero)), tokens)
            stage = by_stage.setdefault(a["stage"], {"runs": 0, "tokens": dict(zero)})
            stage["runs"] += 1
            add_tokens(stage["tokens"], tokens)
            row = by_batch.setdefault((a["current"], a["batch"]), {
                "batch": a["batch"], "pass": pass_name, "app": a["app"], "runs": 0, "running": False,
                "stages": {}, "total": 0, "output": 0})
            row["runs"] += 1
            row["running"] = row["running"] or a["running"]
            row["stages"][a["stage"]] = row["stages"].get(a["stage"], 0) + tokens["total"]
            row["total"] += tokens["total"]
            row["output"] += tokens["output"]
        for stage in by_stage.values():
            stage["average"] = round(stage["tokens"]["total"] / stage["runs"])

        rows = sorted(by_batch.values(), key=lambda b: (-b["total"], b["batch"]))
        projection = self._projection(agents, batches)
        return {
            "available": True, "agents": total, "orchestrator": orchestrator,
            "scan_total": total["total"] + orchestrator["total"],
            "output": total["output"] + orchestrator["output"],
            "passes": by_pass, "runs": len(agents), "running": sum(a["running"] for a in agents),
            "by_stage": by_stage, "by_app": by_app, "projection": projection,
            "projected": sum(p["projected"] or 0 for p in projection.values()),
            "batches": rows[:BATCH_ROWS], "batch_count": len(rows),
        }

    @staticmethod
    def _projection(agents: List[Dict[str, Any]], batches: Dict[str, Any]) -> Dict[str, Any]:
        """Average finished agent run per stage (of this pass when there is
        one) times the stages that have not started."""
        pending = Counter(name for b in batches.values() for name, s in (b.get("stages") or {}).items()
                          if s.get("status") == "pending")
        out = {}
        for stage, count in pending.items():
            finished = [a for a in agents if a["stage"] == stage and a["finished"]]
            sample = [a for a in finished if a["current"]] or finished
            average = round(sum(a["tokens"]["total"] for a in sample) / len(sample)) if sample else None
            out[stage] = {"pending": count, "average": average,
                          "projected": None if average is None else average * count}
        return out


# ----------------------------------------------------------------------- state

class CachedWorkspace(seclab.Workspace):
    """Workspace whose large files come from the change-aware cache, so the
    engine's own coverage code can run on every change of a live scan."""

    def __init__(self, root: Path, files: JsonFiles) -> None:
        super().__init__(root)
        self.files = files

    def state(self) -> Dict[str, Any]:
        return self.files.load(self.state_path, {})

    def inventory(self) -> Dict[str, Any]:
        return self.files.load(self.inventory_path, {"surfaces": {}})

    def ledger(self) -> Dict[str, Any]:
        return self.files.load(self.ledger_path, {"cells": {}})

    def findings(self) -> Dict[str, Any]:
        return self.files.load(self.findings_path, {"findings": {}})


# ---------------------------------------------------------------------- issues

ISSUE_ID = re.compile(r"F-[0-9a-f]{10}")
_PYTEST_ID = re.compile(r"[^\s,;:]+\.py(?:::[^\s,;:]+)*")
_FLOW_FILE = re.compile(r"[^\s,;:]+\.ya?ml")
# Between two entries of a list written as one text: ";", or "," before a path.
_LIST_SEPARATOR = re.compile(r"\s*;\s*|\s*,\s+(?=[^\s,;]*/)")


def severity_counts(findings: Any) -> Dict[str, int]:
    counts = Counter(f.get("severity") for f in findings)
    return {s: counts[s] for s in seclab.SEVERITIES}


def issue_trend(findings: Dict[str, Any], runs: List[Tuple[str, Any]]) -> List[Dict[str, Any]]:
    """Open issues per severity at the end of each run, replayed from the
    history of the findings. `runs` holds (id, start time), oldest first."""
    if not runs:
        return []
    position = {run_id: i for i, (run_id, _) in enumerate(runs)}
    started = [parse_time(at) for _, at in runs]

    def run_of(event: Dict[str, Any]) -> int:
        if event.get("run") in position:
            return position[event["run"]]
        at = parse_time(event.get("at"))  # accepting a risk belongs to no run
        return max((i for i, t in enumerate(started) if at and t and t <= at), default=0)

    totals = [Counter() for _ in runs]
    opened, closed = [0] * len(runs), [0] * len(runs)
    last = len(runs) - 1
    for f in findings.values():
        after: Dict[int, bool] = {}
        for event in f.get("history") or []:
            after[run_of(event)] = event.get("event") in ("opened", "regressed")
        # The status decides for the newest run: a risk acceptance can be undone by hand.
        after[last] = f["status"] in seclab.OPEN_FINDINGS
        is_open = False
        for i in range(len(runs)):
            was_open, is_open = is_open, after.get(i, is_open)
            totals[i][f.get("severity")] += is_open
            opened[i] += is_open and not was_open
            closed[i] += was_open and not is_open
    return [{"run": run_id, "started_at": at, "severity": {s: totals[i][s] for s in seclab.SEVERITIES},
             "open": sum(totals[i].values()), "opened": opened[i], "closed": closed[i]}
            for i, (run_id, at) in enumerate(runs)][-TREND_RUNS:]


def as_list(value: Any) -> List[str]:
    """Evidence is recorded as a list or as one text naming several files."""
    entries = _LIST_SEPARATOR.split(value) if isinstance(value, str) else value or []
    return [str(e).strip() for e in entries if str(e).strip()]


def test_commands(test_file: str, app: Optional[str], base_url: Optional[str]) -> List[str]:
    """Shell commands that run one recorded test again, or none if the runner
    cannot be told from the file: JavaScript projects differ too much."""
    if _PYTEST_ID.fullmatch(test_file):
        run = f"pytest {shlex.quote(test_file)}"
    elif _FLOW_FILE.fullmatch(test_file):
        run = f"maestro test {shlex.quote(test_file)}"
    else:
        return []
    if not (app and base_url):
        return [run]
    name = re.sub(r"[^A-Z0-9]", "_", app.upper())
    return [f"export SECLAB_BASE_URL_{name}={shlex.quote(base_url)}", run]


class Dashboard:
    """Builds the state served to the page. Read-only."""

    def __init__(self, root: Path, projects_dir: Optional[Path] = None) -> None:
        self.files = JsonFiles()
        self.ws = CachedWorkspace(Path(root), self.files)
        self.tokens = TokenUsage(projects_dir or default_projects_dir(self.ws.root), self.files)
        self._lock = threading.Lock()
        self._results: Optional[Results] = None
        self._coverage_key: Any = None
        self._issues_key: Any = None
        self._good: Dict[str, Any] = {}

    def state(self) -> Dict[str, Any]:
        with self._lock:
            degraded: List[str] = []
            run_id, run = self._part("run", degraded, self._run, (None, {}))
            batches_doc = self._part("batches", degraded, lambda: self._batches_doc(run_id), {})
            batches = batches_doc.get("batches") or {}
            state = {
                "project": self.ws.root.name,
                "generated_at": _dt.datetime.now(_dt.timezone.utc).isoformat(),
                "run": run,
                "batches": self._part("batch rows", degraded, lambda: self._batches(batches_doc), None),
                "coverage": self._part("coverage", degraded, self._coverage, None),
                "issues": self._issues_part(degraded)["summary"],
                "results": self._part("results", degraded, lambda: self._run_results(run_id), None),
                "tokens": self._part("tokens", degraded, lambda: self.tokens.build(
                    run_id, batches_doc.get("created_at"), batches), None),
            }
            state["stale"] = sorted({p.name for p in self.files.stale} | set(degraded))
            return state

    def issues(self) -> Dict[str, Any]:
        """One row per issue, with the version the state announces."""
        with self._lock:
            part = self._issues_part([])
            return {"version": (part["summary"] or {}).get("version"), "rows": part["rows"]}

    def issue(self, issue_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            finding = self._issues_part([])["findings"].get(issue_id)
            return self._issue_detail(finding) if finding else None

    def _part(self, name: str, degraded: List[str], build: Callable[[], Any], default: Any) -> Any:
        """One section of the state. If its files are unusable right now, the
        section keeps its last good value and the others stay live."""
        try:
            value = build()
        except (seclab.SeclabError, OSError, ValueError, KeyError, TypeError, AttributeError):
            degraded.append(name)
            return self._good.get(name, default)
        self._good[name] = value
        return value

    def _run(self) -> Tuple[Optional[str], Dict[str, Any]]:
        run_id = self.ws.state().get("active_run")
        if not run_id:
            try:
                run_id = max((p.parent.name for p in self.ws.runs_dir.glob("*/run.json")), default=None)
            except OSError:
                run_id = None
        if not run_id:
            return None, {}
        run = self.files.load(self.ws.run_dir(run_id) / "run.json", {})
        phases = run.get("phases") or {}
        return run_id, {
            "id": run_id, "mode": run.get("mode"), "status": run.get("status"),
            "started_at": run.get("started_at"), "finished_at": run.get("finished_at"),
            "phases": [{"name": p, "status": (phases.get(p) or {}).get("status") or "pending"}
                       for p in seclab.PHASES]}

    def _batches_doc(self, run_id: Optional[str]) -> Dict[str, Any]:
        return self.files.load(self.ws.run_dir(run_id) / "batches.json", {}) if run_id else {}

    def _batches(self, doc: Dict[str, Any]) -> Dict[str, Any]:
        now = _dt.datetime.now(_dt.timezone.utc)
        batches = doc.get("batches") or {}
        stage_counts: Dict[str, Counter] = {}
        apps: Dict[str, Dict[str, int]] = {}
        rows, running, failed = [], [], []
        for bid in doc.get("order") or sorted(batches):
            b = batches.get(bid)
            if not b:
                continue
            stages = {s: b["stages"][s] for s in seclab.batch_stage_order(b)}
            finished = all(s["status"] == "done" for s in stages.values())
            app = apps.setdefault(b.get("app") or "-", {"batches": 0, "batches_done": 0})
            app["batches"] += 1
            app["batches_done"] += finished
            rows.append({"id": bid, "app": b.get("app"), "cells": len(b.get("items") or []), "done": finished,
                         "stages": {s: info["status"] for s, info in stages.items()}})
            for stage, info in stages.items():
                stage_counts.setdefault(stage, Counter())[info["status"]] += 1
                if info["status"] == "running":
                    since = parse_time(info.get("at"))
                    surfaces = b.get("surfaces") or []
                    running.append({
                        "batch": bid, "stage": stage, "app": b.get("app"),
                        "seconds": max(0, int((now - since).total_seconds())) if since else None,
                        "surfaces": [scrub_id(s) for s in surfaces[:5]], "surface_count": len(surfaces)})
                elif info["status"] == "failed":
                    failed.append({"batch": bid, "stage": stage, "app": b.get("app"),
                                   "note": scrub_text(info.get("note"))})
        running.sort(key=lambda r: -(r["seconds"] or 0))
        return {"generation": doc.get("generation"), "created_at": doc.get("created_at"),
                "total": len(rows), "done": sum(r["done"] for r in rows), "rows": rows, "apps": apps,
                "stages": {s: dict(stage_counts[s]) for s in seclab.STAGES if s in stage_counts},
                "running": running, "failed": failed}

    def _coverage(self) -> Dict[str, Any]:
        """Totals from the engine's compute_coverage, so they always equal
        `seclab.py coverage`, plus the breakdowns only the page needs."""
        inputs = (self.ws.ledger_path, self.ws.inventory_path, self.ws.sast_path, self.ws.dir / "checks.local.json")
        for path in inputs:
            self.files.load(path)
        key = tuple(self.files.signature(p) for p in inputs)
        if key == self._coverage_key:
            return self._good["coverage"]

        cov = seclab.compute_coverage(self.ws)
        surfaces = seclab.active_surfaces(self.ws)
        catalog = seclab.catalog_with_extras(self.ws)
        cells = self.ws.ledger().get("cells", {})
        gaps = {(g["surface"], g["check"]): g["state"] for g in cov["gaps"]}
        apps: Dict[str, Dict[str, Any]] = {}
        retry: Counter = Counter()
        reasons: Dict[str, Dict[str, Any]] = {}
        applicable: Dict[Any, List[str]] = {}
        for sid, surface in surfaces.items():
            app = apps.setdefault(surface.get("app") or "-", {"total": 0, "covered": 0, "states": Counter(),
                                                             "statuses": Counter()})
            shape = (surface["kind"], tuple(surface.get("tags") or ()))
            if shape not in applicable:
                applicable[shape] = [c["id"] for c in seclab.applicable_checks(surface, catalog)]
            for check in applicable[shape]:
                state = gaps.get((sid, check), "current")
                app["total"] += 1
                app["covered"] += state == "current"
                app["states"][state] += 1
                if state not in ("current", "retry"):
                    continue
                cell = cells[seclab.cell_key(sid, check)]
                app["statuses"][cell["status"]] += 1
                if state == "retry":
                    retry[cell["status"]] += 1
                if cell["status"] == "blocked":
                    label = normalize_reason(cell.get("reason"))
                    group = reasons.setdefault(label.lower(), {
                        "reason": label, "count": 0, "apps": set(), "example": scrub_text(cell.get("reason"))})
                    group["count"] += 1
                    group["apps"].add(surface.get("app") or "-")
        for app in apps.values():
            app["percent"] = round(100.0 * app["covered"] / app["total"], 2) if app["total"] else 0.0
        groups = sorted(reasons.values(), key=lambda g: (-g["count"], g["reason"]))
        result = {
            **{k: cov[k] for k in ("percent", "total_cells", "covered_cells", "by_state", "by_status", "surfaces")},
            "retry_by_status": {s: retry[s] for s in UNCOVERED},
            "apps": dict(sorted(apps.items(), key=lambda kv: -kv[1]["total"])),
            "blocked": [{**g, "apps": sorted(g["apps"])} for g in groups[:BLOCKED_GROUPS]],
            "blocked_groups": len(groups),
        }
        self._coverage_key = key
        self._good["coverage"] = result
        return result

    def _issues_part(self, degraded: List[str]) -> Dict[str, Any]:
        return self._part("issues", degraded, self._issues, {"summary": None, "rows": [], "findings": {}})

    def _issues(self) -> Dict[str, Any]:
        """The findings as the next `findings sync` would write them, so the
        failures of a running scan show up as soon as they are recorded."""
        inputs = (self.ws.findings_path, self.ws.ledger_path, self.ws.inventory_path,
                  self.ws.dir / "checks.local.json")
        for path in inputs:
            self.files.load(path)
        run_ids = sorted(p.parent.name for p in self.ws.runs_dir.glob("*/run.json"))
        key = (tuple(self.files.signature(p) for p in inputs), tuple(run_ids))
        if key == self._issues_key:
            return self._good["issues"]

        findings = copy.deepcopy(self.ws.findings().get("findings", {}))
        synced = {fid: f["status"] for fid, f in findings.items()}
        surfaces = self.ws.inventory().get("surfaces", {})
        seclab.reconcile_findings(findings, surfaces, self.ws.ledger().get("cells", {}),
                                  run_ids[-1] if run_ids else None)
        titles = {c["id"]: c.get("title") for c in seclab.catalog_with_extras(self.ws)["checks"]}
        rows = []
        for fid, f in findings.items():
            f["synced"] = synced.get(fid) == f["status"]
            rows.append({"id": fid, "severity": f.get("severity"), "status": f["status"],
                         "check": scrub_id(f["check"]), "title": titles.get(f["check"]),
                         "surface": scrub_id(f["surface"]), "app": surfaces.get(f["surface"], {}).get("app"),
                         "summary": scrub_text(f.get("summary"))})
        rows.sort(key=lambda r: (SEVERITY_RANK.get(r["severity"], 9), r["check"], r["surface"]))
        runs = [(i, self.files.load(self.ws.run_dir(i) / "run.json", {}).get("started_at")) for i in run_ids]
        result = {
            "summary": {
                "version": hashlib.sha256(repr(key).encode()).hexdigest()[:16],
                "open": severity_counts(f for f in findings.values() if f["status"] in seclab.OPEN_FINDINGS),
                "by_status": dict(Counter(f["status"] for f in findings.values())),
                "trend": issue_trend(findings, runs),
            },
            "rows": rows, "findings": findings,
        }
        self._issues_key = key
        self._good["issues"] = result
        return result

    def _issue_detail(self, f: Dict[str, Any]) -> Dict[str, Any]:
        surface = self.ws.inventory().get("surfaces", {}).get(f["surface"], {})
        cell = self.ws.ledger().get("cells", {}).get(seclab.cell_key(f["surface"], f["check"])) or {}
        check = next((c for c in seclab.catalog_with_extras(self.ws)["checks"] if c["id"] == f["check"]), {})
        guidance = seclab.check_guidance({**check, "id": f["check"]})
        config = self.files.load(self.ws.config_path, {})
        base_url = next((a.get("base_url") for a in config.get("apps") or []
                         if a.get("name") == surface.get("app")), None)
        test_file = scrub_id(f.get("test_file"))
        verdicts = {t.get("id"): t for t in cell.get("sast_triage") or [] if t.get("verdict") == "confirmed"}
        hits = [h for h in self.files.load(self.ws.sast_path, {}).get("hits") or [] if h.get("id") in verdicts]

        def steps(field: str) -> Dict[str, Any]:
            own = seclab.step_list(f.get(field))
            return {"specific": bool(own),
                    "steps": [scrub_text(s, DETAIL_LIMIT) for s in own or guidance[field]]}

        return {
            "id": f["id"], "severity": f.get("severity"), "status": f["status"], "synced": f["synced"],
            "check": scrub_id(f["check"]), "title": check.get("title"),
            "refs": [*check.get("cwe", []), *check.get("refs", [])],
            "surface": scrub_id(f["surface"]), "app": surface.get("app"),
            "source_files": [scrub_id(p) for p in surface.get("source_files") or []],
            "summary": scrub_text(f.get("summary"), DETAIL_LIMIT),
            "first_seen": f.get("first_seen"), "last_seen": f.get("last_seen"),
            "code_changed": bool(cell and surface.get("hash") and cell.get("surface_hash") != surface["hash"]),
            "evidence": [scrub_text(e) if " " in e else scrub_id(e) for e in as_list(f.get("evidence"))],
            "reproduce": steps("reproduce"), "fix": steps("fix"),
            "test": {"name": test_file,
                     "commands": test_commands(test_file, surface.get("app"), scrub_id(base_url))} if test_file else None,
            "static_hits": [{"rule": h.get("rule"), "location": f"{scrub_id(h.get('file'))}:{h.get('line')}",
                             "message": scrub_text(h.get("message"), DETAIL_LIMIT),
                             "reason": scrub_text(verdicts[h["id"]].get("reason"), DETAIL_LIMIT)} for h in hits],
            "history": [{"at": e.get("at"), "event": e.get("event"), "run": e.get("run"),
                         "reason": scrub_text(e.get("reason"))} for e in f.get("history") or []],
        }

    def _run_results(self, run_id: Optional[str]) -> Optional[Dict[str, Any]]:
        if not run_id:
            return None
        path = self.ws.run_dir(run_id) / "results.jsonl"
        if self._results is None or self._results.path != path:
            self._results = Results(path)
        self._results.update()
        latest = self._results.latest
        return {"cells": len(latest), "statuses": dict(Counter(str(r["status"]) for r in latest.values())),
                "recent": [public_result(r) for r in reversed(self._results.recent)]}


def public_result(r: Dict[str, Any]) -> Dict[str, Any]:
    return {"surface": scrub_id(r["surface"]), "check": scrub_id(r["check"]), "status": r["status"],
            "severity": r["severity"], "summary": scrub_text(r["text"]), "at": r["at"],
            "issue": seclab.finding_id(r["surface"], r["check"]) if r["status"] == "fail" else None}


# ---------------------------------------------------------------------- server

class Handler(BaseHTTPRequestHandler):
    server: "DashboardServer"

    def do_GET(self) -> None:
        # A web page can point its own domain at 127.0.0.1; its requests then
        # carry that domain in Host and must not get the scan state.
        host = (self.headers.get("Host") or "").rsplit(":", 1)[0]
        if host not in (HOST, "localhost"):
            self.send_error(403)
            return
        path, _, query = self.path.partition("?")
        if path in ("/", "/index.html"):
            self._send(PAGE.read_bytes(), "text/html; charset=utf-8")
        elif path == "/api/state":
            self._send_json(self.server.dashboard.state())
        elif path == "/api/issues":
            self._send_json(self.server.dashboard.issues())
        elif path == "/api/issue":
            issue_id = (parse_qs(query).get("id") or [""])[0]
            issue = self.server.dashboard.issue(issue_id) if ISSUE_ID.fullmatch(issue_id) else None
            if issue:
                self._send_json(issue)
            else:
                self.send_error(404)
        elif path == "/api/health":
            self._send_json({"app": APP_ID, "root": str(self.server.dashboard.ws.root),
                             "build": BUILD_ID, "pid": os.getpid()})
        else:
            self.send_error(404)

    def _send_json(self, data: Any) -> None:
        self._send(json.dumps(data).encode("utf-8"), "application/json")

    def _send(self, body: bytes, content_type: str) -> None:
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
                         "img-src data:; connect-src 'self'; base-uri 'none'; form-action 'none'")
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass  # the page was closed while the answer was on its way

    def log_message(self, *args: Any) -> None:
        pass


class DashboardServer(ThreadingHTTPServer):
    daemon_threads = True
    # A second server must fail on a busy port instead of sharing it.
    allow_reuse_port = False
    allow_reuse_address = os.name != "nt"

    def __init__(self, dashboard: Dashboard, port: int, host: str = HOST) -> None:
        if host != HOST:
            raise ValueError(f"The dashboard only listens on {HOST}, not {host!r}")
        self.dashboard = dashboard
        super().__init__((host, port), Handler)


def port_answers(port: int) -> bool:
    """Whether something accepts connections on this port. Binding alone does
    not tell: macOS lets 127.0.0.1 be bound next to a server listening on all
    addresses, which would then lose its local traffic."""
    try:
        with socket.create_connection((HOST, port), timeout=1):
            return True
    except socket.timeout:
        return True  # held by something that is too busy to accept
    except OSError:
        return False


def bind(dashboard: Dashboard, port: int) -> DashboardServer:
    """Listen on `port`, or on the next free one up to LAST_PORT."""
    for candidate in range(port, max(port, LAST_PORT) + 1):
        if candidate and port_answers(candidate):
            continue
        try:
            return DashboardServer(dashboard, candidate)
        except OSError as exc:
            if exc.errno != errno.EADDRINUSE:
                raise
    raise OSError(errno.EADDRINUSE, f"no free port from {port} to {max(port, LAST_PORT)}")


def find_running(root: Path, port: int) -> Tuple[Optional[str], List[str]]:
    """The URL of a dashboard that serves this project with this code, and
    descriptions of those that still run another version of it."""
    outdated = []
    for candidate in sorted({port, *range(DEFAULT_PORT, LAST_PORT + 1)}):
        conn = http.client.HTTPConnection(HOST, candidate, timeout=1)
        try:
            conn.request("GET", "/api/health")
            health = json.loads(conn.getresponse().read(4096))
        except (OSError, ValueError, http.client.HTTPException):
            continue
        finally:
            conn.close()
        if isinstance(health, dict) and health.get("app") == APP_ID and health.get("root") == str(root):
            url = f"http://{HOST}:{candidate}"
            if health.get("build") == BUILD_ID:
                return url, outdated
            outdated.append(f"{url} (process {health.get('pid') or 'unknown'})")
    return None, outdated


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Live, read-only status page for a SecLab scan.")
    parser.add_argument("--root", default=".", help="project root (default: current directory)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT,
                        help=f"port to listen on; if busy, the next free one up to {LAST_PORT} (default: {DEFAULT_PORT})")
    parser.add_argument("--check", action="store_true",
                        help="print the URL if this project's dashboard is running (exit 0), else exit 1")
    args = parser.parse_args(argv)
    dashboard = Dashboard(Path(args.root))
    running, outdated = find_running(dashboard.ws.root, args.port)
    for other in outdated:
        print(f"Another version of this dashboard runs on {other}; stop it.", file=sys.stderr)
    if args.check:
        print(running or "not running")
        return 0 if running else 1
    if running:
        print(f"SecLab dashboard already running on {running}", flush=True)
        return 0
    if not dashboard.ws.config_path.exists():
        print(f"No SecLab workspace at {dashboard.ws.dir}. Run /seclab:init first.", file=sys.stderr)
        return 1
    try:
        server = bind(dashboard, args.port)
    except (OSError, OverflowError) as exc:
        print(f"Cannot start the dashboard: {exc}", file=sys.stderr)
        return 1
    print(f"SecLab dashboard on http://{HOST}:{server.server_address[1]}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
