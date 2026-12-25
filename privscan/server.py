"""Local web UI backend (`privscan ui`).

Serves saved reports from a directory, scan history, live scan progress (Server-Sent
Events) and the static UI bundle. Designed for loopback use only:

* binds 127.0.0.1 by default and refuses non-loopback binds unless explicitly allowed;
* rejects requests whose ``Host`` header is not a trusted loopback name (DNS-rebinding guard);
* rejects state-changing requests carrying a foreign ``Origin`` (cross-site request guard);
* redaction model: raw evidence stays local, exports are redacted. The UI views a report as it
  was saved (raw scan JSON shows raw values; ``?redact=true`` / the UI toggle returns a redacted
  copy; files saved redacted are always served redacted). Every export endpoint (HTML, bundle,
  disclosures, CSV, SARIF, JSON) redacts by default; an unredacted export (``?redact=false``) is
  refused with 403 unless the server was started with ``--allow-raw``.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import tempfile
import shutil
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from importlib import resources
from pathlib import Path
from typing import Any, AsyncIterator, Literal
from urllib.parse import urlsplit

import orjson
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, field_validator

from . import __version__
from .identity import host_of
from .models import Finding, ScanReport, ScanSettings
from .bounty import load_program
from .engine import ScanError
from .pipeline import prepare, run_scan
from .reporter import enforce_redaction, finding_markdown, to_json, to_sarif, write_outputs
from .redaction import redact_report, sanitize_export_text, sanitize_obj
from .reports.bundle import build_bundle_bytes
from .reports.csv_export import findings_to_csv, vendors_to_csv
from .reports.disclosure import build_disclosure_pack, disclosure_pack_zip_bytes
from .reports.graph import chain_graph
from .reports.html import to_html

log = logging.getLogger("privscan.server")

REPORT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,120}$")
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "[::1]"})


def default_ui_dir() -> Path | None:
    try:
        p = Path(str(resources.files("privscan").joinpath("ui_dist")))
    except (ModuleNotFoundError, FileNotFoundError):
        return None
    return p if (p / "index.html").is_file() else None


# --------------------------------------------------------------------------- reports


class ReportStore:
    def __init__(self, directory: Path, allow_raw: bool = False) -> None:
        #: permits *exports* with raw evidence (?redact=false); viewing is unaffected.
        self.dir = directory
        self.allow_raw = allow_raw
        self._cache: dict[str, tuple[float, ScanReport]] = {}

    def path(self, rid: str) -> Path:
        if not REPORT_ID_RE.match(rid):
            raise HTTPException(404, "unknown report")
        p = (self.dir / f"{rid}.json").resolve()
        if p.parent != self.dir.resolve() or not p.is_file():
            raise HTTPException(404, "unknown report")
        return p

    def load(self, rid: str) -> ScanReport:
        p = self.path(rid)
        mtime = p.stat().st_mtime
        hit = self._cache.get(rid)
        if hit and hit[0] == mtime:
            return hit[1]
        try:
            report = ScanReport.model_validate_json(p.read_bytes())
        except ValueError as exc:
            raise HTTPException(422, f"invalid report file: {exc.__class__.__name__}") from exc
        self._cache[rid] = (mtime, report)
        return report

    def served(self, rid: str, redact: bool = False) -> tuple[ScanReport, bool]:
        """Return the report without mutating the file on disk.

        * Local UI inspection defaults to ``redact=False`` (displays raw local evidence
          if the stored file itself is unredacted).
        * Passing ``redact=True`` returns a pure redacted copy.
        * Already-redacted files always return ``served_redacted=True``.
        """
        report = self.load(rid)
        if report.redacted:
            return enforce_redaction(report), True
        if redact:
            return redact_report(report), True
        return report, False

    def ids(self) -> list[str]:
        if not self.dir.is_dir():
            return []
        return sorted((p.stem for p in self.dir.glob("*.json") if REPORT_ID_RE.match(p.stem)), reverse=True)

    def summary(self, rid: str) -> dict[str, Any] | None:
        try:
            r, redacted = self.served(rid)
        except HTTPException:
            return None
        sc = r.scorecard
        return {
            "id": rid,
            "target_url": r.target_url,
            "mode": r.mode,
            "started_at": r.started_at.isoformat(),
            "finished_at": r.finished_at.isoformat(),
            "grade": sc.grade if sc else None,
            "score": sc.score if sc else None,
            "tier_counts": sc.tier_counts if sc else {},
            "findings": len(r.findings),
            "pages": len(r.pages_visited),
            "phases": [p.value for p in r.phases_run],
            "consent_verdict": r.consent_diff.verdict if r.consent_diff else None,
            "gpc_verdict": r.matrix.gpc_verdict if r.matrix else None,
            "redacted": redacted,
            "errors": len(r.errors),
        }


# --------------------------------------------------------------------------- scans


ARTIFACT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,120}$")


class ArtifactDir:
    """A flat directory of named files the UI may select by *name* only (no paths, no traversal)."""

    def __init__(self, directory: Path, suffixes: tuple[str, ...]) -> None:
        self.dir = directory
        self.suffixes = suffixes

    def files(self) -> list[Path]:
        if not self.dir.is_dir():
            return []
        root = self.dir.resolve()
        # Same rules as resolve(): regular files whose real path is inside the directory, so a
        # symlink can never make the listing read (or describe) a file elsewhere on disk.
        return sorted(p for p in self.dir.iterdir()
                      if p.suffix.lower() in self.suffixes and ARTIFACT_NAME_RE.match(p.name)
                      and p.resolve().parent == root and p.resolve().is_file())

    def resolve(self, name: str) -> Path:
        if not ARTIFACT_NAME_RE.match(name) or Path(name).suffix.lower() not in self.suffixes:
            raise HTTPException(422, f"invalid file name {name!r}")
        p = (self.dir / name).resolve()
        if p.parent != self.dir.resolve() or not p.is_file():
            raise HTTPException(422, f"{name!r} not found in {self.dir}")
        return p


def _write_private(path: Path, content: str) -> Path:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(content)
    return path


def describe_program(path: Path) -> dict[str, Any]:
    out: dict[str, Any] = {"file": path.name}
    try:
        spec = load_program(path)
    except Exception as exc:  # shown in the UI so the user can fix the file
        out["error"] = f"{exc.__class__.__name__}: {str(exc).splitlines()[0][:300]}"
        return out
    out.update(name=spec.name, platform=spec.platform, in_scope=spec.scope.in_, out_of_scope=spec.scope.out,
               rate_limit_rps=spec.rate_limit_rps, header_names=sorted(spec.headers),
               exclude_preset=spec.exclude_preset, allow_form_submit=spec.allow_form_submit,
               min_confidence=spec.min_confidence.value, min_severity=spec.min_severity.value)
    return out


def describe_auth_state(path: Path) -> dict[str, Any]:
    """Metadata only - cookie and storage *values* are never returned."""
    out: dict[str, Any] = {"file": path.name, "modified": path.stat().st_mtime,
                           "insecure_permissions": bool(path.stat().st_mode & 0o077)}
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
        cookies = state.get("cookies") or []
        origins = state.get("origins") or []
    except (OSError, ValueError, AttributeError) as exc:
        out["error"] = f"not a Playwright storage state ({exc.__class__.__name__})"
        return out
    now = time.time()
    expiries = [float(c.get("expires", -1) or -1) for c in cookies]
    live = [e for e in expiries if e <= 0 or e > now]
    out.update(
        cookie_count=len(cookies),
        domains=sorted({str(c.get("domain", "")).lstrip(".").lower() for c in cookies if c.get("domain")}),
        origins=sorted({str(o.get("origin", "")) for o in origins if o.get("origin")}),
        all_expired=bool(cookies) and not live,
        earliest_expiry=min((e for e in expiries if e > 0), default=None),
    )
    return out


class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: str
    matrix_profile: Literal["full", "fast"] = "full"
    max_pages: int = Field(default=1, ge=1, le=100)
    allow_scope: list[str] = Field(default_factory=list, max_length=20)
    deny_scope: list[str] = Field(default_factory=list, max_length=20)
    allow_form_submit: bool = False
    confirm_form_submit: bool = False
    active: bool = True
    redact_evidence: bool = False
    # bug-bounty program: a file name from --programs-dir, or uploaded YAML (one-off, not stored)
    program: str | None = Field(default=None, max_length=128)
    program_yaml: str | None = Field(default=None, max_length=64_000)
    show_excluded: bool = False
    # authenticated scan: a file name from --auth-dir, or uploaded storage-state JSON (kept only
    # in a private temp dir for the duration of the scan, then deleted)
    storage_state: str | None = Field(default=None, max_length=128)
    storage_state_json: str | None = Field(default=None, max_length=2_000_000)
    auth_canaries: bool = False

    @field_validator("url")
    @classmethod
    def _http_only(cls, v: str) -> str:
        v = v.strip()
        if "://" not in v:
            v = "https://" + v
        parts = urlsplit(v)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("only http(s) URLs with a host are supported")
        return v


@dataclass
class Job:
    id: str
    request: ScanRequest
    status: Literal["queued", "running", "done", "failed"] = "queued"
    created: float = field(default_factory=time.time)
    events: list[dict[str, Any]] = field(default_factory=list)
    report_id: str | None = None
    error: str | None = None
    subscribers: list[asyncio.Queue[dict[str, Any] | None]] = field(default_factory=list)
    settings: ScanSettings | None = None
    tempdir: Path | None = None
    program_name: str | None = None

    def push(self, event: str, data: dict[str, Any]) -> None:
        payload = sanitize_obj({"event": event, "ts": time.time(), **data})
        self.events.append(payload)
        for q in self.subscribers:
            q.put_nowait(payload)

    def close(self) -> None:
        for q in self.subscribers:
            q.put_nowait(None)

    def summary(self) -> dict[str, Any]:
        return {"id": self.id, "url": self.request.url, "status": self.status, "created": self.created,
                "report_id": self.report_id, "error": self.error, "matrix_profile": self.request.matrix_profile,
                "program": self.program_name, "authenticated": bool(self.settings and self.settings.storage_state_path),
                "last_event": self.events[-1] if self.events else None}


class ScanManager:
    def __init__(self, store: ReportStore, base_settings: dict[str, Any],
                 programs: ArtifactDir | None = None, auth_states: ArtifactDir | None = None) -> None:
        self.store = store
        self.base = base_settings
        self.programs = programs
        self.auth_states = auth_states
        self.jobs: dict[str, Job] = {}
        self._lock = asyncio.Lock()
        self._tasks: set[asyncio.Task[None]] = set()

    def submit(self, req: ScanRequest) -> Job:
        """Resolve program / storage-state, validate everything (scope, safety) *before* queueing,
        and strip uploaded contents from the stored request. Raises HTTPException(422)."""
        if req.program and req.program_yaml:
            raise HTTPException(422, "choose a program file or upload one, not both")
        if req.storage_state and req.storage_state_json:
            raise HTTPException(422, "choose a storage-state file or upload one, not both")
        tempdir: Path | None = None
        try:
            program_path = storage_path = None
            if req.program:
                program_path = self._resolve(self.programs, req.program, "program")
            if req.storage_state:
                storage_path = self._resolve(self.auth_states, req.storage_state, "storage state")
            if req.program_yaml or req.storage_state_json:
                tempdir = Path(tempfile.mkdtemp(prefix="privscan-job-"))  # created 0700
                if req.program_yaml:
                    program_path = _write_private(tempdir / "program.yaml", req.program_yaml)
                if req.storage_state_json:
                    storage_path = _write_private(tempdir / "auth.json", req.storage_state_json)
            settings = self.settings_for(req, program_path, storage_path)
            try:
                settings, program, _auth = prepare(settings)  # scope / safety / session checks, no requests
            except ScanError as exc:
                raise HTTPException(422, str(exc)) from exc
        except BaseException:
            if tempdir is not None:
                shutil.rmtree(tempdir, ignore_errors=True)
            raise
        stored = req.model_copy(update={"program_yaml": None, "storage_state_json": None})
        job = Job(id=uuid.uuid4().hex[:12], request=stored, settings=settings, tempdir=tempdir,
                  program_name=program.name if program else None)
        self.jobs[job.id] = job
        job.push("queued", {"url": req.url})
        task = asyncio.get_running_loop().create_task(self._run(job))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        return job

    @staticmethod
    def _resolve(directory: ArtifactDir | None, name: str, what: str) -> Path:
        if directory is None:
            raise HTTPException(422, f"no {what} directory configured")
        return directory.resolve(name)

    def settings_for(self, req: ScanRequest, program_path: Path | None = None,
                     storage_path: Path | None = None) -> ScanSettings:
        extra: dict[str, Any] = {"show_excluded": req.show_excluded, "auth_canaries": req.auth_canaries}
        if program_path is not None:
            extra["program_path"] = str(program_path)
            extra["min_confidence"] = "HIGH"  # bounty mode reports only HIGH/CONFIRMED (CLI parity)
        if storage_path is not None:
            extra["storage_state_path"] = str(storage_path)
        return ScanSettings(**{
            **self.base,
            "url": req.url,
            "matrix_profile": req.matrix_profile,
            "max_pages": req.max_pages,
            "allow_scope": req.allow_scope,
            "deny_scope": req.deny_scope,
            "allow_form_submit": req.allow_form_submit and req.confirm_form_submit,
            "active_browse": req.active,
            "redact_evidence": req.redact_evidence,
            **extra,
        })

    async def _run(self, job: Job) -> None:
        async with self._lock:  # one browser matrix at a time
            job.status = "running"
            job.push("started", {"url": job.request.url})
            try:
                report = await run_scan(job.settings or self.settings_for(job.request), "scan", progress=job.push)
                self.store.dir.mkdir(parents=True, exist_ok=True)
                stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
                rid = f"{stamp}-{re.sub(r'[^A-Za-z0-9.-]', '_', host_of(job.request.url))}"
                write_outputs(report, json_path=str(self.store.dir / f"{rid}.json"))
                job.report_id = rid
                job.status = "failed" if not report.pages_visited and report.errors else "done"
                job.error = "; ".join(report.errors) if job.status == "failed" else None
                job.push("done" if job.status == "done" else "failed",
                         {"report_id": rid, "findings": len(report.findings),
                          "grade": report.scorecard.grade if report.scorecard else None, "error": job.error})
            except Exception as exc:  # surfaced to the UI, never crashes the server
                log.exception("scan job %s failed", job.id)
                job.status = "failed"
                job.error = f"{exc.__class__.__name__}: {exc}"
                job.push("failed", {"error": job.error})
            finally:
                if job.tempdir is not None:  # uploaded program / storage state never outlive the scan
                    shutil.rmtree(job.tempdir, ignore_errors=True)
                    job.tempdir = None
                job.close()


# --------------------------------------------------------------------------- app


def create_app(reports_dir: Path | str = "reports", ui_dir: Path | str | None = None, allow_raw: bool = False,
               trusted_hosts: set[str] | None = None, scan_defaults: dict[str, Any] | None = None,
               programs_dir: Path | str | None = "programs", auth_dir: Path | str | None = "auth") -> FastAPI:
    store = ReportStore(Path(reports_dir), allow_raw=allow_raw)
    programs = ArtifactDir(Path(programs_dir), (".yaml", ".yml")) if programs_dir else None
    auth_states = ArtifactDir(Path(auth_dir), (".json",)) if auth_dir else None
    hosts = set(LOOPBACK_HOSTS) | set(trusted_hosts or ())
    app = FastAPI(title="privscan", version=__version__, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.store = store
    app.state.manager = None
    defaults = dict(scan_defaults or {})

    def manager() -> ScanManager:
        if app.state.manager is None:
            app.state.manager = ScanManager(store, defaults, programs, auth_states)
        return app.state.manager

    @app.middleware("http")
    async def guard(request: Request, call_next):  # type: ignore[no-untyped-def]
        raw_host = request.headers.get("host") or ""
        host = raw_host.split("]")[0] + "]" if raw_host.startswith("[") else raw_host.split(":")[0]
        if host not in hosts:
            return JSONResponse({"detail": "untrusted Host header"}, status_code=421)
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            origin = request.headers.get("origin")
            if origin and (urlsplit(origin).hostname or "") not in {h.strip("[]") for h in hosts}:
                return JSONResponse({"detail": "cross-origin request rejected"}, status_code=403)
        response: Response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Cache-Control", "no-store")
        if not request.url.path.startswith("/api/"):
            response.headers.setdefault(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                "connect-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        return response

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {"ok": True, "version": __version__, "reports_dir": str(store.dir), "allow_raw": allow_raw}

    @app.get("/api/reports")
    def list_reports() -> list[dict[str, Any]]:
        out = [s for rid in store.ids() if (s := store.summary(rid))]
        out.sort(key=lambda s: s["started_at"], reverse=True)
        return out

    @app.get("/api/reports/{rid}")
    def get_report(rid: str, redact: bool = False) -> JSONResponse:
        report, served_redacted = store.served(rid, redact=redact)
        data = report.model_dump(mode="json")
        data["served_redacted"] = served_redacted
        return JSONResponse(data)

    @app.get("/api/reports/{rid}/graph")
    def get_graph(rid: str, redact: bool = False) -> dict[str, Any]:
        report, _ = store.served(rid, redact=redact)
        return chain_graph(report)

    @app.get("/api/reports/{rid}/findings/{fid}/disclosure")
    def disclosure(rid: str, fid: str, redact: bool = False) -> dict[str, str]:
        report, served_redacted = store.served(rid, redact=redact)
        f: Finding | None = next((x for x in report.findings if x.id == fid), None)
        if f is None:
            raise HTTPException(404, "unknown finding")
        return {"markdown": finding_markdown(report, f, redact=served_redacted)}

    def _served_export(rid: str, redact: bool = True) -> ScanReport:
        if not redact and not store.allow_raw and not store.load(rid).redacted:
            raise HTTPException(
                403, "Unredacted exports are disabled. Restart with 'privscan ui --allow-raw' to export raw evidence.")
        report, served_redacted = store.served(rid, redact=redact)
        if redact and not served_redacted:
            return redact_report(report)
        return report

    @app.get("/api/reports/{rid}/export/html")
    def export_html(rid: str, inline: bool = False, redact: bool = True) -> Response:
        served = _served_export(rid, redact=redact)
        disp = "inline" if inline else "attachment"
        return Response(
            content=to_html(served, redact=served.redacted),
            media_type="text/html; charset=utf-8",
            headers={
                "Content-Disposition": f'{disp}; filename="{rid}.html"',
                "Content-Security-Policy": (
                    "default-src 'none'; style-src 'unsafe-inline'; img-src data:; "
                    "frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
                ),
            },
        )

    @app.get("/api/reports/{rid}/export/bundle")
    def export_bundle(rid: str, redact: bool = True) -> Response:
        served = _served_export(rid, redact=redact)
        return Response(
            content=build_bundle_bytes(served, redact=served.redacted),
            media_type="application/zip",
            headers={"Content-Disposition": f'attachment; filename="{rid}-evidence-bundle.zip"'},
        )

    @app.get("/api/reports/{rid}/export/disclosure")
    def export_disclosure(rid: str, file: str | None = None, redact: bool = True) -> Response:
        served = _served_export(rid, redact=redact)
        if file == "summary":
            pack = build_disclosure_pack(served, redact=served.redacted)
            return Response(
                content=pack["SUMMARY.md"],
                media_type="text/markdown; charset=utf-8",
                headers={"Content-Disposition": f'attachment; filename="{rid}-SUMMARY.md"'},
            )
        return Response(
            content=disclosure_pack_zip_bytes(served, redact=served.redacted),
            media_type="application/zip",
            headers={"Content-Disposition": f'attachment; filename="{rid}-disclosures.zip"'},
        )

    @app.get("/api/reports/{rid}/export/csv")
    def export_csv(rid: str, table: str = "findings", redact: bool = True) -> Response:
        if table not in ("findings", "vendors"):
            raise HTTPException(422, "table must be 'findings' or 'vendors'")
        served = _served_export(rid, redact=redact)
        body = (
            findings_to_csv(served, redact=served.redacted)
            if table == "findings"
            else vendors_to_csv(served, redact=served.redacted)
        )
        return Response(
            content=body,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{rid}-{table}.csv"'},
        )

    @app.get("/api/reports/{rid}/export/sarif")
    def export_sarif(rid: str, redact: bool = True) -> Response:
        served = _served_export(rid, redact=redact)
        payload = orjson.dumps(to_sarif(served), option=orjson.OPT_INDENT_2).decode("utf-8")
        return Response(
            content=sanitize_export_text(payload, served.redacted),
            media_type="application/sarif+json; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{rid}.sarif"'},
        )

    @app.get("/api/reports/{rid}/export/json")
    def export_json(rid: str, redact: bool = True) -> Response:
        served = _served_export(rid, redact=redact)
        return Response(
            content=to_json(served),
            media_type="application/json; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{rid}.json"'},
        )

    @app.get("/api/programs")
    def list_programs() -> dict[str, Any]:
        items = [describe_program(p) for p in programs.files()] if programs else []
        return {"dir": str(programs.dir) if programs else None, "items": items}

    @app.get("/api/auth-states")
    def list_auth_states() -> dict[str, Any]:
        items = [describe_auth_state(p) for p in auth_states.files()] if auth_states else []
        return {"dir": str(auth_states.dir) if auth_states else None, "items": items}

    @app.get("/api/scans")
    def list_scans() -> list[dict[str, Any]]:
        return [j.summary() for j in sorted(manager().jobs.values(), key=lambda j: j.created, reverse=True)]

    @app.post("/api/scans", status_code=202)
    async def start_scan(req: ScanRequest) -> dict[str, Any]:  # async: schedules on the server loop
        if req.allow_form_submit and not req.confirm_form_submit:
            raise HTTPException(422, "allow_form_submit requires confirm_form_submit=true")
        return manager().submit(req).summary()

    @app.get("/api/scans/{jid}")
    def get_scan(jid: str) -> dict[str, Any]:
        job = manager().jobs.get(jid)
        if job is None:
            raise HTTPException(404, "unknown scan")
        return {**job.summary(), "events": job.events}

    @app.get("/api/scans/{jid}/events")
    async def scan_events(jid: str, request: Request) -> StreamingResponse:
        job = manager().jobs.get(jid)
        if job is None:
            raise HTTPException(404, "unknown scan")
        queue: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()
        history = list(job.events)
        finished = job.status in ("done", "failed")
        if not finished:
            job.subscribers.append(queue)

        async def stream() -> AsyncIterator[bytes]:
            try:
                for ev in history:
                    yield f"event: {ev['event']}\ndata: {json.dumps(ev)}\n\n".encode()
                if finished:
                    return
                while True:
                    if await request.is_disconnected():
                        return
                    try:
                        ev = await asyncio.wait_for(queue.get(), timeout=15)
                    except asyncio.TimeoutError:
                        yield b": keep-alive\n\n"
                        continue
                    if ev is None:
                        return
                    yield f"event: {ev['event']}\ndata: {json.dumps(ev)}\n\n".encode()
            finally:
                if queue in job.subscribers:
                    job.subscribers.remove(queue)

        return StreamingResponse(stream(), media_type="text/event-stream", headers={"X-Accel-Buffering": "no"})

    ui = Path(ui_dir) if ui_dir else default_ui_dir()
    if ui and (ui / "index.html").is_file():
        if (ui / "assets").is_dir():
            app.mount("/assets", StaticFiles(directory=ui / "assets"), name="assets")

        @app.get("/{path:path}", include_in_schema=False)
        def spa(path: str) -> FileResponse:
            if path.startswith("api/"):
                raise HTTPException(404, "unknown endpoint")
            candidate = (ui / path).resolve()
            if path and candidate.is_file() and ui.resolve() in candidate.parents:
                return FileResponse(candidate)
            return FileResponse(ui / "index.html")
    else:
        @app.get("/", include_in_schema=False)
        def no_ui() -> JSONResponse:
            return JSONResponse({"detail": "UI bundle not built. Run: cd ui && npm install && npm run build"}, status_code=503)

    return app


__all__ = ["ReportStore", "ScanRequest", "chain_graph", "create_app"]
