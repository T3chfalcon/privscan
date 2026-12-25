"""privscan command-line interface."""

from __future__ import annotations

import asyncio
import logging
from enum import Enum
from pathlib import Path
from typing import Annotated, Optional

import typer
from rich.console import Console

from . import __version__
from .models import Confidence, ScanReport, ScanSettings, Severity
from .pipeline import run_scan
from .reporter import export_report, load_report, render_terminal, write_outputs
from .verifier import filter_findings

app = typer.Typer(
    name="privscan",
    help="Evidence-driven privacy vulnerability scanner (unconsented tracking, PII leakage, broken opt-outs, fingerprinting).",
    no_args_is_help=True,
    add_completion=False,
)
console = Console(stderr=False)
err_console = Console(stderr=True)


class ConfidenceChoice(str, Enum):
    medium = "medium"
    high = "high"
    confirmed = "confirmed"


class FailOn(str, Enum):
    none = "none"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class ReportFormat(str, Enum):
    terminal = "terminal"
    json = "json"
    md = "md"
    sarif = "sarif"
    html = "html"
    disclosure = "disclosure"
    bundle = "bundle"
    csv = "csv"


MaxPages = Annotated[int, typer.Option("--max-pages", min=1, max=500, help="Pages to visit in the same-origin crawl phase (1 = no crawl).")]
MinConf = Annotated[ConfidenceChoice, typer.Option("--min-confidence", case_sensitive=False, help="Minimum confidence to report.")]
AllowScope = Annotated[Optional[list[str]], typer.Option("--allow-scope", help="Extra domain/host glob owned by the target (first-party & crawlable). Repeatable.")]
DenyScope = Annotated[Optional[list[str]], typer.Option("--deny-scope", help="URL or host glob never navigated during crawl. Repeatable.")]
JsonOut = Annotated[Optional[Path], typer.Option("--json", help="Write JSON report to this path.")]
MdOut = Annotated[Optional[Path], typer.Option("--md", help="Write bug-bounty Markdown report to this path.")]
SarifOut = Annotated[Optional[Path], typer.Option("--sarif", help="Write SARIF 2.1.0 to this path.")]
HtmlOut = Annotated[Optional[Path], typer.Option("--html", help="Write self-contained offline HTML report to this path.")]
CsvOut = Annotated[Optional[Path], typer.Option("--csv", help="Write flat CSV exports (findings + vendors) to this path or directory.")]
DisclosureOut = Annotated[Optional[Path], typer.Option("--disclosure", help="Write bug-bounty Markdown disclosure pack into this directory.")]
BundleOut = Annotated[Optional[Path], typer.Option("--bundle", help="Write reproducible SHA-256 verified evidence bundle (.zip) to this path.")]
Redact = Annotated[Optional[bool], typer.Option("--redact/--no-redact", "--redact-evidence/--no-redact-evidence", help="Redact sensitive values on export (default: raw for local scan JSON, redacted for exports).")]
ExportRedact = Annotated[bool, typer.Option("--redact/--no-redact", "--redact-evidence/--no-redact-evidence", help="Redact sensitive values in exported deliverables (default: on).")]
TemplateDir = Annotated[Optional[Path], typer.Option("--template-dir", exists=True, file_okay=False, help="Custom Jinja2 templates directory overriding bundled templates.")]
Timeout = Annotated[float, typer.Option("--timeout", min=1.0, help="Navigation timeout in seconds.")]
Settle = Annotated[float, typer.Option("--settle", min=0.0, help="Seconds to wait after load for late beacons.")]
ConsentWait = Annotated[float, typer.Option("--consent-wait", min=0.0, help="Seconds to wait for a consent banner to appear.")]
Headful = Annotated[bool, typer.Option("--headful", help="Show the browser window.")]
Resolver = Annotated[Optional[str], typer.Option("--host-resolver-rules", help="Chromium host resolver rules (e.g. 'MAP * 127.0.0.1') for staging/lab targets.")]
Allowlist = Annotated[Optional[Path], typer.Option("--allowlist", exists=True, dir_okay=False, help="YAML allowlist extending the bundled benign list.")]
NoCname = Annotated[bool, typer.Option("--no-cname", help="Disable DNS CNAME-cloaking verification.")]
FailOnOpt = Annotated[FailOn, typer.Option("--fail-on", case_sensitive=False, help="Exit 1 if any finding has at least this severity.")]
IgnoreTls = Annotated[bool, typer.Option("--ignore-https-errors", help="Accept invalid TLS certificates (lab targets).")]
Verbose = Annotated[bool, typer.Option("--verbose", "-v", help="Debug logging.")]
Matrix = Annotated[bool, typer.Option("--matrix/--no-matrix", help="Run the full consent matrix (accept, GPC, DNT contexts).")]
Active = Annotated[bool, typer.Option("--active/--no-active", help="Active browse context: scroll, hover, idle, canary form input.")]
IdleWait = Annotated[float, typer.Option("--idle-wait", min=0.0, help="Seconds to wait for idle/delayed analytics flushes in the active context.")]
ScrollPause = Annotated[float, typer.Option("--scroll-pause", min=0.0, help="Seconds to pause at each scroll stop.")]
class MatrixProfile(str, Enum):
    full = "full"
    fast = "fast"


Profile = Annotated[MatrixProfile, typer.Option("--matrix-profile", case_sensitive=False,
                    help="full = all 6 contexts (baseline, active, reject, accept, GPC, DNT); fast = baseline, active, reject, GPC.")]
Backoff = Annotated[bool, typer.Option("--idle-backoff/--no-idle-backoff", help="Stop settle/idle waits early once network, hooks and short timers are quiet.")]
Reduced = Annotated[bool, typer.Option("--reduced-headers", help="DNT context also strips UA client hints and narrows Accept-Language.")]
FormSubmit = Annotated[bool, typer.Option("--allow-form-submit", help="Submit one non-login canary form (off by default; login forms are never submitted).")]


def _version_cb(value: bool) -> None:
    if value:
        console.print(f"privscan {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[bool, typer.Option("--version", callback=_version_cb, is_eager=True, help="Show version.")] = False,
) -> None:
    """privscan - proof over noise."""


def _normalize_url(url: str) -> str:
    if "://" not in url:
        url = "https://" + url
    if not url.startswith(("http://", "https://")):
        raise typer.BadParameter("only http(s) URLs are supported", param_hint="URL")
    return url


ProgramOpt = Annotated[Optional[Path], typer.Option("--program", exists=True, dir_okay=False,
                      help="Bug-bounty program YAML (scope, identification headers, rate limit, payout filter). See: privscan program-template")]
StorageState = Annotated[Optional[Path], typer.Option("--storage-state", exists=True, dir_okay=False,
                         help="Playwright storage state of a test account YOU own (privscan auth-capture). Scans every context logged in.")]
AuthCanaries = Annotated[bool, typer.Option("--auth-canaries", help="Type canaries into forms while authenticated (off by default: apps may autosave input).")]
ShowExcluded = Annotated[bool, typer.Option("--show-excluded", help="Keep program-excluded findings, tagged excluded-by-program.")]


def _bounty_auth(settings: ScanSettings, program: Path | None, storage_state: Path | None,
                 auth_canaries: bool, show_excluded: bool) -> ScanSettings:
    upd: dict[str, object] = {"auth_canaries": auth_canaries, "show_excluded": show_excluded}
    if program:
        upd["program_path"] = str(program)
        if settings.min_confidence.rank < Confidence.HIGH.rank:
            upd["min_confidence"] = Confidence.HIGH  # bounty mode: report only HIGH/CONFIRMED by default
    if storage_state:
        upd["storage_state_path"] = str(storage_state)
    return settings.model_copy(update=upd)


def _settings(url: str, max_pages: int, min_confidence: ConfidenceChoice, allow_scope: list[str] | None,
              deny_scope: list[str] | None, redact: bool, timeout: float, settle: float, consent_wait: float,
              headful: bool, resolver: str | None, allowlist: Path | None, no_cname: bool, ignore_tls: bool,
              matrix: bool = True, active: bool = True, idle_wait: float = 5.0, scroll_pause: float = 0.7,
              form_submit: bool = False, profile: MatrixProfile = MatrixProfile.full, backoff: bool = True,
              reduced: bool = False) -> ScanSettings:
    return ScanSettings(
        url=_normalize_url(url),
        max_pages=max_pages,
        min_confidence=Confidence.parse(min_confidence.value),
        allow_scope=list(allow_scope or []),
        deny_scope=list(deny_scope or []),
        redact_evidence=redact,
        timeout_ms=int(timeout * 1000),
        settle_ms=int(settle * 1000),
        consent_wait_ms=int(consent_wait * 1000),
        headless=not headful,
        host_resolver_rules=resolver,
        allowlist_path=str(allowlist) if allowlist else None,
        resolve_cname=not no_cname,
        ignore_https_errors=ignore_tls,
        full_matrix=matrix,
        active_browse=active,
        idle_wait_ms=int(idle_wait * 1000),
        scroll_pause_ms=int(scroll_pause * 1000),
        allow_form_submit=form_submit,
        matrix_profile=profile.value,
        idle_backoff=backoff,
        reduced_headers=reduced,
    )


def _warn_unredacted() -> None:
    err_console.print("[bold yellow]WARNING:[/bold yellow] --no-redact set; exported artifacts may contain raw PII, tokens, cookies, or canaries.")


def _finish(report: ScanReport, json_out: Path | None, md_out: Path | None, sarif_out: Path | None, fail_on: FailOn,
            html_out: Path | None = None, csv_out: Path | None = None, disclosure_out: Path | None = None,
            bundle_out: Path | None = None, render_term: bool = True, *,
            redact_choice: bool | None = None, template_dir: Path | None = None,
            is_scan: bool = False) -> None:
    if render_term:
        render_terminal(report, console)
    has_exports = any((md_out, sarif_out, html_out, csv_out, disclosure_out, bundle_out))
    if redact_choice is False and (has_exports or json_out):
        _warn_unredacted()
    # Local scan JSON defaults to raw (redacted: false); external exports default to redacted: true.
    json_redact = (False if (is_scan and redact_choice is None) else (True if redact_choice is None else redact_choice))
    export_redact = True if redact_choice is None else redact_choice

    written: list[str] = []
    if json_out:
        written.extend(write_outputs(report, json_path=str(json_out), redact=json_redact, template_dir=template_dir))
    if has_exports:
        written.extend(write_outputs(
            report,
            md_path=str(md_out) if md_out else None,
            sarif_path=str(sarif_out) if sarif_out else None,
            html_path=str(html_out) if html_out else None,
            csv_path=str(csv_out) if csv_out else None,
            disclosure_dir=str(disclosure_out) if disclosure_out else None,
            bundle_path=str(bundle_out) if bundle_out else None,
            redact=export_redact,
            template_dir=template_dir,
        ))
    for path in written:
        console.print(f"[dim]wrote {path}[/dim]")
    if not report.pages_visited and report.errors:
        raise typer.Exit(code=2)
    if fail_on != FailOn.none:
        threshold = Severity.parse(fail_on.value).rank
        if any(f.severity.rank >= threshold for f in report.findings):
            raise typer.Exit(code=1)


def _logging(verbose: bool) -> None:
    logging.basicConfig(level=logging.DEBUG if verbose else logging.WARNING,
                        format="%(levelname)s %(name)s: %(message)s")


@app.command()
def scan(
    url: Annotated[str, typer.Argument(help="Target URL.")],
    max_pages: MaxPages = 1,
    min_confidence: MinConf = ConfidenceChoice.medium,
    allow_scope: AllowScope = None,
    deny_scope: DenyScope = None,
    json_out: JsonOut = None,
    md_out: MdOut = None,
    sarif_out: SarifOut = None,
    html_out: HtmlOut = None,
    csv_out: CsvOut = None,
    disclosure_out: DisclosureOut = None,
    bundle_out: BundleOut = None,
    redact: Redact = None,
    template_dir: TemplateDir = None,
    timeout: Timeout = 30.0,
    settle: Settle = 2.5,
    consent_wait: ConsentWait = 4.0,
    headful: Headful = False,
    host_resolver_rules: Resolver = None,
    allowlist: Allowlist = None,
    no_cname: NoCname = False,
    fail_on: FailOnOpt = FailOn.none,
    ignore_https_errors: IgnoreTls = False,
    matrix: Matrix = True,
    active: Active = True,
    idle_wait: IdleWait = 5.0,
    scroll_pause: ScrollPause = 0.7,
    allow_form_submit: FormSubmit = False,
    matrix_profile: Profile = MatrixProfile.full,
    idle_backoff: Backoff = True,
    reduced_headers: Reduced = False,
    program: ProgramOpt = None,
    storage_state: StorageState = None,
    auth_canaries: AuthCanaries = False,
    show_excluded: ShowExcluded = False,
    verbose: Verbose = False,
) -> None:
    """Deep audit: consent matrix (baseline, active browse, reject, accept, GPC, DNT), optional crawl, all detectors."""
    _logging(verbose)
    # Keep raw evidence during capture/detection/verification; apply redaction on export.
    settings = _settings(url, max_pages, min_confidence, allow_scope, deny_scope, False, timeout, settle,
                         consent_wait, headful, host_resolver_rules, allowlist, no_cname, ignore_https_errors,
                         matrix, active, idle_wait, scroll_pause, allow_form_submit, matrix_profile,
                         idle_backoff, reduced_headers)
    settings = _bounty_auth(settings, program, storage_state, auth_canaries, show_excluded)
    with console.status(f"Scanning {settings.url} ..."):
        report = asyncio.run(run_scan(settings, mode="scan"))
    _finish(report, json_out, md_out, sarif_out, fail_on, html_out=html_out, csv_out=csv_out,
            disclosure_out=disclosure_out, bundle_out=bundle_out, redact_choice=redact,
            template_dir=template_dir, is_scan=True)


@app.command("diff-consent")
def diff_consent(
    url: Annotated[str, typer.Argument(help="Target URL.")],
    min_confidence: MinConf = ConfidenceChoice.medium,
    allow_scope: AllowScope = None,
    json_out: JsonOut = None,
    md_out: MdOut = None,
    sarif_out: SarifOut = None,
    html_out: HtmlOut = None,
    csv_out: CsvOut = None,
    disclosure_out: DisclosureOut = None,
    bundle_out: BundleOut = None,
    redact: Redact = None,
    template_dir: TemplateDir = None,
    timeout: Timeout = 30.0,
    settle: Settle = 2.5,
    consent_wait: ConsentWait = 4.0,
    headful: Headful = False,
    host_resolver_rules: Resolver = None,
    allowlist: Allowlist = None,
    no_cname: NoCname = False,
    fail_on: FailOnOpt = FailOn.none,
    ignore_https_errors: IgnoreTls = False,
    matrix: Matrix = True,
    matrix_profile: Profile = MatrixProfile.full,
    program: ProgramOpt = None,
    storage_state: StorageState = None,
    show_excluded: ShowExcluded = False,
    verbose: Verbose = False,
) -> None:
    """Consent differential: baseline vs. Reject All vs. Accept All vs. GPC."""
    _logging(verbose)
    settings = _settings(url, 1, min_confidence, allow_scope, None, False, timeout, settle,
                         consent_wait, headful, host_resolver_rules, allowlist, no_cname, ignore_https_errors, matrix,
                         profile=matrix_profile)
    settings = _bounty_auth(settings, program, storage_state, False, show_excluded)
    with console.status(f"Diffing consent on {settings.url} ..."):
        report = asyncio.run(run_scan(settings, mode="diff-consent"))
    _finish(report, json_out, md_out, sarif_out, fail_on, html_out=html_out, csv_out=csv_out,
            disclosure_out=disclosure_out, bundle_out=bundle_out, redact_choice=redact,
            template_dir=template_dir, is_scan=True)


def _default_export_path(report_json: Path, fmt: ReportFormat) -> Path:
    base = report_json.parent
    stem = report_json.stem
    defaults = {
        ReportFormat.json: base / f"{stem}.out.json",
        ReportFormat.md: base / f"{stem}.md",
        ReportFormat.sarif: base / f"{stem}.sarif",
        ReportFormat.html: base / f"{stem}.html",
        ReportFormat.disclosure: base / f"{stem}-disclosures",
        ReportFormat.bundle: base / f"{stem}-evidence-bundle.zip",
        ReportFormat.csv: base / f"{stem}.csv",
    }
    return defaults[fmt]


@app.command()
def report(
    report_json: Annotated[Path, typer.Argument(exists=True, dir_okay=False, help="JSON report produced by scan/diff-consent.")],
    fmt: Annotated[Optional[ReportFormat], typer.Option("--format", "-f", case_sensitive=False,
                                                        help="Export format: terminal, json, md, sarif, html, disclosure, bundle, csv.")] = None,
    out: Annotated[Optional[Path], typer.Option("--out", "-o", help="Output path (file or directory) for --format.")] = None,
    min_confidence: MinConf = ConfidenceChoice.medium,
    json_out: JsonOut = None,
    md_out: MdOut = None,
    sarif_out: SarifOut = None,
    html_out: HtmlOut = None,
    csv_out: CsvOut = None,
    disclosure_out: DisclosureOut = None,
    bundle_out: BundleOut = None,
    redact: ExportRedact = True,
    template_dir: TemplateDir = None,
    fail_on: FailOnOpt = FailOn.none,
) -> None:
    """Re-render or export a saved JSON report (terminal, JSON, Markdown, SARIF, HTML, disclosure pack, bundle, CSV)."""
    try:
        loaded = load_report(report_json)
    except ValueError as exc:
        err_console.print(f"[red]invalid report:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    filtered = loaded.model_copy(update={
        "findings": filter_findings(loaded.findings, Confidence.parse(min_confidence.value)),
    })

    if fmt is not None:
        if fmt == ReportFormat.terminal:
            _finish(filtered, json_out, md_out, sarif_out, fail_on, html_out=html_out, csv_out=csv_out,
                    disclosure_out=disclosure_out, bundle_out=bundle_out, render_term=True,
                    redact_choice=redact, template_dir=template_dir)
            return
        if not redact:
            _warn_unredacted()
        target = out if out is not None else _default_export_path(report_json, fmt)
        for path in export_report(filtered, fmt.value, target, redact=redact, template_dir=template_dir):
            console.print(f"[dim]wrote {path}[/dim]")
        if fail_on != FailOn.none:
            threshold = Severity.parse(fail_on.value).rank
            if any(f.severity.rank >= threshold for f in filtered.findings):
                raise typer.Exit(code=1)
        return

    _finish(filtered, json_out, md_out, sarif_out, fail_on, html_out=html_out, csv_out=csv_out,
            disclosure_out=disclosure_out, bundle_out=bundle_out,
            redact_choice=redact, template_dir=template_dir)


@app.command()
def ui(
    reports: Annotated[Path, typer.Option("--reports", help="Directory of saved JSON reports (also where UI-launched scans are saved).")] = Path("reports"),
    host: Annotated[str, typer.Option("--host", help="Bind address (loopback only unless --allow-remote).")] = "127.0.0.1",
    port: Annotated[int, typer.Option("--port", min=1, max=65535)] = 8737,
    allow_raw: Annotated[bool, typer.Option("--allow-raw", help="Allow exports (HTML/bundle/disclosures/CSV/SARIF/JSON) with raw evidence. Without it, every export is redacted; local viewing is unaffected.")] = False,
    programs_dir: Annotated[Path, typer.Option("--programs-dir", help="Bug-bounty program files selectable in the UI.")] = Path("programs"),
    auth_dir: Annotated[Path, typer.Option("--auth-dir", help="Storage-state files (privscan auth-capture) selectable in the UI.")] = Path("auth"),
    allow_remote: Annotated[bool, typer.Option("--allow-remote", help="Permit binding a non-loopback address (exposes scan launching to the network).")] = False,
    host_resolver_rules: Resolver = None,
    verbose: Verbose = False,
) -> None:
    """Local web UI: reports, posture scorecard, consent matrix, fourth-party graph, findings explorer, live scans."""
    import uvicorn

    from .server import LOOPBACK_HOSTS, create_app, default_ui_dir

    _logging(verbose)
    if host not in LOOPBACK_HOSTS and not allow_remote:
        err_console.print(f"[red]refusing to bind {host}:[/red] the UI can launch browser scans; use --allow-remote to override")
        raise typer.Exit(code=2)
    if default_ui_dir() is None:
        err_console.print("[yellow]UI bundle not found; the API will run but / shows build instructions (cd ui && npm run build)[/yellow]")
    defaults = {"host_resolver_rules": host_resolver_rules} if host_resolver_rules else {}
    application = create_app(reports, allow_raw=allow_raw, trusted_hosts={host}, scan_defaults=defaults,
                             programs_dir=programs_dir, auth_dir=auth_dir)
    console.print(f"privscan UI on [bold]http://{host}:{port}[/bold]  (reports: {reports.resolve()})")
    uvicorn.run(application, host=host, port=port, log_level="debug" if verbose else "warning")


@app.command("program-template")
def program_template(
    out: Annotated[Optional[Path], typer.Option("--out", "-o", help="Write to this file instead of stdout.")] = None,
) -> None:
    """Print (or write) a starter bug-bounty program file for --program."""
    from .bounty import CATEGORIES, PROGRAM_TEMPLATE

    text = PROGRAM_TEMPLATE + "\n# Categories: " + ", ".join(sorted(CATEGORIES)) + "\n"
    if out:
        if out.exists():
            err_console.print(f"[red]{out} exists; refusing to overwrite[/red]")
            raise typer.Exit(code=2)
        out.write_text(text, encoding="utf-8")
        console.print(f"wrote {out}")
    else:
        typer.echo(text, nl=False)


@app.command("auth-capture")
def auth_capture(
    url: Annotated[str, typer.Argument(help="Login page of the target.")],
    out: Annotated[Path, typer.Option("--out", "-o", help="Where to save the storage state (written 0600).")] = Path("auth.json"),
    wait_for_url: Annotated[Optional[str], typer.Option("--wait-for-url", help="Glob for the post-login URL (e.g. '*/dashboard*'); saves as soon as it matches. Otherwise close the window when logged in.")] = None,
    timeout: Annotated[float, typer.Option("--timeout", min=10.0, help="Give up after this many seconds.")] = 300.0,
    headless: Annotated[bool, typer.Option("--headless", hidden=True, help="Testing only.")] = False,
    host_resolver_rules: Resolver = None,
    force: Annotated[bool, typer.Option("--force", help="Overwrite an existing file.")] = False,
) -> None:
    """Open a browser, log in to a test account you own, and save the session for --storage-state."""
    from .auth import AuthError, capture_storage_state

    if out.exists() and not force:
        err_console.print(f"[red]{out} exists; use --force to overwrite[/red]")
        raise typer.Exit(code=2)
    console.print(f"Log in at [bold]{_normalize_url(url)}[/bold] in the browser window"
                  + (f"; saving once the URL matches {wait_for_url}." if wait_for_url else ", then close the window."))
    try:
        state = asyncio.run(capture_storage_state(_normalize_url(url), out, wait_for_url=wait_for_url, timeout_s=timeout,
                                                  headless=headless, host_resolver_rules=host_resolver_rules))
    except AuthError as exc:
        err_console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=2) from exc
    console.print(f"saved {len(state.get('cookies') or [])} cookies / {len(state.get('origins') or [])} origins to {out} (mode 0600)")
    err_console.print("[yellow]This file is a live login. Keep it out of git and reports; use a dedicated test account.[/yellow]")


if __name__ == "__main__":
    app()
