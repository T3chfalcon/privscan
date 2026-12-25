"""Output renderers: Rich terminal table, JSON, SARIF 2.1.0, Markdown, HTML, disclosure packs, CSV, and evidence bundles."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import orjson
from rich import box
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from .models import Finding, ScanReport, Severity
from .reports.analysis import (
    REGULATORY_DISCLAIMER,
    build_executive_summary,
    regulatory_refs,
    remediation_horizon,
)
from .reports.bundle import write_bundle
from .reports.csv_export import write_csv_exports
from .reports.disclosure import render_finding_disclosure, write_disclosure_pack
from .reports.html import to_html
from .reports.redaction import sanitize_export_text, sanitize_report

SEV_STYLE = {Severity.CRITICAL: "bold white on red", Severity.HIGH: "bold red",
             Severity.MEDIUM: "yellow", Severity.LOW: "cyan", Severity.INFO: "dim"}
SARIF_LEVEL = {Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning", Severity.LOW: "note",
               Severity.INFO: "note"}
SECURITY_SEVERITY = {Severity.CRITICAL: "9.5", Severity.HIGH: "7.5", Severity.MEDIUM: "5.0", Severity.LOW: "2.5",
                     Severity.INFO: "0.0"}
TIER = {Severity.CRITICAL: "T1", Severity.HIGH: "T1", Severity.MEDIUM: "T2", Severity.LOW: "T2", Severity.INFO: "T3"}
GRADE_STYLE = {"A": "bold green", "B": "green", "C": "yellow", "D": "red", "F": "bold red"}
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"


# --------------------------------------------------------------------------- terminal


def render_terminal(report: ScanReport, console: Console | None = None) -> None:
    console = console or Console()
    head = (f"[bold]Target:[/bold] {report.target_url}\n"
            f"[bold]First-party sites:[/bold] {', '.join(report.first_party_sites)}\n"
            f"[bold]Phases:[/bold] {', '.join(p.value for p in report.phases_run)}   "
            f"[bold]Pages:[/bold] {len(report.pages_visited)}   "
            f"[bold]Findings:[/bold] {len(report.findings)}   "
            f"[bold]Redacted:[/bold] {'yes' if report.redacted else 'NO'}"
            + ("   [bold]Authenticated:[/bold] yes" if report.authenticated else ""))
    console.print(Panel(head, title=f"privscan {report.tool_version} - {report.mode}", border_style="blue"))
    b = report.bounty
    if b is not None:
        lines = [f"[bold]{escape(b.program)}[/bold]" + (f" ({escape(b.platform)})" if b.platform else "")
                 + (f" · handle {escape(b.handle)}" if b.handle else ""),
                 f"Scope in: {escape(', '.join(b.in_scope))}" + (f"   out: {escape(', '.join(b.out_of_scope))}" if b.out_of_scope else ""),
                 f"Reportable: [bold]{b.reportable}[/bold]   Excluded: {sum(b.excluded_counts.values())} "
                 + (f"({escape(', '.join(f'{k}={v}' for k, v in b.excluded_counts.items()))})" if b.excluded_counts else ""),
                 f"Min confidence: {b.min_confidence.value}"
                 + (f"   Rate limit: {b.rate_limit_rps:g} req/s" if b.rate_limit_rps else "")
                 + (f"   Headers (in-scope only): {escape(', '.join(b.header_names))}" if b.header_names else "")]
        console.print(Panel("\n".join(lines), title="Bug-bounty mode", border_style="magenta"))
    cd = report.consent_diff
    if cd is not None:
        style = {"violated": "bold red", "honored": "green", "inconclusive": "yellow", "no_banner": "dim"}[cd.verdict]
        lines = [f"[{style}]Consent verdict: {cd.verdict.upper()}[/{style}]"]
        if cd.action:
            lines.append(f"Action: {cd.action.outcome} via {cd.action.cmp or cd.action.strategy} "
                         f"('{cd.action.button_text or cd.action.selector or '-'}')")
        lines.append(f"Trackers pre-consent: {', '.join(cd.baseline_tracker_hosts) or '-'}")
        lines.append(f"Trackers after reject: {', '.join(cd.post_reject_tracker_hosts) or '-'}")
        if cd.cookies_set_after_reject:
            lines.append(f"Cookies set after reject: {', '.join(cd.cookies_set_after_reject)}")
        console.print(Panel("\n".join(lines), title="Consent differential", border_style=style.split()[-1]))
    m = report.matrix
    if m is not None and m.rows:
        mt = Table(title="Consent & privacy-signal matrix", box=box.SIMPLE, expand=True)
        for col in ("Context", "Requests", "3rd-party hosts", "Tracking hosts", "Cookies"):
            mt.add_column(col, overflow="fold")
        for r in m.rows:
            mt.add_row(r.phase.value, str(r.requests), str(len(r.third_party_hosts)),
                       ", ".join(r.tracking_hosts) or "-", str(r.cookies))
        console.print(mt)
        console.print(f"GPC: [bold]{m.gpc_verdict}[/bold]   DNT: [bold]{m.dnt_verdict}[/bold]   "
                      f"Accept-only trackers: {', '.join(m.accept_only_trackers) or '-'}   "
                      f"Cross-context IDs: {len(m.stable_identifiers)}")
    if not report.findings:
        console.print("[green]No Tier 1-2 privacy findings at or above the selected confidence.[/green]")
    else:
        t = Table(box=box.SIMPLE_HEAVY, show_lines=False, expand=True)
        t.add_column("Tier", no_wrap=True)
        t.add_column("Severity", no_wrap=True)
        t.add_column("Confidence", no_wrap=True)
        t.add_column("Detector", no_wrap=True)
        t.add_column("Finding")
        t.add_column("Target", overflow="fold")
        t.add_column("#", justify="right")
        for f in report.findings:
            t.add_row(TIER[f.severity], f"[{SEV_STYLE[f.severity]}]{f.severity.value}[/]", f.confidence.value, f.detector,
                      f.title, f.target, str(f.occurrences))
        console.print(t)
    sc = report.scorecard
    if sc is not None:
        lines = [f"[{GRADE_STYLE[sc.grade]}]Grade {sc.grade}[/] ({sc.score}/100) - {sc.summary}",
                 f"Tiers: T1={sc.tier_counts.get('tier1', 0)}  T2={sc.tier_counts.get('tier2', 0)}  T3={sc.tier_counts.get('tier3', 0)}",
                 "Third-party origins: " + (", ".join(escape(f"{o.site}{' [tracking]' if o.tracking else ''}") for o in sc.third_party_origins) or "none"),
                 "Storage (baseline): " + ", ".join(f"{k}={v}" for k, v in sc.storage.items())]
        if sc.hardening_wins:
            lines.append("Hardening wins:")
            lines += [f"  - {escape(w)}" for w in sc.hardening_wins[:8]]
        console.print(Panel("\n".join(lines), title="Privacy posture scorecard", border_style=GRADE_STYLE[sc.grade].split()[-1]))
    for err in report.errors:
        console.print(f"[yellow]warning:[/yellow] {err}")


# --------------------------------------------------------------------------- JSON


def to_json(report: ScanReport) -> bytes:
    return orjson.dumps(report.model_dump(mode="json"), option=orjson.OPT_INDENT_2 | orjson.OPT_SORT_KEYS)


def load_report(path: str | Path) -> ScanReport:
    return ScanReport.model_validate_json(Path(path).read_bytes())


# --------------------------------------------------------------------------- SARIF


def to_sarif(report: ScanReport) -> dict[str, Any]:
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for f in report.findings:
        if f.detector not in rules:
            rules[f.detector] = {
                "id": f.detector,
                "name": "".join(p.capitalize() for p in f.detector.split("_")),
                "shortDescription": {"text": f.detector.replace("_", " ")},
                "fullDescription": {"text": f.remediation or f.detector},
                "help": {"text": f.remediation or f.detector, "markdown": f.remediation or f.detector},
                "defaultConfiguration": {"level": SARIF_LEVEL[f.severity]},
                "properties": {"tags": ["privacy", "security"], "security-severity": SECURITY_SEVERITY[f.severity]},
            }
        elif float(SECURITY_SEVERITY[f.severity]) > float(rules[f.detector]["properties"]["security-severity"]):
            rules[f.detector]["properties"]["security-severity"] = SECURITY_SEVERITY[f.severity]
            rules[f.detector]["defaultConfiguration"]["level"] = SARIF_LEVEL[f.severity]
        msg = f"{f.title}. {f.description}"
        if f.evidence.reproduction:
            msg += f"\n\nReproduction ({f.evidence.reproduction_kind}):\n{f.evidence.reproduction}"
        results.append({
            "ruleId": f.detector,
            "ruleIndex": list(rules).index(f.detector),
            "level": SARIF_LEVEL[f.severity],
            "message": {"text": msg},
            "locations": [{
                "physicalLocation": {"artifactLocation": {"uri": f.page_url}},
                "logicalLocations": [{"name": f.target, "kind": "resource"}],
            }],
            "partialFingerprints": {"privscanFindingId/v1": f.id},
            "properties": {
                "severity": f.severity.value,
                "tier": TIER[f.severity],
                "confidence": f.confidence.value,
                "security-severity": SECURITY_SEVERITY[f.severity],
                "phase": f.phase.value,
                "cwe": f.cwe,
                "tags": f.tags,
                "occurrences": f.occurrences,
                "rationale": f.rationale,
                "horizon": remediation_horizon(f),
                "regulatory": [
                    {"framework": r.framework, "reference": r.reference, "note": r.note}
                    for r in regulatory_refs(f)
                ],
                "evidence": [i.model_dump(mode="json") for i in f.evidence.items],
            },
        })
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "privscan",
                "version": report.tool_version,
                "semanticVersion": report.tool_version,
                "informationUri": "https://github.com/privscan/privscan",
                "rules": list(rules.values()),
            }},
            "invocations": [{
                "executionSuccessful": not report.errors,
                "startTimeUtc": report.started_at.isoformat(),
                "endTimeUtc": report.finished_at.isoformat(),
                "toolExecutionNotifications": [{"level": "warning", "message": {"text": e}} for e in report.errors],
            }],
            "results": results,
            "properties": {"target": report.target_url, "redacted": report.redacted,
                           "consentVerdict": report.consent_diff.verdict if report.consent_diff else None,
                           "gpcVerdict": report.matrix.gpc_verdict if report.matrix else None,
                           "postureGrade": report.scorecard.grade if report.scorecard else None},
        }],
    }


# --------------------------------------------------------------------------- Markdown


def _md_escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def to_markdown(report: ScanReport) -> str:
    report = sanitize_report(report)
    ex = build_executive_summary(report)
    out: list[str] = [
        f"# Privacy assessment: {report.target_url}",
        "",
        f"- **Tool:** privscan {report.tool_version} ({report.mode})",
        f"- **Matrix profile:** `{ex.matrix_profile}`",
        f"- **Scan window:** {report.started_at.isoformat()} - {report.finished_at.isoformat()}",
        f"- **First-party sites:** {', '.join(report.first_party_sites)}",
        f"- **Pages visited:** {len(report.pages_visited)}",
        f"- **Evidence redacted:** {'yes' if report.redacted else 'no'}",
        f"- **Authenticated:** {'yes (session values masked)' if report.authenticated else 'no'}",
        "",
    ]
    b = report.bounty
    if b is not None:
        out += [
            f"## Bug-bounty program: {b.program}", "",
            f"- **Platform / handle:** {b.platform or '-'} / {b.handle or '-'}",
            f"- **In scope:** {', '.join(f'`{s}`' for s in b.in_scope)}",
            f"- **Out of scope:** {', '.join(f'`{s}`' for s in b.out_of_scope) or 'none'}",
            f"- **Reportable findings:** {b.reportable} (min confidence {b.min_confidence.value})",
            f"- **Excluded by program:** {sum(b.excluded_counts.values())}"
            + (" (" + ", ".join(f"{k}: {v}" for k, v in b.excluded_counts.items()) + ")" if b.excluded_counts else ""),
            "",
        ]
    out += [
        "## Executive summary",
        "",
        ex.scorecard_summary,
        "",
    ]
    if ex.top_risks:
        out += ["### Top 3 highest-impact risks", ""]
        for idx, risk in enumerate(ex.top_risks, 1):
            fws = ", ".join(risk.frameworks) if risk.frameworks else "Technical hygiene"
            out.append(f"{idx}. **{risk.headline}** (`{risk.severity}` / {risk.tier}, {risk.confidence}) — {risk.plain_impact} _Indicators: {fws}._")
        out.append("")
    out += ["### 30 / 60 / 90-day remediation priority", ""]
    for key, label in (("30d", "0-30 days (Tier 1)"), ("60d", "31-60 days (Tier 2)"), ("90d", "61-90 days (Hardening)")):
        items = ex.roadmap.get(key, [])
        out.append(f"**{label}**")
        if not items:
            out.append(f"- No open items in the {label} window.")
        else:
            for it in items:
                targets = f" (`{', '.join(it.targets[:4])}`)" if it.targets else ""
                out.append(f"- **{it.title}**{targets}: {it.action}")
        out.append("")
    out += [f"> _{REGULATORY_DISCLAIMER}_", ""]
    cd = report.consent_diff
    if cd is not None:
        out += ["## Consent differential", "", f"**Verdict:** `{cd.verdict}`", ""]
        if cd.action:
            out.append(f"- Consent action: `{cd.action.outcome}` via {cd.action.cmp or cd.action.strategy} "
                       f"(`{cd.action.button_text or cd.action.selector or '-'}`)")
        out += [
            f"- Tracker hosts before consent: {', '.join(cd.baseline_tracker_hosts) or 'none'}",
            f"- Tracker hosts after rejection: {', '.join(cd.post_reject_tracker_hosts) or 'none'}",
            f"- Persisting after rejection: {', '.join(cd.persisted_tracker_hosts) or 'none'}",
            f"- Cookies set after rejection: {', '.join(cd.cookies_set_after_reject) or 'none'}",
            "",
        ]
    m = report.matrix
    if m is not None and m.rows:
        out += ["## Consent & privacy-signal matrix", "", "| Context | Requests | 3rd-party hosts | Tracking hosts | Cookies |",
                "|---|---|---|---|---|"]
        for r in m.rows:
            out.append(f"| {r.phase.value} | {r.requests} | {len(r.third_party_hosts)} | {', '.join(r.tracking_hosts) or '-'} | {r.cookies} |")
        out += ["", f"- **GPC:** `{m.gpc_verdict}`  **DNT:** `{m.dnt_verdict}`",
                f"- **Trackers only after Accept:** {', '.join(m.accept_only_trackers) or 'none'}",
                f"- **Identifiers surviving storage isolation:** {len(m.stable_identifiers)}", ""]
        diffs = [p for p in m.pairs if p.only_in_a or p.only_in_b]
        if diffs:
            out += ["| Pair | Only in A | Only in B |", "|---|---|---|"]
            out += [f"| {p.a.value} vs {p.b.value} | {', '.join(p.only_in_a) or '-'} | {', '.join(p.only_in_b) or '-'} |" for p in diffs]
            out.append("")
    sc = report.scorecard
    if sc is not None:
        out += ["## Privacy posture scorecard", "", f"**Grade {sc.grade}** ({sc.score}/100): {sc.summary}", "",
                f"- Tier 1 (proven vulnerabilities): {sc.tier_counts.get('tier1', 0)}",
                f"- Tier 2 (hygiene / architecture): {sc.tier_counts.get('tier2', 0)}",
                f"- Tier 3 (hardening / info): {sc.tier_counts.get('tier3', 0)}",
                "- Storage footprint: " + ", ".join(f"{k}={v}" for k, v in sc.storage.items()),
                "- CMP: " + ", ".join(f"{k}={v}" for k, v in sc.cmp.items()), ""]
        if sc.third_party_origins:
            out += ["| Third-party entity | Hosts | Requests | Contexts | Tracking |", "|---|---|---|---|---|"]
            out += [f"| {o.site} | {', '.join(o.hosts)}{' (cloaked via ' + ', '.join(o.cloaked_via) + ')' if o.cloaked_via else ''} | "
                    f"{o.requests} | {', '.join(p.value for p in o.phases)} | {'yes' if o.tracking else 'no'} |"
                    for o in sc.third_party_origins]
            out.append("")
        if sc.hardening_wins:
            out += ["**Hardening wins**", "", *(f"- {w}" for w in sc.hardening_wins), ""]
    out += ["## Summary", ""]
    if not report.findings:
        out += ["No findings at or above the selected confidence threshold.", ""]
    else:
        out += ["| # | Tier | Severity | Confidence | Detector | Finding |", "|---|---|---|---|---|---|"]
        for i, f in enumerate(report.findings, 1):
            out.append(f"| {i} | {TIER[f.severity]} | {f.severity.value} | {f.confidence.value} | `{f.detector}` | {_md_escape(f.title)} |")
        out.append("")
    for i, f in enumerate(report.findings, 1):
        out += _finding_section(f, f"## {i}. {f.title}", "###")
    if report.errors:
        out += ["## Scan warnings", "", *(f"- {e}" for e in report.errors), ""]
    return sanitize_export_text("\n".join(out), report.redacted)


def _finding_section(f: Finding, heading: str, sub: str) -> list[str]:
    refs = regulatory_refs(f)
    out = [
        heading,
        "",
        f"- **ID:** `{f.id}`",
        f"- **Severity / confidence:** {f.severity.value} / {f.confidence.value} ({TIER[f.severity]})",
        f"- **Affected page:** {f.page_url}",
        f"- **Target:** `{f.target}`" + (f" ({f.party.value})" if f.party else ""),
        f"- **Context:** {f.phase.value}" + (f"   **CWE:** {f.cwe}" if f.cwe else ""),
        f"- **Occurrences:** {f.occurrences}",
        f"- **Remediation horizon:** {remediation_horizon(f)}",
        "",
        f"{sub} Description",
        "",
        f.description,
        "",
    ]
    if refs:
        out += [f"{sub} Regulatory & standards indicators", ""]
        out += [f"- **{r.framework} ({r.reference}):** {r.note}" for r in refs]
        out.append("")
    if f.evidence.reproduction:
        lang = "bash" if f.evidence.reproduction_kind == "curl" else "text"
        out += [f"{sub} Steps to reproduce", "", f"```{lang}", f.evidence.reproduction, "```", ""]
    out += [f"{sub} Evidence", ""]
    for item in f.evidence.items:
        out.append(f"- **{item.kind}**: {item.summary}" + (f" (`{item.url}`)" if item.url else ""))
        if item.excerpt:
            out += ["", "  ```", *("  " + ln for ln in item.excerpt.splitlines()[:12]), "  ```"]
    out += ["", f"{sub} Impact & remediation", "", f.remediation, ""]
    return out


def finding_markdown(
    report: ScanReport,
    f: Finding,
    *,
    redact: bool | None = None,
    template_dir: str | Path | None = None,
) -> str:
    """Stand-alone, disclosure-ready Markdown for a single finding."""
    return render_finding_disclosure(report, f, redact=redact, template_dir=template_dir)


def enforce_redaction(report: ScanReport, force: bool = False) -> ScanReport:
    """Apply the pure, non-destructive export redaction pass to a report."""
    return sanitize_report(report, force=force)


def write_outputs(
    report: ScanReport,
    json_path: str | None = None,
    md_path: str | None = None,
    sarif_path: str | None = None,
    html_path: str | None = None,
    csv_path: str | None = None,
    disclosure_dir: str | None = None,
    bundle_path: str | None = None,
    *,
    redact: bool | None = None,
    template_dir: str | Path | None = None,
) -> list[str]:
    """Write artifacts across all supported formats.

    When *redact* is ``True``, produces redacted copies without mutating *report*.
    When *redact* is ``False``, writes raw values with ``redacted: false``.
    When *redact* is ``None``, preserves ``report.redacted``.
    """
    if redact is True:
        eff = sanitize_report(report, force=True)
    elif redact is False:
        eff = report
    else:
        eff = enforce_redaction(report)
    written: list[str] = []
    if json_path:
        p = Path(json_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(to_json(eff))
        written.append(str(p))
    if md_path:
        p = Path(md_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(sanitize_export_text(to_markdown(eff), eff.redacted), encoding="utf-8")
        written.append(str(p))
    if sarif_path:
        p = Path(sarif_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        sarif_text = orjson.dumps(to_sarif(eff), option=orjson.OPT_INDENT_2).decode("utf-8")
        p.write_text(sanitize_export_text(sarif_text, eff.redacted), encoding="utf-8")
        written.append(str(p))
    if html_path:
        p = Path(html_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(to_html(eff, redact=eff.redacted, template_dir=template_dir), encoding="utf-8")
        written.append(str(p))
    if csv_path:
        for cp in write_csv_exports(eff, Path(csv_path), redact=eff.redacted):
            written.append(str(cp))
    if disclosure_dir:
        for dp in write_disclosure_pack(eff, Path(disclosure_dir), redact=eff.redacted, template_dir=template_dir):
            written.append(str(dp))
    if bundle_path:
        bp = write_bundle(eff, Path(bundle_path), redact=eff.redacted, template_dir=template_dir)
        written.append(str(bp))
    return written


def export_report(
    report: ScanReport,
    fmt: str,
    out_path: Path,
    *,
    redact: bool | None = True,
    template_dir: str | Path | None = None,
) -> list[str]:
    """Dispatch a single export format from ``privscan report --format``."""
    key = fmt.strip().lower()
    if key == "json":
        return write_outputs(report, json_path=str(out_path), redact=redact, template_dir=template_dir)
    if key in ("md", "markdown"):
        return write_outputs(report, md_path=str(out_path), redact=redact, template_dir=template_dir)
    if key == "sarif":
        return write_outputs(report, sarif_path=str(out_path), redact=redact, template_dir=template_dir)
    if key == "html":
        return write_outputs(report, html_path=str(out_path), redact=redact, template_dir=template_dir)
    if key == "csv":
        return write_outputs(report, csv_path=str(out_path), redact=redact, template_dir=template_dir)
    if key == "disclosure":
        return write_outputs(report, disclosure_dir=str(out_path), redact=redact, template_dir=template_dir)
    if key == "bundle":
        return write_outputs(report, bundle_path=str(out_path), redact=redact, template_dir=template_dir)
    raise ValueError(f"unsupported report format: {fmt}")
