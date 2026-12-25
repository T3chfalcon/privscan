"""Tests for the multi-audience reporting engine: offline HTML, disclosure packs,
SHA-256 verified evidence bundles, flat CSV exports, centralized redaction, CLI, and API."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from privscan.cli import app
from privscan.models import (
    EvidenceChain,
    EvidenceItem,
    ScanReport,
)
from privscan.reporter import load_report, to_json, to_markdown, to_sarif, write_outputs
from privscan.reports import (
    REDACTED_CANARY,
    REDACTED_COOKIE,
    REDACTED_EMAIL,
    REDACTED_TOKEN,
    build_bundle_bytes,
    build_disclosure_pack,
    findings_to_csv,
    sanitize_text,
    to_html,
    vendors_to_csv,
    verify_bundle,
)
from privscan.reports.html import to_html as html_render
from privscan.server import create_app
from tests.fixtures.server import READER_EMAIL

ROOT = Path(__file__).resolve().parent.parent
DEEP_FIXTURE = ROOT / "reports" / "fixture-deep-media.json"
CLEAN_FIXTURE = ROOT / "reports" / "fixture-clean-site.json"

runner = CliRunner()

_PLACEHOLDER_PATTERNS = ("TODO", "TBD", "FIXME", "LOREM IPSUM")


def _build_leaky_report() -> ScanReport:
    """Load the deep-media fixture and inject raw secrets into multiple fields."""
    base = load_report(DEEP_FIXTURE)
    raw_canary = "pvscndeadbeef9f0@example.invalid"
    raw_email = "alice.researcher@corp-private.org"
    raw_email_enc = "bob.customer%40corp-private.org"
    raw_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwiZW1haWwiOiJzZWNyZXQifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    raw_aws = "AKIAIOSFODNN7EXAMPLE"
    raw_stripe = "sk_" + "live_51AbCdEfGhIjKlMnOpQrStUvWxYz1234"  # split: not a real key; avoids push-protection false positive
    raw_bearer = "supersecretbearertoken987654321"
    raw_cookie = "sid_secret_cookie_value_9911"
    raw_url_tok = "tok_url_secret_value_778899"

    injected = base.findings[0].model_copy(
        update={
            "description": (
                f"Leaked canary {raw_canary}, email {raw_email}, encoded {raw_email_enc}, "
                f"JWT {raw_jwt}, AWS {raw_aws}, Stripe {raw_stripe}, Bearer {raw_bearer}."
            ),
            "evidence": EvidenceChain(
                reproduction=(
                    f"curl -i 'https://tracker.example.net/collect?token={raw_url_tok}&em={raw_email_enc}' "
                    f"-H 'Authorization: Bearer {raw_bearer}' "
                    f"-H 'Cookie: session_id={raw_cookie}; theme=dark'"
                ),
                reproduction_kind="curl",
                items=[
                    EvidenceItem(
                        kind="network_request",
                        summary=f"Captured {raw_canary} and {raw_email}",
                        url=f"https://tracker.example.net/e?api_key={raw_url_tok}",
                        excerpt=f"Authorization: Bearer {raw_bearer}\nSet-Cookie: sid={raw_cookie}; Path=/; HttpOnly",
                        data={"cookie": f"sid={raw_cookie}", "email": raw_email, "token": raw_jwt},
                    )
                ],
            ),
        }
    )
    findings = [injected, *base.findings[1:]]
    return base.model_copy(update={"findings": findings, "redacted": False})


def _raw_secrets() -> list[str]:
    return [
        "pvscndeadbeef9f0@example.invalid",
        "pvscndeadbeef9f0",
        "alice.researcher@corp-private.org",
        "bob.customer%40corp-private.org",
        "bob.customer@corp-private.org",
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwiZW1haWwiOiJzZWNyZXQifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
        "AKIAIOSFODNN7EXAMPLE",
        "sk_" + "live_51AbCdEfGhIjKlMnOpQrStUvWxYz1234",  # split: not a real key; avoids push-protection false positive
        "supersecretbearertoken987654321",
        "sid_secret_cookie_value_9911",
        "tok_url_secret_value_778899",
    ]


# ------------------------------------------------------------------ 1. Offline single-file HTML


@pytest.mark.parametrize("fixture_path,expected_grade", [(DEEP_FIXTURE, "F"), (CLEAN_FIXTURE, "A")])
def test_html_is_offline_self_contained_and_print_ready(fixture_path: Path, expected_grade: str) -> None:
    report = load_report(fixture_path)
    doc = to_html(report)

    # Zero external script/stylesheet/font/image/link requests.
    assert not re.search(r"<script\b", doc, re.I), "offline HTML must not embed <script> tags"
    assert not re.search(r'<link\b[^>]+href\s*=\s*["\']https?://', doc, re.I)
    assert not re.search(r'<img\b[^>]+src\s*=\s*["\']https?://', doc, re.I)
    assert not re.search(r"@import\s", doc, re.I)
    assert not re.search(r"url\(\s*['\"]?https?://", doc, re.I)
    assert not re.search(r'href\s*=\s*["\']https?://', doc, re.I), "no outbound clickable hrefs"

    # Security meta + print CSS + editorial sections.
    assert "default-src 'none'" in doc
    assert "@media print" in doc
    assert "Executive Summary" in doc
    assert "Top 3 Risks" in doc
    assert "30 / 60 / 90-Day Remediation Priority" in doc
    assert "6-Context Consent &amp; Privacy-Signal Matrix" in doc
    assert "Fourth-party dependency graph" in doc
    assert "<svg " in doc and 'role="img"' in doc
    assert "Regulatory &amp; Standards Coverage" in doc
    assert "legal advice" in doc.lower()
    assert f">{expected_grade}<" in doc
    assert "tabular-nums" in doc
    assert "{%" not in doc and "%}" not in doc

    # Zero placeholders.
    upper = doc.upper()
    for ph in _PLACEHOLDER_PATTERNS:
        assert ph not in upper, f"placeholder {ph!r} found in {fixture_path.name} HTML"
    assert not re.search(r"\{\{[A-Za-z0-9_.\s-]+\}\}", doc), f"template placeholder found in {fixture_path.name} HTML"


def test_html_deep_media_embeds_fourth_party_svg_and_regulatory_tags() -> None:
    report = load_report(DEEP_FIXTURE)
    doc = html_render(report)
    assert "tagpilot-cdn.com" in doc
    assert "datafusion-ads.net" in doc
    assert "adbeacon-gpc.net" in doc
    assert "ePrivacy Directive" in doc
    assert "GDPR" in doc
    assert "CCPA/CPRA" in doc
    assert "NDPA 2023" in doc
    assert "Finding" in doc and "PS-" in doc
    # Verify no linear/radial gradients or animations slipped in.
    assert "linear-gradient" not in doc and "radial-gradient" not in doc
    assert "@keyframes" not in doc and "backdrop-filter" not in doc


# ------------------------------------------------------------------ 2. Evidence bundle .zip


@pytest.mark.parametrize("fixture_path", [DEEP_FIXTURE, CLEAN_FIXTURE])
def test_bundle_zip_passes_sha256_manifest_verification(fixture_path: Path, tmp_path: Path) -> None:
    report = load_report(fixture_path)
    bundle_bytes = build_bundle_bytes(report)
    bundle_path = tmp_path / "bundle.zip"
    bundle_path.write_bytes(bundle_bytes)

    ok, errors = verify_bundle(bundle_path)
    assert ok, f"bundle failed verification: {errors}"

    with zipfile.ZipFile(io.BytesIO(bundle_bytes), "r") as zf:
        names = set(zf.namelist())
        assert {"report.json", "report.sarif", "summary.html", "findings.csv", "vendors.csv", "disclosures/SUMMARY.md", "MANIFEST.json"} <= names
        manifest = json.loads(zf.read("MANIFEST.json").decode("utf-8"))
        assert manifest["tool_version"] == report.tool_version
        assert manifest["scan"]["target_url"] == report.target_url
        assert "allow_scope" in manifest["scope"] and "matrix_profile" in manifest["scope"]
        assert manifest["redacted"] is True
        for entry in manifest["files"]:
            payload = zf.read(entry["path"])
            assert hashlib.sha256(payload).hexdigest() == entry["sha256"]
            assert len(payload) == entry["size_bytes"]
        # Individual disclosure files match findings count.
        md_files = [n for n in names if n.startswith("disclosures/") and n != "disclosures/SUMMARY.md"]
        assert len(md_files) == len(report.findings)


def test_verify_bundle_detects_tampering_and_extra_files() -> None:
    report = load_report(DEEP_FIXTURE)
    raw_zip = build_bundle_bytes(report)

    # Tamper with summary.html.
    tampered = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(raw_zip), "r") as src, zipfile.ZipFile(tampered, "w") as dst:
        for info in src.infolist():
            data = src.read(info.filename)
            if info.filename == "summary.html":
                data += b"<!-- tampered -->"
            dst.writestr(info, data)
    ok, errors = verify_bundle(tampered.getvalue())
    assert not ok and any("sha256 mismatch" in e and "summary.html" in e for e in errors)

    # Inject an unlisted file.
    extra = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(raw_zip), "r") as src, zipfile.ZipFile(extra, "w") as dst:
        for info in src.infolist():
            dst.writestr(info, src.read(info.filename))
        dst.writestr("rogue.txt", b"unexpected")
    ok, errors = verify_bundle(extra.getvalue())
    assert not ok and any("rogue.txt" in e for e in errors)


# ------------------------------------------------------------------ 3. Redaction across all formats


def test_sanitize_text_idempotent_and_preserves_verifier_masks() -> None:
    already_masked = "pvscn…<canary> ma***@inboxmail.net c12b4905…<redacted:32hex> PS-988ce65897363aec"
    assert sanitize_text(already_masked) == already_masked

    raw = (
        "canary=pvscndeadbeef9f0@example.invalid "
        "email=alice@corp-private.org enc=bob%40corp-private.org "
        "Authorization: Bearer abcdef1234567890 "
        "Cookie: sid=mysecretcookie; a=otherval "
        "url=https://x.test/?token=secretval99"
    )
    once = sanitize_text(raw)
    assert sanitize_text(once) == once
    assert REDACTED_CANARY in once
    assert once.count(REDACTED_EMAIL) == 2
    assert REDACTED_TOKEN in once
    assert REDACTED_COOKIE in once


def test_zero_secret_leakage_across_all_export_formats_via_cli(tmp_path: Path) -> None:
    leaky = _build_leaky_report()
    src = tmp_path / "leaky.json"
    src.write_bytes(to_json(leaky))

    out_json = tmp_path / "r.json"
    out_md = tmp_path / "r.md"
    out_sarif = tmp_path / "r.sarif"
    out_html = tmp_path / "r.html"
    out_csv = tmp_path / "r.csv"
    out_disc = tmp_path / "disclosures"
    out_bundle = tmp_path / "bundle.zip"

    res = runner.invoke(app, [
        "report", str(src), "--redact-evidence",
        "--json", str(out_json), "--md", str(out_md), "--sarif", str(out_sarif),
        "--html", str(out_html), "--csv", str(out_csv),
        "--disclosure", str(out_disc), "--bundle", str(out_bundle),
    ])
    assert res.exit_code == 0, res.output

    blobs: dict[str, str] = {
        "json": out_json.read_text(encoding="utf-8"),
        "md": out_md.read_text(encoding="utf-8"),
        "sarif": out_sarif.read_text(encoding="utf-8"),
        "html": out_html.read_text(encoding="utf-8"),
        "findings.csv": out_csv.read_text(encoding="utf-8"),
        "vendors.csv": (tmp_path / "r.vendors.csv").read_text(encoding="utf-8"),
    }
    for md_file in sorted(out_disc.glob("*.md")):
        blobs[f"disclosures/{md_file.name}"] = md_file.read_text(encoding="utf-8")

    ok, errors = verify_bundle(out_bundle)
    assert ok, errors
    with zipfile.ZipFile(out_bundle, "r") as zf:
        for name in zf.namelist():
            if name == "MANIFEST.json":
                continue  # contains SHA-256 digests only, no raw evidence
            blobs[f"bundle:{name}"] = zf.read(name).decode("utf-8")

    for name, text in blobs.items():
        for secret in _raw_secrets():
            assert secret not in text, f"unredacted secret {secret!r} leaked into {name}"

    # Verify normalized tokens actually appear in redacted outputs.
    assert REDACTED_CANARY in blobs["json"]
    assert REDACTED_EMAIL in blobs["html"]
    assert REDACTED_TOKEN in blobs["sarif"]
    assert REDACTED_COOKIE in blobs["md"]


def test_redaction_on_live_deep_scan_all_formats(deep_scan, tmp_path: Path) -> None:
    report = deep_scan.report(redact_evidence=True)
    log = deep_scan.capture.phases["active"].interactions
    assert log and log.canaries
    secrets = [c.value for c in log.canaries] + [log.canary_token, READER_EMAIL]

    write_outputs(
        report,
        json_path=str(tmp_path / "r.json"),
        md_path=str(tmp_path / "r.md"),
        sarif_path=str(tmp_path / "r.sarif"),
        html_path=str(tmp_path / "r.html"),
        csv_path=str(tmp_path / "r.csv"),
        disclosure_dir=str(tmp_path / "disc"),
        bundle_path=str(tmp_path / "bundle.zip"),
    )
    texts = {
        "json": (tmp_path / "r.json").read_text(),
        "md": (tmp_path / "r.md").read_text(),
        "sarif": (tmp_path / "r.sarif").read_text(),
        "html": (tmp_path / "r.html").read_text(),
        "findings.csv": (tmp_path / "r.csv").read_text(),
        "vendors.csv": (tmp_path / "r.vendors.csv").read_text(),
    }
    for p in (tmp_path / "disc").glob("*.md"):
        texts[f"disc/{p.name}"] = p.read_text()

    for name, body in texts.items():
        for secret in secrets:
            assert secret not in body, f"{secret!r} leaked into {name}"


# ------------------------------------------------------------------ 4. Disclosures & CSV


def test_disclosure_pack_sections_and_clean_control() -> None:
    deep = load_report(DEEP_FIXTURE)
    pack = build_disclosure_pack(deep)
    assert "SUMMARY.md" in pack
    assert len(pack) == 1 + len(deep.findings)
    summary = pack["SUMMARY.md"]
    assert "Executive Summary" in summary
    assert "Top 3 Risks" in summary
    assert "Fourth-Party Supply Chain" in summary
    assert "do not constitute legal advice" in summary

    sample_name = next(k for k in pack if "third_party_chain" in k and "fonts" not in pack[k].lower()[:400])
    adv = pack[sample_name]
    for heading in (
        "## Summary",
        "## Proof / 6-Context Delta",
        "## Steps to Reproduce",
        "## Evidence",
        "## Impact & Remediation",
        "| Severity | Confidence | Asset | Redaction State |",
    ):
        assert heading in adv, f"missing {heading!r} in {sample_name}"
    assert "Baseline | Active | Reject | Accept | GPC | DNT" in adv
    assert "Fourth-Party Chain" in adv

    clean = load_report(CLEAN_FIXTURE)
    clean_pack = build_disclosure_pack(clean)
    assert list(clean_pack) == ["SUMMARY.md"]
    assert "No findings" in clean_pack["SUMMARY.md"]


def test_csv_exports_and_formula_guard() -> None:
    deep = load_report(DEEP_FIXTURE)
    f_rows = list(csv.DictReader(io.StringIO(findings_to_csv(deep))))
    v_rows = list(csv.DictReader(io.StringIO(vendors_to_csv(deep))))
    assert len(f_rows) == len(deep.findings)
    assert f_rows[0]["tier"] in ("T1", "T2", "T3")
    assert f_rows[0]["regulatory_refs"]
    assert f_rows[0]["remediation_horizon"] in ("0-30 days", "31-60 days", "61-90 days")

    sites = [r["entity_site"] for r in v_rows]
    assert len(sites) == len(set(sites)), "vendors CSV must be deduplicated"
    assert "tagpilot-cdn.com" in sites and "adbeacon-gpc.net" in sites

    # Formula injection guard.
    malicious_f = deep.findings[0].model_copy(update={"title": "=HYPERLINK(\"http://evil\",\"x\")"})
    mal_report = deep.model_copy(update={"findings": [malicious_f]})
    mal_rows = list(csv.DictReader(io.StringIO(findings_to_csv(mal_report))))
    assert mal_rows[0]["title"].startswith("'")


# ------------------------------------------------------------------ 5. CLI --format & UI export API


@pytest.mark.parametrize("fmt", ["html", "disclosure", "bundle", "csv"])
def test_cli_report_format_flag(fmt: str, tmp_path: Path) -> None:
    target = tmp_path / f"out-{fmt}"
    if fmt == "html":
        target = tmp_path / "out.html"
    elif fmt == "bundle":
        target = tmp_path / "out.zip"
    elif fmt == "csv":
        target = tmp_path / "out.csv"

    res = runner.invoke(app, ["report", str(DEEP_FIXTURE), "--format", fmt, "--out", str(target)])
    assert res.exit_code == 0, res.output
    if fmt == "html":
        assert target.is_file() and "<!doctype html>" in target.read_text(encoding="utf-8")
    elif fmt == "bundle":
        ok, errs = verify_bundle(target)
        assert ok, errs
    elif fmt == "disclosure":
        assert (target / "SUMMARY.md").is_file()
        assert len(list(target.glob("*.md"))) == 1 + len(load_report(DEEP_FIXTURE).findings)
    elif fmt == "csv":
        assert target.is_file() and (tmp_path / "out.vendors.csv").is_file()


def test_api_export_endpoints_and_redaction(tmp_path: Path) -> None:
    write_outputs(load_report(DEEP_FIXTURE), json_path=str(tmp_path / "deep.json"))
    leaky = _build_leaky_report()
    (tmp_path / "deep-raw.json").write_bytes(to_json(leaky))

    app_inst = create_app(tmp_path, ui_dir=None, trusted_hosts={"testserver"})
    with TestClient(app_inst) as c:
        # HTML export with offline CSP.
        r_html = c.get("/api/reports/deep-raw/export/html")
        assert r_html.status_code == 200
        assert "default-src 'none'" in r_html.headers["content-security-policy"]
        assert "attachment;" in r_html.headers["content-disposition"]
        for secret in _raw_secrets():
            assert secret not in r_html.text

        # Bundle export passes SHA-256 verification and contains no raw secrets.
        r_bundle = c.get("/api/reports/deep-raw/export/bundle")
        assert r_bundle.status_code == 200 and r_bundle.headers["content-type"] == "application/zip"
        ok, errs = verify_bundle(r_bundle.content)
        assert ok, errs
        with zipfile.ZipFile(io.BytesIO(r_bundle.content), "r") as zf:
            for name in zf.namelist():
                if name == "MANIFEST.json":
                    continue
                body = zf.read(name).decode("utf-8")
                for secret in _raw_secrets():
                    assert secret not in body

        # Disclosure pack (.zip) and ?file=summary.
        r_disc = c.get("/api/reports/deep/export/disclosure")
        assert r_disc.status_code == 200 and r_disc.headers["content-type"] == "application/zip"
        with zipfile.ZipFile(io.BytesIO(r_disc.content), "r") as zf:
            assert "SUMMARY.md" in zf.namelist()
        r_sum = c.get("/api/reports/deep/export/disclosure?file=summary")
        assert r_sum.status_code == 200 and r_sum.text.startswith("# Privacy Disclosure Pack:")

        # CSV findings & vendors + invalid table guard.
        assert c.get("/api/reports/deep/export/csv?table=findings").status_code == 200
        assert c.get("/api/reports/deep/export/csv?table=vendors").status_code == 200
        assert c.get("/api/reports/deep/export/csv?table=invalid").status_code == 422

        # SARIF & JSON exports.
        r_sarif = c.get("/api/reports/deep/export/sarif")
        assert r_sarif.status_code == 200 and json.loads(r_sarif.text)["version"] == "2.1.0"
        r_json = c.get("/api/reports/deep/export/json")
        assert r_json.status_code == 200 and r_json.json()["tool"] == "privscan"

        # Traversal protection.
        assert c.get("/api/reports/..%2Fsecret/export/html").status_code == 404

        # UI API raw by default, redacted on ?redact=true, without mutating file on disk.
        raw_api = c.get("/api/reports/deep-raw")
        assert raw_api.status_code == 200 and raw_api.json()["served_redacted"] is False
        assert "alice.researcher@corp-private.org" in raw_api.text
        red_api = c.get("/api/reports/deep-raw?redact=true")
        assert red_api.status_code == 200 and red_api.json()["served_redacted"] is True
        assert "alice.researcher@corp-private.org" not in red_api.text
        assert "alice.researcher@corp-private.org" in (tmp_path / "deep-raw.json").read_text(encoding="utf-8")

        # Raw exports are refused unless the server runs with --allow-raw.
        refused = c.get("/api/reports/deep-raw/export/html?redact=false")
        assert refused.status_code == 403 and "--allow-raw" in refused.json()["detail"]

    with TestClient(create_app(tmp_path, ui_dir=None, allow_raw=True, trusted_hosts={"testserver"})) as c:
        raw_html = c.get("/api/reports/deep-raw/export/html?redact=false")
        assert raw_html.status_code == 200 and "RAW LOCAL" in raw_html.text
        assert "alice.researcher@corp-private.org" in raw_html.text


def test_cli_no_redact_and_custom_template_dir(tmp_path: Path) -> None:
    leaky = _build_leaky_report()
    src = tmp_path / "leaky.json"
    src.write_bytes(to_json(leaky))

    # --no-redact retains raw values and sets redacted=false in MANIFEST.json.
    bundle_raw = tmp_path / "raw-bundle.zip"
    res = runner.invoke(app, ["report", str(src), "--format", "bundle", "--out", str(bundle_raw), "--no-redact"])
    assert res.exit_code == 0, res.output
    ok, errs = verify_bundle(bundle_raw)
    assert ok, errs
    with zipfile.ZipFile(bundle_raw, "r") as zf:
        manifest = json.loads(zf.read("MANIFEST.json").decode("utf-8"))
        assert manifest["redacted"] is False
        assert "alice.researcher@corp-private.org" in zf.read("report.json").decode("utf-8")
        assert "RAW LOCAL" in zf.read("summary.html").decode("utf-8")

    # --template-dir override renders custom Jinja2 template.
    custom_dir = tmp_path / "tpls"
    (custom_dir / "html").mkdir(parents=True)
    (custom_dir / "html" / "report.html.j2").write_text(
        "<!doctype html><html><body>CUSTOM-BRAND {{ ex.target_url }} {{ 'REDACTED' if report.redacted else 'RAW' }}</body></html>",
        encoding="utf-8",
    )
    out_custom = tmp_path / "custom.html"
    res2 = runner.invoke(app, [
        "report", str(src), "--format", "html", "--out", str(out_custom), "--template-dir", str(custom_dir), "--redact",
    ])
    assert res2.exit_code == 0, res2.output
    body = out_custom.read_text(encoding="utf-8")
    assert "CUSTOM-BRAND" in body and "REDACTED" in body


def test_sarif_and_markdown_include_editorial_metadata() -> None:
    deep = load_report(DEEP_FIXTURE)
    sarif = to_sarif(deep)
    first_props = sarif["runs"][0]["results"][0]["properties"]
    assert first_props["regulatory"] and first_props["horizon"] in ("0-30 days", "31-60 days", "61-90 days")

    md = to_markdown(deep)
    assert md.startswith("# Privacy assessment:")
    assert "## Executive summary" in md
    assert "### Top 3 highest-impact risks" in md
    assert "### 30 / 60 / 90-day remediation priority" in md
    assert "do not constitute legal advice" in md
