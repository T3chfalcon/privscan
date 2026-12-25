"""CLI tests (typer CliRunner)."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from privscan.cli import app
from privscan.models import ScanReport
from privscan.reporter import to_json
from tests.conftest import RESOLVER_RULES
from tests.fixtures.server import BUGGY, FixtureServer

runner = CliRunner()


def test_version() -> None:
    res = runner.invoke(app, ["--version"])
    assert res.exit_code == 0 and "privscan" in res.output


def test_report_command_rerenders_and_filters(buggy_report: ScanReport, tmp_path: Path) -> None:
    src = tmp_path / "in.json"
    src.write_bytes(to_json(buggy_report))
    md, sarif, out = tmp_path / "r.md", tmp_path / "r.sarif", tmp_path / "r.json"
    res = runner.invoke(app, ["report", str(src), "--min-confidence", "confirmed",
                              "--md", str(md), "--sarif", str(sarif), "--json", str(out)])
    assert res.exit_code == 0, res.output
    data = json.loads(out.read_text())
    assert data["findings"] and all(f["confidence"] == "CONFIRMED" for f in data["findings"])
    assert json.loads(sarif.read_text())["version"] == "2.1.0"
    assert md.read_text().startswith("# Privacy assessment")


def test_report_fail_on(buggy_report: ScanReport, tmp_path: Path) -> None:
    src = tmp_path / "in.json"
    src.write_bytes(to_json(buggy_report))
    res = runner.invoke(app, ["report", str(src), "--fail-on", "critical"])
    assert res.exit_code == 1


def test_report_rejects_invalid_json(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text('{"nope": true}')
    assert runner.invoke(app, ["report", str(bad)]).exit_code == 2


def test_diff_consent_command(server: FixtureServer, tmp_path: Path) -> None:
    out = tmp_path / "diff.json"
    res = runner.invoke(app, [
        "diff-consent", server.url(BUGGY), "--host-resolver-rules", RESOLVER_RULES, "--no-cname",
        "--settle", "0.8", "--consent-wait", "3", "--json", str(out), "--fail-on", "high",
    ])
    assert res.exit_code == 1, res.output  # violations found at >= HIGH
    data = json.loads(out.read_text())
    assert data["mode"] == "diff-consent"
    assert data["consent_diff"]["verdict"] == "violated"
    assert {f["detector"] for f in data["findings"]} <= {"pre_consent_exfil", "consent_bypass", "privacy_signals", "dark_pattern"}
    assert [r["phase"] for r in data["matrix"]["rows"]] == ["baseline", "reject", "accept", "gpc"]
    assert data["scorecard"]["grade"] in "ABCDF"
    assert data["redacted"] is False  # raw local JSON by default; redaction runs on export
