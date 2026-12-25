"""Seed ./reports with redacted fixture reports so `privscan ui` has something to show.

    .venv/bin/python scripts/seed_reports.py [--reports reports]

Starts the local fixture server, runs the full 6-context matrix against the
deep-media.localhost fixture (planted bugs) and the clean Grade-A control, and writes
redacted JSON reports named fixture-deep-media.json / fixture-clean-site.json.
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from privscan.models import ScanSettings  # noqa: E402
from privscan.pipeline import run_scan  # noqa: E402
from privscan.reporter import write_outputs  # noqa: E402
from tests.fixtures.server import BUGGY, CLEAN, DEEP, FixtureServer  # noqa: E402

TARGETS = {"fixture-deep-media": (DEEP, 1), "fixture-clean-site": (CLEAN, 3), "fixture-buggy-shop": (BUGGY, 6)}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--reports", default=str(ROOT / "reports"))
    args = ap.parse_args()
    out = Path(args.reports)
    out.mkdir(parents=True, exist_ok=True)
    srv = FixtureServer().start()
    try:
        for name, (host, pages) in TARGETS.items():
            settings = ScanSettings(url=srv.url(host), max_pages=pages, settle_ms=1000, consent_wait_ms=3000,
                                    idle_wait_ms=2000, host_resolver_rules="MAP * 127.0.0.1", resolve_cname=False)
            report = asyncio.run(run_scan(settings))
            write_outputs(report, json_path=str(out / f"{name}.json"), md_path=str(out / f"{name}.md"))
            grade = report.scorecard.grade if report.scorecard else "-"
            print(f"{name}: {len(report.findings)} findings, grade {grade}, errors {report.errors}")
    finally:
        srv.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
