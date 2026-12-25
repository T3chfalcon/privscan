from __future__ import annotations

import asyncio
from typing import Iterator

import pytest

from privscan.models import ScanCapture, ScanReport, ScanSettings
from privscan.pipeline import analyze, run_capture
from tests.fixtures.server import BUGGY, CLEAN, DEEP, FixtureServer

RESOLVER_RULES = "MAP * 127.0.0.1"


@pytest.fixture(scope="session")
def server() -> Iterator[FixtureServer]:
    srv = FixtureServer().start()
    yield srv
    srv.stop()


def settings_for(url: str, **kw: object) -> ScanSettings:
    base: dict[str, object] = dict(
        url=url, settle_ms=800, consent_wait_ms=3000, timeout_ms=15_000, idle_wait_ms=1200, scroll_pause_ms=400,
        host_resolver_rules=RESOLVER_RULES, resolve_cname=False,
    )
    base.update(kw)
    return ScanSettings(**base)  # type: ignore[arg-type]


class Scan:
    """One browser capture, analysable with different settings (e.g. redaction on/off)."""

    def __init__(self, settings: ScanSettings) -> None:
        self.settings = settings
        self.capture, self.knowledge, self.identity = asyncio.run(run_capture(settings))

    @property
    def phases(self) -> dict:
        return self.capture.phases

    def report(self, **overrides: object) -> ScanReport:
        s = self.settings.model_copy(update=overrides)
        return analyze(self.capture, s, self.knowledge, self.identity)[1]


@pytest.fixture(scope="session")
def buggy_scan(server: FixtureServer) -> Scan:
    return Scan(settings_for(server.url(BUGGY), max_pages=6))


@pytest.fixture(scope="session")
def buggy_report(buggy_scan: Scan) -> ScanReport:
    """Raw (unredacted) full matrix scan with crawl of the deliberately buggy site."""
    return buggy_scan.report(redact_evidence=False)


@pytest.fixture(scope="session")
def buggy_report_redacted(buggy_scan: Scan) -> ScanReport:
    return buggy_scan.report(redact_evidence=True)


@pytest.fixture(scope="session")
def clean_scan(server: FixtureServer) -> Scan:
    return Scan(settings_for(server.url(CLEAN), max_pages=3))


@pytest.fixture(scope="session")
def clean_report(clean_scan: Scan) -> ScanReport:
    return clean_scan.report(redact_evidence=False)


@pytest.fixture(scope="session")
def deep_scan(server: FixtureServer) -> Scan:
    return Scan(settings_for(server.url(DEEP)))


@pytest.fixture(scope="session")
def deep_report(deep_scan: Scan) -> ScanReport:
    return deep_scan.report(redact_evidence=False)


@pytest.fixture(scope="session")
def deep_capture(deep_scan: Scan) -> ScanCapture:
    return deep_scan.capture
