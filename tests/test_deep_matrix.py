"""Deep audit: active browsing, consent/GPC/DNT matrix and the new detectors against
the deep-media.localhost fixture (every planted behaviour must be HIGH or CONFIRMED)."""

from __future__ import annotations

from privscan.models import Confidence, Finding, Phase, ScanCapture, ScanReport, Severity
from tests.fixtures.server import FOURTH, GPC_AD, REPLAY, SCROLL, SUBTRACKER, TAGMGR

STRONG = {Confidence.HIGH, Confidence.CONFIRMED}


def of(report: ScanReport, detector: str) -> list[Finding]:
    return [f for f in report.findings if f.detector == detector]


def test_deep_scan_ran_full_matrix(deep_report: ScanReport) -> None:
    assert deep_report.errors == []
    assert [p.value for p in deep_report.phases_run] == ["baseline", "active", "reject", "accept", "gpc", "dnt"]


# ------------------------------------------------------------------ active browsing


def test_interactions_were_performed(deep_capture: ScanCapture) -> None:
    log = deep_capture.phases["active"].interactions
    assert log is not None
    kinds = [s.kind for s in log.steps]
    assert kinds.count("scroll") == 4 and "hover" in kinds and "idle" in kinds
    assert {c.form_kind for c in log.canaries} >= {"newsletter", "login"}
    assert log.submitted_at_ms is None, "forms must never be submitted by default"
    assert all("example.invalid" in c.value for c in log.canaries if c.field_type == "email")


def test_canary_blur_leak_detected(deep_report: ScanReport) -> None:
    hits = [f for f in of(deep_report, "canary_leak") if f.target == REPLAY]
    assert hits, "form-blur canary exfiltration not detected"
    assert all(f.confidence == Confidence.CONFIRMED and f.severity == Severity.HIGH for f in hits)
    assert any("'email'" in f.title for f in hits)
    assert all("before the form was submitted" in f.title for f in hits)
    # passwords were typed but the recorder skips them: no false password leak
    assert not any("Password" in f.title for f in hits)


def test_scroll_triggered_pixel_only_in_active_context(deep_report: ScanReport) -> None:
    hits = [f for f in of(deep_report, "pre_consent_exfil") if f.target.startswith(SCROLL)]
    assert hits and hits[0].confidence == Confidence.CONFIRMED and hits[0].phase == Phase.ACTIVE
    rows = {r.phase: r for r in deep_report.matrix.rows}
    assert SCROLL not in rows[Phase.BASELINE].tracking_hosts
    assert SCROLL in rows[Phase.ACTIVE].tracking_hosts


# ------------------------------------------------------------------ matrix: GPC / DNT / isolation


def test_gpc_ignoring_tracker_detected(deep_report: ScanReport) -> None:
    assert deep_report.matrix.gpc_verdict == "ignored"
    hits = [f for f in of(deep_report, "privacy_signals") if "Global Privacy Control" in f.title and f.target.startswith(GPC_AD)]
    assert hits and hits[0].confidence == Confidence.CONFIRMED and hits[0].severity == Severity.HIGH
    reads = [i for i in hits[0].evidence.items if i.kind == "hook"]
    assert reads, "evidence must show the tag read navigator.globalPrivacyControl"
    req = next(i for i in hits[0].evidence.items if i.kind == "network_request")
    assert req.data["phase"] == "gpc"


def test_dnt_matrix_row(deep_report: ScanReport) -> None:
    assert deep_report.matrix.dnt_verdict == "ignored"
    assert any(f.title.startswith("Do Not Track") for f in of(deep_report, "privacy_signals"))


def test_cross_context_stable_identifier(deep_report: ScanReport) -> None:
    sids = deep_report.matrix.stable_identifiers
    assert any(s.host == GPC_AD and s.key == "did" and len(s.contexts) >= 3 for s in sids)
    hits = [f for f in of(deep_report, "privacy_signals") if "survives storage isolation" in f.title]
    assert hits and hits[0].confidence == Confidence.CONFIRMED


def test_reject_honored_but_accept_and_gpc_differ(deep_report: ScanReport) -> None:
    assert deep_report.consent_diff.verdict == "honored"
    pairs = {(p.a, p.b): p for p in deep_report.matrix.pairs}
    rg = pairs[(Phase.REJECT, Phase.GPC)]
    assert GPC_AD in rg.only_in_b, "GPC context must track where Reject does not"


# ------------------------------------------------------------------ fourth parties


def test_fourth_party_chain_detected(deep_report: ScanReport) -> None:
    hits = [f for f in of(deep_report, "third_party_chain") if f.target == FOURTH]
    assert hits, "hidden fourth-party tracker not detected"
    f = hits[0]
    assert f.confidence == Confidence.CONFIRMED and f.severity == Severity.HIGH
    chain = next(i for i in f.evidence.items if i.kind == "correlation").data["sites"]
    assert chain == [TAGMGR, SUBTRACKER, FOURTH]


def test_third_party_font_hygiene(deep_report: ScanReport) -> None:
    fonts = [f for f in of(deep_report, "third_party_chain") if "web font" in f.title]
    assert fonts and fonts[0].severity == Severity.LOW


# ------------------------------------------------------------------ dark patterns


def test_dark_pattern_buried_reject(deep_report: ScanReport) -> None:
    action = deep_report.consent_diff.action
    assert action.depth == 3 and action.click_path == ["Manage options", "Advanced settings"]
    assert action.accept_depth == 1
    depth = [f for f in of(deep_report, "dark_pattern") if "buried" in f.title]
    assert depth and depth[0].confidence == Confidence.CONFIRMED
    visual = [f for f in of(deep_report, "dark_pattern") if "asymmetry" in f.title]
    assert visual and visual[0].confidence in STRONG


# ------------------------------------------------------------------ session replay / SW / headers


def test_session_replay_and_masking_gaps(deep_report: ScanReport) -> None:
    rec = [f for f in of(deep_report, "session_replay") if "recorder active" in f.title]
    assert rec and rec[0].confidence == Confidence.CONFIRMED and REPLAY in rec[0].target
    gaps = [f for f in of(deep_report, "session_replay") if "masking gaps" in f.title]
    assert gaps and gaps[0].confidence == Confidence.CONFIRMED
    assert "email" in gaps[0].description and "password" in gaps[0].description


def test_service_worker_and_cache_storage(deep_report: ScanReport) -> None:
    sw = of(deep_report, "service_worker_audit")
    assert any("Service worker contacts third parties" in f.title and SUBTRACKER in f.title for f in sw)
    assert any("Cache Storage" in f.title and f.confidence == Confidence.CONFIRMED for f in sw)


def test_header_hardening_tiers(deep_report: ScanReport) -> None:
    hh = {f.title: f for f in of(deep_report, "header_hardening")}
    assert hh["No Content-Security-Policy"].severity == Severity.LOW
    assert hh["No Permissions-Policy header"].severity == Severity.INFO


# ------------------------------------------------------------------ tiered output


def test_scorecard_and_tiers(deep_report: ScanReport) -> None:
    sc = deep_report.scorecard
    assert sc is not None and sc.grade == "F"
    assert sc.tier_counts["tier1"] >= 8 and sc.tier_counts["tier2"] >= 5 and sc.tier_counts["tier3"] >= 1
    assert sc.cmp["reject_depth"] == 3 and sc.cmp["gpc"] == "ignored"
    tracking = {o.site for o in sc.third_party_origins if o.tracking}
    assert {GPC_AD, FOURTH, SCROLL, REPLAY} <= tracking


def test_high_findings_have_reproduction(deep_report: ScanReport) -> None:
    for f in deep_report.findings:
        if f.severity.rank >= Severity.HIGH.rank:
            assert f.evidence.reproduction, f.title
    canary = next(f for f in of(deep_report, "canary_leak"))
    assert canary.evidence.reproduction_kind == "curl"
