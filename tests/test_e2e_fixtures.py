"""End-to-end verification against the local fixture sites."""

from __future__ import annotations

import orjson

from privscan.models import Confidence, Finding, ScanReport, Severity
from privscan.reporter import to_json, to_markdown, to_sarif
from tests.fixtures.server import ADS, BUYER_EMAIL, BUYER_SHA256, RESET_TOKEN, TRACKER

STRONG = {Confidence.HIGH, Confidence.CONFIRMED}


def by_detector(report: ScanReport, detector: str) -> list[Finding]:
    return [f for f in report.findings if f.detector == detector]


def strong(findings: list[Finding]) -> list[Finding]:
    return [f for f in findings if f.confidence in STRONG]


# ------------------------------------------------------------------ planted bugs


def test_scan_completed_cleanly(buggy_report: ScanReport) -> None:
    assert buggy_report.errors == []
    assert {p.value for p in buggy_report.phases_run} == {"baseline", "active", "reject", "accept", "gpc", "dnt", "crawl"}
    assert len(buggy_report.pages_visited) >= 5
    assert not any("logout" in p for p in buggy_report.pages_visited), "deny-scope default must skip logout"


def test_pre_consent_beacon_detected(buggy_report: ScanReport) -> None:
    hits = [f for f in by_detector(buggy_report, "pre_consent_exfil") if f.target.startswith(TRACKER)]
    assert hits, "pre-consent tracking beacon not detected"
    f = hits[0]
    assert f.confidence == Confidence.CONFIRMED
    assert f.severity.rank >= Severity.HIGH.rank
    kinds = {i.kind for i in f.evidence.items}
    assert {"network_request", "correlation"} <= kinds, "must prove identifier correlation with storage"


def test_email_in_query_string_detected(buggy_report: ScanReport) -> None:
    hits = [f for f in by_detector(buggy_report, "pii_in_transit") if "email" in f.tags and f.target == ADS
            and "hashed_email" not in f.tags]
    assert hits, "plaintext email to third party not detected"
    assert hits[0].confidence == Confidence.CONFIRMED
    assert hits[0].severity == Severity.HIGH
    assert any(BUYER_EMAIL in (i.excerpt or "") for i in hits[0].evidence.items)


def test_sha256_email_in_query_string_detected(buggy_report: ScanReport) -> None:
    hits = [f for f in by_detector(buggy_report, "pii_in_transit") if "hashed_email" in f.tags]
    assert hits, "hashed email not detected"
    f = hits[0]
    assert f.confidence == Confidence.CONFIRMED
    assert f.target == ADS
    corr = [i for i in f.evidence.items if i.kind == "correlation"]
    assert corr and corr[0].data["algo"] == "sha256"
    assert any(BUYER_SHA256 in (i.excerpt or "") for i in f.evidence.items)


def test_next_data_overfetch_detected(buggy_report: ScanReport) -> None:
    hits = [f for f in by_detector(buggy_report, "response_overfetch") if "__NEXT_DATA__" in f.title]
    assert hits, "__NEXT_DATA__ PII over-fetch not detected"
    f = hits[0]
    assert f.confidence == Confidence.CONFIRMED
    assert f.severity == Severity.CRITICAL
    assert {"email", "credential", "phone"} <= set(f.tags)
    assert f.page_url.endswith("/product/42")
    # the seller's role address must not be counted as a personal email
    assert f.evidence.items[0].data["distinct_emails"] == 2


def test_broken_reject_all_detected(buggy_report: ScanReport) -> None:
    cd = buggy_report.consent_diff
    assert cd is not None and cd.banner_detected
    assert cd.action is not None and cd.action.outcome == "rejected"
    assert cd.verdict == "violated"
    assert any(TRACKER in h for h in cd.persisted_tracker_hosts)
    hits = strong(by_detector(buggy_report, "consent_bypass"))
    assert any(f.target.startswith(TRACKER) and f.confidence == Confidence.CONFIRMED for f in hits)
    consent_items = [i for f in hits for i in f.evidence.items if i.kind == "consent"]
    assert consent_items and "reject" in (consent_items[0].summary.lower())


def test_referer_token_leak_detected(buggy_report: ScanReport) -> None:
    hits = [f for f in by_detector(buggy_report, "referer_leak") if "Referer header" in f.title]
    assert hits
    assert all(f.confidence == Confidence.CONFIRMED for f in hits)
    assert any(RESET_TOKEN in (i.excerpt or "") for f in hits for i in f.evidence.items)
    policy_items = [i for f in hits for i in f.evidence.items if i.kind == "document"]
    assert any("unsafe-url" in i.summary for i in policy_items)


def test_fingerprinting_detected(buggy_report: ScanReport) -> None:
    hits = strong(by_detector(buggy_report, "fingerprinting_intent"))
    assert hits, "fingerprinting script not detected"
    f = hits[0]
    assert TRACKER in f.target and f.target.endswith("/fp.js")
    assert {"canvas", "audio"} <= set(f.tags)


def test_tracking_cookie_hygiene(buggy_report: ScanReport) -> None:
    titles = [f.title for f in by_detector(buggy_report, "storage_hygiene")]
    assert any("_mc_uid" in t and "persisted before consent" in t for t in titles)


def test_high_and_critical_have_reproduction(buggy_report: ScanReport) -> None:
    for f in buggy_report.findings:
        if f.severity.rank >= Severity.HIGH.rank:
            assert f.evidence.reproduction, f"{f.id} {f.title} lacks a reproduction"
            assert f.evidence.reproduction_kind in ("curl", "playwright")


def test_deterministic_ids_and_no_duplicates(buggy_report: ScanReport) -> None:
    ids = [f.id for f in buggy_report.findings]
    assert len(ids) == len(set(ids))
    assert all(i.startswith("PS-") for i in ids)


# ------------------------------------------------------------------ redaction


def test_redaction_on_by_default(buggy_report_redacted: ScanReport) -> None:
    assert buggy_report_redacted.redacted
    blob = to_json(buggy_report_redacted).decode()
    assert BUYER_EMAIL not in blob
    assert BUYER_SHA256 not in blob
    assert RESET_TOKEN not in blob
    assert "maria.gonzalez84@inboxmail.net" not in blob
    assert "[REDACTED_EMAIL]" in blob
    # redaction must not lose findings
    assert len(buggy_report_redacted.findings) >= 10


def test_sensitive_values_never_serialized(buggy_report: ScanReport) -> None:
    data = orjson.loads(to_json(buggy_report))
    assert all("sensitive_values" not in f for f in data["findings"])


# ------------------------------------------------------------------ clean controls


def test_clean_site_has_no_findings(clean_report: ScanReport) -> None:
    assert clean_report.errors == []
    assert clean_report.findings == [], [f"{f.detector}: {f.title}" for f in clean_report.findings]
    assert clean_report.stats["raw_findings"] == 0, "suppression must happen in detectors, not just the filter"


def test_clean_site_scorecard_grade_a(clean_report: ScanReport) -> None:
    sc = clean_report.scorecard
    assert sc is not None and sc.grade == "A" and sc.score >= 90
    assert sc.tier_counts == {"tier1": 0, "tier2": 0, "tier3": 0}
    # "always find something": the posture card still documents what was contacted and how to harden
    assert any(o.site == "static-cdn.net" and not o.tracking for o in sc.third_party_origins)
    assert any("static-cdn.net" in w for w in sc.hardening_wins)
    assert sc.cmp["verdict"] == "honored"


def test_clean_site_matrix(clean_report: ScanReport) -> None:
    m = clean_report.matrix
    assert m is not None
    assert m.accept_only_trackers == ["metrics-collector.net"], "tracker must appear only after Accept"
    assert m.gpc_verdict == "no_tracking" and m.dnt_verdict == "no_tracking"
    assert m.stable_identifiers == []


def test_clean_site_canary_typed_but_not_leaked(clean_scan) -> None:
    log = clean_scan.phases["active"].interactions
    assert log is not None and log.canaries, "canary should have been typed into the clean newsletter field"
    assert all(c.value.endswith("@example.invalid") for c in log.canaries if c.field_type == "email")


def test_clean_site_consent_honored(clean_report: ScanReport) -> None:
    cd = clean_report.consent_diff
    assert cd is not None and cd.banner_detected
    assert cd.action is not None and cd.action.outcome == "rejected"
    assert cd.verdict == "honored"
    assert cd.post_reject_tracker_hosts == []


def test_clean_chart_canvas_observed_but_not_flagged(clean_report: ScanReport) -> None:
    # Hooks did fire on the visible chart (proving instrumentation works) ...
    assert int(clean_report.stats["baseline_hook_invocations"]) > 0
    # ... yet no fingerprinting verdict was produced.
    assert not by_detector(clean_report, "fingerprinting_intent")


# ------------------------------------------------------------------ outputs


def test_sarif_output(buggy_report: ScanReport) -> None:
    sarif = to_sarif(buggy_report)
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "privscan"
    assert len(run["results"]) == len(buggy_report.findings)
    rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    for res in run["results"]:
        assert res["ruleId"] in rule_ids
        assert run["tool"]["driver"]["rules"][res["ruleIndex"]]["id"] == res["ruleId"]
        assert res["level"] in ("error", "warning", "note")
        assert res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].startswith("http")
    orjson.dumps(sarif)  # serializable


def test_markdown_output(buggy_report: ScanReport) -> None:
    md = to_markdown(buggy_report)
    assert md.startswith("# Privacy assessment")
    assert "## Consent differential" in md and "`violated`" in md
    assert "### Steps to reproduce" in md
    for f in buggy_report.findings:
        assert f.title in md


def test_json_roundtrip(buggy_report: ScanReport) -> None:
    again = ScanReport.model_validate_json(to_json(buggy_report))
    assert [f.id for f in again.findings] == [f.id for f in buggy_report.findings]
