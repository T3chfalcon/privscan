"""privscan ui backend: report API, graph, disclosure, guards, redaction and live scans."""

from __future__ import annotations

import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from privscan.reporter import write_outputs
from privscan.server import create_app
from tests.conftest import RESOLVER_RULES
from tests.fixtures.server import CLEAN, FOURTH, READER_EMAIL, SUBTRACKER, TAGMGR, FixtureServer


@pytest.fixture(scope="module")
def reports_dir(tmp_path_factory: pytest.TempPathFactory, deep_scan, clean_scan) -> Path:
    d = tmp_path_factory.mktemp("reports")
    write_outputs(deep_scan.report(redact_evidence=True), json_path=str(d / "deep.json"))
    write_outputs(clean_scan.report(redact_evidence=True), json_path=str(d / "clean.json"))
    write_outputs(deep_scan.report(redact_evidence=False), json_path=str(d / "deep-raw.json"))
    (d / "broken.json").write_text("{not json")
    return d


@pytest.fixture()
def client(reports_dir: Path) -> TestClient:
    ui = Path(__file__).resolve().parent.parent / "privscan" / "ui_dist"
    app = create_app(reports_dir, ui_dir=ui, trusted_hosts={"testserver"},
                     scan_defaults={"host_resolver_rules": RESOLVER_RULES, "resolve_cname": False, "settle_ms": 600,
                                    "consent_wait_ms": 1500, "idle_wait_ms": 600, "scroll_pause_ms": 200})
    with TestClient(app) as c:
        yield c


def test_list_reports(client: TestClient) -> None:
    res = client.get("/api/reports")
    assert res.status_code == 200
    by_id = {r["id"]: r for r in res.json()}
    assert {"deep", "clean", "deep-raw"} <= set(by_id) and "broken" not in by_id
    assert by_id["clean"]["grade"] == "A" and by_id["clean"]["findings"] == 0
    assert by_id["deep"]["grade"] == "F" and by_id["deep"]["tier_counts"]["tier1"] >= 8
    assert by_id["deep"]["redacted"] is True
    assert by_id["clean"]["redacted"] is True
    assert by_id["deep-raw"]["redacted"] is False, "raw local reports are shown unredacted by default in UI"


def test_report_payload_is_redacted(client: TestClient, deep_scan) -> None:
    raw_res = client.get("/api/reports/deep-raw")
    assert raw_res.status_code == 200 and raw_res.json()["served_redacted"] is False
    canary = deep_scan.capture.phases["active"].interactions.canaries[0].value
    assert canary in raw_res.text

    for rid, qs in (("deep", ""), ("deep-raw", "?redact=true")):
        res = client.get(f"/api/reports/{rid}{qs}")
        assert res.status_code == 200
        body = res.text
        assert READER_EMAIL not in body
        assert all(c.value not in body for c in deep_scan.capture.phases["active"].interactions.canaries)
        assert res.json()["served_redacted"] is True
    # Toggling redact=true never mutates the file on disk.
    assert client.get("/api/reports/deep-raw").json()["served_redacted"] is False
    assert client.get("/api/reports/broken").status_code == 422


def test_allow_raw_serves_unredacted_reports(reports_dir: Path, deep_scan) -> None:
    app = create_app(reports_dir, ui_dir=None, allow_raw=True, trusted_hosts={"testserver"})
    with TestClient(app) as c:
        body = c.get("/api/reports/deep-raw").json()
    assert body["served_redacted"] is False
    canary = deep_scan.capture.phases["active"].interactions.canaries[0].value
    assert canary in str(body)


def test_graph_shows_fourth_party_chain(client: TestClient) -> None:
    g = client.get("/api/reports/deep/graph").json()
    nodes = {n["id"]: n for n in g["nodes"]}
    assert nodes[TAGMGR]["role"] == "loader" and nodes[TAGMGR]["depth"] == 1
    assert nodes[SUBTRACKER]["role"] == "fourth_party" and nodes[SUBTRACKER]["depth"] == 2
    assert nodes[FOURTH]["role"] == "fourth_party" and nodes[FOURTH]["depth"] == 3 and nodes[FOURTH]["findings"]
    edges = {(e["source"], e["target"]) for e in g["edges"] if e["kind"] == "initiator"}
    assert {(g["root"], TAGMGR), (TAGMGR, SUBTRACKER), (SUBTRACKER, FOURTH)} <= edges
    assert len(nodes) == len(set(nodes)), "one node per eTLD+1 entity"


def test_disclosure_markdown(client: TestClient) -> None:
    report = client.get("/api/reports/deep").json()
    f = next(x for x in report["findings"] if x["detector"] == "canary_leak")
    md = client.get(f"/api/reports/deep/findings/{f['id']}/disclosure").json()["markdown"]
    assert md.startswith(f"# {f['title']}") and "## Steps to Reproduce" in md and "evidence redacted" in md
    assert "pvscn" not in md.replace("pvscn…<canary>", "")
    assert client.get("/api/reports/deep/findings/PS-nope/disclosure").status_code == 404


@pytest.mark.parametrize("rid", ["..%2Fsecrets", "a%2Fb", ".hidden", "x" * 200])
def test_report_id_traversal_rejected(client: TestClient, rid: str) -> None:
    assert client.get(f"/api/reports/{rid}").status_code == 404


@pytest.mark.parametrize("rid", ["..", "../deep", "deep/../clean", ".hidden", "", "x" * 200, "deep.json"])
def test_report_store_id_guard(reports_dir: Path, rid: str) -> None:
    from fastapi import HTTPException
    from privscan.server import ReportStore
    with pytest.raises(HTTPException) as exc:
        ReportStore(reports_dir).path(rid)
    assert exc.value.status_code == 404


def test_host_and_origin_guards(client: TestClient) -> None:
    assert client.get("/api/reports", headers={"host": "evil.example"}).status_code == 421  # DNS rebinding
    res = client.post("/api/scans", json={"url": "https://example.com"}, headers={"origin": "https://evil.example"})
    assert res.status_code == 403  # cross-site launch


def test_form_submit_requires_explicit_confirmation(client: TestClient) -> None:
    res = client.post("/api/scans", json={"url": "https://example.com", "allow_form_submit": True})
    assert res.status_code == 422 and "confirm_form_submit" in res.text
    assert client.post("/api/scans", json={"url": "ftp://example.com"}).status_code == 422
    assert client.post("/api/scans", json={"url": "https://example.com", "bogus": 1}).status_code == 422


def test_static_ui_served_with_csp(client: TestClient) -> None:
    res = client.get("/")
    assert res.status_code == 200 and '<div id="root">' in res.text
    assert "script-src 'self'" in res.headers["content-security-policy"]
    assert client.get("/r/anything").status_code == 200  # SPA fallback
    assert client.get("/api/unknown").status_code == 404


def test_live_scan_via_api(client: TestClient, server: FixtureServer, reports_dir: Path) -> None:
    job = client.post("/api/scans", json={"url": server.url(CLEAN), "matrix_profile": "fast"}).json()
    assert job["status"] in ("queued", "running")
    deadline = time.time() + 240
    detail = job
    while time.time() < deadline:
        detail = client.get(f"/api/scans/{job['id']}").json()
        if detail["status"] in ("done", "failed"):
            break
        time.sleep(1)
    assert detail["status"] == "done", detail
    events = [e["event"] for e in detail["events"]]
    assert events[0] == "queued" and "started" in events and events[-1] == "done"
    assert events.count("context_done") == 4  # fast profile
    assert (reports_dir / f"{detail['report_id']}.json").is_file()
    with client.stream("GET", f"/api/scans/{job['id']}/events") as stream:  # finished job: full replay
        text = "".join(stream.iter_text())
    assert "event: context_start" in text and "event: done" in text
    summary = next(r for r in client.get("/api/reports").json() if r["id"] == detail["report_id"])
    assert summary["grade"] == "A" and summary["phases"] == ["baseline", "active", "reject", "gpc"]
