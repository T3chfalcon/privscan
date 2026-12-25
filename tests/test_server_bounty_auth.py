"""UI API: program / storage-state selection, uploads, validation and secret handling."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from privscan.bounty import PROGRAM_TEMPLATE
from privscan.server import create_app
from tests.conftest import RESOLVER_RULES
from tests.fixtures.server import APP, APP_SESSION, CLEAN, FixtureServer

DEFAULTS = {"host_resolver_rules": RESOLVER_RULES, "resolve_cname": False, "settle_ms": 600,
            "consent_wait_ms": 1500, "idle_wait_ms": 500, "scroll_pause_ms": 200}


def program_yaml(scope_in: list[str], **kw: object) -> str:
    data = yaml.safe_load(PROGRAM_TEMPLATE)
    data.update({"scope": {"in": scope_in, "out": []}, "headers": {}, "rate_limit_rps": None, **kw})
    return yaml.safe_dump(data)


def auth_json(session: str = APP_SESSION) -> str:
    return json.dumps({"cookies": [{"name": "sid", "value": session, "domain": APP, "path": "/", "expires": -1,
                                    "httpOnly": True, "secure": False, "sameSite": "Lax"}], "origins": []})


@pytest.fixture()
def dirs(tmp_path: Path) -> dict[str, Path]:
    d = {k: tmp_path / k for k in ("reports", "programs", "auth", "outside")}
    for p in d.values():
        p.mkdir()
    (d["programs"] / "acme.yaml").write_text(program_yaml([APP], name="Acme App"))
    (d["programs"] / "clean.yml").write_text(program_yaml([CLEAN], name="Clean Org"))
    (d["programs"] / "broken.yaml").write_text("name: x\nscope: {}\n")
    (d["programs"] / "notes.txt").write_text("ignored")
    (d["outside"] / "evil.yaml").write_text(program_yaml(["example.com"]))
    os.symlink(d["outside"] / "evil.yaml", d["programs"] / "link.yaml")
    good = d["auth"] / "acme.json"
    good.write_text(auth_json())
    os.chmod(good, 0o600)
    loose = d["auth"] / "loose.json"
    loose.write_text(auth_json())
    os.chmod(loose, 0o644)
    (d["auth"] / "old.json").write_text(json.dumps({"cookies": [{"name": "sid", "value": "old-session-xyz", "domain": APP,
                                                                  "path": "/", "expires": 1000}], "origins": []}))
    return d


@pytest.fixture()
def client(dirs: dict[str, Path]):
    app = create_app(dirs["reports"], ui_dir=None, trusted_hosts={"testserver"}, scan_defaults=DEFAULTS,
                     programs_dir=dirs["programs"], auth_dir=dirs["auth"])
    with TestClient(app) as c:
        c.app_state = app.state  # type: ignore[attr-defined]
        yield c


def test_program_listing(client: TestClient) -> None:
    items = {i["file"]: i for i in client.get("/api/programs").json()["items"]}
    assert set(items) == {"acme.yaml", "broken.yaml", "clean.yml"}  # .txt and out-of-dir symlink are excluded
    assert items["acme.yaml"]["name"] == "Acme App" and items["acme.yaml"]["in_scope"] == [APP]
    assert items["acme.yaml"]["min_confidence"] == "HIGH" and items["acme.yaml"]["min_severity"] == "MEDIUM"
    assert "error" in items["broken.yaml"]


def test_auth_listing_never_returns_values(client: TestClient) -> None:
    res = client.get("/api/auth-states")
    assert APP_SESSION not in res.text and "old-session-xyz" not in res.text
    items = {i["file"]: i for i in res.json()["items"]}
    assert items["acme.json"]["cookie_count"] == 1 and items["acme.json"]["domains"] == [APP]
    assert items["acme.json"]["insecure_permissions"] is False and items["loose.json"]["insecure_permissions"] is True
    assert items["old.json"]["all_expired"] is True


@pytest.mark.parametrize("body,needle", [
    ({"program": "../outside/evil.yaml"}, "invalid file name"),
    ({"program": "link.yaml"}, "not found"),
    ({"program": "missing.yaml"}, "not found"),
    ({"program": "acme.yaml", "program_yaml": "name: x"}, "not both"),
    ({"storage_state": "acme.json", "storage_state_json": "{}"}, "not both"),
    ({"storage_state": "../../etc/passwd"}, "invalid file name"),
])
def test_invalid_selections_rejected(client: TestClient, server: FixtureServer, body: dict, needle: str) -> None:
    res = client.post("/api/scans", json={"url": server.url(APP, "/dashboard"), **body})
    assert res.status_code == 422 and needle in res.text, res.text


def test_validation_happens_before_queueing(client: TestClient, server: FixtureServer) -> None:
    before = len(server.hits)
    res = client.post("/api/scans", json={"url": server.url(CLEAN), "program": "acme.yaml"})
    assert res.status_code == 422 and "out of scope" in res.text
    res = client.post("/api/scans", json={"url": server.url(APP, "/dashboard"), "storage_state": "acme.json",
                                          "allow_form_submit": True, "confirm_form_submit": True})
    assert res.status_code == 422 and "cannot be combined" in res.text
    res = client.post("/api/scans", json={"url": server.url(APP, "/dashboard"), "storage_state": "old.json"})
    assert res.status_code == 422 and "expired" in res.text
    res = client.post("/api/scans", json={"url": server.url(APP, "/dashboard"), "program_yaml": "name: [unclosed"})
    assert res.status_code == 422
    assert client.get("/api/scans").json() == [] and len(server.hits) == before


def test_uploaded_auth_and_program_scan_end_to_end(client: TestClient, server: FixtureServer, dirs: dict[str, Path]) -> None:
    res = client.post("/api/scans", json={
        "url": server.url(APP, "/dashboard"), "matrix_profile": "fast",
        "program_yaml": program_yaml([APP], name="Uploaded Program"),
        "storage_state_json": auth_json(),
    })
    assert res.status_code == 202, res.text
    job = res.json()
    assert job["program"] == "Uploaded Program" and job["authenticated"] is True
    internal = client.app_state.manager.jobs[job["id"]]  # type: ignore[attr-defined]
    tempdir = internal.tempdir
    assert tempdir is not None and tempdir.is_dir() and (os.stat(tempdir).st_mode & 0o077) == 0
    assert internal.request.storage_state_json is None and internal.request.program_yaml is None  # stripped

    deadline = time.time() + 240
    detail = job
    while time.time() < deadline:
        detail = client.get(f"/api/scans/{job['id']}").json()
        if detail["status"] in ("done", "failed"):
            break
        time.sleep(1)
    assert detail["status"] == "done", detail
    assert not tempdir.exists(), "uploaded storage state must be deleted after the scan"
    assert APP_SESSION not in json.dumps(detail) and APP_SESSION not in client.get("/api/scans").text

    saved = (dirs["reports"] / f"{detail['report_id']}.json").read_text()
    assert APP_SESSION not in saved
    report = client.get(f"/api/reports/{detail['report_id']}").json()
    assert report["authenticated"] is True and report["bounty"]["program"] == "Uploaded Program"
    assert any(f["detector"] == "pii_in_transit" and f["category"] == "data_leak" for f in report["findings"])
