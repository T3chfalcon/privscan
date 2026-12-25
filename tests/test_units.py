"""Unit tests for false-positive guards and core primitives."""

from __future__ import annotations

import base64
import hashlib
import json
import struct

import pytest

from privscan import pii
from privscan.analysis import EvidenceIndex, Knowledge, assess_tracking, extract_fields, looks_like_identifier
from privscan.detectors.fingerprinting_intent import best_window, classify
from privscan.identity import CnameResolver, IdentityResolver, site_of
from privscan.models import Confidence, HookInvocation, NetworkEvent, Party, Phase
from privscan.verifier import curl_snippet


# ------------------------------------------------------------------ identity


@pytest.mark.parametrize("host,site", [
    ("www.example.co.uk", "example.co.uk"),
    ("a.b.shop.com.au", "shop.com.au"),
    ("alice.github.io", "alice.github.io"),          # PSL private suffix
    ("cdn.alice.github.io", "alice.github.io"),
    ("127.0.0.1", "127.0.0.1"),
    ("localhost", "localhost"),
])
def test_site_of(host: str, site: str) -> None:
    assert site_of(host) == site


def test_party_classification_and_allow_scope() -> None:
    ident = IdentityResolver("https://www.shop.com/", allow_scope=["shopcdn.net"])
    assert ident.classify("api.shop.com") == Party.FIRST
    assert ident.classify("img.shopcdn.net") == Party.FIRST
    assert ident.classify("shop.com.evil.net") == Party.THIRD
    assert ident.classify("bob.github.io") == Party.THIRD


class FakeResolver(CnameResolver):
    def __init__(self, table: dict[str, list[str]]) -> None:
        super().__init__(nameserver="192.0.2.1")
        self.table = table

    def chain(self, host: str) -> list[str]:
        return self.table.get(host, [])


def test_cname_cloaking_detection() -> None:
    ident = IdentityResolver(
        "https://www.shop.com/", resolver=FakeResolver({"metrics.shop.com": ["shop.com.eulerian.net"]}),
        cname_tracker_suffixes=("eulerian.net",),
    )
    assert ident.classify("metrics.shop.com") == Party.CLOAKED
    v = ident.cname("metrics.shop.com")
    assert v.cloaked and v.tracker_match == "eulerian.net" and v.target_site == "eulerian.net"
    assert ident.classify("static.shop.com") == Party.FIRST


def test_dns_response_parsing() -> None:
    q = CnameResolver.build_query("metrics.shop.com", 0x1234)
    # Response: header + question + CNAME answer (compressed name pointer to question) + A answer
    header = struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 2, 0, 0)
    question = q[12:]
    target = b"\x04shop\x03com\x08eulerian\x03net\x00"
    cname_rr = b"\xc0\x0c" + struct.pack(">HHIH", 5, 1, 60, len(target)) + target
    a_rr = b"\xc0" + bytes([12 + len(question) + 12]) + struct.pack(">HHIH", 1, 1, 60, 4) + bytes([192, 0, 2, 7])
    msg = header + question + cname_rr + a_rr
    assert CnameResolver.parse_cnames(msg, 0x1234) == ["shop.com.eulerian.net"]


# ------------------------------------------------------------------ PII guards


@pytest.mark.parametrize("email,ok", [
    ("jdoe.shopper@inboxmail.net", True),
    ("you@example.com", False),
    ("john.doe@gmail.com", False),         # canonical placeholder
    ("logo@2x.png", False),
    ("support@company.io", True),          # valid, but role-based
    ("0123456789abcdef0123456789abcdef@o123.ingest.sentry.io", False),
])
def test_email_validation(email: str, ok: bool) -> None:
    assert pii.is_valid_email(email) is ok


def test_role_emails_are_not_personal() -> None:
    assert not pii.is_personal_email("support@company.io")
    assert pii.is_personal_email("maria.gonzalez84@inboxmail.net")


def test_hashed_email_requires_correlation_or_key() -> None:
    email = "jdoe.shopper@inboxmail.net"
    h = hashlib.sha256(email.encode()).hexdigest()
    idx = EvidenceIndex()
    idx.add_email(email, "test")
    keys = frozenset({"hem"})
    hits = pii.scan_field("x", h, idx.email_hashes, keys)
    assert hits and hits[0].kind == "hashed_email" and hits[0].confidence == Confidence.CONFIRMED
    unrelated = hashlib.md5(b"hello").hexdigest()
    assert pii.scan_field("v", unrelated, idx.email_hashes, keys) == []       # cache buster
    keyed = pii.scan_field("hem", unrelated, idx.email_hashes, keys)
    assert keyed and keyed[0].confidence == Confidence.HIGH


def _jwt() -> str:
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()  # noqa: E731
    return f"{enc({'alg': 'HS256', 'typ': 'JWT'})}.{enc({'sub': '42', 'email_verified': True})}.c2lnbmF0dXJlc2ln"


def test_jwt_and_api_key_detection() -> None:
    tok = _jwt()
    kinds = {h.kind for h in pii.scan_field("token", tok)}
    assert "jwt" in kinds
    assert pii.decode_jwt("eyJub3QiOiJqd3QifQ.eyJzdWIiOiIxIn0.x") is None  # header lacks alg
    keys = pii.scan_field("k", "AKIAIOSFODNN7EXAMPLE")
    assert keys and keys[0].detail["pattern"] == "aws_access_key_id"


@pytest.mark.parametrize("phone,ok", [("+14155550198", True), ("1234567890", False), ("0000000000", False), ("abc1234567", False)])
def test_phone_validation(phone: str, ok: bool) -> None:
    assert pii.is_valid_phone(phone) is ok


def test_phone_requires_key() -> None:
    assert pii.scan_field("order_id", "+14155550198") == []
    assert pii.scan_field("phone", "+14155550198")[0].kind == "phone"


def test_identifier_heuristics() -> None:
    assert looks_like_identifier("3f2b8c1e-9a4d-4e7f-8b1a-2c3d4e5f6a7b")
    assert looks_like_identifier("GA1.1.1234567890.1700000000")
    assert not looks_like_identifier("pageview")
    assert not looks_like_identifier("1700000000000")  # timestamp
    assert not looks_like_identifier("https://example.org/page")


# ------------------------------------------------------------------ tracking assessment


def _event(url: str, **kw: object) -> NetworkEvent:
    from privscan.identity import host_of
    base = dict(id="baseline-00001", phase=Phase.BASELINE, page_url="https://shop.com/", url=url, method="GET",
                resource_type="image", ts_ms=10.0, party=Party.THIRD, site=site_of(host_of(url)), host=host_of(url),
                status=204)
    base.update(kw)
    return NetworkEvent(**base)  # type: ignore[arg-type]


def test_cdn_script_with_cache_buster_is_not_tracking() -> None:
    k = Knowledge.load()
    ev = _event("https://static-cdn.net/lib.js?v=5d41402abc4b2a76b9719d911017c592", resource_type="script", status=200)
    assert not assess_tracking(ev, k, EvidenceIndex()).is_tracking


def test_beacon_with_correlated_id_is_confirmed() -> None:
    k = Knowledge.load()
    idx = EvidenceIndex()
    from privscan.analysis import StoredIdentifier
    uid = "3f2b8c1e-9a4d-4e7f-8b1a-2c3d4e5f6a7b"
    idx.add_stored(StoredIdentifier(uid, "localStorage '_uid'", "localStorage", "_uid", "https://shop.com", Phase.BASELINE))
    ev = _event(f"https://collector.example-analytics.net/collect?uid={uid}&ev=pv")
    a = assess_tracking(ev, k, idx)
    assert a.is_tracking and a.confidence == Confidence.CONFIRMED
    assert "identifier_correlated_with_first_party_storage" in a.signals


def test_first_party_never_tracking() -> None:
    ev = _event("https://shop.com/collect?uid=3f2b8c1e-9a4d-4e7f-8b1a-2c3d4e5f6a7b", party=Party.FIRST)
    assert not assess_tracking(ev, Knowledge.load(), EvidenceIndex()).is_tracking


def test_extract_fields_handles_json_and_base64() -> None:
    payload = base64.b64encode(json.dumps({"user": {"email": "jdoe.shopper@inboxmail.net"}}).encode()).decode()
    ev = _event(f"https://t.example-analytics.net/e?d={payload}", method="POST", resource_type="fetch",
                post_data='{"a":{"b":"c"}}', request_headers={"content-type": "application/json"})
    fields = {(f.location, f.key): f.value for f in extract_fields(ev)}
    assert fields[("body", "a.b")] == "c"
    assert fields[("query", "d(b64).user.email")] == "jdoe.shopper@inboxmail.net"


def test_allowlist() -> None:
    k = Knowledge.load()
    assert k.is_allowlisted_url("https://www.google.com/recaptcha/api.js")
    assert k.is_allowlisted_host("challenges.cloudflare.com")
    assert not k.is_allowlisted_host("metrics-collector.net")
    assert k.known_tracker("https://www.facebook.com/tr?id=1") == "facebook.com/tr"
    assert k.known_tracker("https://www.facebook.com/profile") is None


# ------------------------------------------------------------------ fingerprinting scoring


def _hook(api: str, method: str, ts: float, **detail: object) -> HookInvocation:
    return HookInvocation(phase=Phase.BASELINE, page_url="https://shop.com/", frame_url="https://shop.com/",
                          ts_ms=ts, api=api, method=method, detail=dict(detail), script_url="https://x.net/fp.js")  # type: ignore[arg-type]


def test_visible_chart_canvas_is_not_fingerprinting() -> None:
    visible = {"attached": True, "visible": True, "width": 480, "height": 240, "text_draws": 4}
    hooks = [_hook("canvas", "getImageData", 1, canvas=visible), _hook("canvas", "toDataURL", 2, canvas=visible)]
    assert classify(best_window(hooks)) is None


def test_multi_signal_fingerprinting_confirmed() -> None:
    hidden = {"attached": False, "visible": False, "width": 240, "height": 60, "text_draws": 1}
    hooks = [
        _hook("canvas", "toDataURL", 10, canvas=hidden),
        _hook("webgl", "getParameter", 20, param="UNMASKED_RENDERER_WEBGL"),
        _hook("audio", "OfflineAudioContext", 30),
        _hook("audio", "startRendering", 40),
    ]
    assert classify(best_window(hooks)) == Confidence.CONFIRMED


def test_signals_outside_window_do_not_combine() -> None:
    hidden = {"attached": False, "visible": False, "width": 240, "height": 60, "text_draws": 0}
    hooks = [_hook("canvas", "toDataURL", 0, canvas=hidden), _hook("audio", "startRendering", 10_000)]
    assert classify(best_window(hooks)) in (None, Confidence.MEDIUM)


def test_media_devices_with_getusermedia_is_benign() -> None:
    hooks = [_hook("media_devices", "getUserMedia", 1), _hook("media_devices", "enumerateDevices", 2)]
    assert best_window(hooks).score == 0


# ------------------------------------------------------------------ redaction / repro


def test_redaction_masks_registered_and_pattern_values() -> None:
    from privscan.redaction import REDACTED_EMAIL, REDACTED_TOKEN, sanitize_text
    out = sanitize_text(
        "uid=custom-visitor-77&em=jdoe.shopper%40inboxmail.net contact maria.g84@inboxmail.net t=" + _jwt(),
        {"custom-visitor-77": REDACTED_TOKEN},
    )
    assert "custom-visitor-77" not in out and "maria.g84@" not in out and "jdoe.shopper" not in out
    assert out.count(REDACTED_EMAIL) == 2 and _jwt() not in out


def test_curl_snippet() -> None:
    cmd = curl_snippet({"method": "POST", "url": "https://t.net/collect?a=1",
                        "headers": {"referer": "https://shop.com/", "cookie": "x=1"}, "body": "uid=1&ev=pv"})
    assert cmd.startswith("curl -sS -i -X POST 'https://t.net/collect?a=1'")
    assert "Referer: https://shop.com/" in cmd and "--data-raw 'uid=1&ev=pv'" in cmd
    assert "Cookie" not in cmd


# ------------------------------------------------------------------ deep-audit units


def test_contrast_and_asymmetry() -> None:
    from privscan.detectors.dark_pattern_scorer import asymmetry, contrast
    assert round(contrast("rgb(0, 0, 0)", "rgb(255, 255, 255)"), 1) == 21.0
    accept = {"area": 7000, "font_size": 18, "color": "rgb(255, 255, 255)", "background": "rgb(10, 125, 62)",
              "parent_background": "rgb(255, 255, 255)"}
    reject = {"area": 900, "font_size": 11, "color": "rgb(196, 196, 196)", "background": "rgb(238, 238, 238)",
              "parent_background": "rgb(255, 255, 255)"}
    n, reasons = asymmetry(accept, reject)
    assert n == 4, reasons
    same = dict(accept)
    assert asymmetry(accept, same)[0] == 0


def test_canary_matching_full_partial_hashed() -> None:
    import hashlib
    from privscan.detectors.canary_leak import find_canary_hits
    from privscan.models import CanaryRecord, InteractionLog
    log = InteractionLog(canary_token="pvscnabc123", canaries=[
        CanaryRecord(value="pvscnabc123f0@example.invalid", field_selector="#e", field_name="email",
                     field_type="email", form_kind="newsletter", typed_at_ms=100, blurred_at_ms=900)])
    full = _event("https://rec.example-replay.net/r", method="POST", resource_type="ping", ts_ms=950,
                  post_data='{"v":"pvscnabc123f0@example.invalid"}')
    assert find_canary_hits(full, log)[0].mode == "full"
    partial = _event("https://rec.example-replay.net/k?d=pvscnabc1", ts_ms=300)
    hit = find_canary_hits(partial, log)[0]
    assert hit.mode == "partial" and hit.matched == "pvscnabc1"
    digest = hashlib.sha256(b"pvscnabc123f0@example.invalid").hexdigest()
    assert find_canary_hits(_event(f"https://ads.example-net.com/p?hem={digest}", ts_ms=950), log)[0].mode == "hashed:sha256"
    assert find_canary_hits(_event("https://ads.example-net.com/p?q=unrelated", ts_ms=950), log) == []


def test_canary_values_are_synthetic() -> None:
    from privscan import pii
    from privscan.interactions import canary_base, canary_value
    base = canary_base("https://shop.example/")
    email = canary_value(base, 3, "email", "email", "")
    assert email.endswith("@example.invalid") and not pii.is_valid_email(email)
    assert canary_value(base, 1, "password", "pw", "").startswith(base)
    assert canary_base("https://shop.example/") == base  # deterministic


def test_csp_parsing_and_scorecard_grades() -> None:
    from privscan.detectors.header_hardening import parse_csp
    from privscan.scorecard import grade_for
    d = parse_csp("default-src 'self'; script-src 'self' 'unsafe-inline'; connect-src *")
    assert d["connect-src"] == ["*"] and "'unsafe-inline'" in d["script-src"]
    assert [grade_for(s) for s in (95, 85, 75, 65, 10)] == ["A", "B", "C", "D", "F"]


def test_fourth_party_chain_walk() -> None:
    from privscan.detectors.third_party_chain import chain_for
    page = _event("https://news.example-site.com/", resource_type="document", party=Party.FIRST)
    tm = _event("https://tm.tagmgr-example.net/tm.js", resource_type="script", initiator_url=page.url)
    sub = _event("https://sub.partner-example.org/s.js", resource_type="script", initiator_url=tm.url)
    px = _event("https://px.adx-example.io/p?uid=1", initiator_url=sub.url)
    by_url = {e.url: e for e in (page, tm, sub, px)}
    assert chain_for(px, by_url) == [page.url, tm.url, sub.url, px.url]


def test_matrix_plan() -> None:
    from privscan.matrix import plan
    from privscan.models import ScanSettings
    full = [s.phase.value for s in plan(ScanSettings(url="https://x.example/"), "scan")]
    assert full == ["baseline", "active", "reject", "accept", "gpc", "dnt"]
    lite = [s.phase.value for s in plan(ScanSettings(url="https://x.example/", full_matrix=False, active_browse=False), "scan")]
    assert lite == ["baseline", "reject"]
    gpc = next(s for s in plan(ScanSettings(url="https://x.example/"), "scan") if s.gpc)
    assert gpc.extra_headers == {"Sec-GPC": "1"} and gpc.init_config["gpc"] is True
