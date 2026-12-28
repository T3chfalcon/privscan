"""Deterministic Playwright/Chromium runner implementing the 3-phase state machine:

* Phase 0 ``baseline`` - fresh context, load target, no interaction.
* Phase 1 ``reject``   - fresh context, load target, click "Reject All"/dismiss, reload.
* Phase 2 ``crawl``    - same-origin BFS (in the post-reject state) up to ``max_pages``.
"""

from __future__ import annotations

import asyncio
import re
import fnmatch
import logging
import time
from collections import deque
from importlib import resources
from typing import Any, Callable
from urllib.parse import urldefrag, urlsplit

import orjson
from playwright.async_api import Browser, BrowserContext, Page, Request, Route, async_playwright
from playwright.async_api import Error as PWError
from playwright.async_api import TimeoutError as PWTimeout

from .auth import AuthState, denied_while_authenticated, looks_like_login
from .bounty import ProgramSpec, RateLimiter
from .consent import ConsentHandler
from .interactions import InteractionRunner
from .matrix import CRAWL_SPEC, ContextSpec
from .identity import IdentityResolver, host_of, site_of
from .models import (
    CacheEntry,
    ConsentAction,
    CookieRecord,
    DocumentSnapshot,
    HookInvocation,
    InteractionLog,
    NetworkEvent,
    Phase,
    PhaseCapture,
    ScanCapture,
    ScanSettings,
    ServiceWorkerRecord,
    StorageSnapshot,
)

log = logging.getLogger("privscan.engine")

PRELOAD_JS = resources.files("privscan.hooks").joinpath("preload.js").read_text(encoding="utf-8")
HOOK_APIS = {"canvas", "webgl", "audio", "ua_ch", "media_devices", "storage", "cookie", "beacon", "fetch", "xhr",
             "privacy_signal", "dom_observer", "listener", "resource"}
BODY_TYPES = ("json", "html", "text/plain", "javascript")
DEFAULT_DENY = ("*logout*", "*log-out*", "*signout*", "*sign-out*", "*/delete*", "*unsubscribe*")
SKIP_EXTENSIONS = (".pdf", ".zip", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".mp4", ".mp3",
                   ".dmg", ".exe", ".gz", ".tar", ".css", ".js", ".ico", ".woff", ".woff2", ".xml")

STORAGE_DUMP_JS = """() => {
  const dump = (s) => { const o = {}; try { for (let i = 0; i < s.length; i++) { const k = s.key(i); o[k] = String(s.getItem(k)).slice(0, 4000); } } catch (e) {} return o; };
  let ls = {}, ss = {};
  try { ls = dump(window.localStorage); } catch (e) {}
  try { ss = dump(window.sessionStorage); } catch (e) {}
  return { origin: location.origin, local: ls, session: ss };
}"""
INPUTS_JS = """() => Array.from(document.querySelectorAll('input, textarea, select')).slice(0, 200).map(e => {
  const cls = typeof e.className === 'string' ? e.className : '';
  const attrs = Array.from(e.attributes).map(a => a.name.toLowerCase());
  const maskAttr = attrs.some(n => /^data-(mask|masked|private|hj-suppress|hj-masked|clarity-mask|sl|recording-disable|ph-no-capture|dd-privacy|lr-hide|fs-mask|fs-exclude|cs-mask|qm-mask|mf-mask|sensitive)$/.test(n));
  const maskClass = /(^|\\s)(fs-exclude|fs-mask|fs-block|rr-block|rr-mask|rr-ignore|ph-no-capture|lr-hide|clarity-mask|hj-suppress|data-hj-suppress|_cs-mask|sensitive|private|mask)(\\s|$)/i.test(cls);
  const maskAncestor = !!(e.parentElement && e.parentElement.closest('[data-private],[data-mask],[data-hj-suppress],[data-clarity-mask],[data-recording-disable],.fs-exclude,.fs-mask,.rr-block,.rr-mask,.ph-no-capture,.lr-hide'));
  const r = e.getBoundingClientRect();
  return { tag: e.tagName.toLowerCase(), type: (e.getAttribute('type') || (e.tagName === 'TEXTAREA' ? 'textarea' : 'text')).toLowerCase(),
           name: (e.name || e.id || '').slice(0, 80), autocomplete: (e.getAttribute('autocomplete') || '').toLowerCase(),
           masked: maskAttr || maskClass || maskAncestor, visible: r.width > 0 && r.height > 0 };
})"""
SW_JS = """async () => {
  const out = { registrations: [], caches: [] };
  try {
    if (navigator.serviceWorker) {
      for (const r of await navigator.serviceWorker.getRegistrations()) {
        const w = r.active || r.waiting || r.installing;
        let source = null;
        if (w) { try { source = (await (await fetch(w.scriptURL, { cache: 'no-store' })).text()).slice(0, 200000); } catch (e) {} }
        out.registrations.push({ scope: r.scope, script_url: w ? w.scriptURL : null, source });
      }
    }
  } catch (e) {}
  try {
    if (window.caches) {
      for (const name of await caches.keys()) {
        const c = await caches.open(name);
        for (const req of (await c.keys()).slice(0, 50)) {
          const res = await c.match(req);
          const ct = res ? (res.headers.get('content-type') || '') : '';
          let body = '';
          if (res && /json|html|text|javascript/.test(ct)) { try { body = (await res.clone().text()).slice(0, 50000); } catch (e) {} }
          out.caches.push({ cache: name, url: req.url, content_type: ct, body });
        }
      }
    }
  } catch (e) {}
  return out;
}"""
PENDING_TIMERS_JS = "() => { const f = window[Symbol.for('privscan.pendingTimers')]; return typeof f === 'function' ? f() : 0; }"
META_REFERRER_JS = """() => { const m = document.querySelector('meta[name="referrer" i]'); return m ? m.getAttribute('content') : null; }"""


class ScanError(RuntimeError):
    pass


async def _bounded(coro: Any, default: Any, timeout: float = 3.0) -> Any:
    try:
        return await asyncio.wait_for(coro, timeout)
    except (PWError, asyncio.TimeoutError, ValueError):
        return default


def _decode(buf: bytes | None, limit: int) -> str | None:
    if buf is None:
        return None
    return buf[:limit].decode("utf-8", errors="replace")


class PhaseRecorder:
    """Collects network, hook, storage and document evidence for one phase."""

    def __init__(self, phase: Phase, settings: ScanSettings, identity: IdentityResolver,
                 flags: dict[str, Any] | None = None) -> None:
        self.phase = phase
        self.flags = dict(flags or {})
        self.settings = settings
        self.identity = identity
        self.t0 = time.time() * 1000.0
        self.current_page_url = settings.url
        self._requests: list[tuple[Request, float, str, str | None]] = []
        self._finished: set[Request] = set()
        self._bodies: dict[Request, str] = {}
        self._tasks: set[asyncio.Task[Any]] = set()
        self._initiators: dict[str, list[str]] = {}
        self._pages: set[int] = set()
        self._inflight: set[Request] = set()
        self.last_activity_ms = 0.0
        # main-frame navigation responses (status, lower-cased headers) and challenge-platform
        # requests: lets bot-wall detection work even when the interstitial never finishes loading
        self.nav_responses: list[tuple[int, dict[str, str]]] = []
        self.challenge_requests: int = 0
        self.hooks: list[HookInvocation] = []
        self.storage: list[StorageSnapshot] = []
        self.documents: list[DocumentSnapshot] = []
        self.pages: list[str] = []
        self.errors: list[str] = []
        self.consent: ConsentAction | None = None
        self.interactions: InteractionLog | None = None
        self.service_workers: list[ServiceWorkerRecord] = []
        self.cache_entries: list[CacheEntry] = []

    def now_ms(self) -> float:
        return time.time() * 1000.0 - self.t0

    # ---------------------------------------------------------------- wiring
    async def attach(self, context: BrowserContext, init_config: dict[str, Any] | None = None) -> None:
        await context.expose_binding("__privscanReport", self._on_hook)
        cfg = orjson.dumps(init_config or {}).decode()
        await context.add_init_script(
            script=f"try {{ Object.defineProperty(window, Symbol.for('privscan.config'), {{ value: Object.freeze({cfg}) }}); }} catch (e) {{}}"
        )
        await context.add_init_script(script=PRELOAD_JS)
        context.on("request", self._on_request)
        context.on("requestfinished", self._on_finished)
        context.on("requestfailed", self._on_failed)
        context.on("response", self._on_response)
        context.on("page", self._on_new_page)

    def _spawn(self, coro: Any) -> None:
        task = asyncio.ensure_future(coro)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    def _on_new_page(self, page: Page) -> None:
        self._spawn(self.ensure_page(page))

    async def ensure_page(self, page: Page) -> None:
        if id(page) in self._pages:
            return
        self._pages.add(id(page))
        page.on("dialog", lambda d: self._spawn(_bounded(d.dismiss(), None)))
        try:
            cdp = await page.context.new_cdp_session(page)
            cdp.on("Network.requestWillBeSent", self._on_cdp_request)
            await cdp.send("Network.enable")
            await cdp.send("Network.setCacheDisabled", {"cacheDisabled": True})
        except PWError as exc:
            log.debug("CDP attach failed: %s", exc)

    def _on_cdp_request(self, params: dict[str, Any]) -> None:
        req = params.get("request") or {}
        url = req.get("url")
        init = params.get("initiator") or {}
        src = None
        stack = init.get("stack") or {}
        while stack and not src:
            for frame in stack.get("callFrames") or []:
                furl = frame.get("url") or ""
                if furl and "privscan-preload" not in furl:  # skip our own Proxy wrappers
                    src = furl
                    break
            stack = stack.get("parent") or {}
        src = src or init.get("url")
        if url and src:
            self._initiators.setdefault(url, []).append(src)

    @property
    def inflight(self) -> int:
        return len(self._inflight)

    def _touch(self) -> None:
        self.last_activity_ms = self.now_ms()

    def _on_response(self, response: Any) -> None:
        # Headers received counts as settled: bodies a page never reads never "finish".
        self._inflight.discard(response.request)
        self._touch()
        try:
            req = response.request
            if req.is_navigation_request() and req.frame == req.frame.page.main_frame:
                self.nav_responses.append(
                    (int(response.status), {str(k).lower(): str(v) for k, v in response.headers.items()}))
        except (PWError, AttributeError):
            pass

    def _on_failed(self, request: Request) -> None:
        self._inflight.discard(request)
        self._touch()

    def _on_hook(self, source: dict[str, Any], payload: str) -> None:
        self._touch()
        try:
            batch = orjson.loads(payload)
        except orjson.JSONDecodeError:
            return
        page_url = self.current_page_url
        try:
            page = source.get("page")
            if page is not None:
                page_url = page.url
        except PWError:
            pass
        for item in batch if isinstance(batch, list) else []:
            api = item.get("api")
            if api not in HOOK_APIS:
                continue
            try:
                self.hooks.append(HookInvocation(
                    phase=self.phase,
                    page_url=page_url,
                    frame_url=str(item.get("frame") or page_url),
                    ts_ms=float(item.get("ts", self.t0)) - self.t0,
                    api=api,
                    method=str(item.get("method", ""))[:80],
                    detail=item.get("detail") if isinstance(item.get("detail"), dict) else {},
                    stack=[str(s)[:400] for s in (item.get("stack") or [])][:8],
                    script_url=item.get("script"),
                ))
            except ValueError as exc:
                log.debug("bad hook record: %s", exc)

    def _on_request(self, request: Request) -> None:
        page_url = self.current_page_url
        frame_url: str | None = None
        try:
            frame = request.frame
            frame_url = frame.url
            main = frame.page.main_frame
            if request.is_navigation_request() and frame == main:
                page_url = request.url
            elif main.url and not main.url.startswith("about:"):
                page_url = main.url
        except PWError:
            pass
        self._requests.append((request, self.now_ms(), page_url, frame_url))
        if CHALLENGE_REQUEST_RE.search(request.url):
            self.challenge_requests += 1
        self._inflight.add(request)
        self._touch()

    def _on_finished(self, request: Request) -> None:
        self._finished.add(request)
        self._inflight.discard(request)
        self._touch()
        if request.resource_type in ("document", "xhr", "fetch", "script"):
            self._spawn(self._grab_body(request))

    async def _grab_body(self, request: Request) -> None:
        resp = await _bounded(request.response(), None)
        if resp is None:
            return
        headers = await _bounded(resp.all_headers(), {})
        ctype = headers.get("content-type", "").lower()
        if not any(t in ctype for t in BODY_TYPES):
            return
        clen = headers.get("content-length", "")
        if clen.isdigit() and int(clen) > self.settings.body_limit_bytes * 4:
            return
        body = await _bounded(resp.body(), None, timeout=5.0)
        text = _decode(body, self.settings.body_limit_bytes)
        if text is not None:
            self._bodies[request] = text

    # ---------------------------------------------------------------- snapshots
    async def snapshot_storage(self, context: BrowserContext, page: Page) -> None:
        cookies: list[CookieRecord] = []
        for c in await _bounded(context.cookies(), []):
            domain = str(c.get("domain", "")).lstrip(".")
            cookies.append(CookieRecord(
                name=str(c.get("name", "")),
                value=str(c.get("value", ""))[:4000],
                domain=str(c.get("domain", "")),
                path=str(c.get("path", "/")),
                expires=float(c.get("expires", -1) or -1),
                http_only=bool(c.get("httpOnly", False)),
                secure=bool(c.get("secure", False)),
                same_site=c.get("sameSite"),
                party=self.identity.classify(domain),
            ))
        local: dict[str, dict[str, str]] = {}
        session: dict[str, dict[str, str]] = {}
        for frame in page.frames:
            if frame.is_detached():
                continue
            data = await _bounded(frame.evaluate(STORAGE_DUMP_JS), None)
            if not isinstance(data, dict) or not str(data.get("origin", "")).startswith("http"):
                continue
            origin = str(data["origin"])
            if data.get("local"):
                local.setdefault(origin, {}).update({str(k): str(v) for k, v in data["local"].items()})
            if data.get("session"):
                session.setdefault(origin, {}).update({str(k): str(v) for k, v in data["session"].items()})
        self.storage.append(StorageSnapshot(
            phase=self.phase, page_url=page.url, ts_ms=self.now_ms(), epoch_s=time.time(),
            cookies=cookies, local_storage=local, session_storage=session,
        ))

    async def snapshot_document(self, page: Page, requested_url: str, response: Any) -> None:
        headers: dict[str, str] = {}
        status = None
        chain: list[str] = []
        if response is not None:
            status = response.status
            headers = await _bounded(response.all_headers(), {})
            r = response.request.redirected_from
            while r is not None and len(chain) < 20:
                chain.insert(0, r.url)
                r = r.redirected_from
        html = await _bounded(page.content(), "", timeout=10.0)
        meta = await _bounded(page.evaluate(META_REFERRER_JS), None)
        inputs = await _bounded(page.evaluate(INPUTS_JS), [])
        self.documents.append(DocumentSnapshot(
            phase=self.phase, requested_url=requested_url, url=page.url, status=status,
            headers=headers, html=html[: self.settings.body_limit_bytes],
            referrer_policy=headers.get("referrer-policy"), meta_referrer=meta,
            redirect_chain=chain, ts_ms=self.now_ms(), inputs=inputs if isinstance(inputs, list) else [],
        ))
        if page.url not in self.pages:
            self.pages.append(page.url)

    async def snapshot_service_workers(self, page: Page) -> None:
        data = await _bounded(page.evaluate(SW_JS), None, timeout=10.0)
        if not isinstance(data, dict):
            return
        for r in data.get("registrations") or []:
            self.service_workers.append(ServiceWorkerRecord(
                scope=str(r.get("scope", "")), script_url=r.get("script_url"), script_source=r.get("source"),
            ))
        for c in data.get("caches") or []:
            self.cache_entries.append(CacheEntry(
                cache_name=str(c.get("cache", "")), url=str(c.get("url", "")),
                content_type=str(c.get("content_type", "")), body=str(c.get("body", "")),
            ))

    # ---------------------------------------------------------------- finalize
    async def finalize(self) -> PhaseCapture:
        if self._tasks:
            await asyncio.wait(list(self._tasks), timeout=10.0)
        # JS-level attribution (sendBeacon/fetch/XHR/img.src call sites) beats CDP, which
        # attributes deferred image loads to the document.
        self._hook_initiators: dict[str, list[str]] = {}
        for h in sorted(self.hooks, key=lambda x: x.ts_ms):
            url = h.detail.get("url") if h.api in ("beacon", "fetch", "xhr", "resource") else None
            if isinstance(url, str) and h.script_url:
                self._hook_initiators.setdefault(url, []).append(h.script_url)
        hosts = {host_of(r.url) for r, *_ in self._requests}
        await asyncio.to_thread(self.identity.prefetch, [h for h in hosts if h])
        sem = asyncio.Semaphore(16)

        async def build(idx: int, item: tuple[Request, float, str, str | None]) -> NetworkEvent | None:
            req, ts, page_url, frame_url = item
            async with sem:
                return await self._build_event(idx, req, ts, page_url, frame_url)

        built = await asyncio.gather(*(build(i, it) for i, it in enumerate(self._requests)))
        network = [e for e in built if e is not None]
        return PhaseCapture(
            phase=self.phase, started_epoch_ms=self.t0, network=network,
            hooks=sorted(self.hooks, key=lambda h: h.ts_ms), storage=self.storage,
            documents=self.documents, pages=self.pages, consent=self.consent, errors=self.errors,
            interactions=self.interactions, service_workers=self.service_workers,
            cache_entries=self.cache_entries, flags=self.flags,
        )

    async def _build_event(self, idx: int, req: Request, ts: float, page_url: str,
                           frame_url: str | None) -> NetworkEvent | None:
        url = req.url
        if not url.startswith(("http://", "https://")):
            return None
        headers = await _bounded(req.all_headers(), dict(req.headers))
        resp = None
        if req in self._finished or req.redirected_to is not None:
            resp = await _bounded(req.response(), None)
        status = None
        rheaders: dict[str, str] = {}
        if resp is not None:
            status = resp.status
            rheaders = await _bounded(resp.all_headers(), dict(resp.headers))
        try:
            post = _decode(req.post_data_buffer, 64_000)
        except (PWError, ValueError):
            post = None
        hook_list = self._hook_initiators.get(url)
        init_list = self._initiators.get(url)
        cdp_initiator = init_list.pop(0) if init_list else None
        initiator = hook_list.pop(0) if hook_list else cdp_initiator
        host = host_of(url)
        return NetworkEvent(
            id=f"{self.phase.value}-{idx:05d}",
            phase=self.phase,
            page_url=page_url,
            frame_url=frame_url,
            url=url,
            method=req.method,
            resource_type=req.resource_type,
            ts_ms=round(ts, 2),
            request_headers={k.lower(): v for k, v in headers.items()},
            post_data=post,
            status=status,
            response_headers={k.lower(): v for k, v in rheaders.items()},
            mime_type=(rheaders.get("content-type") or "").split(";")[0].strip() or None,
            response_body=self._bodies.get(req),
            failure=req.failure,
            initiator_url=initiator,
            redirected_from=req.redirected_from.url if req.redirected_from else None,
            party=self.identity.classify(host),
            site=site_of(host),
            host=host,
        )


async def wait_quiet(page: Page, rec: PhaseRecorder, max_ms: int, settings: ScanSettings) -> float:
    """Wait up to *max_ms*, returning early once the page is quiet: no in-flight requests,
    no network/hook activity for ``quiet_ms`` and no pending short timers (delayed flushes).
    Returns the time actually waited (ms)."""
    start = rec.now_ms()
    if not settings.idle_backoff:
        await asyncio.sleep(max_ms / 1000.0)
        return rec.now_ms() - start
    floor = min(400.0, float(max_ms))
    while True:
        elapsed = rec.now_ms() - start
        if elapsed >= max_ms:
            break
        if elapsed >= floor and rec.inflight == 0 and rec.now_ms() - rec.last_activity_ms >= settings.quiet_ms:
            timers = await _bounded(page.evaluate(PENDING_TIMERS_JS), 1, timeout=1.0)
            if not timers:
                break
        await asyncio.sleep(0.1)
    return rec.now_ms() - start


ProgressFn = Callable[[str, dict[str, Any]], None]


def _install_closed_target_filter() -> None:
    """Silence one known-harmless asyncio log: Playwright header lookups we already timed out on
    (see _bounded) can complete after their context closed and log 'Task exception was never
    retrieved ... TargetClosedError'. Busy real sites produce hundreds of these. Every other
    exception still reaches the default handler."""
    loop = asyncio.get_running_loop()
    previous = loop.get_exception_handler()
    if getattr(previous, "_privscan_filter", False):
        return

    def handler(lp: asyncio.AbstractEventLoop, context: dict[str, Any]) -> None:
        exc = context.get("exception")
        if isinstance(exc, PWError) and "has been closed" in str(exc) and \
                "never retrieved" in str(context.get("message", "")):
            return
        if previous is not None:
            previous(lp, context)
        else:
            lp.default_exception_handler(context)

    handler._privscan_filter = True  # type: ignore[attr-defined]
    loop.set_exception_handler(handler)


CHALLENGE_TITLE_RE = re.compile(
    r"<title>\s*(?:just a moment|attention required|checking your (?:browser|request)|access denied|"
    r"verify(?:ing)? you are (?:a )?human|security check|please wait|ddos-guard|pardon our interruption)",
    re.I)
CHALLENGE_BODY_RE = re.compile(
    r"cf-challenge|challenge-platform/h/|cf-turnstile|captcha-delivery\.com|geo\.captcha-delivery|"
    r"px-captcha|_Incapsula_Resource|perimeterx|ddos-guard", re.I)


CHALLENGE_REQUEST_RE = re.compile(
    r"/cdn-cgi/challenge-platform/|^https?://challenges\.cloudflare\.com/|captcha-delivery\.com/|"
    r"/_Incapsula_Resource|px-captcha", re.IGNORECASE)
BLOCKING_STATUSES = frozenset({401, 403, 429, 503})
#: cached page assets a normal browser fetches in bursts; not rate-limited unless the program asks
STATIC_RESOURCE_TYPES = frozenset({"script", "stylesheet", "image", "font", "media", "manifest", "texttrack"})


def navigation_was_challenged(nav_responses: list[tuple[int, dict[str, str]]], challenge_requests: int) -> bool:
    """Bot wall seen at the network layer, for interstitials that never finish loading (the page
    keeps re-navigating, so its HTML cannot be read). Cloudflare marks challenge responses with
    ``cf-mitigated: challenge``; otherwise require a blocking main-document status *and* a request
    to a challenge platform during the same visit (a Turnstile widget on a 200 page is not a wall)."""
    for status, headers in nav_responses:
        if headers.get("cf-mitigated", "").lower() == "challenge":
            return True
        if status in BLOCKING_STATUSES and challenge_requests > 0:
            return True
    return False


def looks_like_bot_challenge(status: int | None, html: str) -> bool:
    """A bot-protection interstitial rather than the site (Cloudflare, DataDome, PerimeterX,
    Imperva, DDoS-Guard). Requires a challenge title, or a blocking status plus a challenge
    marker, so ordinary pages that merely load a CAPTCHA widget are not affected."""
    head = html[:20_000]
    if CHALLENGE_TITLE_RE.search(head):
        return True
    return status in (401, 403, 429, 503) and bool(CHALLENGE_BODY_RE.search(head))


class ScanEngine:
    def __init__(self, settings: ScanSettings, identity: IdentityResolver, progress: ProgressFn | None = None,
                 program: ProgramSpec | None = None, auth: AuthState | None = None) -> None:
        self.progress = progress
        self.challenged = False
        self.s = settings
        self.identity = identity
        self.program = program
        self.auth = auth
        self.limiter = RateLimiter(program.rate_limit_rps) if program and program.rate_limit_rps else None
        self.consent = ConsentHandler(wait_ms=settings.consent_wait_ms)
        self.interactions = InteractionRunner(settings)
        self._ua: str | None = settings.user_agent

    def _emit(self, event: str, **data: Any) -> None:
        if self.progress is not None:
            try:
                self.progress(event, data)
            except Exception:  # progress reporting must never break a scan
                log.debug("progress callback failed", exc_info=True)

    # ---------------------------------------------------------------- browser setup
    def _launch_args(self) -> list[str]:
        args = [
            "--no-first-run", "--no-default-browser-check", "--disable-sync",
            "--disable-default-apps", "--disable-component-update", "--disable-background-networking",
            "--disable-features=Translate,OptimizationHints,MediaRouter",
            "--enable-unsafe-swiftshader", "--mute-audio",
        ]
        if self.s.host_resolver_rules:
            args.append(f"--host-resolver-rules={self.s.host_resolver_rules}")
        return args

    @staticmethod
    async def _native_user_agent(browser: Browser) -> str:
        probe = await browser.new_context()
        try:
            page = await probe.new_page()
            return str(await page.evaluate("navigator.userAgent"))
        finally:
            await probe.close()

    async def _new_context(self, browser: Browser, spec: ContextSpec,
                           storage_state: dict[str, Any] | None = None) -> BrowserContext:
        if self._ua is None:
            # The browser's own User-Agent, unmodified: a disguised UA ("Chrome/...") contradicts
            # the client hints headless Chromium still sends, which bot defences read as a spoofed
            # client and challenge. privscan identifies itself honestly instead.
            self._ua = await self._native_user_agent(browser)
            if self.program and self.program.user_agent_suffix:
                self._ua += " " + self.program.user_agent_suffix
        if storage_state is None and self.auth is not None:
            storage_state = self.auth.state  # every matrix context starts logged in
        ctx = await browser.new_context(
            viewport={"width": 1366, "height": 768},
            locale="en-US",
            timezone_id="UTC",
            user_agent=self._ua,
            service_workers="allow" if spec.service_workers else "block",
            accept_downloads=False,
            ignore_https_errors=self.s.ignore_https_errors,
            extra_http_headers=spec.extra_headers or None,
            storage_state=storage_state,  # type: ignore[arg-type]
        )
        if self.program and (self.program.headers or self.limiter):
            # Identification headers + rate limit apply ONLY to in-scope hosts: third-party
            # trackers never learn the researcher's handle and are never throttled.
            await ctx.route(self.program.in_scope, self._scoped_route)
        return ctx

    async def _scoped_route(self, route: Route) -> None:
        try:
            if self.limiter is not None and (
                (self.program is not None and self.program.rate_limit_static)
                or route.request.resource_type not in STATIC_RESOURCE_TYPES
            ):
                await self.limiter.acquire()
            headers = {**route.request.headers, **(self.program.headers if self.program else {})}
            await route.continue_(headers=headers)
        except PWError:
            try:
                await route.continue_()
            except PWError:
                pass

    async def _reduce_headers(self, page: Page) -> None:
        """Reduced-headers variant: a UA override *without* client-hint metadata makes Chromium
        drop all Sec-CH-UA* request headers; Accept-Language is narrowed to 'en'. (Request
        interception cannot remove client hints - they are attached below that layer.)"""
        try:
            cdp = await page.context.new_cdp_session(page)
            await cdp.send("Emulation.setUserAgentOverride", {"userAgent": self._ua or "", "acceptLanguage": "en"})
        except PWError as exc:
            log.debug("reduced-headers override failed: %s", exc)

    # ---------------------------------------------------------------- navigation
    async def _visit(self, page: Page, url: str, rec: PhaseRecorder) -> bool:
        rec.current_page_url = url
        self._emit("page", phase=rec.phase.value, url=url)
        nav_mark, chl_mark = len(rec.nav_responses), rec.challenge_requests
        response = None
        try:
            response = await page.goto(url, wait_until="load", timeout=self.s.timeout_ms)
        except PWTimeout:
            rec.errors.append(f"[{rec.phase.value}] timeout loading {url}; continuing with partial page")
        except PWError as exc:
            rec.errors.append(f"[{rec.phase.value}] navigation failed for {url}: {str(exc).splitlines()[0]}")
            return False
        try:
            await page.wait_for_load_state("networkidle", timeout=max(2 * self.s.settle_ms, 2000))
        except PWError:
            pass
        await wait_quiet(page, rec, self.s.settle_ms, self.s)
        rec.current_page_url = page.url
        await rec.snapshot_document(page, url, response)
        doc = rec.documents[-1] if rec.documents else None
        walled = (doc is not None and looks_like_bot_challenge(doc.status, doc.html)) or navigation_was_challenged(
            rec.nav_responses[nav_mark:], rec.challenge_requests - chl_mark)
        if walled:
            # privscan never tries to get past bot protection: record it and stop the scan.
            self.challenged = True
            status = doc.status if doc is not None and doc.status else next(
                (st for st, _ in reversed(rec.nav_responses[nav_mark:])), None)
            rec.errors.append(f"[{rec.phase.value}] bot challenge served for {url} (HTTP {status}); "
                              "scan stopped - privscan does not bypass bot protection")
            self._emit("challenge", phase=rec.phase.value, url=url)
            return False
        return True

    # ---------------------------------------------------------------- scope
    def _crawlable(self, url: str) -> bool:
        try:
            parts = urlsplit(url)
        except ValueError:
            return False
        if parts.scheme not in ("http", "https"):
            return False
        target = urlsplit(self.s.url)
        same_origin = (parts.scheme, parts.netloc.lower()) == (target.scheme, target.netloc.lower())
        if not same_origin and not self.identity.in_allow_scope((parts.hostname or "").lower()):
            return False
        if parts.path.lower().endswith(SKIP_EXTENSIONS):
            return False
        if self.program is not None and not self.program.in_scope(url):
            return False
        if self.auth is not None and denied_while_authenticated(url):
            return False  # never follow logout / delete / billing / ... links while logged in
        lowered = url.lower()
        for pat in (*DEFAULT_DENY, *self.s.deny_scope):
            p = pat.lower()
            if fnmatch.fnmatch(lowered, p) or fnmatch.fnmatch((parts.hostname or "").lower(), p):
                return False
        return True

    # ---------------------------------------------------------------- contexts
    async def run_context(self, browser: Browser, spec: ContextSpec) -> tuple[PhaseCapture, dict[str, Any] | None]:
        flags = {"consent": spec.consent, "browse": spec.browse, "gpc": spec.gpc, "dnt": spec.dnt,
                 "reduced_headers": spec.reduced_headers, "authenticated": self.auth is not None,
                 "extra_headers": dict(spec.extra_headers), "description": spec.description}
        rec = PhaseRecorder(spec.phase, self.s, self.identity, flags)
        ctx = await self._new_context(browser, spec)
        state = None
        try:
            await rec.attach(ctx, spec.init_config)
            page = await ctx.new_page()
            if spec.reduced_headers:
                await self._reduce_headers(page)
                ctx.on("page", lambda p: asyncio.ensure_future(self._reduce_headers(p)))
            await rec.ensure_page(page)
            ok = await self._visit(page, self.s.url, rec)
            if ok:
                await rec.snapshot_storage(ctx, page)
            if ok and spec.browse:
                rec.interactions = await self.interactions.run(
                    page, rec.now_ms, lambda ms: wait_quiet(page, rec, ms, self.s))
                await rec.snapshot_storage(ctx, page)
                if spec.service_workers:
                    await rec.snapshot_service_workers(page)
            if ok and spec.consent != "none":
                action = await self.consent.choose(page, spec.consent, rec.now_ms)
                rec.consent = action
                if action.outcome in ("rejected", "accepted", "dismissed"):
                    await wait_quiet(page, rec, self.s.settle_ms, self.s)
                    await rec.snapshot_storage(ctx, page)
                    # Reload under the chosen state to observe subsequent page loads.
                    if await self._visit(page, self.s.url, rec):
                        await rec.snapshot_storage(ctx, page)
                state = await _bounded(ctx.storage_state(), None)
            elif spec.consent != "none":
                rec.consent = ConsentAction(outcome="not_attempted", choice=spec.consent,
                                            error="target page failed to load")
            capture = await rec.finalize()
        finally:
            await ctx.close()
        return capture, state

    async def run_crawl(self, browser: Browser, state: dict[str, Any] | None) -> PhaseCapture:
        rec = PhaseRecorder(Phase.CRAWL, self.s, self.identity, {"consent": "reject-state", "description": CRAWL_SPEC.description})
        ctx = await self._new_context(browser, CRAWL_SPEC, storage_state=state)
        try:
            await rec.attach(ctx, CRAWL_SPEC.init_config)
            page = await ctx.new_page()
            await rec.ensure_page(page)
            start = urldefrag(self.s.url)[0]
            queue: deque[str] = deque([start])
            seen = {start}
            visited = 0
            while queue and visited < self.s.max_pages:
                url = queue.popleft()
                if not await self._visit(page, url, rec):
                    if self.challenged:
                        break  # bot challenge: stop crawling entirely
                    continue
                visited += 1
                await rec.snapshot_storage(ctx, page)
                links = await _bounded(page.eval_on_selector_all("a[href]", "els => els.map(e => e.href)"), [])
                for link in links:
                    norm = urldefrag(str(link))[0]
                    if norm and norm not in seen and self._crawlable(norm):
                        seen.add(norm)
                        queue.append(norm)
            return await rec.finalize()
        finally:
            await ctx.close()

    async def run(self, specs: list[ContextSpec], run_crawl: bool = False) -> ScanCapture:
        _install_closed_target_filter()
        capture = ScanCapture(target_url=self.s.url, first_party_sites=sorted(self.identity.first_party_sites),
                              authenticated=self.auth is not None,
                              session_values=list(self.auth.secrets) if self.auth else [])
        async with async_playwright() as pw:
            browser = await pw.chromium.launch(headless=self.s.headless, args=self._launch_args())
            try:
                reject_state = None
                total = len(specs) + (1 if run_crawl and self.s.max_pages > 1 else 0)
                for i, spec in enumerate(specs, 1):
                    self._emit("context_start", phase=spec.phase.value, description=spec.description, index=i, total=total)
                    pc, state = await self.run_context(browser, spec)
                    capture.phases[spec.phase.value] = pc
                    self._emit("context_done", phase=spec.phase.value, requests=len(pc.network), hooks=len(pc.hooks),
                               consent=pc.consent.outcome if pc.consent else None, index=i, total=total)
                    if spec.phase == Phase.BASELINE and not pc.pages:
                        raise ScanError("; ".join(pc.errors) or f"could not load {self.s.url}")
                    if spec.phase == Phase.BASELINE and self.auth is not None and pc.documents:
                        doc = pc.documents[0]
                        if looks_like_login(doc.url, doc.requested_url, doc.inputs):
                            raise ScanError(
                                f"authenticated session appears expired or rejected: {doc.requested_url} landed on "
                                f"{doc.url}. Capture a fresh one with: privscan auth-capture <login-url> --out auth.json")
                    if spec.phase == Phase.REJECT:
                        reject_state = state
                    if self.challenged:
                        break  # keep what was captured before the challenge; run nothing further
                if run_crawl and self.s.max_pages > 1 and not self.challenged:
                    self._emit("context_start", phase="crawl", description=CRAWL_SPEC.description, index=total, total=total)
                    crawl = await self.run_crawl(browser, reject_state or (self.auth.state if self.auth else None))
                    capture.phases[Phase.CRAWL.value] = crawl
                    self._emit("context_done", phase="crawl", requests=len(crawl.network), hooks=len(crawl.hooks),
                               pages=len(crawl.pages), index=total, total=total)
            finally:
                await browser.close()
        return capture
