"""Consent-management-platform (CMP) detection and interaction.

Supports "Reject All" and "Accept All", including opt-outs buried behind nested
"Manage options" / "Advanced settings" layers (click depth is recorded), and measures the
visual prominence of the accept vs. reject controls for dark-pattern scoring.
"""

from __future__ import annotations

import asyncio
import logging
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Literal

from playwright.async_api import Error as PWError
from playwright.async_api import Frame, Locator, Page

from .models import ConsentAction

log = logging.getLogger("privscan.consent")

Kind = Literal["reject", "accept", "dismiss", "nav"]
MAX_NAV_DEPTH = 3


@dataclass(frozen=True)
class CmpSpec:
    name: str
    reject: tuple[str, ...] = ()
    accept: tuple[str, ...] = ()
    dismiss: tuple[str, ...] = ()
    nav: tuple[str, ...] = ()

    def selectors(self, kind: Kind) -> tuple[str, ...]:
        return getattr(self, kind)


KNOWN_CMPS: tuple[CmpSpec, ...] = (
    CmpSpec("OneTrust", ("#onetrust-reject-all-handler", ".ot-pc-refuse-all-handler"), ("#onetrust-accept-btn-handler",),
            ("#onetrust-close-btn-container button", ".onetrust-close-btn-handler"), ("#onetrust-pc-btn-handler",)),
    CmpSpec("Cookiebot", ("#CybotCookiebotDialogBodyButtonDecline", "#CybotCookiebotDialogBodyLevelButtonLevelOptinDeclineAll"),
            ("#CybotCookiebotDialogBodyLevelButtonLevelOptinAllowAll", "#CybotCookiebotDialogBodyButtonAccept"), (),
            ("#CybotCookiebotDialogBodyLevelButtonCustomize",)),
    CmpSpec("Didomi", ("#didomi-notice-disagree-button", ".didomi-continue-without-agreeing"), ("#didomi-notice-agree-button",), (),
            ("#didomi-notice-learn-more-button",)),
    CmpSpec("Quantcast", (".qc-cmp2-summary-buttons button[mode='secondary']", "button[aria-label='REJECT ALL']"),
            (".qc-cmp2-summary-buttons button[mode='primary']",), (), ()),
    CmpSpec("TrustArc", ("#truste-consent-required",), ("#truste-consent-button",), ("#truste-consent-close",), ()),
    CmpSpec("Usercentrics", ("[data-testid='uc-deny-all-button']",), ("[data-testid='uc-accept-all-button']",), (),
            ("[data-testid='uc-more-button']",)),
    CmpSpec("Klaro", (".cm-btn-decline", ".cn-decline"), (".cm-btn-accept-all", ".cm-btn-success"), (), (".cn-learn-more",)),
    CmpSpec("Osano", (".osano-cm-denyAll", ".osano-cm-button--type_deny"), (".osano-cm-accept-all",), (".osano-cm-dialog__close",), ()),
    CmpSpec("CookieYes", (".cky-btn-reject",), (".cky-btn-accept",), (".cky-banner-btn-close",), (".cky-btn-customize",)),
    CmpSpec("Complianz", (".cmplz-deny",), (".cmplz-accept",), (".cmplz-close",), (".cmplz-view-preferences",)),
    CmpSpec("Borlabs", ("[data-cookie-refuse]", "a._brlbs-refuse-btn"), ("[data-cookie-accept-all]",), (), ()),
    CmpSpec("iubenda", (".iubenda-cs-reject-btn",), (".iubenda-cs-accept-btn",), (".iubenda-cs-close-btn",), (".iubenda-cs-customize-btn",)),
    CmpSpec("Termly", ("[data-tid='banner-decline']",), ("[data-tid='banner-accept']",), (), ()),
    CmpSpec("Sourcepoint", ("button[title='Reject All']", "button.sp_choice_type_REJECT_ALL"),
            ("button[title='Accept All']", "button.sp_choice_type_11"), (), ("button.sp_choice_type_12",)),
    CmpSpec("Axeptio", ("#axeptio_btn_dismiss",), ("#axeptio_btn_acceptAll",), (), ()),
    CmpSpec("Civic", ("#ccc-reject-settings", "#ccc-notify-reject"), ("#ccc-recommended-settings", "#ccc-notify-accept"), ("#ccc-close",), ()),
    CmpSpec("Shopify", ("#shopify-pc__banner__btn-decline",), ("#shopify-pc__banner__btn-accept",), (), ("#shopify-pc__banner__btn-manage-prefs",)),
)

REJECT_TEXT = re.compile(
    r"^\s*(?:"
    r"(?:reject|decline|deny|refuse|disagree)(?:\s+(?:all|all\s+cookies|cookies|optional\s+cookies|non-?essential(?:\s+cookies)?|additional\s+cookies|tracking))?"
    r"|(?:only|use\s+only|allow\s+only|accept\s+only)\s+(?:strictly\s+)?(?:necessary|essential|required)(?:\s+cookies)?"
    r"|(?:strictly\s+)?(?:necessary|essential|required)\s+(?:cookies\s+)?only"
    r"|continue\s+without\s+(?:accepting|agreeing)"
    r"|do\s+not\s+(?:accept|consent)"
    r"|alle\s+ablehnen|ablehnen|nur\s+notwendige(?:\s+cookies)?"
    r"|tout\s+refuser|refuser(?:\s+tout)?|continuer\s+sans\s+accepter"
    r"|rechazar(?:\s+todo|\s+todas)?|rifiuta(?:\s+tutto|\s+tutti)?"
    r"|alles\s+weigeren|weigeren|afwijzen|alle\s+afwijzen"
    r"|odrzuć(?:\s+wszystkie)?|recusar(?:\s+tudo)?|avvisa\s+alla|afvis\s+alle|avslå\s+alle"
    r")\s*[.!]?\s*$",
    re.I,
)
ACCEPT_TEXT = re.compile(
    r"^\s*(?:(?:accept|allow|agree\s+to|i\s+agree\s+to)(?:\s+(?:all|all\s+cookies|cookies|and\s+continue|and\s+close|&\s+close))?"
    r"|i\s+agree|agree|i\s+accept|ok,?\s+got\s+it|got\s+it|alle\s+akzeptieren|akzeptieren|tout\s+accepter|accepter"
    r"|aceptar(?:\s+todo)?|accetta(?:\s+tutto)?|alles\s+accepteren|accepteren)\s*[.!]?\s*$",
    re.I,
)
NAV_TEXT = re.compile(
    r"^\s*(?:manage(?:\s+(?:options|preferences|settings|cookies|choices|consent))?|(?:cookie|privacy)\s+(?:settings|preferences|options)"
    r"|settings|preferences|customi[sz]e(?:\s+(?:settings|choices|cookies))?|more\s+options|advanced(?:\s+settings|\s+options)?"
    r"|show\s+(?:details|purposes|options|all\s+options)|options|let\s+me\s+choose|set\s+preferences|see\s+options"
    r"|einstellungen|anpassen|paramètres|personnaliser|configurar|personalizar|impostazioni|personalizza|instellingen)\s*[.!]?\s*$",
    re.I,
)
DISMISS_TEXT = re.compile(r"^\s*(?:close|dismiss|×|✕|x|no,?\s*thanks|not\s+now|schließen|fermer|cerrar)\s*$", re.I)
PATTERNS: dict[Kind, re.Pattern[str]] = {"reject": REJECT_TEXT, "accept": ACCEPT_TEXT, "nav": NAV_TEXT, "dismiss": DISMISS_TEXT}

CONTAINER_JS = """e => !!e.closest(
  '[id*=cookie i],[class*=cookie i],[id*=consent i],[class*=consent i],[id*=gdpr i],[class*=gdpr i],' +
  '[id*=cmp i],[class*=cmp i],[id*=privacy i],[class*=privacy i],[aria-label*=cookie i],' +
  '[aria-label*=consent i],[aria-label*=privacy i],[role=dialog],[role=alertdialog],[aria-modal=true]')"""

STYLE_JS = """e => {
  const opaque = c => c && !/^(transparent|rgba\\(0, 0, 0, 0\\))$/.test(c);
  const effBg = el => { while (el) { const c = getComputedStyle(el).backgroundColor; if (opaque(c)) return c; el = el.parentElement; } return 'rgb(255, 255, 255)'; };
  const r = e.getBoundingClientRect();
  const cs = getComputedStyle(e);
  return {
    width: Math.round(r.width), height: Math.round(r.height), area: Math.round(r.width * r.height),
    font_size: parseFloat(cs.fontSize) || 0, font_weight: parseInt(cs.fontWeight, 10) || 400,
    color: cs.color, background: effBg(e), parent_background: effBg(e.parentElement),
    text_decoration: cs.textDecorationLine, tag: e.tagName.toLowerCase(), opacity: parseFloat(cs.opacity) || 1,
  };
}"""


@dataclass
class Candidate:
    frame: Frame
    locator: Locator
    strategy: str
    cmp: str | None
    selector: str
    text: str


@dataclass
class ChoiceResult:
    candidate: Candidate | None
    depth: int | None
    path: list[str] = field(default_factory=list)
    final_style: dict[str, Any] | None = None


async def _visible(loc: Locator) -> bool:
    try:
        return await loc.is_visible()
    except PWError:
        return False


async def _text(loc: Locator) -> str:
    try:
        t = await loc.inner_text(timeout=1000)
        if not t.strip():
            t = (await loc.get_attribute("value", timeout=500)) or (await loc.get_attribute("aria-label", timeout=500)) or ""
        return " ".join(t.split())[:120]
    except PWError:
        return ""


async def measure(loc: Locator) -> dict[str, Any] | None:
    try:
        return await loc.evaluate(STYLE_JS)
    except PWError:
        return None


class ConsentHandler:
    def __init__(self, wait_ms: int = 4000, click_timeout_ms: int = 3000) -> None:
        self.wait_ms = wait_ms
        self.click_timeout_ms = click_timeout_ms

    # ---------------------------------------------------------------- discovery
    async def _find_known(self, frame: Frame, kind: Kind) -> Candidate | None:
        for spec in KNOWN_CMPS:
            for sel in spec.selectors(kind):
                loc = frame.locator(sel)
                try:
                    n = min(await loc.count(), 5)
                except PWError:
                    continue
                for i in range(n):
                    item = loc.nth(i)
                    if await _visible(item):
                        return Candidate(frame, item, "known_cmp_selector", spec.name, sel, await _text(item))
        return None

    async def _find_generic(self, frame: Frame, kind: Kind, exclude: set[str]) -> Candidate | None:
        pattern = PATTERNS[kind]
        fallback: Candidate | None = None
        for role in ("button", "link"):
            loc = frame.get_by_role(role, name=pattern)
            try:
                n = min(await loc.count(), 10)
            except PWError:
                continue
            for i in range(n):
                item = loc.nth(i)
                if not await _visible(item):
                    continue
                text = await _text(item) or "(accessible name match)"
                if text.lower() in exclude:
                    continue
                try:
                    in_container = bool(await item.evaluate(CONTAINER_JS))
                except PWError:
                    in_container = False
                cand = Candidate(frame, item, f"generic_{role}_text", None, f'role={role}[name="{text}"]', text)
                if in_container:
                    return cand
                # A bare "Reject all" outside a recognisable container is still specific enough;
                # accept/nav/dismiss words are too generic to click outside a consent container.
                if kind == "reject" and fallback is None:
                    fallback = cand
        return fallback

    async def find(self, page: Page, kind: Kind, exclude: set[str] | None = None) -> Candidate | None:
        exclude = exclude or set()
        frames = [f for f in page.frames if not f.is_detached()]
        for frame in frames:
            cand = await self._find_known(frame, kind)
            if cand and cand.text.lower() not in exclude:
                return cand
        for frame in frames:
            cand = await self._find_generic(frame, kind, exclude)
            if cand:
                return cand
        return None

    async def _wait_for_banner(self, page: Page) -> None:
        deadline = time.monotonic() + self.wait_ms / 1000.0
        while time.monotonic() < deadline:
            for kind in ("reject", "accept", "nav"):
                if await self.find(page, kind):  # type: ignore[arg-type]
                    return
            await asyncio.sleep(0.25)

    async def _click(self, cand: Candidate) -> str | None:
        try:
            await cand.locator.scroll_into_view_if_needed(timeout=self.click_timeout_ms)
            await cand.locator.click(timeout=self.click_timeout_ms)
            return None
        except PWError as exc:
            try:
                await cand.locator.dispatch_event("click", timeout=self.click_timeout_ms)
                return None
            except PWError as exc2:
                return f"{str(exc).splitlines()[0]} / {str(exc2).splitlines()[0]}"

    async def _navigate_to(self, page: Page, kind: Kind) -> ChoiceResult:
        """Find *kind* on the first layer, else walk up to MAX_NAV_DEPTH settings layers."""
        path: list[str] = []
        clicked: set[str] = set()
        for _ in range(MAX_NAV_DEPTH + 1):
            cand = await self.find(page, kind)
            if cand:
                return ChoiceResult(cand, len(path) + 1, path, await measure(cand.locator))
            nav = await self.find(page, "nav", exclude=clicked)
            if nav is None:
                break
            if await self._click(nav) is not None:
                break
            clicked.add(nav.text.lower())
            path.append(nav.text)
            await asyncio.sleep(0.5)
        return ChoiceResult(None, None, path)

    # ---------------------------------------------------------------- public API
    async def choose(self, page: Page, choice: Literal["reject", "accept"], now_ms: Callable[[], float]) -> ConsentAction:
        await self._wait_for_banner(page)
        first_accept = await self.find(page, "accept")
        accept_style = await measure(first_accept.locator) if first_accept else None
        accept_depth = 1 if first_accept else None

        result = await self._navigate_to(page, choice)
        cand = result.candidate
        outcome = "rejected" if choice == "reject" else "accepted"
        if cand is None and choice == "reject" and not result.path:
            dismiss = await self.find(page, "dismiss")
            if dismiss is not None:
                result = ChoiceResult(dismiss, 1, [], await measure(dismiss.locator))
                cand = dismiss
                outcome = "dismissed"
        if cand is None:
            return ConsentAction(
                outcome="not_found", choice=choice, page_url=page.url, click_path=result.path,
                accept_depth=accept_depth, accept_style=accept_style,
            )

        cookies_before = sorted({c["name"] for c in await page.context.cookies()})
        ts = now_ms()
        error = await self._click(cand)
        if error:
            outcome = "click_failed"
        await asyncio.sleep(0.8)
        try:
            hidden = not await cand.locator.is_visible()
        except PWError:
            hidden = True
        cookies_after = sorted({c["name"] for c in await page.context.cookies()})
        return ConsentAction(
            outcome=outcome,  # type: ignore[arg-type]
            choice=choice,
            depth=result.depth,
            click_path=result.path,
            accept_depth=accept_depth,
            accept_style=accept_style,
            reject_style=result.final_style if choice == "reject" else None,
            strategy=cand.strategy,
            cmp=cand.cmp,
            selector=cand.selector,
            button_text=cand.text or None,
            frame_url=cand.frame.url,
            page_url=page.url,
            ts_ms=ts,
            banner_hidden_after=hidden if outcome != "click_failed" else None,
            cookies_before=cookies_before,
            cookies_after=cookies_after,
            error=error,
        )

    async def reject(self, page: Page, now_ms: Callable[[], float]) -> ConsentAction:
        return await self.choose(page, "reject", now_ms)

    async def accept(self, page: Page, now_ms: Callable[[], float]) -> ConsentAction:
        return await self.choose(page, "accept", now_ms)
