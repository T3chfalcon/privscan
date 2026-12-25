"""Deterministic user simulation that forces lazy trackers and conditional leaks to fire.

* Scroll stops at 25/50/75/100% of the page height (IntersectionObserver beacons, lazy iframes).
* Hover + focus probes on key interactive elements (nav, CTAs, pricing cards).
* Idle wait (requestIdleCallback + delayed analytics flushes).
* Canary form injection: unique synthetic values typed keystroke-by-keystroke into
  unauthenticated forms, followed by a blur. Forms are never submitted unless
  ``allow_form_submit`` is set, and login forms are never submitted at all.

Canary values are synthetic (``@example.invalid``), never real PII.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import re
from typing import Any, Awaitable, Callable

from playwright.async_api import Error as PWError
from playwright.async_api import Page

from .models import CanaryRecord, InteractionLog, InteractionStep, ScanSettings

log = logging.getLogger("privscan.interactions")

CANARY_PREFIX = "pvscn"
SUBMITTABLE_KINDS = frozenset({"newsletter", "search", "contact", "generic"})
MAX_SUBMITS = 1
CANARY_EMAIL_DOMAIN = "example.invalid"
MAX_FIELDS = 12
HOVER_SELECTORS = (
    "nav a", "nav button", "header a", "[role=menuitem]", "button:not([type=submit])", "[role=button]",
    "a[class*=cta i]", "[class*=cta i]", "[class*=pricing i] a", "[class*=pricing i] button",
    "[class*=card i] a", "[class*=card i] button", "[class*=plan i] button",
)

FIELDS_JS = """() => {
  const vis = e => { const r = e.getBoundingClientRect(); const cs = getComputedStyle(e);
    return r.width > 0 && r.height > 0 && cs.visibility !== 'hidden' && cs.display !== 'none'; };
  const inConsent = e => !!e.closest('[id*=cookie i],[class*=cookie i],[id*=consent i],[class*=consent i],[class*=cmp i],[id*=cmp i]');
  const ok = new Set(['', 'text', 'email', 'search', 'tel', 'password', 'url', 'number']);
  const out = [];
  document.querySelectorAll('input, textarea').forEach((e, i) => {
    const type = (e.getAttribute('type') || (e.tagName === 'TEXTAREA' ? 'textarea' : 'text')).toLowerCase();
    if (e.tagName === 'INPUT' && !ok.has(type)) return;
    if (e.disabled || e.readOnly || !vis(e) || inConsent(e)) return;
    const form = e.form;
    const fields = form ? Array.from(form.elements).filter(x => x.tagName === 'INPUT' || x.tagName === 'TEXTAREA') : [e];
    const hasPw = fields.some(x => (x.type || '').toLowerCase() === 'password');
    const name = (e.name || e.id || e.getAttribute('aria-label') || e.placeholder || '').slice(0, 60);
    const role = form ? (form.getAttribute('role') || '') : '';
    const isSearch = type === 'search' || /^(q|query|search|s|keyword)s?$/i.test(e.name || '') || role === 'search' ||
                     !!e.closest('[role=search]') || /search/i.test(form ? (form.action || '') : '');
    // Authentication forms: password, OTP/username fields, or an auth-looking action. Never submitted.
    const action = form ? (form.getAttribute('action') || '') : '';
    const authAction = /log-?in|sign-?in|sign-?on|auth|session|sso|oauth|saml|passw|otp|2fa|mfa|verify|magic-?link/i.test(action);
    const authField = fields.some(x => /^(user(name)?|login|otp|totp|mfa|2fa|one[-_]?time[-_]?code|passcode|pin)$/i.test(x.name || '') ||
                                       /username|one-time-code|current-password|new-password/.test((x.getAttribute('autocomplete') || '').toLowerCase()));
    // Destructive / transactional forms are never submitted either.
    const destructive = /delete|remove|destroy|deactivate|close-account|unsubscribe|cancel|logout|log-out|sign-?out|checkout|pay|purchase|order|transfer|withdraw/i.test(action);
    let sameSite = true;
    try { if (form && action) sameSite = new URL(form.action, location.href).origin === location.origin; } catch (err) { sameSite = false; }
    let kind = 'generic';
    if (hasPw || authAction || authField) kind = 'login';
    else if (isSearch) kind = 'search';
    else if (fields.some(x => x.tagName === 'TEXTAREA')) kind = 'contact';
    else if (fields.some(x => (x.type || '').toLowerCase() === 'email' || /mail/i.test(x.name || '')) && fields.length <= 4) kind = 'newsletter';
    e.setAttribute('data-privscan-field', String(i));
    out.push({ index: i, selector: '[data-privscan-field="' + i + '"]', type, name, kind,
               autocomplete: (e.getAttribute('autocomplete') || '').toLowerCase(),
               form_index: form ? Array.from(document.forms).indexOf(form) : -1,
               submittable: !!form && kind !== 'login' && !destructive && sameSite });
  });
  return out;
}"""

SUBMIT_JS = """(formIndex) => {
  const f = document.forms[formIndex];
  if (!f) return false;
  if (typeof f.requestSubmit === 'function') f.requestSubmit(); else f.submit();
  return true;
}"""


def canary_base(url: str) -> str:
    """Deterministic per-target canary token (e.g. ``pvscn3fa9c1``)."""
    return CANARY_PREFIX + hashlib.sha256(url.encode()).hexdigest()[:6]


def canary_value(base: str, idx: int, field_type: str, name: str, autocomplete: str) -> str:
    tok = f"{base}f{idx}"
    lname = f"{name} {autocomplete}".lower()
    if field_type == "email" or "mail" in lname:
        return f"{tok}@{CANARY_EMAIL_DOMAIN}"
    if field_type == "password":
        return f"{tok}-Pw!9"
    if field_type == "tel" or re.search(r"phone|tel|mobile", lname):
        digits = str(int(hashlib.sha256(tok.encode()).hexdigest()[:8], 16) % 10_000_000).zfill(7)
        return f"+1555{digits}"
    if field_type == "number":
        return str(int(hashlib.sha256(tok.encode()).hexdigest()[:8], 16) % 10_000_000).zfill(7)
    if field_type == "textarea":
        return f"Hello from {tok}, this is a privscan canary message."
    return tok


class InteractionRunner:
    def __init__(self, settings: ScanSettings) -> None:
        self.s = settings
        self._form_of: dict[str, int] = {}
        self._wait: Callable[[int], Awaitable[float]] | None = None

    async def run(self, page: Page, now_ms: Callable[[], float],
                  wait: Callable[[int], Awaitable[float]] | None = None) -> InteractionLog:
        self._wait = wait
        log_ = InteractionLog(canary_token=canary_base(self.s.url))
        await self._scroll(page, log_, now_ms)
        await self._hover(page, log_, now_ms)
        await self._canaries(page, log_, now_ms)
        await self._idle(page, log_, now_ms)
        if self.s.allow_form_submit:
            await self._submit(page, log_, now_ms)
            await self._idle(page, log_, now_ms)
        return log_

    # ---------------------------------------------------------------- scroll
    async def _scroll(self, page: Page, log_: InteractionLog, now_ms: Callable[[], float]) -> None:
        try:
            height = int(await page.evaluate("() => Math.max(document.documentElement.scrollHeight, document.body ? document.body.scrollHeight : 0)"))
            view = int(await page.evaluate("() => window.innerHeight"))
        except PWError:
            return
        log_.scroll_height = height
        for frac in (0.25, 0.5, 0.75, 1.0):
            top = max(0, int(frac * (height - view)))
            try:
                await page.evaluate("(y) => window.scrollTo({ top: y, behavior: 'smooth' })", top)
            except PWError:
                break
            await asyncio.sleep(self.s.scroll_pause_ms / 1000.0)
            log_.steps.append(InteractionStep(ts_ms=now_ms(), kind="scroll", target=f"{int(frac * 100)}%", detail={"y": top}))
        try:
            await page.evaluate("() => window.scrollTo({ top: 0, behavior: 'instant' })")
        except PWError:
            pass

    # ---------------------------------------------------------------- hover / focus
    async def _hover(self, page: Page, log_: InteractionLog, now_ms: Callable[[], float]) -> None:
        done = 0
        seen: set[str] = set()
        for sel in HOVER_SELECTORS:
            if done >= self.s.max_hover:
                break
            loc = page.locator(sel)
            try:
                n = min(await loc.count(), 4)
            except PWError:
                continue
            for i in range(n):
                if done >= self.s.max_hover:
                    break
                item = loc.nth(i)
                try:
                    if not await item.is_visible():
                        continue
                    label = " ".join((await item.inner_text(timeout=500)).split())[:40] or sel
                    if label in seen:
                        continue
                    seen.add(label)
                    await item.hover(timeout=1000, no_wait_after=True)
                    await item.focus(timeout=500)
                    await asyncio.sleep(0.15)
                    done += 1
                    log_.steps.append(InteractionStep(ts_ms=now_ms(), kind="hover", target=label, detail={"selector": sel}))
                except PWError:
                    continue
        try:
            await page.mouse.move(1, 1)
        except PWError:
            pass

    # ---------------------------------------------------------------- canaries
    async def _canaries(self, page: Page, log_: InteractionLog, now_ms: Callable[[], float]) -> None:
        if self.s.storage_state_path and not self.s.auth_canaries:
            return  # authenticated apps often autosave typed input; opt in with --auth-canaries
        try:
            fields: list[dict[str, Any]] = await page.evaluate(FIELDS_JS)
        except PWError as exc:
            log.debug("field discovery failed: %s", exc)
            return
        for f in fields[:MAX_FIELDS]:
            self._form_of[f["selector"]] = int(f["form_index"])
            value = canary_value(log_.canary_token, int(f["index"]), f["type"], f["name"], f["autocomplete"])
            loc = page.locator(f["selector"]).first
            try:
                await loc.scroll_into_view_if_needed(timeout=1500)
                await loc.focus(timeout=1500)  # focus, not click: fixed consent banners may overlap
                typed_at = now_ms()
                await loc.press_sequentially(value, delay=25, timeout=10_000)
                log_.steps.append(InteractionStep(ts_ms=typed_at, kind="type", target=f["selector"],
                                                  detail={"name": f["name"], "type": f["type"], "form_kind": f["kind"]}))
                await asyncio.sleep(0.2)
                await page.keyboard.press("Tab")  # real focus change => blur/focusout/change
                blurred_at = now_ms()
                log_.steps.append(InteractionStep(ts_ms=blurred_at, kind="blur", target=f["selector"]))
                await asyncio.sleep(0.3)
            except PWError as exc:
                log.debug("canary typing failed for %s: %s", f["selector"], exc)
                continue
            log_.canaries.append(CanaryRecord(
                value=value, field_selector=f["selector"], field_name=f["name"], field_type=f["type"],
                form_kind=f["kind"], typed_at_ms=typed_at, blurred_at_ms=blurred_at,
            ))

    # ---------------------------------------------------------------- idle
    async def _idle(self, page: Page, log_: InteractionLog, now_ms: Callable[[], float]) -> None:
        try:
            await page.evaluate(
                "() => new Promise(r => (window.requestIdleCallback ? requestIdleCallback(() => r(true), {timeout: 3000}) : setTimeout(() => r(true), 50)))"
            )
        except PWError:
            pass
        waited = await self._wait(self.s.idle_wait_ms) if self._wait else None
        if waited is None:
            await asyncio.sleep(self.s.idle_wait_ms / 1000.0)
            waited = float(self.s.idle_wait_ms)
        log_.steps.append(InteractionStep(ts_ms=now_ms(), kind="idle", target="page",
                                          detail={"budget_ms": self.s.idle_wait_ms, "waited_ms": round(waited),
                                                  "backoff": self.s.idle_backoff}))

    # ---------------------------------------------------------------- submit (opt-in)
    async def _submit(self, page: Page, log_: InteractionLog, now_ms: Callable[[], float]) -> None:
        forms: dict[int, str] = {}
        try:
            fields = await page.evaluate(FIELDS_JS)
        except PWError:
            return
        blocked: set[int] = set()
        for f in fields:
            idx = int(f["form_index"])
            if idx < 0:
                continue
            # A form is only eligible if *every* field says so (any auth field blocks the whole form).
            if not f.get("submittable") or f["kind"] not in SUBMITTABLE_KINDS:
                blocked.add(idx)
            else:
                forms.setdefault(idx, f["kind"])
        eligible = [(i, k) for i, k in sorted(forms.items()) if i not in blocked]
        for idx, kind in eligible[:MAX_SUBMITS]:  # at most one non-login, non-destructive, same-origin form
            ts = now_ms()
            try:
                if await page.evaluate(SUBMIT_JS, idx):
                    log_.submitted_at_ms = ts
                    for c in log_.canaries:
                        if self._form_of.get(c.field_selector) == idx:
                            c.submitted = True
                    log_.steps.append(InteractionStep(ts_ms=ts, kind="submit", target=f"form[{idx}]", detail={"form_kind": kind}))
                    try:
                        await page.wait_for_load_state("load", timeout=self.s.timeout_ms)
                    except PWError:
                        pass
            except PWError as exc:
                log.debug("submit failed: %s", exc)
