"""Authenticated scanning: Playwright storage-state handling and capture.

Use only accounts you created yourself for testing. The storage-state file contains live
session cookies: privscan writes it with 0600 permissions, never copies it into reports,
and always masks its cookie / storage values in every artifact (raw local JSON included).
"""

from __future__ import annotations

import asyncio
import fnmatch
import json
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .identity import host_of, site_of

LOGIN_URL_RE = re.compile(
    r"/(log-?in|sign-?in|signin|auth(?:enticate)?|authorize|oauth2?/authorize|sso|session/new|users/sign_in|account/login)"
    r"(?:[/?#.]|$)", re.I)
#: query hints that an app bounced an expired/invalid session to its identity provider
SESSION_BOUNCE_RE = re.compile(r"[?&](?:reason|error)=(?:session[-_]?expired|expired|login[-_]?required|unauthori[sz]ed|reauth\w*)", re.I)

#: GET links that change or end the session/account; never crawled while authenticated.
AUTH_DENY = (
    "*logout*", "*log-out*", "*log_out*", "*signout*", "*sign-out*", "*sign_out*", "*revoke*",
    "*deactivate*", "*delete*", "*destroy*", "*remove*", "*cancel*", "*disconnect*", "*unsubscribe*",
    "*disable*", "*/billing*", "*/payment*", "*/checkout*", "*/subscription*", "*/close*", "*/leave*",
    "*/transfer*", "*/reset*", "*/2fa*", "*/mfa*", "*/password*", "*/api-keys/new*", "*/tokens/new*",
)
MIN_SECRET_LEN = 12        # shorter stored values are UI state, not credentials
MIN_SECRET_ENTROPY = 3.0
_NOT_SECRET_RE = re.compile(r"^(?:[a-z0-9-]+\.)+[a-z]{2,}$|^https?://|^(?:true|false|null|undefined|\d+(?:\.\d+)?)$", re.I)


class AuthError(ValueError):
    pass


@dataclass
class AuthState:
    path: Path
    state: dict[str, Any]
    cookie_domains: list[str] = field(default_factory=list)
    secrets: list[str] = field(default_factory=list)

    @property
    def cookie_count(self) -> int:
        return len(self.state.get("cookies") or [])


def _is_secret_value(v: str) -> bool:
    """Credential-looking values only: masking a domain such as 'proton.me' everywhere would
    corrupt every URL in the report."""
    from .pii import shannon_entropy

    v = v.strip()
    return len(v) >= MIN_SECRET_LEN and not _NOT_SECRET_RE.match(v) and shannon_entropy(v) >= MIN_SECRET_ENTROPY


def _collect_secrets(state: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for c in state.get("cookies") or []:
        v = str(c.get("value") or "")
        if _is_secret_value(v):
            out.append(v)
    for origin in state.get("origins") or []:
        for item in origin.get("localStorage") or []:
            v = str(item.get("value") or "")
            if _is_secret_value(v):
                out.append(v)
    # longest first so overlapping values are replaced whole
    return sorted(set(out), key=len, reverse=True)


def load_storage_state(path: str | Path, target_url: str) -> AuthState:
    """Load and sanity-check a Playwright storage-state file for *target_url*."""
    p = Path(path)
    if not p.is_file():
        raise AuthError(f"storage state file not found: {p}")
    try:
        state = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise AuthError(f"storage state {p} is not valid JSON: {exc}") from exc
    if not isinstance(state, dict) or not isinstance(state.get("cookies", []), list) \
            or not isinstance(state.get("origins", []), list):
        raise AuthError(f"{p} is not a Playwright storage state (expected 'cookies' and 'origins' lists)")
    state.setdefault("cookies", [])
    state.setdefault("origins", [])
    target_site = site_of(host_of(target_url))
    domains = sorted({str(c.get("domain", "")).lstrip(".").lower() for c in state["cookies"]})
    origins = [str(o.get("origin", "")) for o in state["origins"]]
    if not any(site_of(d) == target_site for d in domains) and not any(site_of(host_of(o)) == target_site for o in origins):
        raise AuthError(f"{p} holds no cookies or storage for {target_site} (domains: {domains or 'none'}); "
                        "capture it with: privscan auth-capture <login-url> --out auth.json")
    now = time.time()
    live = [c for c in state["cookies"] if site_of(str(c.get("domain", "")).lstrip(".")) == target_site
            and (float(c.get("expires", -1) or -1) <= 0 or float(c["expires"]) > now)]
    if not live and not origins:
        raise AuthError(f"all cookies for {target_site} in {p} have expired; capture a fresh session")
    return AuthState(path=p, state=state, cookie_domains=domains, secrets=_collect_secrets(state))


def looks_like_login(final_url: str, requested_url: str, inputs: list[dict[str, Any]]) -> bool:
    """True when an authenticated load landed on a login page (session expired / rejected)."""
    final_path, requested_path = final_url.split("?", 1)[0], requested_url.split("?", 1)[0]
    if LOGIN_URL_RE.search(final_path) and not LOGIN_URL_RE.search(requested_path):
        return True
    if SESSION_BOUNCE_RE.search(final_url) and not SESSION_BOUNCE_RE.search(requested_url):
        return True
    # bounced to another host's auth flow (e.g. product app -> central account/IdP)
    if host_of(final_url) != host_of(requested_url) and LOGIN_URL_RE.search(final_path):
        return True
    # A password field alone is not proof (settings pages have them) - only after a redirect.
    redirected = final_url.split("#", 1)[0].rstrip("/") != requested_url.split("#", 1)[0].rstrip("/")
    has_password = any(str(i.get("type")) == "password" and i.get("visible", True) for i in inputs)
    return redirected and has_password


def denied_while_authenticated(url: str) -> bool:
    u = url.lower()
    return any(fnmatch.fnmatch(u, p) for p in AUTH_DENY)


def write_state(path: Path, state: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(state, fh, indent=2)
    os.chmod(path, 0o600)


async def capture_storage_state(url: str, out: Path, *, wait_for_url: str | None = None, timeout_s: float = 300,
                                headless: bool = False, host_resolver_rules: str | None = None,
                                settle_s: float = 3.0) -> dict[str, Any]:
    """Open a browser at *url*, let the user log in, and save the session.

    Finishes when the URL matches *wait_for_url* (glob), or when the user closes the window;
    the last state seen before closing is saved.
    """
    from playwright.async_api import Error as PWError
    from playwright.async_api import async_playwright

    args = [f"--host-resolver-rules={host_resolver_rules}"] if host_resolver_rules else []
    last: dict[str, Any] | None = None
    async with async_playwright() as pw:
        browser = await pw.chromium.launch(headless=headless, args=args)
        try:
            ctx = await browser.new_context(viewport={"width": 1280, "height": 860})
            page = await ctx.new_page()
            closed = asyncio.Event()
            page.on("close", lambda _p: closed.set())
            await page.goto(url, wait_until="domcontentloaded")
            deadline = time.monotonic() + timeout_s
            while time.monotonic() < deadline and not closed.is_set():
                try:
                    last = await ctx.storage_state()
                    if wait_for_url and fnmatch.fnmatch(page.url, wait_for_url):
                        # SPAs often finish signing in *after* the URL changes (e.g. a session handed
                        # from an account app to the product app), so wait for the network to go idle
                        # and give the app a moment to persist cookies/storage before saving.
                        await page.wait_for_load_state("load")
                        try:
                            await page.wait_for_load_state("networkidle", timeout=15_000)
                        except PWError:
                            pass
                        await asyncio.sleep(settle_s)
                        last = await ctx.storage_state()
                        break
                except PWError:
                    break
                await asyncio.sleep(0.5)
        finally:
            await browser.close()
    if not last or not (last.get("cookies") or last.get("origins")):
        raise AuthError("no session captured (nothing was stored before the window closed / timeout)")
    write_state(out, last)
    return last


__all__ = [
    "AUTH_DENY", "AuthError", "AuthState", "capture_storage_state", "denied_while_authenticated",
    "load_storage_state", "looks_like_login", "write_state",
]
