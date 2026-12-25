# privscan

Evidence-driven privacy vulnerability scanner for web applications. It finds unconsented tracking, PII leakage, broken opt-outs and fingerprinting, and every finding is backed by proof rather than a domain blacklist.

## Install

```bash
uv venv --python 3.12 .venv && uv pip install --python .venv/bin/python -e ".[dev]"
.venv/bin/playwright install chromium
```

## Usage

```bash
privscan scan https://shop.example --max-pages 10 --json r.json --md r.md --sarif r.sarif
privscan scan https://shop.example --matrix-profile fast            # 4 contexts instead of 6
privscan scan https://shop.example --allow-form-submit              # opt-in: submit one safe form
privscan diff-consent https://shop.example --fail-on high
privscan report r.json --min-confidence confirmed --md bounty.md
privscan ui                                                         # local web UI on 127.0.0.1:8737
```

Key options:

- **Crawl and filtering:** `--max-pages` (a crawl runs when it's above 1), `--min-confidence {medium,high,confirmed}`, `--allow-scope` / `--deny-scope` (repeatable globs).
- **Matrix:** `--matrix-profile {full,fast}`. `full` (the default) runs baseline, active, reject, accept, GPC and DNT; `fast` runs baseline, active, reject and GPC. `--no-matrix` / `--no-active` skip contexts.
- **Timing:** `--idle-backoff/--no-idle-backoff` (on by default) ends settle and idle waits early once there are no in-flight requests, no network or hook activity and no pending timers of 15 s or less. `--idle-wait` / `--scroll-pause` set the budgets.
- **Headers:** `--reduced-headers` makes the DNT context also drop UA client hints and send `Accept-Language: en`.
- **Output and CI:** `--redact/--no-redact` (alias `--redact-evidence`; see **Redaction** below), `--allowlist extra.yaml`, `--fail-on {low,medium,high,critical}`.
- **Lab targets:** `--host-resolver-rules 'MAP * 127.0.0.1'`.

Exit codes: `0` success, `1` a finding met `--fail-on`, `2` the target could not be scanned.

**Form submission safety.** Canary values are typed into forms but never submitted unless you pass `--allow-form-submit`. With that flag, at most one form is submitted, and only if it is same-origin and non-destructive. Login and auth forms are never submitted: that covers forms with a password, username or one-time-code field, and forms whose action contains login, auth, session, verify, magic-link and similar. So are delete, checkout, payment and unsubscribe forms.

**Redaction: raw on capture, redacted on export.**

- **Local scan JSON and the local UI keep raw evidence** (`redacted: false`) so you can triage accurately. Pass `--redact` to save a redacted scan JSON instead.
- **Every deliverable is redacted by default:** HTML reports, evidence bundles, disclosure packs, CSV, SARIF and JSON downloaded from the UI. The UI also has a *Redact Evidence* view toggle.
- **What gets masked:** secrets from every detector, including findings later dropped by `--min-confidence` or the allowlist, plus every typed canary. These are collected before filtering, so a dropped finding can never leave a raw value behind. Cross-context identifiers in the consent matrix are always masked. A final pattern pass catches canaries, JWTs, API keys, Bearer and cookie headers, emails, keyed phone numbers, URL secret parameters, UUID-style IDs and long hashes.
- **Single implementation:** all of this lives in `privscan/redaction.py`.
- **No other artifacts:** privscan writes no screenshots or HAR files.

**Offline PSL.** The Public Suffix List snapshot bundled with tldextract is used and cached under `~/.cache/privscan` (override with `PRIVSCAN_CACHE_DIR`), so no network access is needed. Set `PRIVSCAN_PSL_REFRESH=1` to fetch a fresh list once; it times out after 3 s and falls back to the snapshot.

## Bug-bounty mode

```bash
privscan program-template -o program.yaml      # then copy scope and rules from the program's policy
privscan scan https://app.example.com --program program.yaml --max-pages 20 --json reports/example.json
```

A program file sets the scope, identification headers, rate limit and what gets reported:

- **Scope is enforced before any request.** An out-of-scope target is refused (exit 2), and the crawl never leaves `scope.in` or enters `scope.out`. Both take host globs (`*.example.com`) and URL globs (`*/careers/*`).
- **Identification headers and the `user_agent_suffix` go to in-scope hosts only.** Third-party trackers never receive your handle.
- **`rate_limit_rps` caps in-scope requests** across all browser contexts combined. Third-party traffic is never throttled.
- **Only paid classes are reported.** Every finding gets a payout category (`privscan program-template` lists them). The `standard` preset drops what most programs mark *informative*: tracking/consent, fingerprinting, session replay, fourth parties, fonts, dark patterns, security headers, cookie flags, service workers and SDK config tokens. What's left is `data_leak`, `credential_leak`, `pii_exposure` and `url_pii`.
- **Reporting thresholds:** findings also need `min_confidence` (default HIGH) and `min_severity` (default MEDIUM), and the affected page has to be in scope.
- **Excluded findings are summarised** (counts per category, plus the reason for each) rather than silently dropped. `--show-excluded` keeps them, tagged.
- **The posture scorecard still covers every finding.** Programs that forbid it (`allow_form_submit: false`, the default) make `--allow-form-submit` an error.

Only test programs you are enrolled in, follow each policy's rules and rate limits, and never access other users' data.

## Authenticated scanning

```bash
privscan auth-capture https://app.example.com/login --out auth.json --wait-for-url "*/dashboard*"
privscan scan https://app.example.com/dashboard --storage-state auth.json --program program.yaml --max-pages 15
```

`auth-capture` opens a browser so you can log in to a test account you created. It saves the Playwright session as soon as the URL matches `--wait-for-url`, or when you close the window. The file is written with mode `0600` and never overwritten without `--force`. It is a live login, so keep it out of git.

With `--storage-state`:

- **Every matrix context and the crawl start logged in.**
- **Expired sessions abort the scan.** If the target redirects to a login page, the scan stops instead of quietly scanning the public page.
- **Session-ending and destructive GET links are never followed:** logout, delete, revoke, billing, payment, checkout, password, 2FA and similar.
- **Forms are never submitted, and canaries aren't typed.** `--allow-form-submit` is refused, because authenticated apps can change account data, and typed canaries stay off unless you pass `--auth-canaries`, because they may autosave.
- **Session cookie and storage values are masked in every artifact**, raw local JSON included. They're credentials, not evidence.
- **The shared session isn't flagged as a fingerprint.** It's excluded from cross-context-identifier detection.

## Web UI

`privscan ui [--reports DIR] [--port 8737]` serves saved reports and lets you launch scans with live progress over Server-Sent Events.

- **Runs:** history with grade and Tier 1/2/3 counts, plus a launch bar with the matrix profile, crawl depth, scope globs, and a form-submit toggle that requires explicit confirmation.
- **Scorecard:** A–F grade, third-party entities grouped by eTLD+1 (with CNAME-cloaked hosts attributed to their real owner), storage footprint, and the CMP/GPC/DNT summary.
- **Matrix:** a grid of tracker hosts across all six contexts. Requests that fire without consent are highlighted, and identifiers that survive storage isolation are listed.
- **Chain:** an SVG diagram of Page → tag manager → sub-tracker → ad exchange. Click a node to inspect it.
- **Bounty & auth (launch bar):** pick a program file from `./programs` and a storage state from `./auth` (`--programs-dir` / `--auth-dir`), or upload either for one run.
  - Only file names are sent. The server refuses anything outside those folders, symlinks included.
  - The auth listing shows cookie domains, counts and expiry, never values, and warns when a file is readable by other users.
  - Each launch is validated before it is queued (scope, expired session, auth plus form submit), and a failed launch makes no requests.
  - An uploaded storage state lives in a private temp folder for that scan only, is deleted afterwards, and never appears in `/api/scans`.
  - While a session is selected, the form-submit option is disabled. Canaries need an explicit opt-in.
- **Findings:** filter by tier, severity, confidence and detector. Each finding opens a drawer with reproduction steps, the evidence chain with stack traces and redacted payloads, and a one-click Markdown disclosure.

Security model:

- Binds to loopback only; `--allow-remote` is required for any other address.
- Rejects requests whose `Host` header isn't trusted (DNS-rebinding guard) and POSTs from a foreign `Origin`.
- Strict CSP on the UI.
- Reports are viewed as saved: raw scan JSON shows raw values, and files saved redacted are always served redacted. Export endpoints always redact; an unredacted export (`?redact=false`) returns 403 unless the server was started with `privscan ui --allow-raw`.

Frontend source is in `ui/` (React, Vite, TypeScript, Tailwind):

```bash
cd ui && npm install && npm run check   # eslint + tsc + vite build -> privscan/ui_dist
```

Seed `./reports` with the fixture audits:

```bash
.venv/bin/python scripts/seed_reports.py
```

## How it proves things

Every target runs through a **consent & privacy matrix**. Each row is an isolated browser context with fresh storage, and rows differ in exactly one dimension:

| Context | What happens |
|---|---|
| `baseline` | Page loaded with no interaction. |
| `active` | Scroll stops at 25/50/75/100%, hover/focus probes on nav/CTA/pricing elements, an idle wait for delayed flushes, and **canary form injection**. Unique synthetic values (`pvscn…@example.invalid`) are typed key by key into newsletter, search, contact and login forms and then blurred. Forms are never submitted unless you pass `--allow-form-submit`, which submits one non-login form only. |
| `reject` | "Reject All" clicked, following up to 3 nested "Manage options" / "Advanced settings" layers, then the page is reloaded. |
| `accept` | "Accept All" clicked, then the page is reloaded. This shows what should only appear after consent. |
| `gpc` | `Sec-GPC: 1` sent and `navigator.globalPrivacyControl = true` exposed. |
| `dnt` | `DNT: 1` sent and `navigator.doNotTrack = '1'` exposed. |
| `crawl` | Same-origin BFS in the post-reject state, up to `--max-pages`. Logout/delete links are skipped. |

All pairs of contexts are diffed by tracking host. Any tracking value that recurs across contexts with no shared storage proves a stateless, device-derived identifier.

`hooks/preload.js` runs before any page script. It wraps these APIs in transparent Proxies and reports each call with a filtered stack trace:

- Canvas, WebGL, Audio, UA-CH and `enumerateDevices`
- Web Storage and `document.cookie`
- `sendBeacon`, `fetch`, XHR and `img.src`
- GPC/DNT reads
- Subtree `MutationObserver`s and global input listeners

| Detector | Evidence required for HIGH/CONFIRMED |
|---|---|
| `pre_consent_exfil` | Third-party beacon (baseline or active browse) carrying an ID that matches first-party storage |
| `pii_in_transit` | Format-validated email/phone/JWT/API key, or a hashed email that equals a hash of an observed email |
| `referer_leak` | Observed `Referer` header or payload carrying a first-party URL token, plus the page's effective policy |
| `storage_hygiene` | Auth-like or proven-tracking cookies only. Benign UI cookies are ignored |
| `fingerprinting_intent` | At least 2–3 API families from one script within 3 s on hidden surfaces |
| `response_overfetch` | Keyed, validated PII in hydration blobs or JSON served to an unauthenticated context |
| `consent_bypass` | Tracking timestamped after a successful "Reject All" |
| `canary_leak` | The synthetic canary (full value, keystroke prefix, base64 or MD5/SHA1/SHA256 hash) leaves the browser before submit |
| `privacy_signals` | Tracking while `Sec-GPC: 1` is on the request (and the tag read the signal), DNT ignored, IDs that survive storage isolation |
| `session_replay` | Subtree MutationObserver plus keystroke/blur listeners plus canary exfiltration by the same script, and unmasked sensitive fields |
| `third_party_chain` | CDP/JS initiator chain Site → tag manager → sub-tracker → pixel, plus third-party font IP exposure |
| `dark_pattern` | Measured click depth (Reject vs Accept) and size/contrast/salience asymmetry |
| `header_hardening` | Referrer-Policy, Permissions-Policy, CSP wildcards, Cache-Control on pages carrying PII |
| `service_worker_audit` | Third-party endpoints or `importScripts` in the SW source, and PII in Cache Storage |

**Tiered output:** T1 = CRITICAL/HIGH proven vulnerabilities, T2 = MEDIUM/LOW hygiene risks, T3 = INFO hardening items.
Every report also carries a **Privacy Posture Scorecard** (A–F). It lists the third-party origins contacted, the storage footprint, CMP/GPC/DNT behaviour and concrete hardening wins, so a clean site still gets actionable output.

The verifier dedupes findings, applies the benign allowlist (`privscan/data/allowlist.yaml`) to tracking-type detectors only, calibrates severity (static SDK tokens, sister-company telemetry and shape-only matches are capped, using structured detector classifications rather than free text), and adds `curl` or Playwright reproduction steps to every HIGH/CRITICAL finding.

**Affiliates.** A host counts as a sister company (`affiliate`) only when both domains are listed under the same parent in `privscan/data/entities.yaml`. Token or brand claims never establish ownership, because vendors routinely embed their customer's name.

Service Worker and Cache Storage exist only in secure contexts: https, `localhost` and `*.localhost`.

## Tests

```bash
.venv/bin/python -m pytest
```

`tests/fixtures/server.py` serves 14 fake hosts from 127.0.0.1. Chromium maps them with
host-resolver rules, so the eTLD+1 boundaries are real. `buggy-shop.com` contains these planted bugs:

- a pre-consent beacon
- an email and a SHA-256 email in a query string
- PII in `__NEXT_DATA__`
- a broken "Reject all"
- a reset-token Referer leak
- a fingerprinting script

`deep-media.localhost` (matrix fixtures) contains:

- a form-blur canary leak through a session-replay recorder
- a GPC/DNT-ignoring ad tag with a device-derived ID
- a fourth-party pixel loaded via a fake tag manager and sub-tracker
- a dark-pattern CMP: Accept takes 1 click, Reject is 3 layers deep and low-contrast
- a scroll-triggered pixel
- a service worker with a third-party endpoint
- PII cached in Cache Storage
- a third-party web font

`acme-app.localhost` is a cookie-session app that leaks the logged-in user's email to a third party only after login. Its dashboard has logout, delete, billing and revoke links that must never be followed. It drives the authenticated-scanning tests and `auth-capture`.

`formlab.localhost` contains newsletter, contact, password-login, magic-link, OTP, account-delete and off-site forms. It proves that `--allow-form-submit` posts exactly one safe form.

`clean-site.org` is the control. It has a benign UI cookie, a visible canvas chart, a CMP that honours GPC, placeholder emails, hardened headers, and a tracker that appears only after Accept. It must produce zero findings and grade A.
