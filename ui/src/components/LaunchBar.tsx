import { useState, type FormEvent } from "react";
import { api } from "../api";
import { NONE, sourceFields, type Source } from "../lib/sources";
import type { ScanJob, ScanRequest } from "../types";
import { BountyAuthPanel } from "./BountyAuthPanel";

const splitList = (s: string) =>
  s
    .split(/[\s,]+/)
    .map((x) => x.trim())
    .filter(Boolean);

export function LaunchBar({ onLaunched }: { onLaunched: (job: ScanJob) => void }) {
  const [url, setUrl] = useState("");
  const [profile, setProfile] = useState<"full" | "fast">("full");
  const [maxPages, setMaxPages] = useState(1);
  const [allowScope, setAllowScope] = useState("");
  const [denyScope, setDenyScope] = useState("");
  const [formSubmit, setFormSubmit] = useState(false);
  const [confirmed, setConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [advanced, setAdvanced] = useState(false);
  const [bountyOpen, setBountyOpen] = useState(false);
  const [program, setProgram] = useState<Source>(NONE);
  const [auth, setAuth] = useState<Source>(NONE);
  const [showExcluded, setShowExcluded] = useState(false);
  const [authCanaries, setAuthCanaries] = useState(false);

  const authenticated = auth.kind !== "none";
  const submitAllowed = !authenticated;
  const effectiveSubmit = formSubmit && submitAllowed;
  const blocked = !url.trim() || busy || (effectiveSubmit && !confirmed);
  const bountyActive = program.kind !== "none" || authenticated;

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (blocked) return;
    setBusy(true);
    setError(null);
    try {
      const body: ScanRequest = {
        url: url.trim(),
        matrix_profile: profile,
        max_pages: maxPages,
        allow_scope: splitList(allowScope),
        deny_scope: splitList(denyScope),
        allow_form_submit: effectiveSubmit,
        confirm_form_submit: effectiveSubmit && confirmed,
        ...sourceFields(program, "program", "program_yaml"),
        ...sourceFields(auth, "storage_state", "storage_state_json"),
        show_excluded: program.kind !== "none" && showExcluded,
        auth_canaries: authenticated && authCanaries,
      };
      const job = await api.startScan(body);
      onLaunched(job);
      setUrl("");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={submit} className="card" aria-label="Launch a scan">
      <div className="flex flex-wrap items-end gap-3 p-4">
        <label className="min-w-[280px] flex-1">
          <span className="label mb-1.5 block">Target URL</span>
          <input
            className="field font-mono"
            placeholder="https://example.com"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            spellCheck={false}
            autoComplete="off"
            inputMode="url"
          />
        </label>
        <div>
          <span className="label mb-1.5 block">Matrix</span>
          <div className="flex" role="radiogroup" aria-label="Matrix profile">
            {(["full", "fast"] as const).map((p) => (
              <button
                key={p}
                type="button"
                role="radio"
                aria-checked={profile === p}
                onClick={() => setProfile(p)}
                className={`h-8 border px-3 text-[13px] first:border-r-0 ${profile === p ? "border-ink bg-ink text-canvas" : "border-line bg-surface text-muted hover:text-ink"}`}
              >
                {p === "full" ? "Full · 6 contexts" : "Fast · 4 contexts"}
              </button>
            ))}
          </div>
        </div>
        <label className="w-[104px]">
          <span className="label mb-1.5 block">Crawl pages</span>
          <input
            className="field num"
            type="number"
            min={1}
            max={100}
            value={maxPages}
            onChange={(e) => setMaxPages(Math.max(1, Math.min(100, Number(e.target.value) || 1)))}
          />
        </label>
        <button type="button" className="btn" onClick={() => setAdvanced((a) => !a)} aria-expanded={advanced}>
          Scope{advanced ? " ▴" : " ▾"}
        </button>
        <button type="button" className="btn" onClick={() => setBountyOpen((a) => !a)} aria-expanded={bountyOpen}>
          Bounty &amp; auth{bountyActive ? " ·" : ""}{bountyOpen ? " ▴" : " ▾"}
        </button>
        <button type="submit" className="btn-primary" disabled={blocked}>
          {busy ? "Starting…" : "Run audit"}
        </button>
      </div>

      {advanced && (
        <div className="hairline-t grid gap-4 p-4 md:grid-cols-2">
          <label>
            <span className="label mb-1.5 block">Allow scope</span>
            <input className="field font-mono" placeholder="cdn.example.net, *.example-assets.com" value={allowScope}
              onChange={(e) => setAllowScope(e.target.value)} spellCheck={false} />
            <span className="mt-1 block text-[12px] text-muted">Extra domains owned by the target (first-party, crawlable).</span>
          </label>
          <label>
            <span className="label mb-1.5 block">Deny scope</span>
            <input className="field font-mono" placeholder="*/admin/*, *checkout*" value={denyScope}
              onChange={(e) => setDenyScope(e.target.value)} spellCheck={false} />
            <span className="mt-1 block text-[12px] text-muted">URL or host globs never navigated during the crawl.</span>
          </label>
        </div>
      )}

      {bountyOpen && (
        <BountyAuthPanel
          url={url}
          program={program}
          setProgram={setProgram}
          auth={auth}
          setAuth={setAuth}
          showExcluded={showExcluded}
          setShowExcluded={setShowExcluded}
          authCanaries={authCanaries}
          setAuthCanaries={setAuthCanaries}
          onError={setError}
        />
      )}

      <div className="hairline-t px-4 py-3">
        <label className={`flex items-start gap-2.5 text-[13px] ${submitAllowed ? "" : "opacity-60"}`}>
          <input type="checkbox" className="mt-[3px]" checked={effectiveSubmit} disabled={!submitAllowed}
            onChange={(e) => { setFormSubmit(e.target.checked); setConfirmed(false); }} />
          <span>
            <span className="font-medium">Submit one form with canary values</span>
            <span className="text-muted">
              {submitAllowed
                ? " — off by default. Sends one real POST to the target (never login, payment or delete forms)."
                : " — unavailable while scanning logged in (it could change account data)."}
            </span>
          </span>
        </label>
        {effectiveSubmit && (
          <div className="mt-3 border-l-2 border-high bg-sunken px-3 py-2.5 text-[13px]">
            <p className="text-ink">
              This creates a real submission on the target (e.g. a newsletter sign-up with a synthetic
              <code className="mx-1">@example.invalid</code>address). Only do this on systems you are authorised to test.
            </p>
            <label className="mt-2 flex items-center gap-2">
              <input type="checkbox" checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)} />
              <span>I am authorised to submit forms on this target.</span>
            </label>
          </div>
        )}
        {error && <p className="mt-2 text-[13px] text-critical" role="alert">{error}</p>}
      </div>
    </form>
  );
}
