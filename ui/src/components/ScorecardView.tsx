import type { ReactNode } from "react";
import { PHASE_LABEL } from "../lib/format";
import type { Report } from "../types";
import { Empty, GradeMark, Verdict } from "./Marks";

function Stat({ label, value, tone }: { label: string; value: number | string; tone?: string }) {
  return (
    <div className="px-5 py-4">
      <div className="label">{label}</div>
      <div className={`num mt-1 text-[26px] font-semibold leading-none tracking-tight ${tone ?? ""}`}>{value}</div>
    </div>
  );
}

function Row({ k, children }: { k: string; children: ReactNode }) {
  return (
    <div className="flex items-baseline justify-between gap-6 border-b border-line py-2 last:border-b-0">
      <dt className="text-[13px] text-muted">{k}</dt>
      <dd className="text-right text-[13px]">{children}</dd>
    </div>
  );
}

export function ScorecardView({ report }: { report: Report }) {
  const sc = report.scorecard;
  if (!sc) return <Empty>This report has no posture scorecard.</Empty>;
  const cmp = sc.cmp as Record<string, unknown>;
  const t1 = sc.tier_counts.tier1 ?? 0;
  const t2 = sc.tier_counts.tier2 ?? 0;
  const t3 = sc.tier_counts.tier3 ?? 0;
  return (
    <div className="space-y-8">
      <section className="card grid md:grid-cols-[280px_1fr]">
        <div className="border-b border-line p-6 md:border-b-0 md:border-r">
          <div className="label">Posture grade</div>
          <div className="mt-3 flex items-end gap-3">
            <GradeMark grade={sc.grade} size="lg" />
            <span className="num pb-2 text-[13px] text-muted">{sc.score}/100</span>
          </div>
          <p className="mt-4 text-[13px] leading-relaxed text-muted">{sc.summary}</p>
        </div>
        <div className="grid grid-cols-3 divide-x divide-line">
          <Stat label="Tier 1 · proven" value={t1} tone={t1 ? "text-critical" : ""} />
          <Stat label="Tier 2 · hygiene" value={t2} tone={t2 ? "text-medium" : ""} />
          <Stat label="Tier 3 · hardening" value={t3} tone="text-muted" />
        </div>
      </section>

      <div className="grid gap-8 lg:grid-cols-2">
        <section>
          <h3 className="label mb-3">Consent & privacy signals</h3>
          <dl className="card px-5 py-1">
            <Row k="Consent banner">{cmp.banner_detected ? "Detected" : "None"}</Row>
            <Row k="Reject All"><Verdict value={String(cmp.verdict ?? "")} /></Row>
            <Row k="Clicks to reject">
              <span className="num">{cmp.reject_depth == null ? "–" : String(cmp.reject_depth)}</span>
              {cmp.accept_on_first_layer ? <span className="text-muted"> (accept: 1)</span> : null}
            </Row>
            <Row k="Global Privacy Control"><Verdict value={String(cmp.gpc ?? "")} /></Row>
            <Row k="Do Not Track"><Verdict value={String(cmp.dnt ?? "")} /></Row>
            <Row k="Trackers before consent">
              <span className="font-mono text-[12px]">{(cmp.trackers_before_consent as string[] | undefined)?.join(", ") || "none"}</span>
            </Row>
          </dl>
        </section>
        <section>
          <h3 className="label mb-3">Storage footprint (baseline)</h3>
          <dl className="card px-5 py-1">
            <Row k="First-party cookies"><span className="num">{sc.storage.first_party_cookies ?? 0}</span></Row>
            <Row k="Third-party cookies"><span className="num">{sc.storage.third_party_cookies ?? 0}</span></Row>
            <Row k="localStorage keys"><span className="num">{sc.storage.local_storage_keys ?? 0}</span></Row>
            <Row k="sessionStorage keys"><span className="num">{sc.storage.session_storage_keys ?? 0}</span></Row>
            <Row k="Longest cookie lifetime"><span className="num">{sc.storage.max_cookie_days ?? 0} days</span></Row>
          </dl>
        </section>
      </div>

      <section>
        <div className="mb-3 flex items-baseline justify-between">
          <h3 className="label">Third-party entities</h3>
          <span className="text-[12px] text-subtle">Grouped by registrable domain (eTLD+1); CNAME-cloaked hosts attributed to their owner</span>
        </div>
        <div className="card overflow-x-auto">
          {sc.third_party_origins.length === 0 ? (
            <Empty>No third-party origins were contacted.</Empty>
          ) : (
            <table className="w-full min-w-[720px] text-left">
              <thead>
                <tr className="border-b border-line">
                  <th className="label px-4 py-2.5 font-medium">Entity</th>
                  <th className="label px-4 py-2.5 font-medium">Hosts</th>
                  <th className="label px-4 py-2.5 text-right font-medium">Requests</th>
                  <th className="label px-4 py-2.5 font-medium">Contexts</th>
                  <th className="label px-4 py-2.5 font-medium">Role</th>
                </tr>
              </thead>
              <tbody>
                {sc.third_party_origins.map((o) => (
                  <tr key={o.site} className="border-b border-line align-top last:border-b-0">
                    <td className="px-4 py-2.5 font-mono text-[13px]">{o.site}</td>
                    <td className="px-4 py-2.5 font-mono text-[12px] text-muted">
                      {o.hosts.join(", ")}
                      {o.cloaked_via.length > 0 && <div className="text-high">cloaked via {o.cloaked_via.join(", ")}</div>}
                    </td>
                    <td className="num px-4 py-2.5 text-right text-[13px]">{o.requests}</td>
                    <td className="px-4 py-2.5 text-[12px] text-muted">{o.phases.map((p) => PHASE_LABEL[p]).join(", ")}</td>
                    <td className="px-4 py-2.5 text-[13px]">
                      {o.tracking ? <span className="text-high">Tracking</span> : <span className="text-muted">Asset / service</span>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </section>

      {sc.hardening_wins.length > 0 && (
        <section>
          <h3 className="label mb-3">Hardening wins</h3>
          <ol className="card divide-y divide-line">
            {sc.hardening_wins.map((w, i) => (
              <li key={w} className="flex gap-4 px-5 py-3 text-[13px]">
                <span className="num w-5 shrink-0 text-subtle">{i + 1}</span>
                <span>{w}</span>
              </li>
            ))}
          </ol>
        </section>
      )}
    </div>
  );
}
