import { PHASE_LABEL, PHASE_ORDER, UNCONSENTED } from "../lib/format";
import type { Phase, Report } from "../types";
import { Empty, Verdict } from "./Marks";

const CONTEXTS: Phase[] = ["baseline", "active", "reject", "accept", "gpc", "dnt"];

export function MatrixView({ report }: { report: Report }) {
  const m = report.matrix;
  if (!m || m.rows.length === 0) return <Empty>This report has no consent matrix.</Empty>;
  const byPhase = new Map(m.rows.map((r) => [r.phase, r]));
  const cols = [...CONTEXTS.filter((p) => byPhase.has(p)), ...(byPhase.has("crawl") ? (["crawl"] as Phase[]) : [])];
  const hosts = [...new Set(m.rows.flatMap((r) => r.tracking_hosts))].sort();
  const stableHosts = new Set(m.stable_identifiers.map((s) => s.host));
  const diffs = m.pairs.filter((p) => p.only_in_a.length || p.only_in_b.length);

  return (
    <div className="space-y-8">
      <section className="card overflow-x-auto">
        <table className="w-full min-w-[820px] border-collapse text-left">
          <thead>
            <tr className="border-b border-line">
              <th className="label w-[260px] px-4 py-3 font-medium">Tracker host</th>
              {cols.map((p) => (
                <th key={p} className="px-3 py-3 text-center">
                  <div className="text-[12px] font-medium text-ink">{PHASE_LABEL[p]}</div>
                  <div className="mt-0.5 text-2xs text-subtle">{UNCONSENTED.has(p) ? "no consent" : "consented"}</div>
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {hosts.length === 0 && (
              <tr>
                <td colSpan={cols.length + 1}><Empty>No tracking requests in any context.</Empty></td>
              </tr>
            )}
            {hosts.map((h) => (
              <tr key={h} className="border-b border-line">
                <td className="px-4 py-2.5 font-mono text-[12.5px]">
                  {h}
                  {stableHosts.has(h) && <span className="ml-2 border border-high px-1 font-sans text-2xs text-high">cross-context ID</span>}
                </td>
                {cols.map((p) => {
                  const fires = byPhase.get(p)?.tracking_hosts.includes(h) ?? false;
                  const bad = fires && UNCONSENTED.has(p);
                  return (
                    <td key={p} className={`px-3 py-2.5 text-center ${bad ? "bg-high/[0.07]" : ""}`}>
                      {fires ? (
                        <span className={`text-[12px] font-medium ${bad ? "text-high" : "text-ink"}`} title={bad ? "Fired without consent" : "Fired after consent"}>
                          ■ fires
                        </span>
                      ) : (
                        <span className="text-subtle" aria-label="silent">·</span>
                      )}
                    </td>
                  );
                })}
              </tr>
            ))}
            {(
              [
                ["Requests", (p: Phase) => byPhase.get(p)?.requests],
                ["Third-party hosts", (p: Phase) => byPhase.get(p)?.third_party_hosts.length],
                ["Cookies", (p: Phase) => byPhase.get(p)?.cookies],
              ] as const
            ).map(([label, get]) => (
              <tr key={label} className="border-b border-line bg-sunken/60 last:border-b-0">
                <td className="px-4 py-2 text-[12px] text-muted">{label}</td>
                {cols.map((p) => (
                  <td key={p} className="num px-3 py-2 text-center text-[12px] text-muted">{get(p) ?? "–"}</td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
        <div className="hairline-t flex flex-wrap gap-x-6 gap-y-1 px-4 py-2.5 text-[12px] text-muted">
          <span><span className="text-high">■</span> fired without consent</span>
          <span><span className="text-ink">■</span> fired after Accept</span>
          <span>GPC <Verdict value={m.gpc_verdict} /></span>
          <span>DNT <Verdict value={m.dnt_verdict} /></span>
          <span>Accept-only: <span className="font-mono">{m.accept_only_trackers.join(", ") || "none"}</span></span>
        </div>
      </section>

      <section>
        <h3 className="label mb-3">Identifiers surviving storage isolation</h3>
        <div className="card overflow-x-auto">
          {m.stable_identifiers.length === 0 ? (
            <Empty>No tracking value recurred across isolated contexts.</Empty>
          ) : (
            <table className="w-full min-w-[640px] text-left">
              <thead>
                <tr className="border-b border-line">
                  {["Host", "Parameter", "Value", "Seen in"].map((h) => <th key={h} className="label px-4 py-2.5 font-medium">{h}</th>)}
                </tr>
              </thead>
              <tbody>
                {m.stable_identifiers.map((s) => (
                  <tr key={`${s.host}-${s.key}`} className="border-b border-line last:border-b-0">
                    <td className="px-4 py-2.5 font-mono text-[12.5px]">{s.host}</td>
                    <td className="px-4 py-2.5 font-mono text-[12.5px]">{s.key}</td>
                    <td className="max-w-[280px] truncate px-4 py-2.5 font-mono text-[12px] text-muted">{s.value}</td>
                    <td className="px-4 py-2.5 text-[12px]">
                      {[...s.contexts].sort((a, b) => PHASE_ORDER.indexOf(a) - PHASE_ORDER.indexOf(b)).map((p) => PHASE_LABEL[p]).join(" · ")}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </section>

      {diffs.length > 0 && (
        <section>
          <h3 className="label mb-3">Pairwise differences</h3>
          <div className="card divide-y divide-line">
            {diffs.map((p) => (
              <div key={`${p.a}-${p.b}`} className="grid gap-2 px-5 py-3 text-[13px] md:grid-cols-[200px_1fr_1fr]">
                <div className="font-medium">{PHASE_LABEL[p.a]} <span className="text-subtle">vs</span> {PHASE_LABEL[p.b]}</div>
                <div className="text-muted">only {PHASE_LABEL[p.a]}: <span className="font-mono text-[12px] text-ink">{p.only_in_a.join(", ") || "–"}</span></div>
                <div className="text-muted">only {PHASE_LABEL[p.b]}: <span className="font-mono text-[12px] text-ink">{p.only_in_b.join(", ") || "–"}</span></div>
              </div>
            ))}
          </div>
        </section>
      )}
    </div>
  );
}
