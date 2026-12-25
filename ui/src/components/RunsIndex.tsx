import { useCallback, useState } from "react";
import { api } from "../api";
import { fmtDate, hostOf } from "../lib/format";
import { href, navigate } from "../lib/router";
import { useAsync } from "../lib/useAsync";
import type { ScanJob } from "../types";
import { LaunchBar } from "./LaunchBar";
import { LiveScan } from "./LiveScan";
import { Empty, GradeMark, Verdict } from "./Marks";

export function RunsIndex() {
  const reports = useAsync(() => api.reports(), []);
  const [jobs, setJobs] = useState<ScanJob[]>([]);
  const { reload } = reports;
  const onFinished = useCallback(() => reload(), [reload]);

  return (
    <div className="space-y-10">
      <section>
        <h1 className="text-[22px] font-semibold tracking-tight">Runs</h1>
        <p className="mt-1 max-w-[640px] text-[13px] text-muted">
          Each audit loads the target in six isolated browser contexts — baseline, active browse, reject, accept,
          GPC and DNT — and reports only behaviour it can prove.
        </p>
      </section>

      <LaunchBar onLaunched={(job) => setJobs((j) => [job, ...j])} />

      {jobs.length > 0 && (
        <section className="space-y-3" aria-label="Scans in progress">
          {jobs.map((job) => (
            <LiveScan key={job.id} job={job} onFinished={onFinished} />
          ))}
        </section>
      )}

      <section aria-label="Saved reports">
        <div className="mb-3 flex items-baseline justify-between">
          <h2 className="label">History</h2>
          {reports.data && <span className="num text-[12px] text-subtle">{reports.data.length} reports</span>}
        </div>
        <div className="card overflow-x-auto">
          {reports.error && <Empty>Could not load reports: {reports.error}</Empty>}
          {!reports.error && reports.data?.length === 0 && (
            <Empty>No saved reports yet. Launch an audit above or run <code>privscan scan URL --json reports/name.json</code>.</Empty>
          )}
          {reports.loading && !reports.data && <Empty>Loading…</Empty>}
          {reports.data && reports.data.length > 0 && (
            <table className="w-full min-w-[760px] text-left">
              <thead>
                <tr className="border-b border-line">
                  {["Target", "Started", "Grade", "T1", "T2", "T3", "Consent", "GPC"].map((h, i) => (
                    <th key={h} className={`label px-4 py-2.5 font-medium ${i >= 3 && i <= 5 ? "text-right" : ""}`}>{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {reports.data.map((r) => (
                  <tr
                    key={r.id}
                    className="cursor-pointer border-b border-line last:border-b-0 hover:bg-sunken"
                    onClick={() => navigate(href.report(r.id))}
                  >
                    <td className="px-4 py-3">
                      <a href={href.report(r.id)} className="font-mono text-[13px] hover:underline" onClick={(e) => e.stopPropagation()}>
                        {hostOf(r.target_url)}
                      </a>
                      <div className="mt-0.5 text-[12px] text-subtle">
                        {r.mode} · {r.phases.length} contexts · {r.pages} pages{r.redacted ? " · redacted" : ""}
                      </div>
                    </td>
                    <td className="num whitespace-nowrap px-4 py-3 text-[13px] text-muted">{fmtDate(r.started_at)}</td>
                    <td className="px-4 py-3"><GradeMark grade={r.grade} size="sm" /></td>
                    <td className="num px-4 py-3 text-right text-[13px]">{r.tier_counts.tier1 ?? 0}</td>
                    <td className="num px-4 py-3 text-right text-[13px]">{r.tier_counts.tier2 ?? 0}</td>
                    <td className="num px-4 py-3 text-right text-[13px] text-muted">{r.tier_counts.tier3 ?? 0}</td>
                    <td className="px-4 py-3"><Verdict value={r.consent_verdict} /></td>
                    <td className="px-4 py-3"><Verdict value={r.gpc_verdict} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </section>
    </div>
  );
}
