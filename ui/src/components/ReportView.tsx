import { useState } from "react";
import { api, type ExportFormat } from "../api";
import { fmtDate } from "../lib/format";
import { href, type ReportTab } from "../lib/router";
import { useAsync } from "../lib/useAsync";
import { ChainView } from "./ChainView";
import { FindingsView } from "./FindingsView";
import { Empty, GradeMark } from "./Marks";
import { MatrixView } from "./MatrixView";
import { ScorecardView } from "./ScorecardView";

const TABS: { id: ReportTab; label: string }[] = [
  { id: "overview", label: "Scorecard" },
  { id: "matrix", label: "Matrix" },
  { id: "chain", label: "Chain" },
  { id: "findings", label: "Findings" },
];

type ExportOption = {
  key: string;
  label: string;
  format: ExportFormat;
  query?: Record<string, string>;
  fallbackName: (id: string) => string;
};

const EXPORT_OPTIONS: ExportOption[] = [
  { key: "html", label: "Single-File HTML", format: "html", fallbackName: (id) => `${id}.html` },
  { key: "disclosure", label: "Disclosure Pack (MD)", format: "disclosure", fallbackName: (id) => `${id}-disclosures.zip` },
  { key: "bundle", label: "Evidence Bundle (.zip)", format: "bundle", fallbackName: (id) => `${id}-evidence-bundle.zip` },
  { key: "findings-csv", label: "CSV (Findings)", format: "csv", query: { table: "findings" }, fallbackName: (id) => `${id}-findings.csv` },
  { key: "vendors-csv", label: "CSV (Vendors)", format: "csv", query: { table: "vendors" }, fallbackName: (id) => `${id}-vendors.csv` },
  { key: "sarif", label: "SARIF 2.1.0", format: "sarif", fallbackName: (id) => `${id}.sarif` },
];

function filenameFromDisposition(header: string | null, fallback: string): string {
  if (!header) return fallback;
  const match = /filename="([^"]+)"/i.exec(header) ?? /filename=([^;\s]+)/i.exec(header);
  return match?.[1] ?? fallback;
}

export function ReportView({ id, tab, finding }: { id: string; tab: ReportTab; finding: string | null }) {
  const [redactView, setRedactView] = useState(false);
  const [exportOpen, setExportOpen] = useState(false);
  const [exportKey, setExportKey] = useState<string>("html");
  const [redactExport, setRedactExport] = useState(true);
  const [busyExport, setBusyExport] = useState(false);
  const [exportError, setExportError] = useState<string | null>(null);

  const { data: report, error, loading } = useAsync(() => api.report(id, redactView), [id, redactView]);
  const health = useAsync(() => api.health(), []);
  const rawExportAllowed = health.data?.allow_raw === true;

  async function runExport() {
    const item = EXPORT_OPTIONS.find((o) => o.key === exportKey) ?? EXPORT_OPTIONS[0];
    if (!item) return;
    setBusyExport(true);
    setExportError(null);
    try {
      const query: Record<string, string> = {
        ...(item.query ?? {}),
        redact: redactExport || !rawExportAllowed ? "true" : "false",
      };
      const url = api.exportUrl(id, item.format, query);
      const res = await fetch(url);
      if (!res.ok) {
        if (res.status === 404) {
          setExportError("Export endpoint not found (404) — restart 'privscan ui' to load the updated server.");
          return;
        }
        let detail = res.statusText || `HTTP ${res.status}`;
        try {
          const body = (await res.json()) as { detail?: unknown };
          if (typeof body.detail === "string") detail = body.detail;
        } catch {
          /* non-JSON error body */
        }
        setExportError(`Export failed (${res.status}): ${detail}`);
        return;
      }
      const blob = await res.blob();
      const filename = filenameFromDisposition(res.headers.get("content-disposition"), item.fallbackName(id));
      const objectUrl = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = objectUrl;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(objectUrl);
      setExportOpen(false);
    } catch (err) {
      setExportError(err instanceof Error ? err.message : "Export request failed.");
    } finally {
      setBusyExport(false);
    }
  }

  if (error) return <Empty>Could not load report “{id}”: {error}</Empty>;
  if (loading && !report) return <Empty>Loading report…</Empty>;
  if (!report) return null;

  const isRedacted = report.served_redacted;

  return (
    <div className="space-y-8">
      <header className="flex flex-wrap items-start justify-between gap-6">
        <div className="min-w-0">
          <a href={href.runs()} className="text-[12px] text-muted hover:text-ink">← Runs</a>
          <h1 className="mt-2 break-all font-mono text-[20px] font-medium tracking-tight">{report.target_url}</h1>
          <p className="mt-1.5 flex flex-wrap items-center gap-x-2 gap-y-1 text-[13px] text-muted">
            <span className="num">{fmtDate(report.started_at)}</span>
            <span>·</span>
            <span>{report.phases_run.length} contexts</span>
            <span>·</span>
            <span><span className="num">{report.pages_visited.length}</span> pages</span>
            <span>·</span>
            <span>privscan {report.tool_version}</span>
            <span>·</span>
            <span className={`inline-flex h-5 items-center border px-1.5 font-mono text-[10.5px] font-medium tracking-wide ${isRedacted ? "border-ok text-ok" : "border-medium text-medium"}`}>
              {isRedacted ? "REDACTED" : "RAW LOCAL"}
            </span>
            {report.authenticated && (
              <span className="inline-flex h-5 items-center border border-low px-1.5 font-mono text-[10.5px] font-medium tracking-wide text-low"
                title="Scanned with a storage state (logged in); session values are masked in every artifact">
                AUTHENTICATED
              </span>
            )}
          </p>
          {report.bounty && (
            <p className="mt-2 text-[13px] text-muted">
              <span className="font-medium text-ink">Bounty mode · {report.bounty.program}</span>
              {report.bounty.platform && <> ({report.bounty.platform})</>}
              {" · "}<span className="num">{report.bounty.reportable}</span> reportable
              {" · "}<span className="num">{Object.values(report.bounty.excluded_counts).reduce((a, b) => a + b, 0)}</span> excluded
              {Object.keys(report.bounty.excluded_counts).length > 0 && (
                <span className="text-subtle"> ({Object.entries(report.bounty.excluded_counts).map(([k, v]) => `${k.replace(/_/g, " ")} ${v}`).join(", ")})</span>
              )}
              {" · scope "}<span className="font-mono text-[12px]">{report.bounty.in_scope.join(", ")}</span>
            </p>
          )}
          {report.errors.length > 0 && (
            <p className="mt-2 text-[13px] text-medium">{report.errors.length} scan warning(s): {report.errors[0]}</p>
          )}
        </div>
        <div className="flex items-center gap-3">
          <div className="text-right">
            <div className="label">Grade</div>
            <div className="num text-[12px] text-muted">{report.scorecard?.score ?? "–"}/100</div>
          </div>
          <GradeMark grade={report.scorecard?.grade ?? null} size="md" />
        </div>
      </header>

      <div className="relative flex flex-wrap items-center justify-between gap-4 border-y border-line py-2.5">
        <div className="flex items-center gap-3">
          <button
            type="button"
            role="switch"
            aria-checked={redactView}
            disabled={report.redacted}
            onClick={() => setRedactView((v) => !v)}
            className={`chip ${redactView || report.redacted ? "chip-on" : "chip-off"}`}
            title={report.redacted ? "Stored report file is already redacted" : "Toggle non-destructive redaction in the UI"}
          >
            <span aria-hidden className={`inline-block h-2 w-2 border ${redactView || report.redacted ? "border-ok bg-ok" : "border-line-strong bg-transparent"}`} />
            Redact Evidence: {redactView || report.redacted ? "ON" : "OFF"}
          </button>
          {report.redacted && (
            <span className="text-[12px] text-subtle">Stored file is already redacted.</span>
          )}
        </div>

        <div className="relative flex items-center gap-2">
          <button
            type="button"
            className="btn"
            aria-expanded={exportOpen}
            onClick={() => { setExportOpen((o) => !o); setExportError(null); }}
          >
            Export ▾
          </button>
          {exportOpen && (
            <div
              role="dialog"
              aria-label="Export report options"
              className="absolute right-0 top-10 z-30 w-[300px] border border-line-strong bg-surface p-4"
            >
              <div className="space-y-3">
                <div>
                  <label htmlFor="export-format" className="label block">Format</label>
                  <select
                    id="export-format"
                    className="field mt-1"
                    value={exportKey}
                    onChange={(e) => setExportKey(e.target.value)}
                  >
                    {EXPORT_OPTIONS.map((opt) => (
                      <option key={opt.key} value={opt.key}>{opt.label}</option>
                    ))}
                  </select>
                </div>
                <label className="flex cursor-pointer items-start gap-2 text-[12.5px] text-ink">
                  <input
                    type="checkbox"
                    className="mt-0.5 accent-ink"
                    checked={redactExport || !rawExportAllowed}
                    disabled={report.redacted || !rawExportAllowed}
                    onChange={(e) => setRedactExport(e.target.checked)}
                  />
                  <span>
                    Redact sensitive values before export
                    {!rawExportAllowed && !report.redacted && (
                      <span className="block text-[12px] text-muted">Raw exports require starting the server with <code>--allow-raw</code>.</span>
                    )}
                  </span>
                </label>
                {exportError && (
                  <p className="text-[12px] text-critical" role="alert">{exportError}</p>
                )}
                <div className="flex justify-end gap-2 pt-1">
                  <button type="button" className="btn" onClick={() => setExportOpen(false)}>Cancel</button>
                  <button type="button" className="btn-primary" disabled={busyExport} onClick={() => void runExport()}>
                    {busyExport ? "Exporting…" : "Download"}
                  </button>
                </div>
              </div>
            </div>
          )}
        </div>
      </div>

      <nav className="flex gap-6 border-b border-line" aria-label="Report sections">
        {TABS.map((t) => (
          <a
            key={t.id}
            href={href.report(id, t.id)}
            aria-current={tab === t.id ? "page" : undefined}
            className={`-mb-px border-b py-2.5 text-[13px] transition-colors duration-150 ${tab === t.id ? "border-ink text-ink" : "border-transparent text-muted hover:text-ink"}`}
          >
            {t.label}
            {t.id === "findings" && <span className="num ml-1.5 text-subtle">{report.findings.length}</span>}
          </a>
        ))}
      </nav>

      {tab === "overview" && <ScorecardView report={report} />}
      {tab === "matrix" && <MatrixView report={report} />}
      {tab === "chain" && <ChainView id={id} report={report} redact={redactView} />}
      {tab === "findings" && <FindingsView id={id} report={report} selected={finding} redact={redactView} />}
    </div>
  );
}
