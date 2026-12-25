import { useCallback, useMemo, useState } from "react";
import { CONFIDENCES, PHASE_LABEL, SEVERITIES, TIERS, TIER_LABEL, confRank, sevRank, tierOf } from "../lib/format";
import { href, navigate } from "../lib/router";
import type { Confidence, Report, Severity, Tier } from "../types";
import { EvidenceDrawer } from "./EvidenceDrawer";
import { ConfidenceMark, Empty, SeverityMark, TierMark } from "./Marks";

function toggle<T>(set: Set<T>, v: T): Set<T> {
  const next = new Set(set);
  if (next.has(v)) next.delete(v);
  else next.add(v);
  return next;
}

function Chips<T extends string>({ label, values, active, onToggle, render }: {
  label: string; values: readonly T[]; active: Set<T>; onToggle: (v: T) => void; render?: (v: T) => string;
}) {
  return (
    <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label={label}>
      <span className="label mr-1 w-[76px]">{label}</span>
      {values.map((v) => (
        <button key={v} type="button" aria-pressed={active.has(v)} onClick={() => onToggle(v)}
          className={`chip ${active.has(v) ? "chip-on" : "chip-off"}`}>
          {render ? render(v) : v}
        </button>
      ))}
    </div>
  );
}

export function FindingsView({ id, report, selected, redact = false }: { id: string; report: Report; selected: string | null; redact?: boolean }) {
  const [tiers, setTiers] = useState<Set<Tier>>(new Set());
  const [sevs, setSevs] = useState<Set<Severity>>(new Set());
  const [confs, setConfs] = useState<Set<Confidence>>(new Set());
  const [detector, setDetector] = useState("");
  const [q, setQ] = useState("");

  const detectors = useMemo(() => [...new Set(report.findings.map((f) => f.detector))].sort(), [report.findings]);
  const rows = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return report.findings
      .filter((f) => (tiers.size === 0 || tiers.has(tierOf(f.severity))) && (sevs.size === 0 || sevs.has(f.severity)) &&
        (confs.size === 0 || confs.has(f.confidence)) && (!detector || f.detector === detector) &&
        (!needle || `${f.title} ${f.target} ${f.detector} ${f.description}`.toLowerCase().includes(needle)))
      .sort((a, b) => sevRank(b.severity) - sevRank(a.severity) || confRank(b.confidence) - confRank(a.confidence) || a.title.localeCompare(b.title));
  }, [report.findings, tiers, sevs, confs, detector, q]);

  const open = report.findings.find((f) => f.id === selected) ?? null;
  const close = useCallback(() => navigate(href.report(id, "findings")), [id]);
  const filtered = tiers.size + sevs.size + confs.size > 0 || detector !== "" || q !== "";

  return (
    <div className="space-y-5">
      <section className="card space-y-3 px-4 py-4">
        <Chips label="Tier" values={TIERS} active={tiers} onToggle={(v) => setTiers((s) => toggle(s, v))} render={(t) => `${t} · ${TIER_LABEL[t]}`} />
        <Chips label="Severity" values={SEVERITIES} active={sevs} onToggle={(v) => setSevs((s) => toggle(s, v))} />
        <Chips label="Confidence" values={CONFIDENCES} active={confs} onToggle={(v) => setConfs((s) => toggle(s, v))} />
        <div className="flex flex-wrap items-center gap-3">
          <span className="label w-[76px]">Detector</span>
          <select className="field w-[240px] font-mono" value={detector} onChange={(e) => setDetector(e.target.value)} aria-label="Detector">
            <option value="">All detectors</option>
            {detectors.map((d) => <option key={d} value={d}>{d}</option>)}
          </select>
          <input className="field max-w-[320px] flex-1" placeholder="Search title, host, detector" value={q}
            onChange={(e) => setQ(e.target.value)} aria-label="Search findings" />
          {filtered && (
            <button type="button" className="text-[12px] text-muted underline underline-offset-2 hover:text-ink"
              onClick={() => { setTiers(new Set()); setSevs(new Set()); setConfs(new Set()); setDetector(""); setQ(""); }}>
              Reset
            </button>
          )}
          <span className="num ml-auto text-[12px] text-subtle">{rows.length} of {report.findings.length}</span>
        </div>
      </section>

      <section className="card overflow-x-auto">
        {report.findings.length === 0 && <Empty>No findings at or above the report&apos;s confidence threshold. See the scorecard for posture details.</Empty>}
        {report.findings.length > 0 && rows.length === 0 && <Empty>No findings match these filters.</Empty>}
        {rows.length > 0 && (
          <table className="w-full min-w-[900px] text-left">
            <thead>
              <tr className="border-b border-line">
                {["Tier", "Severity", "Finding", "Detector", "Confidence", "Context"].map((h) => (
                  <th key={h} className="label px-4 py-2.5 font-medium">{h}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((f) => (
                <tr key={f.id} className={`cursor-pointer border-b border-line align-top last:border-b-0 hover:bg-sunken ${f.id === selected ? "bg-sunken" : ""}`}
                  onClick={() => navigate(href.report(id, "findings", f.id))}>
                  <td className="px-4 py-3"><TierMark tier={tierOf(f.severity)} /></td>
                  <td className="px-4 py-3"><SeverityMark severity={f.severity} /></td>
                  <td className="px-4 py-3">
                    <a href={href.report(id, "findings", f.id)} className="text-[13px] font-medium hover:underline" onClick={(e) => e.stopPropagation()}>
                      {f.title}
                    </a>
                    <div className="mt-0.5 truncate font-mono text-[12px] text-muted">{f.target}</div>
                  </td>
                  <td className="px-4 py-3 font-mono text-[12px] text-muted">{f.detector}</td>
                  <td className="px-4 py-3"><ConfidenceMark confidence={f.confidence} /></td>
                  <td className="px-4 py-3 text-[12px] text-muted">{PHASE_LABEL[f.phase]}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
      <EvidenceDrawer reportId={id} finding={open} redact={redact} servedRedacted={report.served_redacted} onClose={close} />
    </div>
  );
}
