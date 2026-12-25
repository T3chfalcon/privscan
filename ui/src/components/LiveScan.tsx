import { useEffect, useState } from "react";
import { api } from "../api";
import { PHASE_LABEL, hostOf } from "../lib/format";
import { href } from "../lib/router";
import type { Phase, ScanEvent, ScanJob } from "../types";

const EVENT_TYPES = ["queued", "started", "context_start", "context_done", "page", "analyze", "done", "failed"];

export function LiveScan({ job, onFinished }: { job: ScanJob; onFinished: () => void }) {
  const [events, setEvents] = useState<ScanEvent[]>([]);
  const [status, setStatus] = useState(job.status);

  useEffect(() => {
    const es = new EventSource(api.scanEventsUrl(job.id));
    const onEvent = (msg: MessageEvent<string>) => {
      const ev = JSON.parse(msg.data) as ScanEvent;
      setEvents((prev) => [...prev, ev]);
      if (ev.event === "done" || ev.event === "failed") {
        setStatus(ev.event === "done" ? "done" : "failed");
        es.close();
        onFinished();
      } else if (ev.event === "started") {
        setStatus("running");
      }
    };
    EVENT_TYPES.forEach((t) => es.addEventListener(t, onEvent as EventListener));
    es.onerror = () => es.close();
    return () => es.close();
  }, [job.id, onFinished]);

  const contexts = new Map<string, { label: string; state: "running" | "done"; requests?: number }>();
  let total = 0;
  for (const ev of events) {
    if (ev.total) total = ev.total;
    if (ev.event === "context_start" && ev.phase)
      contexts.set(ev.phase, { label: PHASE_LABEL[ev.phase as Phase] ?? ev.phase, state: "running" });
    if (ev.event === "context_done" && ev.phase)
      contexts.set(ev.phase, { label: PHASE_LABEL[ev.phase as Phase] ?? ev.phase, state: "done", requests: ev.requests });
  }
  const done = [...contexts.values()].filter((c) => c.state === "done").length;
  const pct = status === "done" ? 100 : total ? Math.round((done / total) * 100) : 0;
  const last = events[events.length - 1];
  const finished = events.find((e) => e.event === "done" || e.event === "failed");

  return (
    <div className="card">
      <div className="flex items-center justify-between gap-4 px-4 py-3">
        <div className="min-w-0">
          <div className="truncate font-mono text-[13px]">{hostOf(job.url)}</div>
          <div className="mt-0.5 text-[12px] text-muted">
            {status === "queued" && "Queued — one browser matrix runs at a time"}
            {status === "running" && (last?.event === "page" ? `Loading ${last.url ? hostOf(last.url) : ""}` : last?.event === "analyze" ? "Running detectors" : "Running")}
            {status === "done" && `Finished · ${finished?.findings ?? 0} findings · grade ${finished?.grade ?? "–"}`}
            {status === "failed" && <span className="text-critical">Failed: {finished?.error ?? "unknown error"}</span>}
          </div>
        </div>
        <div className="flex items-center gap-4">
          <span className="num text-[12px] text-muted">{done}/{total || "–"} contexts</span>
          {status === "done" && finished?.report_id && (
            <a className="btn" href={href.report(finished.report_id)}>Open report</a>
          )}
        </div>
      </div>
      <div className="h-px bg-line" aria-hidden>
        <div className="h-px bg-ink transition-[width] duration-300 ease-out" style={{ width: `${pct}%` }} />
      </div>
      {contexts.size > 0 && (
        <ol className="flex flex-wrap gap-x-5 gap-y-1 px-4 py-2.5">
          {[...contexts.entries()].map(([phase, c]) => (
            <li key={phase} className="flex items-center gap-1.5 text-[12px]">
              <span aria-hidden className={`inline-block h-1.5 w-1.5 ${c.state === "done" ? "bg-ink" : "border border-ink"}`} />
              <span className={c.state === "done" ? "text-ink" : "text-muted"}>{c.label}</span>
              {c.requests !== undefined && <span className="num text-subtle">{c.requests} req</span>}
            </li>
          ))}
        </ol>
      )}
    </div>
  );
}
