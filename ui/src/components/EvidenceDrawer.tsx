import { useEffect, useRef, useState } from "react";
import { api } from "../api";
import { copyText } from "../lib/clipboard";
import { PHASE_LABEL, humanize } from "../lib/format";
import type { Finding } from "../types";
import { ConfidenceMark, SeverityMark, TierFor } from "./Marks";

export function EvidenceDrawer({
  reportId,
  finding,
  redact = false,
  servedRedacted = false,
  onClose,
}: {
  reportId: string;
  finding: Finding | null;
  redact?: boolean;
  servedRedacted?: boolean;
  onClose: () => void;
}) {
  const closeRef = useRef<HTMLButtonElement>(null);
  const returnFocus = useRef<Element | null>(null);
  const [copy, setCopy] = useState<"idle" | "busy" | "done" | "manual" | "error">("idle");
  const [manual, setManual] = useState<string | null>(null);
  const manualRef = useRef<HTMLTextAreaElement>(null);
  const open = finding !== null;

  useEffect(() => {
    if (!open) return;
    returnFocus.current = document.activeElement;
    closeRef.current?.focus();
    setCopy("idle");
    setManual(null);
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("keydown", onKey);
      if (returnFocus.current instanceof HTMLElement) returnFocus.current.focus();
    };
  }, [open, finding?.id, onClose]);

  async function copyDisclosure() {
    if (!finding) return;
    setCopy("busy");
    try {
      const { markdown } = await api.disclosure(reportId, finding.id, redact);
      if (await copyText(markdown)) {
        setCopy("done");
      } else {
        setManual(markdown);
        setCopy("manual");
        requestAnimationFrame(() => manualRef.current?.select());
      }
    } catch {
      setCopy("error");
    }
  }

  return (
    <div aria-hidden={!open} className={`fixed inset-0 z-40 ${open ? "" : "pointer-events-none"}`}>
      <div
        className={`absolute inset-0 bg-ink/15 transition-opacity duration-200 ease-out ${open ? "opacity-100" : "opacity-0"}`}
        onClick={onClose}
      />
      <aside
        role="dialog"
        aria-modal="true"
        aria-label={finding?.title ?? "Finding"}
        className={`absolute right-0 top-0 flex h-full w-full max-w-[680px] flex-col border-l border-line bg-surface transition-transform duration-200 ease-out ${open ? "translate-x-0" : "translate-x-full"}`}
      >
        {finding && (
          <>
            <header className="border-b border-line px-6 py-5">
              <div className="flex items-start justify-between gap-6">
                <h2 className="text-[17px] font-semibold leading-snug tracking-tight">{finding.title}</h2>
                <button ref={closeRef} type="button" className="btn shrink-0" onClick={onClose}>
                  Close
                </button>
              </div>
              <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-2">
                <span className={`inline-flex h-5 items-center border px-1.5 font-mono text-[10.5px] font-medium tracking-wide ${servedRedacted ? "border-ok text-ok" : "border-medium text-medium"}`}>
                  {servedRedacted ? "REDACTED" : "RAW LOCAL"}
                </span>
                <TierFor severity={finding.severity} />
                <SeverityMark severity={finding.severity} />
                <ConfidenceMark confidence={finding.confidence} />
                <span className="font-mono text-[12px] text-muted">{finding.detector}</span>
                <span className="text-[12px] text-muted">{PHASE_LABEL[finding.phase]} context</span>
                {finding.cwe && <span className="font-mono text-[12px] text-muted">{finding.cwe}</span>}
              </div>
            </header>

            <div className="flex-1 space-y-7 overflow-y-auto px-6 py-6">
              <section>
                <p className="text-[14px] leading-relaxed">{finding.description}</p>
                {finding.rationale && (
                  <div className="mt-3 border-l-2 border-medium bg-sunken px-3 py-2 text-[12.5px] text-ink">
                    <span className="label mr-2 text-medium">Calibration</span>
                    {finding.rationale}
                  </div>
                )}
                <dl className="mt-4 grid grid-cols-[110px_1fr] gap-x-4 gap-y-1.5 text-[13px]">
                  <dt className="text-muted">Target</dt>
                  <dd className="break-all font-mono text-[12px]">{finding.target}</dd>
                  <dt className="text-muted">Page</dt>
                  <dd className="break-all font-mono text-[12px]">{finding.page_url}</dd>
                  <dt className="text-muted">Occurrences</dt>
                  <dd className="num">{finding.occurrences}</dd>
                </dl>
              </section>

              {finding.evidence.reproduction && (
                <section>
                  <h3 className="label mb-2">Reproduction · {finding.evidence.reproduction_kind}</h3>
                  <pre className="mono-pre">{finding.evidence.reproduction}</pre>
                </section>
              )}

              <section>
                <h3 className="label mb-2">Evidence chain</h3>
                <ol className="space-y-4">
                  {finding.evidence.items.map((item, i) => (
                    <li key={i} className="border-l border-line pl-4">
                      <div className="flex items-baseline gap-3">
                        <span className="num text-[12px] text-subtle">{String(i + 1).padStart(2, "0")}</span>
                        <span className="label">{humanize(item.kind)}</span>
                      </div>
                      <p className="mt-1 text-[13px]">{item.summary}</p>
                      {item.url && <p className="mt-1 break-all font-mono text-[12px] text-muted">{item.url}</p>}
                      {item.excerpt && <pre className="mono-pre mt-2 max-h-56">{item.excerpt}</pre>}
                      {Object.keys(item.data).length > 0 && (
                        <details className="mt-2">
                          <summary className="cursor-pointer text-[12px] text-muted hover:text-ink">Structured data</summary>
                          <pre className="mono-pre mt-2 max-h-72">{JSON.stringify(item.data, null, 2)}</pre>
                        </details>
                      )}
                    </li>
                  ))}
                </ol>
              </section>

              <section>
                <h3 className="label mb-2">Remediation</h3>
                <p className="text-[13px] leading-relaxed">{finding.remediation}</p>
              </section>

              {manual !== null && (
                <section>
                  <h3 className="label mb-2">Markdown disclosure</h3>
                  <p className="mb-2 text-[12px] text-muted">Clipboard access was refused by this browser; the text below is selected — press Ctrl/⌘+C.</p>
                  <textarea ref={manualRef} readOnly value={manual} aria-label="Markdown disclosure"
                    className="mono-pre h-64 w-full resize-y whitespace-pre" onFocus={(e) => e.currentTarget.select()} />
                </section>
              )}
            </div>

            <footer className="flex items-center justify-between gap-4 border-t border-line px-6 py-3">
              <span className="text-[12px] text-muted" role="status" aria-live="polite">
                {copy === "done" && "Markdown disclosure copied."}
                {copy === "manual" && "Select-and-copy fallback shown above."}
                {copy === "error" && <span className="text-critical">Copy failed.</span>}
              </span>
              <button type="button" className="btn-primary" onClick={copyDisclosure} disabled={copy === "busy"}>
                Copy Markdown disclosure
              </button>
            </footer>
          </>
        )}
      </aside>
    </div>
  );
}
