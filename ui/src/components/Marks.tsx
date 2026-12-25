import type { ReactNode } from "react";
import type { Confidence, Severity, Tier } from "../types";
import { GRADE_TEXT, SEV_BG, SEV_TEXT, tierOf } from "../lib/format";

/** Small square status mark + label. Colour carries state only; text carries meaning. */
export function SeverityMark({ severity, compact = false }: { severity: Severity; compact?: boolean }) {
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
      <span aria-hidden className={`inline-block h-2 w-2 ${SEV_BG[severity]}`} />
      <span className={`text-[12px] font-medium tracking-wide ${SEV_TEXT[severity]}`}>
        {compact ? severity.slice(0, 4) : severity}
      </span>
    </span>
  );
}

export function TierMark({ tier }: { tier: Tier }) {
  return (
    <span className="inline-flex h-5 min-w-[26px] items-center justify-center border border-line px-1 font-mono text-[11px] text-muted">
      {tier}
    </span>
  );
}

export function TierFor({ severity }: { severity: Severity }) {
  return <TierMark tier={tierOf(severity)} />;
}

export function ConfidenceMark({ confidence }: { confidence: Confidence }) {
  const strong = confidence === "CONFIRMED";
  return (
    <span className={`text-[12px] ${strong ? "text-ink font-medium" : "text-muted"}`}>
      {strong ? "Confirmed" : confidence === "HIGH" ? "High" : "Medium"}
    </span>
  );
}

export function GradeMark({ grade, size = "md" }: { grade: string | null; size?: "sm" | "md" | "lg" }) {
  const cls = size === "lg" ? "text-[72px] leading-none" : size === "md" ? "text-[28px] leading-none" : "text-[15px]";
  return (
    <span className={`num font-semibold tracking-tight ${cls} ${grade ? GRADE_TEXT[grade] ?? "text-ink" : "text-subtle"}`}>
      {grade ?? "–"}
    </span>
  );
}

export function Verdict({ value }: { value: string | null | undefined }) {
  if (!value) return <span className="text-subtle">–</span>;
  const bad = ["violated", "ignored"].includes(value);
  const good = ["honored", "respected", "changes_behavior"].includes(value);
  return (
    <span className={`text-[13px] ${bad ? "text-critical" : good ? "text-ok" : "text-muted"}`}>
      {value.replace(/_/g, " ")}
    </span>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="px-6 py-10 text-center text-[13px] text-muted">{children}</div>;
}
