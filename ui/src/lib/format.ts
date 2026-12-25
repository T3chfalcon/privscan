import type { Confidence, Phase, Severity, Tier } from "../types";

export const SEVERITIES: Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
export const CONFIDENCES: Confidence[] = ["CONFIRMED", "HIGH", "MEDIUM"];
export const TIERS: Tier[] = ["T1", "T2", "T3"];
export const PHASE_ORDER: Phase[] = ["baseline", "active", "reject", "accept", "gpc", "dnt", "crawl"];

export const PHASE_LABEL: Record<Phase, string> = {
  baseline: "Baseline",
  active: "Active browse",
  reject: "Reject",
  accept: "Accept",
  gpc: "GPC",
  dnt: "DNT",
  crawl: "Crawl",
};

/** Contexts in which the visitor has NOT consented: any tracking here is unconsented. */
export const UNCONSENTED: ReadonlySet<Phase> = new Set<Phase>(["baseline", "active", "reject", "gpc", "dnt", "crawl"]);

export const tierOf = (s: Severity): Tier => (s === "CRITICAL" || s === "HIGH" ? "T1" : s === "INFO" ? "T3" : "T2");

export const TIER_LABEL: Record<Tier, string> = {
  T1: "Proven vulnerability",
  T2: "Hygiene risk",
  T3: "Hardening",
};

export const sevRank = (s: Severity) => SEVERITIES.length - SEVERITIES.indexOf(s);
export const confRank = (c: Confidence) => CONFIDENCES.length - CONFIDENCES.indexOf(c);

/** Tailwind text-colour class for a severity (muted semantic hue). */
export const SEV_TEXT: Record<Severity, string> = {
  CRITICAL: "text-critical",
  HIGH: "text-high",
  MEDIUM: "text-medium",
  LOW: "text-low",
  INFO: "text-info",
};

export const SEV_BG: Record<Severity, string> = {
  CRITICAL: "bg-critical",
  HIGH: "bg-high",
  MEDIUM: "bg-medium",
  LOW: "bg-low",
  INFO: "bg-info",
};

export const GRADE_TEXT: Record<string, string> = {
  A: "text-ok",
  B: "text-ok",
  C: "text-medium",
  D: "text-high",
  F: "text-critical",
};

const dateFmt = new Intl.DateTimeFormat(undefined, {
  year: "numeric",
  month: "short",
  day: "2-digit",
  hour: "2-digit",
  minute: "2-digit",
});

export const fmtDate = (iso: string) => {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : dateFmt.format(d);
};

export const hostOf = (url: string) => {
  try {
    return new URL(url).host;
  } catch {
    return url;
  }
};

export const humanize = (s: string) => s.replace(/_/g, " ");
