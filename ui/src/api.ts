import type { ArtifactListing, AuthStateFile, Graph, ProgramFile, Report, ReportSummary, ScanJob, ScanRequest } from "./types";

export class ApiError extends Error {
  constructor(readonly status: number, message: string) {
    super(message);
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    ...init,
    headers: { Accept: "application/json", ...(init?.body ? { "Content-Type": "application/json" } : {}) },
  });
  if (!res.ok) {
    let detail = res.statusText;
    try {
      const body = (await res.json()) as { detail?: unknown };
      detail = typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail ?? detail);
    } catch {
      /* non-JSON error body */
    }
    throw new ApiError(res.status, detail);
  }
  return (await res.json()) as T;
}

const enc = encodeURIComponent;

export type ExportFormat = "html" | "bundle" | "disclosure" | "csv" | "sarif" | "json";

export interface Health { ok: boolean; version: string; reports_dir: string; allow_raw: boolean }

export const api = {
  health: () => request<Health>("/api/health"),
  reports: () => request<ReportSummary[]>("/api/reports"),
  report: (id: string, redact = false) => request<Report>(`/api/reports/${enc(id)}?redact=${redact ? "true" : "false"}`),
  graph: (id: string, redact = false) => request<Graph>(`/api/reports/${enc(id)}/graph?redact=${redact ? "true" : "false"}`),
  disclosure: (id: string, fid: string, redact = false) =>
    request<{ markdown: string }>(`/api/reports/${enc(id)}/findings/${enc(fid)}/disclosure?redact=${redact ? "true" : "false"}`),
  exportUrl: (id: string, format: ExportFormat, query?: Record<string, string>) => {
    const qs = query ? `?${new URLSearchParams(query).toString()}` : "";
    return `/api/reports/${enc(id)}/export/${format}${qs}`;
  },
  scans: () => request<ScanJob[]>("/api/scans"),
  programs: () => request<ArtifactListing<ProgramFile>>("/api/programs"),
  authStates: () => request<ArtifactListing<AuthStateFile>>("/api/auth-states"),
  startScan: (body: ScanRequest) => request<ScanJob>("/api/scans", { method: "POST", body: JSON.stringify(body) }),
  scanEventsUrl: (id: string) => `/api/scans/${enc(id)}/events`,
};
