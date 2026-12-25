// Mirrors the subset of privscan's Pydantic models the UI renders (privscan/models.py).

export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
export type Confidence = "CONFIRMED" | "HIGH" | "MEDIUM";
export type Phase = "baseline" | "active" | "reject" | "accept" | "gpc" | "dnt" | "crawl";
export type Tier = "T1" | "T2" | "T3";

export interface EvidenceItem {
  kind: string;
  summary: string;
  url: string | null;
  excerpt: string | null;
  data: Record<string, unknown>;
}

export interface Finding {
  id: string;
  detector: string;
  title: string;
  description: string;
  severity: Severity;
  confidence: Confidence;
  phase: Phase;
  page_url: string;
  target: string;
  party: string | null;
  cwe: string | null;
  tags: string[];
  evidence: { items: EvidenceItem[]; reproduction: string | null; reproduction_kind: "curl" | "playwright" | null };
  remediation: string;
  rationale?: string;
  occurrences: number;
}

export interface ConsentAction {
  outcome: string;
  depth: number | null;
  click_path: string[];
  accept_depth: number | null;
  button_text: string | null;
  cmp: string | null;
  strategy: string | null;
}

export interface ConsentDiff {
  banner_detected: boolean;
  verdict: "honored" | "violated" | "inconclusive" | "no_banner";
  action: ConsentAction | null;
  baseline_tracker_hosts: string[];
  post_reject_tracker_hosts: string[];
}

export interface MatrixRow {
  phase: Phase;
  requests: number;
  third_party_hosts: string[];
  tracking_hosts: string[];
  cookies: number;
  storage_keys: number;
}

export interface MatrixPair { a: Phase; b: Phase; only_in_a: string[]; only_in_b: string[]; shared: string[] }
export interface StableIdentifier { host: string; key: string; value: string; contexts: Phase[] }

export interface ConsentMatrix {
  rows: MatrixRow[];
  pairs: MatrixPair[];
  accept_only_trackers: string[];
  gpc_verdict: string;
  dnt_verdict: string;
  stable_identifiers: StableIdentifier[];
}

export interface ThirdPartyOrigin {
  site: string;
  hosts: string[];
  cloaked_via: string[];
  requests: number;
  phases: Phase[];
  tracking: boolean;
  resource_types: string[];
}

export interface Scorecard {
  grade: "A" | "B" | "C" | "D" | "F";
  score: number;
  tier_counts: { tier1?: number; tier2?: number; tier3?: number };
  third_party_origins: ThirdPartyOrigin[];
  storage: Record<string, number>;
  cmp: Record<string, unknown>;
  hardening_wins: string[];
  summary: string;
}

export interface Report {
  tool_version: string;
  mode: string;
  target_url: string;
  first_party_sites: string[];
  started_at: string;
  finished_at: string;
  phases_run: Phase[];
  pages_visited: string[];
  consent_diff: ConsentDiff | null;
  matrix: ConsentMatrix | null;
  scorecard: Scorecard | null;
  findings: Finding[];
  errors: string[];
  redacted: boolean;
  served_redacted: boolean;
  authenticated?: boolean;
  bounty?: BountySummary | null;
}

export interface ReportSummary {
  id: string;
  target_url: string;
  mode: string;
  started_at: string;
  grade: Scorecard["grade"] | null;
  score: number | null;
  tier_counts: Scorecard["tier_counts"];
  findings: number;
  pages: number;
  phases: Phase[];
  consent_verdict: string | null;
  gpc_verdict: string | null;
  redacted: boolean;
  errors: number;
}

export interface GraphNode {
  id: string;
  role: "first_party" | "third_party" | "loader" | "fourth_party";
  depth: number;
  tracking: boolean;
  hosts: string[];
  requests: number | null;
  findings: string[];
  phases: Phase[];
}

export interface GraphEdge { source: string; target: string; kind: "initiator" | "direct" }
export interface Graph { root: string; nodes: GraphNode[]; edges: GraphEdge[] }

export interface ScanEvent {
  event: string;
  ts: number;
  phase?: string;
  description?: string;
  index?: number;
  total?: number;
  url?: string;
  requests?: number;
  report_id?: string;
  grade?: string | null;
  findings?: number;
  error?: string | null;
}

export interface ScanJob {
  id: string;
  url: string;
  status: "queued" | "running" | "done" | "failed";
  created: number;
  report_id: string | null;
  error: string | null;
  matrix_profile: "full" | "fast";
  last_event: ScanEvent | null;
}

export interface ScanRequest {
  url: string;
  matrix_profile: "full" | "fast";
  max_pages: number;
  allow_scope: string[];
  deny_scope: string[];
  allow_form_submit: boolean;
  confirm_form_submit: boolean;
  program?: string | null;
  program_yaml?: string | null;
  show_excluded?: boolean;
  storage_state?: string | null;
  storage_state_json?: string | null;
  auth_canaries?: boolean;
}

export interface ProgramFile {
  file: string;
  error?: string;
  name?: string;
  platform?: string | null;
  in_scope?: string[];
  out_of_scope?: string[];
  rate_limit_rps?: number | null;
  header_names?: string[];
  exclude_preset?: string;
  allow_form_submit?: boolean;
  min_confidence?: string;
  min_severity?: string;
}

export interface AuthStateFile {
  file: string;
  error?: string;
  modified?: number;
  insecure_permissions?: boolean;
  cookie_count?: number;
  domains?: string[];
  origins?: string[];
  all_expired?: boolean;
  earliest_expiry?: number | null;
}

export interface ArtifactListing<T> { dir: string | null; items: T[] }

export interface ExcludedFinding { id: string; title: string; detector: string; category: string; severity: Severity; reason: string }

export interface BountySummary {
  program: string;
  platform: string | null;
  handle: string | null;
  in_scope: string[];
  out_of_scope: string[];
  excluded_categories: string[];
  min_confidence: Confidence;
  rate_limit_rps: number | null;
  header_names: string[];
  reportable: number;
  excluded_counts: Record<string, number>;
  excluded: ExcludedFinding[];
}
