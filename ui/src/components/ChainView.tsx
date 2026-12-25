import { useMemo, useState } from "react";
import { api } from "../api";
import { PHASE_LABEL } from "../lib/format";
import { href } from "../lib/router";
import { useAsync } from "../lib/useAsync";
import type { Graph, GraphNode, Report } from "../types";
import { Empty } from "./Marks";

const COL_W = 264;
const NODE_W = 188;
const NODE_H = 50;
const ROW_GAP = 18;
const PAD = 24;

const ROLE_LABEL: Record<GraphNode["role"], string> = {
  first_party: "Page (first party)",
  third_party: "Third party",
  loader: "Loader · tag manager",
  fourth_party: "Fourth party",
};

function layout(g: Graph) {
  const cols = new Map<number, GraphNode[]>();
  g.nodes.forEach((n) => cols.set(n.depth, [...(cols.get(n.depth) ?? []), n]));
  // Within a column: chain participants first so the Page -> loader -> fourth-party path reads straight across.
  const inChain = new Set(g.edges.filter((e) => e.kind === "initiator").flatMap((e) => [e.source, e.target]));
  const pos = new Map<string, { x: number; y: number }>();
  let maxRows = 1;
  [...cols.keys()].sort((a, b) => a - b).forEach((depth) => {
    const nodes = (cols.get(depth) ?? []).sort((a, b) => Number(inChain.has(b.id)) - Number(inChain.has(a.id)) || a.id.localeCompare(b.id));
    maxRows = Math.max(maxRows, nodes.length);
    nodes.forEach((n, i) => pos.set(n.id, { x: PAD + depth * COL_W, y: PAD + i * (NODE_H + ROW_GAP) }));
  });
  const depths = Math.max(...g.nodes.map((n) => n.depth), 0) + 1;
  return { pos, width: PAD * 2 + (depths - 1) * COL_W + NODE_W, height: PAD * 2 + maxRows * (NODE_H + ROW_GAP) - ROW_GAP };
}

export function ChainView({ id, report, redact = false }: { id: string; report: Report; redact?: boolean }) {
  const graph = useAsync(() => api.graph(id, redact), [id, redact]);
  const [selected, setSelected] = useState<string | null>(null);
  const geo = useMemo(() => (graph.data ? layout(graph.data) : null), [graph.data]);
  const findingTitles = useMemo(() => new Map(report.findings.map((f) => [f.id, f.title])), [report.findings]);

  if (graph.error) return <Empty>Could not load the dependency graph: {graph.error}</Empty>;
  if (!graph.data || !geo) return <Empty>Loading…</Empty>;
  const g = graph.data;
  const node = g.nodes.find((n) => n.id === (selected ?? g.root)) ?? g.nodes[0];
  const fourth = g.nodes.filter((n) => n.role === "fourth_party").length;

  return (
    <div className="grid gap-6 lg:grid-cols-[minmax(0,1fr)_300px]">
      <section className="card min-w-0">
        <div className="flex items-baseline justify-between border-b border-line px-4 py-3">
          <h3 className="label">Loading chain</h3>
          <span className="text-[12px] text-muted">
            {g.nodes.length - 1} third-party entities · <span className={fourth ? "text-high" : ""}>{fourth} fourth-party</span>
          </span>
        </div>
        <div className="overflow-x-auto">
          <svg
            role="group"
            aria-label="Third- and fourth-party loading chain"
            width={geo.width}
            height={geo.height}
            viewBox={`0 0 ${geo.width} ${geo.height}`}
            className="block"
          >
            {g.edges.map((e) => {
              const a = geo.pos.get(e.source);
              const b = geo.pos.get(e.target);
              if (!a || !b) return null;
              const x1 = a.x + NODE_W, y1 = a.y + NODE_H / 2, x2 = b.x, y2 = b.y + NODE_H / 2;
              const mid = (x1 + x2) / 2;
              return (
                <path
                  key={`${e.source}>${e.target}`}
                  d={`M${x1},${y1} C${mid},${y1} ${mid},${y2} ${x2},${y2}`}
                  className={e.kind === "initiator" ? "fill-none stroke-ink" : "fill-none stroke-line-strong"}
                  strokeWidth={1}
                  strokeDasharray={e.kind === "direct" ? "3 3" : undefined}
                />
              );
            })}
            {g.nodes.map((n) => {
              const p = geo.pos.get(n.id)!;
              const active = n.id === node?.id;
              const tone = n.role === "fourth_party" ? "stroke-high" : active ? "stroke-ink" : "stroke-line-strong";
              return (
                <g
                  key={n.id}
                  transform={`translate(${p.x},${p.y})`}
                  role="button"
                  tabIndex={0}
                  aria-pressed={active}
                  aria-label={`${n.id}, ${ROLE_LABEL[n.role]}`}
                  className="cursor-pointer outline-none"
                  onClick={() => setSelected(n.id)}
                  onKeyDown={(ev) => (ev.key === "Enter" || ev.key === " ") && (ev.preventDefault(), setSelected(n.id))}
                >
                  <rect width={NODE_W} height={NODE_H} className={`fill-surface ${tone}`} strokeWidth={active ? 1.5 : 1} />
                  {n.tracking && <rect x={0} y={0} width={3} height={NODE_H} className="fill-high" />}
                  <text x={12} y={21} className="fill-ink font-mono text-[12px]">
                    {n.id.length > 24 ? `${n.id.slice(0, 23)}…` : n.id}
                  </text>
                  <text x={12} y={37} className="fill-muted text-[11px]">
                    {ROLE_LABEL[n.role]}
                    {n.requests != null ? ` · ${n.requests} req` : ""}
                  </text>
                </g>
              );
            })}
          </svg>
        </div>
        <div className="hairline-t flex flex-wrap gap-x-6 gap-y-1 px-4 py-2.5 text-[12px] text-muted">
          <span>— initiator chain (CDP / JS call-site)</span>
          <span>- - loaded directly by the page</span>
          <span><span className="text-high">▍</span> receives tracking traffic</span>
        </div>
      </section>

      {node && (
        <aside className="card self-start" aria-label="Node details">
          <div className="border-b border-line px-4 py-3">
            <div className="label">{ROLE_LABEL[node.role]}</div>
            <div className="mt-1 break-all font-mono text-[14px]">{node.id}</div>
          </div>
          <dl className="space-y-3 px-4 py-3 text-[13px]">
            <div>
              <dt className="label">Hosts</dt>
              <dd className="mt-1 font-mono text-[12px] text-muted">{node.hosts.join(", ") || "–"}</dd>
            </div>
            <div className="flex gap-8">
              <div>
                <dt className="label">Requests</dt>
                <dd className="num mt-1">{node.requests ?? "–"}</dd>
              </div>
              <div>
                <dt className="label">Tracking</dt>
                <dd className={`mt-1 ${node.tracking ? "text-high" : "text-muted"}`}>{node.tracking ? "Yes" : "No"}</dd>
              </div>
            </div>
            <div>
              <dt className="label">Contexts</dt>
              <dd className="mt-1 text-muted">{node.phases.map((p) => PHASE_LABEL[p]).join(", ") || "–"}</dd>
            </div>
            <div>
              <dt className="label">Findings</dt>
              <dd className="mt-1 space-y-1.5">
                {node.findings.length === 0 && <span className="text-muted">None</span>}
                {node.findings.map((fid) => (
                  <a key={fid} href={href.report(id, "findings", fid)} className="block text-[13px] underline decoration-line underline-offset-2 hover:decoration-ink">
                    {findingTitles.get(fid) ?? fid}
                  </a>
                ))}
              </dd>
            </div>
          </dl>
        </aside>
      )}
    </div>
  );
}
