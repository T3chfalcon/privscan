import { useEffect, useState } from "react";

export type Route =
  | { view: "runs" }
  | { view: "report"; id: string; tab: ReportTab; finding: string | null };

export type ReportTab = "overview" | "matrix" | "chain" | "findings";
const TABS: ReportTab[] = ["overview", "matrix", "chain", "findings"];

export function parseHash(hash: string): Route {
  const parts = hash.replace(/^#\/?/, "").split("/").filter(Boolean).map(decodeURIComponent);
  if (parts[0] === "r" && parts[1]) {
    const tab = TABS.includes(parts[2] as ReportTab) ? (parts[2] as ReportTab) : "overview";
    return { view: "report", id: parts[1], tab, finding: parts[3] ?? null };
  }
  return { view: "runs" };
}

export const href = {
  runs: () => "#/",
  report: (id: string, tab: ReportTab = "overview", finding?: string) =>
    `#/r/${encodeURIComponent(id)}/${tab}${finding ? `/${encodeURIComponent(finding)}` : ""}`,
};

export function useRoute(): Route {
  const [route, setRoute] = useState<Route>(() => parseHash(window.location.hash));
  useEffect(() => {
    const onChange = () => setRoute(parseHash(window.location.hash));
    window.addEventListener("hashchange", onChange);
    return () => window.removeEventListener("hashchange", onChange);
  }, []);
  return route;
}

export const navigate = (to: string) => {
  if (window.location.hash !== to) window.location.hash = to;
};
