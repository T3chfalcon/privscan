/** Client-side scope *hint* mirroring privscan.bounty.ProgramSpec host globs (the server is authoritative). */
function hostOf(url: string): string | null {
  try {
    return new URL(url.includes("://") ? url : `https://${url}`).hostname.toLowerCase();
  } catch {
    return null;
  }
}

function matchHost(host: string, pattern: string): boolean {
  const p = pattern.trim().toLowerCase();
  if (p.startsWith("*.")) return host === p.slice(2) || host.endsWith(`.${p.slice(2)}`);
  if (p.includes("*")) {
    const re = new RegExp(`^${p.split("*").map((x) => x.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join(".*")}$`);
    return re.test(host);
  }
  return host === p;
}

/** true / false when decidable from host globs; null when the URL is unparsable or empty. */
export function targetInScope(url: string, inScope: string[], outScope: string[]): boolean | null {
  const host = hostOf(url.trim());
  if (!url.trim() || !host) return null;
  if (outScope.some((p) => !p.includes("/") && matchHost(host, p))) return false;
  return inScope.filter((p) => !p.includes("/")).some((p) => matchHost(host, p));
}
