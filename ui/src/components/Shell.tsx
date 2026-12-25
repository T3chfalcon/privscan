import { useEffect, useState, type ReactNode } from "react";
import { href } from "../lib/router";

function useTheme(): [boolean, () => void] {
  const [dark, setDark] = useState(() => document.documentElement.classList.contains("dark"));
  useEffect(() => {
    document.documentElement.classList.toggle("dark", dark);
    try {
      localStorage.setItem("privscan-theme", dark ? "dark" : "light");
    } catch {
      /* storage unavailable */
    }
  }, [dark]);
  return [dark, () => setDark((d) => !d)];
}

export function Shell({ children }: { children: ReactNode }) {
  const [dark, toggle] = useTheme();
  return (
    <div className="min-h-screen">
      <header className="border-b border-line bg-canvas">
        <div className="mx-auto flex h-14 max-w-[1240px] items-center justify-between px-6">
          <a href={href.runs()} className="flex items-baseline gap-3">
            <span className="font-mono text-[15px] font-semibold tracking-tight">privscan</span>
            <span className="label">Privacy audit</span>
          </a>
          <nav className="flex items-center gap-1">
            <a href={href.runs()} className="px-3 py-1.5 text-[13px] text-muted hover:text-ink">
              Runs
            </a>
            <button type="button" onClick={toggle} className="px-3 py-1.5 text-[13px] text-muted hover:text-ink" aria-pressed={dark}>
              {dark ? "Light" : "Dark"}
            </button>
          </nav>
        </div>
      </header>
      <main className="mx-auto max-w-[1240px] px-6 pb-24 pt-10">{children}</main>
    </div>
  );
}
