import { useRef, type ChangeEvent } from "react";
import { api } from "../api";
import { targetInScope } from "../lib/scope";
import { useAsync } from "../lib/useAsync";
import { NONE, type Source } from "../lib/sources";
import type { AuthStateFile, ProgramFile } from "../types";
const PROGRAM_MAX = 64_000;
const AUTH_MAX = 2_000_000;

function SourcePicker<T extends { file: string; error?: string }>({
  label, value, onChange, items, dir, accept, maxBytes, describe, disabled,
}: {
  label: string;
  value: Source;
  onChange: (s: Source, err?: string) => void;
  items: T[];
  dir: string | null;
  accept: string;
  maxBytes: number;
  describe: (item: T) => string;
  disabled: (item: T) => boolean;
}) {
  const fileRef = useRef<HTMLInputElement>(null);
  const selectValue = value.kind === "file" ? `file:${value.name}` : value.kind === "upload" ? "upload" : "none";

  function onSelect(e: ChangeEvent<HTMLSelectElement>) {
    const v = e.target.value;
    if (v === "none") onChange(NONE);
    else if (v === "upload") fileRef.current?.click();
    else onChange({ kind: "file", name: v.slice(5) });
  }

  async function onFile(e: ChangeEvent<HTMLInputElement>) {
    const f = e.target.files?.[0];
    e.target.value = "";
    if (!f) return;
    if (f.size > maxBytes) {
      onChange(NONE, `${f.name} is larger than ${Math.round(maxBytes / 1000)} KB`);
      return;
    }
    onChange({ kind: "upload", filename: f.name, content: await f.text() });
  }

  return (
    <label className="block">
      <span className="label mb-1.5 block">{label}</span>
      <select className="field font-mono" value={selectValue} onChange={onSelect} aria-label={label}>
        <option value="none">None</option>
        {items.map((it) => (
          <option key={it.file} value={`file:${it.file}`} disabled={!!it.error || disabled(it)}>
            {it.file} — {it.error ? `invalid: ${it.error}` : describe(it)}
          </option>
        ))}
        <option value="upload">{value.kind === "upload" ? `Uploaded: ${value.filename}` : "Upload a file for this run…"}</option>
      </select>
      <input ref={fileRef} type="file" accept={accept} className="hidden" onChange={onFile} aria-hidden tabIndex={-1} />
      {dir && items.length === 0 && (
        <span className="mt-1 block text-[12px] text-subtle">No files in <code>{dir}</code> yet.</span>
      )}
    </label>
  );
}

export function BountyAuthPanel({
  url, program, setProgram, auth, setAuth, showExcluded, setShowExcluded, authCanaries, setAuthCanaries, onError,
}: {
  url: string;
  program: Source;
  setProgram: (s: Source) => void;
  auth: Source;
  setAuth: (s: Source) => void;
  showExcluded: boolean;
  setShowExcluded: (v: boolean) => void;
  authCanaries: boolean;
  setAuthCanaries: (v: boolean) => void;
  onError: (msg: string | null) => void;
}) {
  const programs = useAsync(() => api.programs(), []);
  const authStates = useAsync(() => api.authStates(), []);
  const selectedProgram: ProgramFile | undefined =
    program.kind === "file" ? programs.data?.items.find((p) => p.file === program.name) : undefined;
  const selectedAuth: AuthStateFile | undefined =
    auth.kind === "file" ? authStates.data?.items.find((a) => a.file === auth.name) : undefined;
  const scopeHint = selectedProgram?.in_scope ? targetInScope(url, selectedProgram.in_scope, selectedProgram.out_of_scope ?? []) : null;

  return (
    <div className="hairline-t grid gap-5 p-4 md:grid-cols-2">
      <div className="space-y-2">
        <SourcePicker<ProgramFile>
          label="Bug-bounty program"
          value={program}
          onChange={(s, err) => { setProgram(s); onError(err ?? null); }}
          items={programs.data?.items ?? []}
          dir={programs.data?.dir ?? null}
          accept=".yaml,.yml,application/x-yaml,text/yaml"
          maxBytes={PROGRAM_MAX}
          describe={(p) => `${p.name ?? "?"}${p.platform ? ` (${p.platform})` : ""}`}
          disabled={() => false}
        />
        {selectedProgram && !selectedProgram.error && (
          <dl className="grid grid-cols-[92px_1fr] gap-x-3 gap-y-1 text-[12px]">
            <dt className="text-muted">In scope</dt>
            <dd className="font-mono">{selectedProgram.in_scope?.join(", ")}</dd>
            {(selectedProgram.out_of_scope?.length ?? 0) > 0 && (<>
              <dt className="text-muted">Out of scope</dt>
              <dd className="font-mono">{selectedProgram.out_of_scope?.join(", ")}</dd>
            </>)}
            <dt className="text-muted">Reports</dt>
            <dd>{selectedProgram.min_confidence}+ confidence, {selectedProgram.min_severity}+ severity, preset {selectedProgram.exclude_preset}</dd>
            {selectedProgram.rate_limit_rps != null && (<><dt className="text-muted">Rate limit</dt><dd className="num">{selectedProgram.rate_limit_rps} req/s (in-scope hosts)</dd></>)}
            {(selectedProgram.header_names?.length ?? 0) > 0 && (<><dt className="text-muted">Headers</dt><dd className="font-mono">{selectedProgram.header_names?.join(", ")} (in-scope only)</dd></>)}
          </dl>
        )}
        {scopeHint === false && <p className="text-[12px] text-critical">This target is outside the program's scope; the scan will be refused.</p>}
        {program.kind === "upload" && <p className="text-[12px] text-muted">Validated when you launch; used for this run only, not saved.</p>}
        {program.kind !== "none" && (
          <label className="flex items-center gap-2 text-[13px]">
            <input type="checkbox" checked={showExcluded} onChange={(e) => setShowExcluded(e.target.checked)} />
            <span>Keep excluded findings (tagged) in the report</span>
          </label>
        )}
      </div>

      <div className="space-y-2">
        <SourcePicker<AuthStateFile>
          label="Authenticated session (storage state)"
          value={auth}
          onChange={(s, err) => { setAuth(s); onError(err ?? null); }}
          items={authStates.data?.items ?? []}
          dir={authStates.data?.dir ?? null}
          accept=".json,application/json"
          maxBytes={AUTH_MAX}
          describe={(a) => `${a.cookie_count ?? 0} cookies · ${(a.domains ?? []).slice(0, 2).join(", ") || "no cookies"}${a.all_expired ? " · expired" : ""}`}
          disabled={(a) => !!a.all_expired}
        />
        {selectedAuth?.insecure_permissions && (
          <p className="text-[12px] text-medium">This file is readable by other users; run <code>chmod 600 {selectedAuth.file}</code>.</p>
        )}
        {auth.kind !== "none" && (
          <div className="border-l-2 border-low bg-sunken px-3 py-2.5 text-[12.5px] leading-relaxed">
            Use a test account <strong>you created</strong>. While logged in, privscan never follows logout, delete, billing
            or revoke links, never submits forms, and masks the session cookies in every report.
            {auth.kind === "upload" && " The uploaded file is kept in a private temp folder only for this scan, then deleted."}
            <label className="mt-2 flex items-start gap-2">
              <input type="checkbox" className="mt-[3px]" checked={authCanaries} onChange={(e) => setAuthCanaries(e.target.checked)} />
              <span>Type canary values into forms <span className="text-muted">— authenticated apps may autosave them into the account.</span></span>
            </label>
          </div>
        )}
        <p className="text-[12px] text-subtle">
          Capture one with <code>privscan auth-capture https://app.example.com/login --out {authStates.data?.dir ?? "auth"}/app.json</code>
        </p>
      </div>
    </div>
  );
}
