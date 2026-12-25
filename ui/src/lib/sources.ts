/** Where a program file / storage state comes from: nothing, a named server-side file, or an upload. */
export type Source = { kind: "none" } | { kind: "file"; name: string } | { kind: "upload"; filename: string; content: string };

export const NONE: Source = { kind: "none" };

export const sourceFields = (s: Source, nameKey: string, contentKey: string): Record<string, string | null> => ({
  [nameKey]: s.kind === "file" ? s.name : null,
  [contentKey]: s.kind === "upload" ? s.content : null,
});
