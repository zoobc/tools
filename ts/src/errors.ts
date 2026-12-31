// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
/** Exit codes and error classes of spec/cli-contract.md section 5. */

export const ExitCode = {
  ok: 0, internal: 1, usage: 2, node_unreachable: 3, insufficient_balance: 4, fee_too_low: 5,
  rejected: 6, not_found: 7, timeout: 8, node_busy: 9, verify_failed: 10,
} as const;
export type ErrorClass = keyof typeof ExitCode;

export function errorClassOf(code: number): ErrorClass {
  for (const [k, v] of Object.entries(ExitCode)) if (v === code) return k as ErrorClass;
  return "internal";
}

/** An error that carries its exit code; `extra` is merged into the JSON error object. */
export class ToolError extends Error {
  readonly code: number;
  readonly extra: Record<string, unknown>;
  constructor(code: number, message: string, extra: Record<string, unknown> = {}) {
    super(message);
    this.code = code;
    this.extra = extra;
  }
  get errorClass(): ErrorClass { return errorClassOf(this.code); }
  toJSON(): Record<string, unknown> {
    return { success: false, error: this.message, exit_code: this.code, error_class: this.errorClass, ...this.extra };
  }
}
export const usage = (msg: string): ToolError => new ToolError(ExitCode.usage, msg);

// What was typed for this run (the command line, the text of --json-input, the values of the environment the tool reads) and may be
// a key (cli-contract.md 4): 48 or more hex characters in a row, wherever they stand; or a whole value of 60 to 130 bytes that is hex
// but for one or two of them, a key with a slip or with its 0x. No error and no progress line repeats such a value: it may be a key
// given one place too far, and whoever runs a tool as a child process logs its error. A hash the tool or a node names stays as it is.
export const HEX_RUN = 48;
const HEX_RUN_RE = /[0-9a-fA-F]{48,}/g;
const MARKS = "\"'=:,;/@?&()[]{}<>|";   // what an option or a JSON text puts around a value
let typed: string[] = [];   // runs of hex characters, lower case
let whole: string[] = [];   // whole values that are hex but for one or two characters, as typed and in lower case

function utf8Length(s: string): number {
  let n = 0;
  for (const ch of s) { const c = ch.codePointAt(0)!; n += c < 0x80 ? 1 : c < 0x800 ? 2 : c < 0x10000 ? 3 : 4; }
  return n;
}

/** A whole value of 60 to 130 bytes of which one or two are no hex character. */
export function hexButForTwo(value: string): boolean {
  const bytes = utf8Length(value);
  if (bytes < 60 || bytes > 130) return false;
  let hex = 0;
  for (let i = 0; i < value.length; i++) { const c = value.charCodeAt(i); if ((c >= 48 && c <= 57) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102)) hex++; }
  const other = bytes - hex;
  return other >= 1 && other <= 2;
}

/** One of the two limits holds for this value. */
export function mayBeAKey(value: string): boolean {
  return /[0-9a-fA-F]{48,}/.test(value) || hexButForTwo(value);
}

/** The length of the longest run of 48 or more hex characters in `text`; 0 when it holds none. */
export function longestHexRun(text: string): number {
  return (text.match(HEX_RUN_RE) ?? []).reduce((most, run) => Math.max(most, run.length), 0);
}

/** Both forms: lower case is another text for a letter such as U+0130, which becomes two, and a host is named in lower case. */
function noteWhole(part: string): void { if (hexButForTwo(part)) whole.push(part, part.toLowerCase()); }

/** Remember what was typed for this run, so that no error repeats a part of it that may be a key. */
export function noteTyped(...texts: string[]): void {
  for (const text of texts) {
    for (const run of text.match(HEX_RUN_RE) ?? []) typed.push(run.toLowerCase());
    // the value as a whole, without the dashes of an option's name, and each part of it between the marks: once with white space
    // as a mark too, once without (a key pasted as a wrapped line is one part)
    noteWhole(text);
    const bare = text.replace(/^-+/, "");
    if (text.startsWith("-") && bare) noteWhole(bare);
    for (const marks of [MARKS + " \t\r\n", MARKS]) {
      const parts: string[] = [];
      let cur = "";
      for (const ch of text) { if (marks.includes(ch)) { parts.push(cur); cur = ""; } else cur += ch; }
      parts.push(cur);
      if (parts.length > 1) for (const part of parts) noteWhole(part);
    }
  }
}

export function forgetTyped(): void { typed = []; whole = []; }

const escapeRe = (s: string): string => s.replace(/[.*+?^${}()|[\]\\\/-]/g, "\\$&");

/**
 * `text` with every typed value that may be a key named, not shown: a whole value that is hex but for one or two characters,
 * and every run of 48 or more hex characters that was typed (or holds, or is held by, one that was).
 */
export function withoutTypedKeys(text: string): string {
  if (typed.length === 0 && whole.length === 0) return text;
  for (const w of whole) text = text.replace(new RegExp(escapeRe(w), "gi"), () => `<${[...w].length} characters, not repeated: they may be a key>`);
  return text.replace(HEX_RUN_RE, (m) => {
    const run = m.toLowerCase();
    return typed.some((t) => run.includes(t) || t.includes(run)) ? `<${run.length} hex characters, not repeated: they may be a key>` : m;
  });
}

/** Classify a node's rejection text into an exit code (spec/api.md section 2). */
export function classifyNodeError(httpCode: number, text: string): number {
  if (httpCode === 0) return ExitCode.node_unreachable;
  if (httpCode >= 500) return ExitCode.node_busy;
  const t = text.toLowerCase();
  if (t.includes("fee too low")) return ExitCode.fee_too_low;
  if (t.includes("insufficient balance") || t.includes("insufficient spendable") || t.includes("account does not exist")) return ExitCode.insufficient_balance;
  if (t.includes("not found") || t.includes("unknown token") || t.includes("unknown or expired token") || t.includes("unknown app")) return ExitCode.not_found;
  return ExitCode.rejected;
}
