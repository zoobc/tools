// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
/** JSON with exact integers: a bigint is written as a bare number, however large (amounts and fees are int64). */
export function stringifyJson(value: unknown, indent?: number): string {
  const pad = indent ? " ".repeat(indent) : "";
  const write = (v: unknown, depth: string): string | undefined => {
    if (v !== null && typeof v === "object" && typeof (v as { toJSON?: unknown }).toJSON === "function") v = (v as { toJSON: () => unknown }).toJSON();
    if (v === null) return "null";
    if (typeof v === "bigint") return v.toString();
    if (typeof v === "number") return Number.isFinite(v) ? String(v) : "null";
    if (typeof v === "boolean") return v ? "true" : "false";
    if (typeof v === "string") return JSON.stringify(v);
    if (typeof v !== "object") return undefined;   // undefined, a function, a symbol: left out, as JSON.stringify leaves them
    const inner = depth + pad, nl = pad ? "\n" : "";
    if (v instanceof Uint8Array) v = Array.from(v);
    if (Array.isArray(v)) {
      if (v.length === 0) return "[]";
      return "[" + nl + v.map((x) => inner + (write(x, inner) ?? "null")).join("," + nl) + nl + depth + "]";
    }
    const parts: string[] = [];
    for (const k of Object.keys(v as object)) {
      const text = write((v as Record<string, unknown>)[k], inner);
      if (text !== undefined) parts.push(inner + JSON.stringify(k) + (pad ? ": " : ":") + text);
    }
    return parts.length === 0 ? "{}" : "{" + nl + parts.join("," + nl) + nl + depth + "}";
  };
  return write(value, "") as string;
}
/**
 * Parse JSON keeping whole numbers of 16 digits and more exact (as bigint); other numbers stay numbers. The text is read
 * character by character: what looks like a long number inside a text is part of that text.
 */
export function parseJson(text: string): unknown {
  const plain = (v: Json): unknown => {
    if (typeof v === "bigint") return v.toString().replace("-", "").length < 16 ? Number(v) : v;
    if (Array.isArray(v)) return v.map(plain);
    if (isObject(v)) return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, plain(x)]));
    return v;
  };
  return plain(readJson(text));
}

/** What `readJson` gives: every number written as a whole number is a bigint, at its full width; any other number a number. */
export type Json = null | boolean | number | bigint | string | Json[] | { [key: string]: Json };

/**
 * Read a JSON text as it is written (api.md): a number written with digits only (and a minus) is a bigint, exact at any width;
 * a number with a fraction or an exponent (2.0, 1e1) is a number and never a whole number. NaN and Infinity are no JSON,
 * and neither is half of a surrogate pair in any text or name, one that a later member of the same name replaces included.
 * Throws on anything that is no JSON text. Every JSON a tool takes is read here.
 */
export function readJson(text: string): Json {
  let i = 0;
  const n = text.length;
  const fail = (): never => { throw new SyntaxError("no JSON at character " + i); };
  const space = (): void => { while (i < n) { const c = text.charCodeAt(i); if (c === 32 || c === 9 || c === 10 || c === 13) i++; else break; } };
  const word = (w: string): boolean => { if (text.startsWith(w, i)) { i += w.length; return true; } return false; };
  function str(): string {
    i++;
    let out = "", from = i;
    for (;;) {
      if (i >= n) fail();
      const c = text.charCodeAt(i);
      if (c === 34) {
        out += text.slice(from, i);
        if (/\p{Surrogate}/u.test(out)) fail();   // half of a pair: with the u flag a whole one is one character
        i++;
        return out;
      }
      if (c < 32) fail();
      if (c === 92) {
        out += text.slice(from, i);
        const e = text[i + 1];
        i += 2;
        if (e === "u") {
          const h = text.slice(i, i + 4);
          if (!/^[0-9a-fA-F]{4}$/.test(h)) fail();
          out += String.fromCharCode(parseInt(h, 16));
          i += 4;
        } else {
          const k = "\"\\/bfnrt".indexOf(e ?? "?");
          if (k < 0) fail();
          out += "\"\\/\b\f\n\r\t"[k];
        }
        from = i;
      } else i++;
    }
  }
  const digit = (): boolean => { const c = text.charCodeAt(i); return c >= 48 && c <= 57; };
  function num(): Json {
    const start = i;
    let whole = true;
    if (text[i] === "-") i++;
    if (text[i] === "0") i++;
    else if (digit()) { while (digit()) i++; } else fail();
    if (text[i] === ".") { i++; if (!digit()) fail(); while (digit()) i++; whole = false; }
    if (text[i] === "e" || text[i] === "E") {
      i++;
      if (text[i] === "+" || text[i] === "-") i++;
      if (!digit()) fail();
      while (digit()) i++;
      whole = false;
    }
    const lit = text.slice(start, i);
    if (!whole) return Number(lit);
    if (lit.length > 4300) fail();
    return BigInt(lit);
  }
  function value(depth: number): Json {
    if (depth > 900) fail();
    space();
    if (i >= n) fail();
    const c = text[i];
    if (c === "{") {
      i++;
      const o: { [key: string]: Json } = Object.create(null);
      space();
      if (text[i] === "}") { i++; return o; }
      for (;;) {
        space();
        if (text[i] !== "\"") fail();
        const k = str();
        space();
        if (text[i] !== ":") fail();
        i++;
        o[k] = value(depth + 1);
        space();
        if (text[i] === ",") { i++; continue; }
        if (text[i] === "}") { i++; return o; }
        fail();
      }
    }
    if (c === "[") {
      i++;
      const a: Json[] = [];
      space();
      if (text[i] === "]") { i++; return a; }
      for (;;) {
        a.push(value(depth + 1));
        space();
        if (text[i] === ",") { i++; continue; }
        if (text[i] === "]") { i++; return a; }
        fail();
      }
    }
    if (c === "\"") return str();
    if (word("true")) return true;
    if (word("false")) return false;
    if (word("null")) return null;
    return num();
  }
  const v = value(0);
  space();
  if (i !== n) fail();
  return v;
}

/** Whether a value read by `readJson` is a JSON object. */
export function isObject(v: unknown): v is { [key: string]: Json } {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/** A whole number as `readJson` gives it (a bigint), or one made here. */
export const isWhole = (v: unknown): v is bigint => typeof v === "bigint";

/** A value as one line of JSON with a space after each ':' and ',', characters beyond ASCII escaped: the text an error names an answer by. */
export function lineJson(value: unknown): string {
  if (value === null || value === undefined) return "null";
  if (typeof value === "bigint") return value.toString();
  if (typeof value === "number") {
    if (Number.isNaN(value)) return "NaN";
    if (!Number.isFinite(value)) return value > 0 ? "Infinity" : "-Infinity";
    if (Number.isInteger(value) && Math.abs(value) < 1e16) return value.toFixed(1);
    let s = Math.abs(value) >= 1e16 || Math.abs(value) < 1e-4 ? value.toExponential() : String(value);
    s = s.replace(/e([-+])([0-9])$/, "e$10$2");
    return s;
  }
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "string") return JSON.stringify(value).replace(/[\u0080-\uffff]/g, (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));
  if (value instanceof Uint8Array) return lineJson(Array.from(value));
  if (Array.isArray(value)) return "[" + value.map(lineJson).join(", ") + "]";
  const o = value as Record<string, unknown>;
  return "{" + Object.keys(o).filter((k) => o[k] !== undefined).map((k) => lineJson(k) + ": " + lineJson(o[k])).join(", ") + "}";
}
