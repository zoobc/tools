// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
/**
 * White space, the same in every place that drops it: around what is read from standard input, between the words of a
 * phrase or of a blocking line, inside an address. It is the list of the Python port (`str.isspace`), written out, and not the `\s` of a
 * regular expression: that one counts U+FEFF, a byte-order mark, so a mark in the middle of a batch file would be part of no
 * address, and it leaves out U+001C to U+001F and U+0085.
 */
const WS = "\\t\\n\\v\\f\\r\\x1c-\\x1f \\x85\\xa0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000";
const ANY = new RegExp(`[${WS}]`, "g"), ONE = new RegExp(`[${WS}]`), RUNS = new RegExp(`[${WS}]+`);

/** `text` without what `blank` says is one, before and after it. Two steps inward and one cut: a pattern for the end takes time with the square of a run of blanks inside the text. */
function trimmed(text: string, blank: (c: string) => boolean): string {
  let from = 0, to = text.length;
  while (from < to && blank(text[from])) from++;
  while (to > from && blank(text[to - 1])) to--;
  return text.slice(from, to);
}
/** `text` without the white space before and after it. */
export const strip = (text: string): string => trimmed(text, (c) => ONE.test(c));
/** `text` without the characters of `blanks` before and after it. */
export const stripOf = (text: string, blanks: string): string => trimmed(text, (c) => blanks.includes(c));
/** The parts of `text` between its white space; none for a text that is nothing else. */
export const words = (text: string): string[] => text.split(RUNS).filter((x) => x.length > 0);
/** `text` without any white space. */
export const withoutSpace = (text: string): string => text.replace(ANY, "");
