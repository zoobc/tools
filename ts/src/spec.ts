// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
/** The shape of spec/transactions/*.json and spec/helpers.json, as embedded by scripts/gen-commands.mjs into generated/commands.ts. */

export interface ParamDef {
  name: string; kind: string; required: boolean; default?: string; help: string;
  /** The range of a number. A bound a double cannot hold (above 2^53) is a bigint, so that it is the number of the description. */
  min?: number | bigint; max?: number | bigint;
  list?: boolean;
  /** The bounds of a text's length in UTF-8 bytes; with `min_bytes` an empty text is no way to ask for the default. */
  min_bytes?: number; max_bytes?: number;
  /** 0 is refused. */
  not_zero?: boolean;
  /** Only a ZooBC account (ZBC_...) is taken. */
  zbc_only?: boolean;
  /** The variable a secret is read from when its place holds `@env` or nothing (cli-contract.md 1). */
  env?: string;
}
export interface FieldDef {
  name: string; encoding: string; from: string;
  size?: number; value?: string; when?: string; computed?: string; default_from?: string; when_zero?: string;
}
export interface TxDef {
  name: string; type: number; command: string; binary: string | null; description: string;
  /** `required`, `none`, or `from:<parameter>`: the envelope's recipient is that parameter, read without --chain. */
  sender_key: string; recipient: string; options: string[]; needs_node: boolean; custom: string | null;
  params: ParamDef[]; body: FieldDef[]; example: Record<string, string>; notes: string[];
  /** The chain rules the command's bytes depend on (cli-contract.md 9). */
  rules?: string[];
  /** What the example's vector needs; for tests only. */
  vector?: Record<string, unknown>;
}
/** A command of spec/helpers.json: it sends no transaction. */
export interface HelperDef { command: string; description: string; params: ParamDef[]; options: string[]; section: string }
