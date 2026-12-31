// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
/** The transport of api.ts on Node's own http and https: what the command line uses. Not part of the browser bundle. */
import * as http from "node:http";
import * as https from "node:https";
import { HttpAnswer, Transport, TransportError } from "./api.js";

const NEVER = new Set(["ECONNREFUSED", "ENOTFOUND", "EAI_AGAIN", "EAI_NONAME", "EAI_FAIL", "ENETUNREACH", "EHOSTUNREACH", "ERR_INVALID_URL", "EADDRNOTAVAIL", "EINVAL"]);

/**
 * One request and its whole answer: no redirect is followed; at most `limit` + 1 bytes of the body are read; an answer cut
 * short of the length its header names, or a chunked one without its last chunk, is no answer; the time-out bounds each wait
 * (to connect, to send, for the next part of the answer).
 */
export const nodeTransport: Transport = (method, url, headers, body, timeoutMs, limit) => new Promise<HttpAnswer>((resolve, reject) => {
  let target: URL;
  try { target = new URL(url); } catch (e) { reject(new TransportError("never_connected", (e as Error).message)); return; }
  const secure = target.protocol === "https:";
  let settled = false, sent = false;
  const fail = (e: TransportError): void => { if (!settled) { settled = true; reject(e); } };
  const all: Record<string, string | number> = { ...headers, Connection: "close" };
  if (body) all["Content-Length"] = body.length;
  let req: http.ClientRequest;
  try {
    req = (secure ? https : http).request(target, { method, headers: all, agent: false });
  } catch (e) { reject(new TransportError("never_connected", (e as Error).message)); return; }
  req.setTimeout(timeoutMs, () => { fail(new TransportError("timeout", "timed out")); req.destroy(); });
  req.on("socket", (s) => { s.once(secure ? "secureConnect" : "connect", () => { sent = true; }); });
  req.on("error", (e: NodeJS.ErrnoException) => {
    const never = !sent && (NEVER.has(e.code ?? "") || secure);
    fail(new TransportError(never ? "never_connected" : "broken", e.message || String(e.code)));
  });
  req.on("response", (res) => {
    const parts: Buffer[] = [];
    let n = 0;
    const done = (): void => {
      if (settled) return;
      settled = true;
      const raw = Buffer.concat(parts);
      const location = res.headers.location;
      resolve({ status: res.statusCode ?? 0, location: typeof location === "string" ? location : "", raw: new Uint8Array(raw.buffer, raw.byteOffset, Math.min(raw.length, limit + 1)) });
    };
    res.on("data", (c: Buffer) => {
      parts.push(c);
      n += c.length;
      if (n > limit) { done(); req.destroy(); }
    });
    res.on("end", () => { if (res.complete) done(); else fail(new TransportError("broken", "the answer ended before the length it names")); });
    res.on("error", (e) => fail(new TransportError("broken", "the answer ended before the length it names" + (e.message ? ` (${e.message})` : ""))));
    res.on("close", () => { if (!res.complete) fail(new TransportError("broken", "the answer ended before the length it names")); else done(); });
  });
  req.end(body ? Buffer.from(body.buffer, body.byteOffset, body.length) : undefined);
});
