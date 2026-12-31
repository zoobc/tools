// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
/**
 * The package's entry in Node (the "node" condition of package.json): everything of index.ts, with the transport on Node's own
 * http as the default of every Client. Node's fetch cannot tell a chunked answer that ends without its last chunk from a whole
 * one when the answer says `Connection: close`; Node's http can, so in Node nothing is signed for an answer that was cut short.
 */
import { setDefaultTransport } from "./api.js";
import { nodeTransport } from "./node-http.js";

export * from "./index.js";
export { nodeTransport };

setDefaultTransport(nodeTransport);
