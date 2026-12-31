<!-- SPDX-License-Identifier: MIT. Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci -->
# JavaScript drop-in

`zbc.js` is the TypeScript package (`../ts`) bundled into one file with no dependencies: keys,
addresses, `ZBC-MSG-v2` message signing, the transaction envelope and chain-bound digest, the body of
each of the 86 transaction commands of `../spec/transactions`, the commands that send no transaction, and
the node client on the browser's `fetch`. It is
committed so nobody needs npm; `../ts/scripts/bundle.mjs` rebuilds it and CI checks it is current.

```html
<script src="zbc.js"></script>
<script>
  const kp = ZBC.keyPairFromSeed("<64 hex seed>");
  console.log(kp.address);                                              // ZBC_...
  const s = ZBC.signMessage(kp.seed, ZBC.utf8("hello"), "<genesis hex>");   // ZBC-MSG-v2: { genesis_hash, address, digest, signature, ... }
  console.log(ZBC.verifyMessage(kp.address, ZBC.utf8("hello"), s.signature, "<genesis hex>"));   // true

  const client = new ZBC.Client({ api: "https://<gateway>" });
  client.signingRule().then((ctx) => {
    const tx = ZBC.signTransaction({
      type: 1, timestamp: Math.floor(Date.now() / 1000), sender: kp.accountBytes,
      recipient: ZBC.parseAccount("ZBC_...").bytes, fee: 5000000n, body: ZBC.sendZbcBody(100000000n),
    }, kp, ctx);
    return client.submitOrRaise(tx.payload, ZBC.bytesToHex(tx.hash));   // the answer must name the transaction
  });
</script>
```

Typed node keys (`../spec/node-keys.md`):
`ZBC.nodeKeyFromTyped`, `ZBC.nodeKeyPair("ed25519:<64 hex>")`, `ZBC.typedProofOfOwnership` and the
`...NodeBody` builders, as in the TypeScript README. `ZBC.typedNodeKeys(await client.nodeInfo(), await client.feeParams())` says
which kind a chain has (`null` = not known). ML-DSA-44 keys are data: nothing here signs with them.
For an ML-DSA-44 node take the proof line its installer wrote: `ZBC.readNodeProof("ZBCNODE1:...")`, then
`ZBC.checkNodeProof(proof, owner.accountBytes, latestHeight)`; `proof.key` and `proof.proof` go into the `...NodeBody`
builders, a key change included (`../spec/node-keys.md` 8 and 9). The signature of an ML-DSA-44 line is not checked here
(`proof.verifiedHere` is `false`): check such a line with the C++ `zbc-cli` before sending. `register-gateway` and `register-relay` end with the
registered key's proof (`ZBC.registryKeyProofMessage`, section 10).

`ZBC.parseAccount` reads an account to pay or to approve and refuses a node's name (`ZNK_...`);
`ZBC.parseAddress` is the plain decoder, for display and look-ups. A node's own account (type 17) receives nothing
and approves no escrow: `ZBC.signTransaction` refuses it.

The bodies a table cannot say ([`../spec/commands.md`](../spec/commands.md)) come from
`await ZBC.build(ZBC.COMMAND_BY_NAME.get("sender-list-add"), params, kp, ctx, { client })`. A batch is
`ZBC.batchBody(command, ZBC.readBatch(command, name, bytes))`, 25 payments (32 token transfers) a transaction; the file may be
one a spreadsheet saved (a byte-order mark, quotes around the fields). Beside them: `ZBC.senderEntry`,
`ZBC.groupConsentDigest`, `ZBC.cancelPendingDigest`, `ZBC.voucherQr` and `ZBC.parseVoucherQr` (a voucher's QR text is a
private key), `ZBC.checkWalletNotice`, `ZBC.judgePost` and `ZBC.runHelper` for the commands that send no transaction.

A node's URL is `http://` or `https://` and nothing else (`ZBC.nodeUrl`). An answer is read up to 4 MiB
(`ZBC.ANSWER_LIMIT`), a redirect is never followed, and an answer that is no JSON (`ZBC.readJson`: no `NaN`, no
`Infinity`, no half of a surrogate pair, whole numbers at their full width as `BigInt`) names no chain and no price. The time-out bounds each wait on
the node, not a whole call.

Offline: `ZBC.signingContext("<genesis hex>")` in place of `client.signingRule()`. Everything the
TypeScript README documents is on the `ZBC` global; in Node the same file loads with
`require("./zbc.js")`. It needs a browser or runtime with `BigInt`, `TextEncoder`, `fetch` and
`crypto.getRandomValues` (every current browser, Node 20 or newer).

This file asks a node with `fetch` and nothing else. In a browser that keeps every rule above. In Node it does not keep
one of them: Node's `fetch` takes a chunked answer that ends without its last chunk and says `Connection: close` as a
whole answer (measured on Node 22; Chromium 158 refuses it), so there a `node/info` cut short would be signed for. To ask a
node from a program in Node, use the package of `../ts` (its default transport in Node is Node's own `http`, which refuses
such an answer), or give `new ZBC.Client({ api, transport })` a transport of your own; for keys, addresses, signing
and bodies this file is the same in both.
