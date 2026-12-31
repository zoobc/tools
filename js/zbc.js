// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
// ZooBC tools 0.3.0, built from ts/ by scripts/bundle.mjs. Defines the global ZBC. Do not edit.
"use strict";
var ZBC = (() => {
  var __defProp = Object.defineProperty;
  var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
  var __getOwnPropNames = Object.getOwnPropertyNames;
  var __hasOwnProp = Object.prototype.hasOwnProperty;
  var __defNormalProp = (obj, key, value) => key in obj ? __defProp(obj, key, { enumerable: true, configurable: true, writable: true, value }) : obj[key] = value;
  var __export = (target, all) => {
    for (var name in all)
      __defProp(target, name, { get: all[name], enumerable: true });
  };
  var __copyProps = (to, from, except, desc) => {
    if (from && typeof from === "object" || typeof from === "function") {
      for (let key of __getOwnPropNames(from))
        if (!__hasOwnProp.call(to, key) && key !== except)
          __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
    }
    return to;
  };
  var __toCommonJS = (mod3) => __copyProps(__defProp({}, "__esModule", { value: true }), mod3);
  var __publicField = (obj, key, value) => __defNormalProp(obj, typeof key !== "symbol" ? key + "" : key, value);

  // src/index.ts
  var index_exports = {};
  __export(index_exports, {
    ANSWER_LIMIT: () => ANSWER_LIMIT,
    AccountType: () => AccountType,
    AnswerTooLong: () => AnswerTooLong,
    BATCH_MAX: () => BATCH_MAX,
    BATCH_MAX_LINES: () => BATCH_MAX_LINES,
    BIP39_WORDS: () => BIP39_WORDS,
    BLOCK_KINDS: () => BLOCK_KINDS,
    BLOCK_MAX_LINES: () => BLOCK_MAX_LINES,
    ByteWriter: () => ByteWriter,
    CANCEL_AT_A_GATEWAY: () => CANCEL_AT_A_GATEWAY,
    COMMANDS: () => COMMANDS,
    COMMAND_BY_NAME: () => COMMAND_BY_NAME,
    CUSTOM: () => CUSTOM,
    Client: () => Client,
    DECLINE_REASON_MAX: () => DECLINE_REASON_MAX,
    DUTY_COMMANDS: () => DUTY_COMMANDS,
    ED25519_SMALL_ORDER: () => SMALL_ORDER,
    EMPTY_ACCOUNT: () => EMPTY_ACCOUNT,
    ENTRY_NEEDS_CHAIN: () => ENTRY_NEEDS_CHAIN,
    EscrowApproval: () => EscrowApproval,
    ExitCode: () => ExitCode,
    GROUP_CONSENT: () => GROUP_CONSENT,
    HELPERS: () => HELPERS,
    HEX_RUN: () => HEX_RUN,
    KEY_CHANGE_NOTE: () => KEY_CHANGE_NOTE,
    MESSAGE_SIGNING_SCHEME: () => MESSAGE_SIGNING_SCHEME,
    MESSAGE_SIGNING_SCHEME_V1: () => MESSAGE_SIGNING_SCHEME_V1,
    MESSAGE_SIGNING_V1_SUNSET: () => MESSAGE_SIGNING_V1_SUNSET,
    NODE_APPROVES_NO_ESCROW: () => NODE_APPROVES_NO_ESCROW,
    NODE_CLAIM_DELAY_BLOCKS: () => NODE_CLAIM_DELAY_BLOCKS,
    NODE_DUTY_DOMAIN: () => NODE_DUTY_DOMAIN,
    NODE_KEY_COMMANDS: () => NODE_KEY_COMMANDS,
    NODE_NAME: () => NODE_NAME,
    NODE_ONLY_COMMANDS: () => NODE_ONLY_COMMANDS,
    NODE_OWNER_DOMAIN: () => NODE_OWNER_DOMAIN,
    NODE_PROOF_LIFE_BLOCKS: () => NODE_PROOF_LIFE_BLOCKS,
    NODE_PROOF_WORD: () => NODE_PROOF_WORD,
    NODE_RECEIVES_NOTHING: () => NODE_RECEIVES_NOTHING,
    NoChainNamed: () => NoChainNamed,
    NodeAccountError: () => NodeAccountError,
    NodeKeyType: () => NodeKeyType,
    PAID_BY_THE_NODE: () => PAID_BY_THE_NODE,
    POLICY_CATEGORIES: () => POLICY_CATEGORIES,
    REGISTRY_KEY_PROOF: () => REGISTRY_KEY_PROOF,
    SEALED_MAGIC: () => SEALED_MAGIC,
    SEALED_OVERHEAD: () => SEALED_OVERHEAD,
    SET_BLOCK_LINES: () => SET_BLOCK_LINES,
    SMITHING_PERIOD: () => SMITHING_PERIOD,
    SPLIT_POLICY_MAX_RECIPIENTS: () => SPLIT_POLICY_MAX_RECIPIENTS,
    SPLIT_POLICY_SCALE: () => SPLIT_POLICY_SCALE,
    STORED_PIECE_SIZE: () => STORED_PIECE_SIZE,
    STORE_FILE_MAX_ALLOW: () => STORE_FILE_MAX_ALLOW,
    STORE_FILE_MAX_PIECES: () => STORE_FILE_MAX_PIECES,
    TX_SIGNING_TAG: () => TX_SIGNING_TAG,
    ToolError: () => ToolError,
    TransactionType: () => TransactionType,
    TransportError: () => TransportError,
    VOUCHER_CLAIM: () => VOUCHER_CLAIM,
    VOUCHER_CREATE: () => VOUCHER_CREATE,
    VOUCHER_MIN_AMOUNT: () => VOUCHER_MIN_AMOUNT,
    ZOOBC_COIN_TYPE: () => ZOOBC_COIN_TYPE,
    accountOf: () => accountOf,
    accountTypeName: () => accountTypeName,
    answeredHolder: () => answeredHolder,
    approvalEscrowBody: () => approvalEscrowBody,
    base32Decode: () => base32Decode,
    base32Encode: () => base32Encode,
    base58CheckDecode: () => base58CheckDecode,
    base58Decode: () => base58Decode,
    base58Encode: () => base58Encode,
    batchBody: () => batchBody,
    bech32DecodePlain: () => bech32DecodePlain,
    bech32EncodePlain: () => bech32EncodePlain,
    blake2b: () => blake2b,
    build: () => build,
    buildBody: () => buildBody,
    bytesToHex: () => bytesToHex,
    cancelPendingDigest: () => cancelPendingDigest,
    cardanoEnterprise: () => cardanoEnterprise,
    chainOf: () => chainOf,
    checkLayout: () => checkLayout,
    checkNodeArgs: () => checkNodeArgs,
    checkNodeProof: () => checkNodeProof,
    checkValues: () => checkValues,
    checkVoucherAmount: () => checkVoucherAmount,
    checkWalletNotice: () => checkWalletNotice,
    claimNodeBody: () => claimNodeBody,
    claimNotice: () => claimNotice,
    classifyNodeError: () => classifyNodeError,
    computeFields: () => computeFields,
    concat: () => concat,
    customBody: () => customBody,
    decodeZbcAddress: () => decodeZbcAddress,
    digitsOnly: () => digitsOnly,
    ed25519PublicKeyToX25519: () => ed25519PublicKeyToX25519,
    ed25519SeedToX25519: () => ed25519SeedToX25519,
    ed25519Sign: () => sign,
    ed25519Verify: () => verify,
    eip55Fails: () => eip55Fails,
    encodeField: () => encodeField,
    encodeZbcAddress: () => encodeZbcAddress,
    errorClassOf: () => errorClassOf,
    escrowApprover: () => escrowApprover,
    escrowBytes: () => escrowBytes,
    fetchTransport: () => fetchTransport,
    forgetTyped: () => forgetTyped,
    fromUtf8: () => fromUtf8,
    generateMnemonic: () => generateMnemonic,
    groupConsentDigest: () => groupConsentDigest,
    hasSmallOrder: () => hasSmallOrder,
    hexButForTwo: () => hexButForTwo,
    hexToBytes: () => hexToBytes,
    hmacSha512: () => hmacSha512,
    hsalsa20: () => hsalsa20,
    isHex: () => isHex,
    isNodeAccount: () => isNodeAccount,
    isNodeCommand: () => isNodeCommand,
    isNodeKeyText: () => isNodeKeyText,
    isNodeName: () => isNodeName,
    isNodeProofText: () => isNodeProofText,
    isObject: () => isObject,
    isSealed: () => isSealed,
    isTypedNodeText: () => isTypedNodeText,
    isZbcAddress: () => isZbcAddress,
    judgePost: () => judgePost,
    keccak256: () => keccak256,
    keyPairFromSeed: () => keyPairFromSeed,
    lineJson: () => lineJson,
    listHolder: () => listHolder,
    longestHexRun: () => longestHexRun,
    mayBeAKey: () => mayBeAKey,
    messageDigest: () => messageDigest,
    messageDigestV1: () => messageDigestV1,
    mnemonicFromEntropy: () => mnemonicFromEntropy,
    mnemonicToSeed: () => mnemonicToSeed,
    multisigAddress: () => multisigAddress,
    multisigParticipantDigest: () => multisigParticipantDigest,
    namedFee: () => namedFee,
    needGenesis: () => needGenesis,
    needsReferenceBlock: () => needsReferenceBlock,
    noAnswer: () => noAnswer,
    noMachine: () => noMachine,
    nodeArg: () => nodeArg,
    nodeKeyFromTyped: () => nodeKeyFromTyped,
    nodeKeyPair: () => nodeKeyPair,
    nodeSign: () => nodeSign,
    nodeUrl: () => nodeUrl,
    noteTyped: () => noteTyped,
    ofKinds: () => ofKinds,
    openSealed: () => openSealed,
    openVouchers: () => openVouchers,
    ownershipMessage: () => ownershipMessage,
    parseAccount: () => parseAccount,
    parseAddress: () => parseAddress,
    parseInteger: () => parseInteger,
    parseJson: () => parseJson,
    parseKey32: () => parseKey32,
    parseVoucherQr: () => parseVoucherQr,
    payloadLength: () => payloadLength,
    pbkdf2Sha512: () => pbkdf2Sha512,
    percentToBasisPoints: () => percentToBasisPoints,
    poly1305: () => poly1305,
    proofOfOwnership: () => proofOfOwnership,
    publicKeyFromSeed: () => publicKeyFromSeed,
    publicKeyHex: () => publicKeyHex,
    publicKeyOfAddress: () => publicKeyOfAddress,
    randomSeed: () => randomSeed,
    readBatch: () => readBatch,
    readJson: () => readJson,
    readNodeProof: () => readNodeProof,
    registerNodeBody: () => registerNodeBody,
    registryKeyProofMessage: () => registryKeyProofMessage,
    removeNodeBody: () => removeNodeBody,
    runHelper: () => runHelper,
    seal: () => seal,
    secretbox: () => secretbox,
    secretboxOpen: () => secretboxOpen,
    seedFromHex: () => seedFromHex,
    seedHex: () => seedHex,
    segwitDecode: () => segwitDecode,
    sendZbcBody: () => sendZbcBody,
    senderEntry: () => senderEntry,
    setDefaultTransport: () => setDefaultTransport,
    sha256: () => sha256,
    sha3_256: () => sha3_256,
    sha512: () => sha512,
    shown: () => shown,
    signMessage: () => signMessage,
    signTransaction: () => signTransaction,
    signingContext: () => signingContext,
    signingDigest: () => signingDigest,
    slip10Derive: () => slip10Derive,
    sourceHost: () => sourceHost,
    splitList: () => splitList,
    ss58Decode: () => ss58Decode,
    storedFileManifestRoot: () => storedFileManifestRoot,
    storedFileOwnerRoot: () => storedFileOwnerRoot,
    stringifyJson: () => stringifyJson,
    transactionHash: () => transactionHash,
    transactionId: () => transactionId,
    typedAddress: () => typedAddress,
    typedNodeFields: () => typedNodeFields,
    typedNodeKeys: () => typedNodeKeys,
    typedNodeLayout: () => typedNodeLayout,
    typedProofOfOwnership: () => typedProofOfOwnership,
    unsignedBytes: () => unsignedBytes,
    updateNodeBody: () => updateNodeBody,
    urlMayBeAKey: () => urlMayBeAKey,
    usage: () => usage,
    utf8: () => utf8,
    validateMnemonic: () => validateMnemonic,
    validateParam: () => validateParam,
    verifyMessage: () => verifyMessage,
    verifyMessageDetailed: () => verifyMessageDetailed,
    voucherCreateBody: () => voucherCreateBody,
    voucherQr: () => voucherQr,
    walletAccount: () => walletAccount,
    withoutTypedKeys: () => withoutTypedKeys,
    writeNodeProof: () => writeNodeProof,
    x25519: () => x25519,
    x25519Base: () => x25519Base,
    xsalsa20Stream: () => xsalsa20Stream,
    zbcSignificant: () => zbcSignificant
  });

  // src/crypto/sha3.ts
  var RC = [
    0x0000000000000001n,
    0x0000000000008082n,
    0x800000000000808an,
    0x8000000080008000n,
    0x000000000000808bn,
    0x0000000080000001n,
    0x8000000080008081n,
    0x8000000000008009n,
    0x000000000000008an,
    0x0000000000000088n,
    0x0000000080008009n,
    0x000000008000000an,
    0x000000008000808bn,
    0x800000000000008bn,
    0x8000000000008089n,
    0x8000000000008003n,
    0x8000000000008002n,
    0x8000000000000080n,
    0x000000000000800an,
    0x800000008000000an,
    0x8000000080008081n,
    0x8000000000008080n,
    0x0000000080000001n,
    0x8000000080008008n
  ];
  var ROT = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14];
  var M64 = (1n << 64n) - 1n;
  var rotl = (x, n) => n === 0 ? x : (x << BigInt(n) | x >> BigInt(64 - n)) & M64;
  function keccakF(s) {
    for (let round = 0; round < 24; round++) {
      const c = [0n, 0n, 0n, 0n, 0n];
      for (let x = 0; x < 5; x++) c[x] = s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20];
      for (let x = 0; x < 5; x++) {
        const d = c[(x + 4) % 5] ^ rotl(c[(x + 1) % 5], 1);
        for (let y = 0; y < 25; y += 5) s[x + y] ^= d;
      }
      const b = new Array(25);
      for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++) b[y + 5 * ((2 * x + 3 * y) % 5)] = rotl(s[x + 5 * y], ROT[x + 5 * y]);
      for (let y = 0; y < 25; y += 5) for (let x = 0; x < 5; x++) s[x + y] = b[x + y] ^ ~b[(x + 1) % 5 + y] & M64 & b[(x + 2) % 5 + y];
      s[0] ^= RC[round];
    }
  }
  function sponge(msg, domain) {
    const rate = 136;
    const s = new Array(25).fill(0n);
    const padded = new Uint8Array(Math.ceil((msg.length + 1) / rate) * rate);
    padded.set(msg);
    padded[msg.length] ^= domain;
    padded[padded.length - 1] ^= 128;
    for (let off = 0; off < padded.length; off += rate) {
      for (let i = 0; i < rate / 8; i++) {
        let lane = 0n;
        for (let j = 7; j >= 0; j--) lane = lane << 8n | BigInt(padded[off + 8 * i + j]);
        s[i] ^= lane;
      }
      keccakF(s);
    }
    const out = new Uint8Array(32);
    for (let i = 0; i < 4; i++) {
      let lane = s[i];
      for (let j = 0; j < 8; j++) {
        out[8 * i + j] = Number(lane & 0xffn);
        lane >>= 8n;
      }
    }
    return out;
  }
  function sha3_256(msg) {
    return sponge(msg, 6);
  }
  function keccak256(msg) {
    return sponge(msg, 1);
  }

  // src/util/base32.ts
  var ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  function base32Encode(data) {
    let out = "", buf = 0, bits = 0;
    for (const b of data) {
      buf = (buf << 8 | b) & 8191;
      bits += 8;
      while (bits >= 5) {
        bits -= 5;
        out += ALPHABET[buf >> bits & 31];
      }
    }
    if (bits > 0) out += ALPHABET[buf << 5 - bits & 31];
    return out;
  }
  function base32Decode(s) {
    const out = [];
    let buf = 0, bits = 0;
    for (const c of s) {
      const v = ALPHABET.indexOf(c);
      if (v < 0) throw new Error("not base32");
      buf = (buf << 5 | v) & 8191;
      bits += 5;
      if (bits >= 8) {
        bits -= 8;
        out.push(buf >> bits & 255);
      }
    }
    return new Uint8Array(out);
  }

  // src/crypto/sha2.ts
  var K256 = new Uint32Array([
    1116352408,
    1899447441,
    3049323471,
    3921009573,
    961987163,
    1508970993,
    2453635748,
    2870763221,
    3624381080,
    310598401,
    607225278,
    1426881987,
    1925078388,
    2162078206,
    2614888103,
    3248222580,
    3835390401,
    4022224774,
    264347078,
    604807628,
    770255983,
    1249150122,
    1555081692,
    1996064986,
    2554220882,
    2821834349,
    2952996808,
    3210313671,
    3336571891,
    3584528711,
    113926993,
    338241895,
    666307205,
    773529912,
    1294757372,
    1396182291,
    1695183700,
    1986661051,
    2177026350,
    2456956037,
    2730485921,
    2820302411,
    3259730800,
    3345764771,
    3516065817,
    3600352804,
    4094571909,
    275423344,
    430227734,
    506948616,
    659060556,
    883997877,
    958139571,
    1322822218,
    1537002063,
    1747873779,
    1955562222,
    2024104815,
    2227730452,
    2361852424,
    2428436474,
    2756734187,
    3204031479,
    3329325298
  ]);
  function sha256(msg) {
    const h = new Uint32Array([1779033703, 3144134277, 1013904242, 2773480762, 1359893119, 2600822924, 528734635, 1541459225]);
    const padLen = msg.length + 9 + 63 >> 6 << 6;
    const p = new Uint8Array(padLen);
    p.set(msg);
    p[msg.length] = 128;
    const dv = new DataView(p.buffer);
    dv.setUint32(padLen - 8, Math.floor(msg.length * 8 / 4294967296), false);
    dv.setUint32(padLen - 4, msg.length * 8 >>> 0, false);
    const w = new Uint32Array(64);
    for (let off = 0; off < padLen; off += 64) {
      for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + 4 * i, false);
      for (let i = 16; i < 64; i++) {
        const s0 = (w[i - 15] >>> 7 | w[i - 15] << 25) ^ (w[i - 15] >>> 18 | w[i - 15] << 14) ^ w[i - 15] >>> 3;
        const s1 = (w[i - 2] >>> 17 | w[i - 2] << 15) ^ (w[i - 2] >>> 19 | w[i - 2] << 13) ^ w[i - 2] >>> 10;
        w[i] = w[i - 16] + s0 + w[i - 7] + s1 >>> 0;
      }
      let [a, b, c, d, e, f, g, hh] = h;
      for (let i = 0; i < 64; i++) {
        const S1 = (e >>> 6 | e << 26) ^ (e >>> 11 | e << 21) ^ (e >>> 25 | e << 7);
        const ch = e & f ^ ~e & g;
        const t1 = hh + S1 + ch + K256[i] + w[i] >>> 0;
        const S0 = (a >>> 2 | a << 30) ^ (a >>> 13 | a << 19) ^ (a >>> 22 | a << 10);
        const maj = a & b ^ a & c ^ b & c;
        const t2 = S0 + maj >>> 0;
        hh = g;
        g = f;
        f = e;
        e = d + t1 >>> 0;
        d = c;
        c = b;
        b = a;
        a = t1 + t2 >>> 0;
      }
      h[0] = h[0] + a >>> 0;
      h[1] = h[1] + b >>> 0;
      h[2] = h[2] + c >>> 0;
      h[3] = h[3] + d >>> 0;
      h[4] = h[4] + e >>> 0;
      h[5] = h[5] + f >>> 0;
      h[6] = h[6] + g >>> 0;
      h[7] = h[7] + hh >>> 0;
    }
    const out = new Uint8Array(32);
    const ov = new DataView(out.buffer);
    for (let i = 0; i < 8; i++) ov.setUint32(4 * i, h[i], false);
    return out;
  }
  function sha256d(msg) {
    return sha256(sha256(msg));
  }
  var K512 = [
    0x428a2f98d728ae22n,
    0x7137449123ef65cdn,
    0xb5c0fbcfec4d3b2fn,
    0xe9b5dba58189dbbcn,
    0x3956c25bf348b538n,
    0x59f111f1b605d019n,
    0x923f82a4af194f9bn,
    0xab1c5ed5da6d8118n,
    0xd807aa98a3030242n,
    0x12835b0145706fben,
    0x243185be4ee4b28cn,
    0x550c7dc3d5ffb4e2n,
    0x72be5d74f27b896fn,
    0x80deb1fe3b1696b1n,
    0x9bdc06a725c71235n,
    0xc19bf174cf692694n,
    0xe49b69c19ef14ad2n,
    0xefbe4786384f25e3n,
    0x0fc19dc68b8cd5b5n,
    0x240ca1cc77ac9c65n,
    0x2de92c6f592b0275n,
    0x4a7484aa6ea6e483n,
    0x5cb0a9dcbd41fbd4n,
    0x76f988da831153b5n,
    0x983e5152ee66dfabn,
    0xa831c66d2db43210n,
    0xb00327c898fb213fn,
    0xbf597fc7beef0ee4n,
    0xc6e00bf33da88fc2n,
    0xd5a79147930aa725n,
    0x06ca6351e003826fn,
    0x142929670a0e6e70n,
    0x27b70a8546d22ffcn,
    0x2e1b21385c26c926n,
    0x4d2c6dfc5ac42aedn,
    0x53380d139d95b3dfn,
    0x650a73548baf63den,
    0x766a0abb3c77b2a8n,
    0x81c2c92e47edaee6n,
    0x92722c851482353bn,
    0xa2bfe8a14cf10364n,
    0xa81a664bbc423001n,
    0xc24b8b70d0f89791n,
    0xc76c51a30654be30n,
    0xd192e819d6ef5218n,
    0xd69906245565a910n,
    0xf40e35855771202an,
    0x106aa07032bbd1b8n,
    0x19a4c116b8d2d0c8n,
    0x1e376c085141ab53n,
    0x2748774cdf8eeb99n,
    0x34b0bcb5e19b48a8n,
    0x391c0cb3c5c95a63n,
    0x4ed8aa4ae3418acbn,
    0x5b9cca4f7763e373n,
    0x682e6ff3d6b2b8a3n,
    0x748f82ee5defb2fcn,
    0x78a5636f43172f60n,
    0x84c87814a1f0ab72n,
    0x8cc702081a6439ecn,
    0x90befffa23631e28n,
    0xa4506cebde82bde9n,
    0xbef9a3f7b2c67915n,
    0xc67178f2e372532bn,
    0xca273eceea26619cn,
    0xd186b8c721c0c207n,
    0xeada7dd6cde0eb1en,
    0xf57d4f7fee6ed178n,
    0x06f067aa72176fban,
    0x0a637dc5a2c898a6n,
    0x113f9804bef90daen,
    0x1b710b35131c471bn,
    0x28db77f523047d84n,
    0x32caab7b40c72493n,
    0x3c9ebe0a15c9bebcn,
    0x431d67c49c100d4cn,
    0x4cc5d4becb3e42b6n,
    0x597f299cfc657e2an,
    0x5fcb6fab3ad6faecn,
    0x6c44198c4a475817n
  ];
  var K512H = new Uint32Array(80);
  var K512L = new Uint32Array(80);
  for (let i = 0; i < 80; i++) {
    K512H[i] = Number(K512[i] >> 32n);
    K512L[i] = Number(K512[i] & 0xffffffffn);
  }
  function sha512(msg) {
    const H = new Uint32Array([
      1779033703,
      4089235720,
      3144134277,
      2227873595,
      1013904242,
      4271175723,
      2773480762,
      1595750129,
      1359893119,
      2917565137,
      2600822924,
      725511199,
      528734635,
      4215389547,
      1541459225,
      327033209
    ]);
    const padLen = msg.length + 17 + 127 >> 7 << 7;
    const p = new Uint8Array(padLen);
    p.set(msg);
    p[msg.length] = 128;
    const dv = new DataView(p.buffer);
    const bits = BigInt(msg.length) * 8n;
    dv.setUint32(padLen - 8, Number(bits >> 32n & 0xffffffffn), false);
    dv.setUint32(padLen - 4, Number(bits & 0xffffffffn), false);
    const wh = new Uint32Array(80), wl = new Uint32Array(80);
    for (let off = 0; off < padLen; off += 128) {
      for (let i = 0; i < 16; i++) {
        wh[i] = dv.getUint32(off + 8 * i, false);
        wl[i] = dv.getUint32(off + 8 * i + 4, false);
      }
      for (let i = 16; i < 80; i++) {
        let xh = wh[i - 15], xl = wl[i - 15];
        const s0h = ((xh >>> 1 | xl << 31) ^ (xh >>> 8 | xl << 24) ^ xh >>> 7) >>> 0;
        const s0l = ((xl >>> 1 | xh << 31) ^ (xl >>> 8 | xh << 24) ^ (xl >>> 7 | xh << 25)) >>> 0;
        xh = wh[i - 2];
        xl = wl[i - 2];
        const s1h = ((xh >>> 19 | xl << 13) ^ (xl >>> 29 | xh << 3) ^ xh >>> 6) >>> 0;
        const s1l = ((xl >>> 19 | xh << 13) ^ (xh >>> 29 | xl << 3) ^ (xl >>> 6 | xh << 26)) >>> 0;
        let lo = wl[i - 16] + s0l >>> 0;
        let carry = lo < wl[i - 16] ? 1 : 0;
        let hi = wh[i - 16] + s0h + carry >>> 0;
        let lo2 = lo + wl[i - 7] >>> 0;
        carry = lo2 < lo ? 1 : 0;
        hi = hi + wh[i - 7] + carry >>> 0;
        lo = lo2;
        lo2 = lo + s1l >>> 0;
        carry = lo2 < lo ? 1 : 0;
        hi = hi + s1h + carry >>> 0;
        lo = lo2;
        wh[i] = hi;
        wl[i] = lo;
      }
      let ah = H[0], al = H[1], bh = H[2], bl = H[3], ch = H[4], cl = H[5], dh = H[6], dl = H[7];
      let eh = H[8], el = H[9], fh = H[10], fl = H[11], gh = H[12], gl = H[13], hh = H[14], hl = H[15];
      for (let i = 0; i < 80; i++) {
        const S1h = ((eh >>> 14 | el << 18) ^ (eh >>> 18 | el << 14) ^ (el >>> 9 | eh << 23)) >>> 0;
        const S1l = ((el >>> 14 | eh << 18) ^ (el >>> 18 | eh << 14) ^ (eh >>> 9 | el << 23)) >>> 0;
        const chh = (eh & fh ^ ~eh & gh) >>> 0, chl = (el & fl ^ ~el & gl) >>> 0;
        let lo = hl + S1l >>> 0, c = lo < hl ? 1 : 0, hi = hh + S1h + c >>> 0;
        let lo2 = lo + chl >>> 0;
        c = lo2 < lo ? 1 : 0;
        hi = hi + chh + c >>> 0;
        lo = lo2;
        lo2 = lo + K512L[i] >>> 0;
        c = lo2 < lo ? 1 : 0;
        hi = hi + K512H[i] + c >>> 0;
        lo = lo2;
        lo2 = lo + wl[i] >>> 0;
        c = lo2 < lo ? 1 : 0;
        hi = hi + wh[i] + c >>> 0;
        lo = lo2;
        const t1h = hi, t1l = lo;
        const S0h = ((ah >>> 28 | al << 4) ^ (al >>> 2 | ah << 30) ^ (al >>> 7 | ah << 25)) >>> 0;
        const S0l = ((al >>> 28 | ah << 4) ^ (ah >>> 2 | al << 30) ^ (ah >>> 7 | al << 25)) >>> 0;
        const majh = (ah & bh ^ ah & ch ^ bh & ch) >>> 0, majl = (al & bl ^ al & cl ^ bl & cl) >>> 0;
        const t2l = S0l + majl >>> 0, t2h = S0h + majh + (t2l < S0l ? 1 : 0) >>> 0;
        hh = gh;
        hl = gl;
        gh = fh;
        gl = fl;
        fh = eh;
        fl = el;
        el = dl + t1l >>> 0;
        eh = dh + t1h + (el < dl ? 1 : 0) >>> 0;
        dh = ch;
        dl = cl;
        ch = bh;
        cl = bl;
        bh = ah;
        bl = al;
        al = t1l + t2l >>> 0;
        ah = t1h + t2h + (al < t1l ? 1 : 0) >>> 0;
      }
      const add2 = (i, xh, xl) => {
        const l = H[i + 1] + xl >>> 0;
        H[i] = H[i] + xh + (l < xl ? 1 : 0) >>> 0;
        H[i + 1] = l;
      };
      add2(0, ah, al);
      add2(2, bh, bl);
      add2(4, ch, cl);
      add2(6, dh, dl);
      add2(8, eh, el);
      add2(10, fh, fl);
      add2(12, gh, gl);
      add2(14, hh, hl);
    }
    const out = new Uint8Array(64);
    const ov = new DataView(out.buffer);
    for (let i = 0; i < 16; i++) ov.setUint32(4 * i, H[i], false);
    return out;
  }
  function hmacSha512(key, msg) {
    const k = new Uint8Array(128);
    k.set(key.length > 128 ? sha512(key) : key);
    const ipad = new Uint8Array(128 + msg.length), opad = new Uint8Array(128 + 64);
    for (let i = 0; i < 128; i++) {
      ipad[i] = k[i] ^ 54;
      opad[i] = k[i] ^ 92;
    }
    ipad.set(msg, 128);
    opad.set(sha512(ipad), 128);
    return sha512(opad);
  }
  function pbkdf2Sha512(password, salt, iterations, dkLen) {
    const out = new Uint8Array(dkLen);
    const blocks = Math.ceil(dkLen / 64);
    for (let b = 1; b <= blocks; b++) {
      const s = new Uint8Array(salt.length + 4);
      s.set(salt);
      new DataView(s.buffer).setUint32(salt.length, b, false);
      let u = hmacSha512(password, s);
      const t = new Uint8Array(u);
      for (let i = 1; i < iterations; i++) {
        u = hmacSha512(password, u);
        for (let j = 0; j < 64; j++) t[j] ^= u[j];
      }
      out.set(t.subarray(0, Math.min(64, dkLen - 64 * (b - 1))), 64 * (b - 1));
    }
    return out;
  }

  // src/util/base58.ts
  var BITCOIN_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
  var RIPPLE_ALPHABET = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz";
  function base58Decode(s, alphabet = BITCOIN_ALPHABET) {
    if (s.length === 0) return new Uint8Array();
    let n = 0n;
    for (const c of s) {
      const v = alphabet.indexOf(c);
      if (v < 0) return null;
      n = n * 58n + BigInt(v);
    }
    const bytes = [];
    while (n > 0n) {
      bytes.push(Number(n & 0xffn));
      n >>= 8n;
    }
    bytes.reverse();
    let zeros = 0;
    for (const c of s) {
      if (c === alphabet[0]) zeros++;
      else break;
    }
    return new Uint8Array([...new Array(zeros).fill(0), ...bytes]);
  }
  function base58Encode(b, alphabet = BITCOIN_ALPHABET) {
    let n = 0n;
    for (const x of b) n = n << 8n | BigInt(x);
    let s = "";
    while (n > 0n) {
      s = alphabet[Number(n % 58n)] + s;
      n /= 58n;
    }
    for (const x of b) {
      if (x === 0) s = alphabet[0] + s;
      else break;
    }
    return s;
  }
  function base58CheckDecode(s, alphabet = BITCOIN_ALPHABET) {
    const raw = base58Decode(s, alphabet);
    if (!raw || raw.length < 5) return null;
    const body = raw.slice(0, raw.length - 4), sum = sha256d(body);
    for (let i = 0; i < 4; i++) if (sum[i] !== raw[raw.length - 4 + i]) return null;
    return body;
  }

  // src/util/bech32.ts
  var CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
  var GEN = [996825010, 642813549, 513874426, 1027748829, 705979059];
  function polymod(values) {
    let chk = 1;
    for (const v of values) {
      const b = chk >>> 25;
      chk = (chk & 33554431) << 5 ^ v;
      for (let i = 0; i < 5; i++) if (b >> i & 1) chk ^= GEN[i];
    }
    return chk >>> 0;
  }
  function hrpExpand(hrp) {
    const out = [];
    for (const c of hrp) out.push(c.charCodeAt(0) >> 5);
    out.push(0);
    for (const c of hrp) out.push(c.charCodeAt(0) & 31);
    return out;
  }
  function bech32DecodeRaw(s) {
    if (s.length > 1023) return null;
    const lower = s.toLowerCase();
    if (lower !== s && s.toUpperCase() !== s) return null;
    const pos = lower.lastIndexOf("1");
    if (pos < 1 || pos + 7 > lower.length) return null;
    const hrp = lower.slice(0, pos);
    const data = [];
    for (const c of lower.slice(pos + 1)) {
      const v = CHARSET.indexOf(c);
      if (v < 0) return null;
      data.push(v);
    }
    const pm = polymod(hrpExpand(hrp).concat(data));
    const encoding = pm === 1 ? "bech32" : pm === 734539939 ? "bech32m" : null;
    if (!encoding) return null;
    return { hrp, data: data.slice(0, data.length - 6), encoding };
  }
  function convertBits(data, from, to, pad) {
    let acc = 0, bits = 0;
    const out = [];
    const maxv = (1 << to) - 1;
    for (const v of data) {
      if (v < 0 || v >> from) return null;
      acc = acc << from | v;
      bits += from;
      while (bits >= to) {
        bits -= to;
        out.push(acc >> bits & maxv);
      }
    }
    if (pad) {
      if (bits > 0) out.push(acc << to - bits & maxv);
    } else if (bits >= from || acc << to - bits & maxv) return null;
    return out;
  }
  function segwitDecode(s) {
    const d = bech32DecodeRaw(s);
    if (!d || d.data.length < 1) return null;
    const version = d.data[0];
    const prog = convertBits(d.data.slice(1), 5, 8, false);
    if (!prog || prog.length < 2 || prog.length > 40) return null;
    if (version > 16) return null;
    if (version === 0 && prog.length !== 20 && prog.length !== 32) return null;
    if (version === 0 && d.encoding !== "bech32" || version !== 0 && d.encoding !== "bech32m") return null;
    return { hrp: d.hrp, version, program: new Uint8Array(prog) };
  }
  function bech32DecodePlain(s) {
    const d = bech32DecodeRaw(s);
    if (!d || d.encoding !== "bech32") return null;
    const bytes = convertBits(d.data, 5, 8, false);
    if (!bytes) return null;
    return { hrp: d.hrp, bytes: new Uint8Array(bytes) };
  }
  function bech32EncodePlain(hrp, bytes) {
    const data = convertBits(Array.from(bytes), 8, 5, true);
    const pm = polymod(hrpExpand(hrp).concat(data, [0, 0, 0, 0, 0, 0])) ^ 1;
    let out = hrp + "1";
    for (const v of data) out += CHARSET[v];
    for (let i = 0; i < 6; i++) out += CHARSET[pm >>> 5 * (5 - i) & 31];
    return out;
  }

  // src/crypto/blake2b.ts
  var IV = [
    0x6a09e667f3bcc908n,
    0xbb67ae8584caa73bn,
    0x3c6ef372fe94f82bn,
    0xa54ff53a5f1d36f1n,
    0x510e527fade682d1n,
    0x9b05688c2b3e6c1fn,
    0x1f83d9abfb41bd6bn,
    0x5be0cd19137e2179n
  ];
  var SIGMA = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3]
  ];
  var M642 = (1n << 64n) - 1n;
  var rotr = (x, n) => (x >> n | x << 64n - n) & M642;
  function blake2b(msg, outLen = 64) {
    const h = IV.slice();
    h[0] ^= 0x01010000n ^ BigInt(outLen);
    const padded = new Uint8Array(Math.max(128, Math.ceil(msg.length / 128) * 128));
    padded.set(msg);
    const dv = new DataView(padded.buffer);
    for (let off = 0; off < padded.length; off += 128) {
      const last = off + 128 >= padded.length;
      const t = BigInt(last ? msg.length : off + 128);
      const m = [];
      for (let i = 0; i < 16; i++) m.push(dv.getBigUint64(off + 8 * i, true));
      const v = h.concat(IV);
      v[12] ^= t & M642;
      v[13] ^= t >> 64n;
      if (last) v[14] = ~v[14] & M642;
      const G2 = (a, b, c, d, x, y) => {
        v[a] = v[a] + v[b] + x & M642;
        v[d] = rotr(v[d] ^ v[a], 32n);
        v[c] = v[c] + v[d] & M642;
        v[b] = rotr(v[b] ^ v[c], 24n);
        v[a] = v[a] + v[b] + y & M642;
        v[d] = rotr(v[d] ^ v[a], 16n);
        v[c] = v[c] + v[d] & M642;
        v[b] = rotr(v[b] ^ v[c], 63n);
      };
      for (let r = 0; r < 12; r++) {
        const s = SIGMA[r];
        G2(0, 4, 8, 12, m[s[0]], m[s[1]]);
        G2(1, 5, 9, 13, m[s[2]], m[s[3]]);
        G2(2, 6, 10, 14, m[s[4]], m[s[5]]);
        G2(3, 7, 11, 15, m[s[6]], m[s[7]]);
        G2(0, 5, 10, 15, m[s[8]], m[s[9]]);
        G2(1, 6, 11, 12, m[s[10]], m[s[11]]);
        G2(2, 7, 8, 13, m[s[12]], m[s[13]]);
        G2(3, 4, 9, 14, m[s[14]], m[s[15]]);
      }
      for (let i = 0; i < 8; i++) h[i] ^= v[i] ^ v[i + 8];
    }
    const out = new Uint8Array(outLen);
    for (let i = 0; i < outLen; i++) out[i] = Number(h[i >> 3] >> BigInt(8 * (i & 7)) & 0xffn);
    return out;
  }

  // src/util/bytes.ts
  function hexToBytes(hex) {
    const h = hex.startsWith("0x") || hex.startsWith("0X") ? hex.slice(2) : hex;
    if (h.length % 2 !== 0) throw new Error("hex must have an even length");
    const out = new Uint8Array(h.length / 2);
    for (let i = 0; i < out.length; i++) {
      const v = parseInt(h.slice(2 * i, 2 * i + 2), 16);
      if (Number.isNaN(v) || !/^[0-9a-fA-F]{2}$/.test(h.slice(2 * i, 2 * i + 2))) throw new Error("not valid hex");
      out[i] = v;
    }
    return out;
  }
  function isHex(s, length) {
    return /^[0-9a-fA-F]*$/.test(s) && s.length % 2 === 0 && (length === void 0 || s.length === length);
  }
  var HEX = "0123456789abcdef";
  function bytesToHex(b) {
    let s = "";
    for (let i = 0; i < b.length; i++) s += HEX[b[i] >> 4] + HEX[b[i] & 15];
    return s;
  }
  function utf8(s) {
    if (/\p{Surrogate}/u.test(s)) throw new Error("a text holds half of a surrogate pair: it has no UTF-8 form");
    return new TextEncoder().encode(s);
  }
  function fromUtf8(b) {
    return new TextDecoder().decode(b);
  }
  var concat = (...parts) => joined(parts);
  function joined(parts) {
    let n = 0;
    for (const p of parts) n += p.length;
    const out = new Uint8Array(n);
    let o = 0;
    for (const p of parts) {
      out.set(p, o);
      o += p.length;
    }
    return out;
  }
  function fits(v, most) {
    if (!Number.isInteger(v) || v < 0 || v > most) throw new RangeError(`${v} does not fit an unsigned number of ${most === 255 ? 1 : most === 65535 ? 2 : 4} bytes`);
    return v;
  }
  var ByteWriter = class {
    constructor() {
      __publicField(this, "parts", []);
    }
    bytes(b) {
      this.parts.push(b);
      return this;
    }
    u8(v) {
      this.parts.push(new Uint8Array([fits(v, 255)]));
      return this;
    }
    u16(v) {
      fits(v, 65535);
      this.parts.push(new Uint8Array([v & 255, v >>> 8 & 255]));
      return this;
    }
    u32(v) {
      fits(v, 4294967295);
      const b = new Uint8Array(4);
      new DataView(b.buffer).setUint32(0, v >>> 0, true);
      this.parts.push(b);
      return this;
    }
    /** int64 or uint64 as 8 little-endian bytes (two's complement for negatives). */
    i64(v) {
      const b = new Uint8Array(8), n = BigInt(v);
      if (n < -(1n << 63n) || n >= 1n << 64n) throw new RangeError(`${n} does not fit a number of 8 bytes`);
      new DataView(b.buffer).setBigUint64(0, BigInt.asUintN(64, n), true);
      this.parts.push(b);
      return this;
    }
    finish() {
      return joined(this.parts);
    }
  };
  function readI64LE(b, off) {
    return new DataView(b.buffer, b.byteOffset, b.byteLength).getBigInt64(off, true);
  }

  // src/util/ss58.ts
  function ss58Decode(s) {
    const raw = base58Decode(s);
    if (!raw) return null;
    let prefixLen, prefix;
    if (raw.length >= 35 && raw[0] < 64) {
      prefixLen = 1;
      prefix = raw[0];
    } else if (raw.length >= 36 && raw[0] >= 64 && raw[0] < 128) {
      prefixLen = 2;
      prefix = (raw[0] & 63) << 2 | raw[1] >> 6 | (raw[1] & 63) << 8;
    } else return null;
    const bodyLen = raw.length - 2;
    if (bodyLen - prefixLen !== 32) return null;
    const sum = blake2b(concat(utf8("SS58PRE"), raw.slice(0, bodyLen)), 64);
    if (sum[0] !== raw[bodyLen] || sum[1] !== raw[bodyLen + 1]) return null;
    return { prefix, accountId: raw.slice(prefixLen, bodyLen) };
  }

  // src/util/text.ts
  var WS = "\\t\\n\\v\\f\\r\\x1c-\\x1f \\x85\\xa0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000";
  var ANY = new RegExp(`[${WS}]`, "g");
  var ONE = new RegExp(`[${WS}]`);
  var RUNS = new RegExp(`[${WS}]+`);
  function trimmed(text2, blank) {
    let from = 0, to = text2.length;
    while (from < to && blank(text2[from])) from++;
    while (to > from && blank(text2[to - 1])) to--;
    return text2.slice(from, to);
  }
  var strip = (text2) => trimmed(text2, (c) => ONE.test(c));
  var stripOf = (text2, blanks) => trimmed(text2, (c) => blanks.includes(c));
  var words = (text2) => text2.split(RUNS).filter((x) => x.length > 0);
  var withoutSpace = (text2) => text2.replace(ANY, "");

  // src/address.ts
  var AccountType = {
    ZooBC: 0,
    Bitcoin: 1,
    Empty: 2,
    EstoniaEID: 3,
    Ethereum: 4,
    BitcoinP2PKH: 5,
    BitcoinP2SH: 6,
    BitcoinP2WPKH: 7,
    BitcoinP2WSH: 8,
    BitcoinTaproot: 9,
    DataSet: 10,
    Solana: 11,
    Polkadot: 12,
    Cardano: 13,
    Ripple: 14,
    Tron: 15,
    Tezos: 16,
    /** A node's own account on a chain with typed node keys (node-key.ts). */
    Node: 17,
    /** An account that signs with Ed25519 and ML-DSA-44 (addresses.md 2a); these tools pay it, and do not sign for it. */
    Quantum: 18
  };
  var TYPE_NAMES = {
    0: "ZooBC",
    1: "Bitcoin",
    3: "Estonia eID",
    4: "Ethereum",
    5: "Bitcoin P2PKH",
    6: "Bitcoin P2SH",
    7: "Bitcoin P2WPKH",
    8: "Bitcoin P2WSH",
    9: "Bitcoin Taproot",
    10: "DataSet",
    11: "Solana",
    12: "Polkadot",
    13: "Cardano",
    14: "Ripple",
    15: "Tron",
    16: "Tezos",
    17: "Node",
    18: "Quantum"
  };
  function accountTypeName(t) {
    return TYPE_NAMES[t] ?? `type ${t}`;
  }
  var CHAIN_OF_TYPE = {
    0: "zbc",
    18: "zbc",
    10: "zbs",
    1: "btc",
    5: "btc",
    6: "btc",
    7: "btc",
    8: "btc",
    9: "btc",
    4: "eth",
    11: "sol",
    12: "dot",
    13: "ada",
    14: "xrp",
    15: "trx",
    16: "xtz"
  };
  var CHAIN_NAMES = { btc: "Bitcoin", ada: "Cardano", xrp: "Ripple", trx: "Tron", xtz: "Tezos" };
  function payloadLength(t) {
    switch (t) {
      case 1:
      case 5:
      case 6:
      case 7:
      case 14:
      case 15:
      case 16:
      case 4:
        return 20;
      case 13:
        return 28;
      default:
        return 32;
    }
  }
  function zbcChecksum(payload, prefix) {
    return sha3_256(concat(prefix === "ZBQ" ? typedAddress(AccountType.Quantum, payload) : payload, utf8(prefix))).slice(0, 3);
  }
  function encodeZbcAddress(payload, prefix = "ZBC") {
    if (payload.length !== 32) throw new Error("address payload must be 32 bytes");
    if (prefix.length !== 3) throw new Error("prefix must be 3 characters");
    const check2 = zbcChecksum(payload, prefix);
    const b32 = base32Encode(concat(payload, check2));
    let out = prefix;
    for (let i = 0; i < 7; i++) out += "_" + b32.slice(8 * i, 8 * i + 8);
    return out;
  }
  function zbcSignificant(text2) {
    return withoutSpace(text2).replace(/[-_]/g, "").toUpperCase();
  }
  function decodeZbcAddress(text2) {
    const norm = zbcSignificant(text2);
    if (norm.length < 3) return null;
    const prefix = norm.slice(0, 3);
    const body = norm.slice(3);
    if (body.length !== 56) return null;
    let raw;
    try {
      raw = base32Decode(body);
    } catch {
      return null;
    }
    if (raw.length !== 35) return null;
    const payload = raw.slice(0, 32);
    const check2 = zbcChecksum(payload, prefix);
    if (check2[0] !== raw[32] || check2[1] !== raw[33] || check2[2] !== raw[34]) return null;
    return { prefix, payload };
  }
  function isZbcAddress(text2, prefix) {
    const d = decodeZbcAddress(text2);
    return d !== null && (prefix === void 0 || d.prefix === prefix.toUpperCase());
  }
  function typed(type, payload, display, note) {
    const p = { type, payload, bytes: typedAddress(type, payload), typeName: accountTypeName(type), display };
    if (note) p.note = note;
    return p;
  }
  function typedAddress(type, payload) {
    return new ByteWriter().u32(type).bytes(payload).finish();
  }
  var CHAINS = {
    zbc: "zbc",
    zoobc: "zbc",
    btc: "btc",
    bitcoin: "btc",
    eth: "eth",
    ethereum: "eth",
    evm: "eth",
    sol: "sol",
    solana: "sol",
    dot: "dot",
    polkadot: "dot",
    substrate: "dot",
    ada: "ada",
    cardano: "ada",
    xrp: "xrp",
    ripple: "xrp",
    trx: "trx",
    tron: "trx",
    xtz: "xtz",
    tezos: "xtz",
    zbs: "zbs",
    dataset: "zbs"
  };
  function chainOf(name) {
    const n = name.toLowerCase();
    return Object.prototype.hasOwnProperty.call(CHAINS, n) ? CHAINS[n] : null;
  }
  function hexN(s, n) {
    return s.length === n && /^[0-9a-fA-F]*$/.test(s);
  }
  var has0x = (a) => a.startsWith("0x") || a.startsWith("0X");
  function zbcForm(a) {
    const d = decodeZbcAddress(a);
    if (!d) throw new Error("invalid ZooBC address checksum");
    return typed(d.prefix === "ZBS" ? AccountType.DataSet : d.prefix === "ZBQ" ? AccountType.Quantum : AccountType.ZooBC, d.payload, a);
  }
  function parseHinted(a, hint) {
    if (a === "") throw new Error("empty address");
    if (hint === "eth") {
      const h = a.length > 2 && has0x(a) ? a.slice(2) : a;
      if (!hexN(h, 40)) throw new Error("not a 20-byte Ethereum address");
      return typed(AccountType.Ethereum, hexToBytes(h), a);
    }
    if (hint === "sol") {
      const d = base58Decode(a);
      if (!d || d.length !== 32) throw new Error("not a 32-byte Solana address");
      return typed(AccountType.Solana, d, a);
    }
    if (hint === "dot") {
      const ss = ss58Decode(a);
      if (!ss) throw new Error("not a valid SS58 address");
      return typed(AccountType.Polkadot, ss.accountId, a);
    }
    if (hint === "zbc" || hint === "zbs") return zbcForm(a);
    const p = parseAuto(a);
    if (hint && CHAIN_OF_TYPE[p.type] !== hint) throw new Error(`not a ${CHAIN_NAMES[hint]} address: it reads as ${accountTypeName(p.type)}`);
    return p;
  }
  function looksZbc(a) {
    if (a.length > 4 && (a[3] === "_" || a[3] === "-")) return true;
    const n = zbcSignificant(a);
    return n.length === 59 && (n.startsWith("ZBC") || n.startsWith("ZBQ") || n.startsWith("ZBS")) && /^[A-Z2-7]+$/.test(n.slice(3));
  }
  function bech32Bitcoin(a) {
    const d = segwitDecode(a);
    if (!d) throw new Error("invalid Bitcoin bech32 address");
    if (d.version === 0 && d.program.length === 20) return typed(AccountType.BitcoinP2WPKH, d.program, a);
    if (d.version === 0 && d.program.length === 32) return typed(AccountType.BitcoinP2WSH, d.program, a);
    if (d.version === 1 && d.program.length === 32) return typed(AccountType.BitcoinTaproot, d.program, a);
    throw new Error("unsupported Bitcoin witness program");
  }
  function base58Bitcoin(a) {
    const raw = base58Decode(a);
    if (raw && raw.length === 25) {
      const body = base58CheckDecode(a);
      if (body && body.length === 21) {
        if (body[0] === 0) return typed(AccountType.BitcoinP2PKH, body.slice(1), a);
        if (body[0] === 5) return typed(AccountType.BitcoinP2SH, body.slice(1), a);
      }
    }
    return null;
  }
  function cardanoEnterprise(keyHash) {
    return bech32EncodePlain("addr", concat(Uint8Array.of(97), keyHash));
  }
  function cardano(a) {
    const d = bech32DecodePlain(a);
    if (!d || d.hrp !== "addr" || d.bytes.length === 0) throw new Error("invalid Cardano address (a typo or a wrong checksum)");
    const raw = d.bytes, kind = raw[0] >> 4, network = raw[0] & 15;
    if (network !== 1) throw new Error(`a Cardano address of another network than the main network (network id ${network})`);
    if (kind === 6 && raw.length === 29) return typed(AccountType.Cardano, raw.slice(1, 29), a);
    if ((kind === 0 || kind === 2) && raw.length === 57) {
      const shown2 = cardanoEnterprise(raw.slice(1, 29));
      return typed(AccountType.Cardano, raw.slice(1, 29), shown2, `${a} is read as the account ${shown2} (the enterprise address of its payment key)`);
    }
    if (kind === 1 || kind === 3) throw new Error("a Cardano base address whose payment part is a script: no key signs for it");
    if (kind === 4) throw new Error("a Cardano pointer address: give the base (addr1q\u2026) or enterprise (addr1v\u2026) address of the payment key");
    if (kind === 5) throw new Error("a Cardano pointer address of a script: no key signs for it");
    if (kind === 7) throw new Error("a Cardano enterprise address of a script: no key signs for it");
    if (kind === 14 || kind === 15) throw new Error("a Cardano reward (stake) address: it holds no payment key, so it names no account");
    throw new Error("invalid Cardano address (a header or a length no Cardano address has)");
  }
  var ONE_CASE = "read as a Solana key only with the chain named (--chain solana): a Solana key is written in upper and lower case letters, and this text is in one case (but for at most one letter), as a mistyped Bitcoin bech32 address is";
  function parseAuto(a) {
    const refusal = [];
    const attempt = (read) => {
      try {
        return read();
      } catch (e) {
        refusal.push(e.message);
        return null;
      }
    };
    if (a.length === 42 && has0x(a) && hexN(a.slice(2), 40)) return typed(AccountType.Ethereum, hexToBytes(a.slice(2)), a);
    if (looksZbc(a)) return zbcForm(a);
    if (/^(bc1|tb1|bcrt1)/i.test(a)) {
      const p = attempt(() => bech32Bitcoin(a));
      if (p) return p;
    }
    if ((a[0] === "1" || a[0] === "3") && a.length >= 26 && a.length <= 35) {
      const p = base58Bitcoin(a);
      if (p) return p;
    }
    const low = a.slice(0, 11).toLowerCase();
    const decided = a.length > 5 && (a.startsWith("addr1") || a.startsWith("ADDR1"));
    let cardanoNote = "";
    if (low.startsWith("addr_test1")) cardanoNote = "a Cardano testnet address: the account is the main network's addr1\u2026 address of the same key";
    else if (low.startsWith("stake1") || low.startsWith("stake_test1")) cardanoNote = "a Cardano reward (stake) address: it holds no payment key, so it names no account";
    else if (!decided && a.length > 5 && low.startsWith("addr1")) cardanoNote = "invalid Cardano address (a typo or a wrong checksum)";
    if (decided) {
      const p = attempt(() => cardano(a));
      if (p) return p;
    }
    if (a[0] === "T" && a.length === 34) {
      const body = base58CheckDecode(a);
      if (body && body.length === 21 && body[0] === 65) return typed(AccountType.Tron, body.slice(1), a);
      refusal.push("invalid Tron address");
    }
    if (a[0] === "r" && a.length >= 25 && a.length <= 35) {
      const body = base58CheckDecode(a, RIPPLE_ALPHABET);
      if (body && body.length === 21 && body[0] === 0) return typed(AccountType.Ripple, body.slice(1), a);
      refusal.push("invalid Ripple address");
    }
    if (a.startsWith("tz1")) {
      const body = base58CheckDecode(a);
      if (body && body.length === 23 && body[0] === 6 && body[1] === 161 && body[2] === 159) return typed(AccountType.Tezos, body.slice(3), a);
      refusal.push("invalid Tezos address");
    }
    const ss = ss58Decode(a);
    if (ss && ss.accountId.length === 32) return typed(AccountType.Polkadot, ss.accountId, a);
    if (refusal.length === 0 && a.length >= 32 && a.length <= 44) {
      const d = base58Decode(a);
      if (d && d.length === 32) {
        const lower = (a.match(/[a-z]/g) ?? []).length, upper = (a.match(/[A-Z]/g) ?? []).length;
        if (Math.min(lower, upper) > 1) return typed(AccountType.Solana, d, a);
        refusal.push(ONE_CASE);
      }
    }
    if (refusal.length === 0 && hexN(a, 64)) return typed(AccountType.ZooBC, hexToBytes(a), a);
    if (refusal.length > 0) throw new Error(refusal.join("; "));
    const raw = base58Decode(a);
    if (raw && raw.length > 40 && raw[0] === 130 && raw[1] === 216 && raw[2] === 24)
      throw new Error("a Cardano Byron (legacy) address: give the Shelley address (addr1\u2026) of the account");
    if (cardanoNote) throw new Error(cardanoNote);
    throw new Error("unrecognised address. Supported: ZooBC (ZBC_/ZBQ_/ZBS_), Bitcoin, Ethereum, Solana, Polkadot, Cardano, Ripple, Tron, Tezos. Use --chain to force one.");
  }
  function eip55Fails(digits) {
    if (!(/[a-f]/.test(digits) && /[A-F]/.test(digits))) return false;
    const h = bytesToHex(keccak256(utf8(digits.toLowerCase())));
    for (let i = 0; i < digits.length; i++) {
      const c = digits[i];
      if (/[a-fA-F]/.test(c) && parseInt(h[i], 16) >= 8 !== /[A-F]/.test(c)) return true;
    }
    return false;
  }
  function parseAddress(input, chain = "") {
    const a = stripOf(input, " 	\r\n");
    const hint = chain ? chainOf(chain) : null;
    const zoobcHint = hint === "zbc" || hint === "zbs";
    if ((hint === null || zoobcHint) && looksZbc(a)) {
      const prefix = zbcSignificant(a).slice(0, 3);
      if (prefix === "ZTX") throw new Error("ZTX_ is a transaction id, not an account");
      if (prefix === "ZBG") throw new Error("ZBG_ is a gateway's machine key, not an account: pay its owner's ZBC_ address");
      if (prefix === "ZBR") throw new Error("ZBR_ is a relay's machine key, not an account: pay its owner's ZBC_ address");
      if (prefix !== "ZBC" && prefix !== "ZBQ" && prefix !== "ZBS" && prefix !== "ZNK")
        throw new Error(`the prefix ${prefix}_ names no account (accounts are ZBC_ and ZBQ_, datasets ZBS_, node keys ZNK_)`);
      if (prefix === "ZNK") {
        const p = parseHinted(a, hint);
        return p.type === AccountType.ZooBC ? typed(AccountType.Node, p.payload, a) : p;
      }
    }
    if (hexN(a, 64)) {
      if (hint === "zbc") return typed(AccountType.ZooBC, hexToBytes(a), a);
      if (hint === null) throw new Error("64 hex characters are a key or a hash, not an address: write the ZBC_ form, or say the chain is ZooBC to pay the account of that key");
    }
    if ((hint === null || hint === "eth") && a.length === 42 && has0x(a) && hexN(a.slice(2), 40) && eip55Fails(a.slice(2)))
      throw new Error("the Ethereum address is in mixed case, so it carries an EIP-55 checksum, and the checksum does not match: a character is wrong");
    return parseHinted(a, hint);
  }
  var NODE_NAME = "this is a node's name, not an account: name its owner's ZBC_ account";
  var NODE_RECEIVES_NOTHING = "a node's own account (type 17) receives nothing: name its owner's account";
  var NODE_APPROVES_NO_ESCROW = "a node's own account (type 17) approves no escrow";
  var ROLES = {
    recipient: NODE_RECEIVES_NOTHING,
    new_recipient: NODE_RECEIVES_NOTHING,
    receiver: NODE_RECEIVES_NOTHING,
    proposed_sender: NODE_RECEIVES_NOTHING,
    approver: NODE_APPROVES_NO_ESCROW
  };
  var NodeAccountError = class extends Error {
    constructor(message) {
      super(message);
      this.name = "NodeAccountError";
    }
  };
  var isNodeName = (text2) => zbcSignificant(text2).startsWith("ZNK");
  function isNodeAccount(account) {
    return account.length >= 4 && account[0] === AccountType.Node && account[1] === 0 && account[2] === 0 && account[3] === 0;
  }
  function parseAccount(input, chain = "", role = "") {
    const words2 = Object.prototype.hasOwnProperty.call(ROLES, role) ? ROLES[role] : NODE_NAME;
    if (isNodeName(input)) throw new NodeAccountError(words2);
    const p = parseAddress(input, chain);
    if (p.type === AccountType.Node) throw new NodeAccountError(words2);
    return p;
  }
  function parseKey32(input) {
    if (input.length === 66 && input[3] === "_") {
      const prefix = input.slice(0, 3).toUpperCase();
      if (!["ZNK", "ZBG", "ZBR"].includes(prefix)) throw new Error(`a registry key is a ZNK_, ZBG_ or ZBR_ address or 64 hex characters, not a ${prefix}_ address`);
      const d = decodeZbcAddress(input);
      if (!d) throw new Error("invalid address checksum");
      return d.payload;
    }
    const h = has0x(input) ? input.slice(2) : input;
    if (!hexN(h, 64)) throw new Error("key must be a 64-hex string or a ZNK_/ZBG_/ZBR_ address");
    return hexToBytes(h);
  }

  // src/crypto/ed25519.ts
  var P = (1n << 255n) - 19n;
  var L = (1n << 252n) + 27742317777372353535851937790883648493n;
  var D = -121665n * inv(121666n) % P;
  var I = pow(2n, (P - 1n) / 4n);
  var GY = 4n * inv(5n) % P;
  var GX = recoverX(GY, 0n);
  function mod(a) {
    const r = a % P;
    return r < 0n ? r + P : r;
  }
  function pow(b, e) {
    let r = 1n;
    b = mod(b);
    while (e > 0n) {
      if (e & 1n) r = r * b % P;
      b = b * b % P;
      e >>= 1n;
    }
    return r;
  }
  function inv(a) {
    return pow(a, P - 2n);
  }
  function recoverX(y, sign2) {
    const y2 = y * y % P;
    const u = mod(y2 - 1n), v = mod(D * y2 + 1n);
    let x = pow(u * inv(v), (P + 3n) / 8n);
    if (mod(v * x * x - u) !== 0n) x = x * I % P;
    if (mod(v * x * x - u) !== 0n) throw new Error("not a point on the curve");
    if (x === 0n && sign2 === 1n) throw new Error("non-canonical point");
    if ((x & 1n) !== sign2) x = P - x;
    return x;
  }
  var ZERO = [0n, 1n, 1n, 0n];
  var G = [GX, GY, 1n, GX * GY % P];
  function add(p, q) {
    const [X1, Y1, Z1, T1] = p, [X2, Y2, Z2, T2] = q;
    const A = mod((Y1 - X1) * (Y2 - X2)), B = mod((Y1 + X1) * (Y2 + X2));
    const C = mod(2n * T1 * T2 * D), Dd = mod(2n * Z1 * Z2);
    const E = B - A, F = Dd - C, Gg = Dd + C, H = B + A;
    return [mod(E * F), mod(Gg * H), mod(F * Gg), mod(E * H)];
  }
  function dbl(p) {
    return add(p, p);
  }
  function mul(p, s) {
    let r = ZERO, q = p;
    for (let i = 0; i < 256; i++) {
      const bit = s >> BigInt(i) & 1n;
      const sum = add(r, q);
      r = bit === 1n ? sum : r;
      q = dbl(q);
    }
    return r;
  }
  function encode(p) {
    const zi = inv(p[2]);
    const x = p[0] * zi % P, y = p[1] * zi % P;
    const out = new Uint8Array(32);
    let v = y | (x & 1n) << 255n;
    for (let i = 0; i < 32; i++) {
      out[i] = Number(v & 0xffn);
      v >>= 8n;
    }
    return out;
  }
  function decode(b) {
    if (b.length !== 32) throw new Error("point must be 32 bytes");
    let y = 0n;
    for (let i = 31; i >= 0; i--) y = y << 8n | BigInt(b[i]);
    const sign2 = y >> 255n;
    y &= (1n << 255n) - 1n;
    if (y >= P) throw new Error("non-canonical point");
    const x = recoverX(y, sign2);
    return [x, y, 1n, x * y % P];
  }
  function leToBig(b) {
    let v = 0n;
    for (let i = b.length - 1; i >= 0; i--) v = v << 8n | BigInt(b[i]);
    return v;
  }
  function bigToLe(v, n) {
    const o = new Uint8Array(n);
    for (let i = 0; i < n; i++) {
      o[i] = Number(v & 0xffn);
      v >>= 8n;
    }
    return o;
  }
  function clamp(h) {
    const k = h.slice(0, 32);
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
    return leToBig(k);
  }
  function publicKeyFromSeed(seed) {
    if (seed.length !== 32) throw new Error("seed must be 32 bytes");
    return encode(mul(G, clamp(sha512(seed))));
  }
  function sign(msg, seed) {
    if (seed.length !== 32) throw new Error("seed must be 32 bytes");
    const h = sha512(seed);
    const a = clamp(h);
    const prefix = h.slice(32);
    const A = encode(mul(G, a));
    const r = leToBig(sha512(concat(prefix, msg))) % L;
    const R = encode(mul(G, r));
    const k = leToBig(sha512(concat(R, A, msg))) % L;
    const S = (r + k * a) % L;
    return concat(R, bigToLe(S, 32));
  }
  var SMALL_ORDER = [
    "0100000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000080",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"
  ];
  var HEXD = "0123456789abcdef";
  function maskedHex(point) {
    let s = "";
    for (let i = 0; i < 32; i++) {
      const b = i === 31 ? point[i] & 127 : point[i];
      s += HEXD[b >> 4] + HEXD[b & 15];
    }
    return s;
  }
  var SMALL_ORDER_MASKED = new Set(SMALL_ORDER.map((h) => h.slice(0, 62) + HEXD[parseInt(h[62], 16) & 7] + h[63]));
  function hasSmallOrder(point) {
    return point.length === 32 && SMALL_ORDER_MASKED.has(maskedHex(point));
  }
  function verify(msg, sig, publicKey) {
    try {
      if (sig.length !== 64 || publicKey.length !== 32 || hasSmallOrder(publicKey) || hasSmallOrder(sig.subarray(0, 32))) return false;
      const A = decode(publicKey);
      const R = decode(sig.slice(0, 32));
      const S = leToBig(sig.slice(32));
      if (S >= L) return false;
      const k = leToBig(sha512(concat(sig.slice(0, 32), publicKey, msg))) % L;
      const lhs = encode(mul(G, S));
      const rhs = encode(add(R, mul(A, k)));
      let d = 0;
      for (let i = 0; i < 32; i++) d |= lhs[i] ^ rhs[i];
      return d === 0;
    } catch {
      return false;
    }
  }

  // src/util/bip39-words.ts
  var BIP39_WORDS = [
    "abandon",
    "ability",
    "able",
    "about",
    "above",
    "absent",
    "absorb",
    "abstract",
    "absurd",
    "abuse",
    "access",
    "accident",
    "account",
    "accuse",
    "achieve",
    "acid",
    "acoustic",
    "acquire",
    "across",
    "act",
    "action",
    "actor",
    "actress",
    "actual",
    "adapt",
    "add",
    "addict",
    "address",
    "adjust",
    "admit",
    "adult",
    "advance",
    "advice",
    "aerobic",
    "affair",
    "afford",
    "afraid",
    "again",
    "age",
    "agent",
    "agree",
    "ahead",
    "aim",
    "air",
    "airport",
    "aisle",
    "alarm",
    "album",
    "alcohol",
    "alert",
    "alien",
    "all",
    "alley",
    "allow",
    "almost",
    "alone",
    "alpha",
    "already",
    "also",
    "alter",
    "always",
    "amateur",
    "amazing",
    "among",
    "amount",
    "amused",
    "analyst",
    "anchor",
    "ancient",
    "anger",
    "angle",
    "angry",
    "animal",
    "ankle",
    "announce",
    "annual",
    "another",
    "answer",
    "antenna",
    "antique",
    "anxiety",
    "any",
    "apart",
    "apology",
    "appear",
    "apple",
    "approve",
    "april",
    "arch",
    "arctic",
    "area",
    "arena",
    "argue",
    "arm",
    "armed",
    "armor",
    "army",
    "around",
    "arrange",
    "arrest",
    "arrive",
    "arrow",
    "art",
    "artefact",
    "artist",
    "artwork",
    "ask",
    "aspect",
    "assault",
    "asset",
    "assist",
    "assume",
    "asthma",
    "athlete",
    "atom",
    "attack",
    "attend",
    "attitude",
    "attract",
    "auction",
    "audit",
    "august",
    "aunt",
    "author",
    "auto",
    "autumn",
    "average",
    "avocado",
    "avoid",
    "awake",
    "aware",
    "away",
    "awesome",
    "awful",
    "awkward",
    "axis",
    "baby",
    "bachelor",
    "bacon",
    "badge",
    "bag",
    "balance",
    "balcony",
    "ball",
    "bamboo",
    "banana",
    "banner",
    "bar",
    "barely",
    "bargain",
    "barrel",
    "base",
    "basic",
    "basket",
    "battle",
    "beach",
    "bean",
    "beauty",
    "because",
    "become",
    "beef",
    "before",
    "begin",
    "behave",
    "behind",
    "believe",
    "below",
    "belt",
    "bench",
    "benefit",
    "best",
    "betray",
    "better",
    "between",
    "beyond",
    "bicycle",
    "bid",
    "bike",
    "bind",
    "biology",
    "bird",
    "birth",
    "bitter",
    "black",
    "blade",
    "blame",
    "blanket",
    "blast",
    "bleak",
    "bless",
    "blind",
    "blood",
    "blossom",
    "blouse",
    "blue",
    "blur",
    "blush",
    "board",
    "boat",
    "body",
    "boil",
    "bomb",
    "bone",
    "bonus",
    "book",
    "boost",
    "border",
    "boring",
    "borrow",
    "boss",
    "bottom",
    "bounce",
    "box",
    "boy",
    "bracket",
    "brain",
    "brand",
    "brass",
    "brave",
    "bread",
    "breeze",
    "brick",
    "bridge",
    "brief",
    "bright",
    "bring",
    "brisk",
    "broccoli",
    "broken",
    "bronze",
    "broom",
    "brother",
    "brown",
    "brush",
    "bubble",
    "buddy",
    "budget",
    "buffalo",
    "build",
    "bulb",
    "bulk",
    "bullet",
    "bundle",
    "bunker",
    "burden",
    "burger",
    "burst",
    "bus",
    "business",
    "busy",
    "butter",
    "buyer",
    "buzz",
    "cabbage",
    "cabin",
    "cable",
    "cactus",
    "cage",
    "cake",
    "call",
    "calm",
    "camera",
    "camp",
    "can",
    "canal",
    "cancel",
    "candy",
    "cannon",
    "canoe",
    "canvas",
    "canyon",
    "capable",
    "capital",
    "captain",
    "car",
    "carbon",
    "card",
    "cargo",
    "carpet",
    "carry",
    "cart",
    "case",
    "cash",
    "casino",
    "castle",
    "casual",
    "cat",
    "catalog",
    "catch",
    "category",
    "cattle",
    "caught",
    "cause",
    "caution",
    "cave",
    "ceiling",
    "celery",
    "cement",
    "census",
    "century",
    "cereal",
    "certain",
    "chair",
    "chalk",
    "champion",
    "change",
    "chaos",
    "chapter",
    "charge",
    "chase",
    "chat",
    "cheap",
    "check",
    "cheese",
    "chef",
    "cherry",
    "chest",
    "chicken",
    "chief",
    "child",
    "chimney",
    "choice",
    "choose",
    "chronic",
    "chuckle",
    "chunk",
    "churn",
    "cigar",
    "cinnamon",
    "circle",
    "citizen",
    "city",
    "civil",
    "claim",
    "clap",
    "clarify",
    "claw",
    "clay",
    "clean",
    "clerk",
    "clever",
    "click",
    "client",
    "cliff",
    "climb",
    "clinic",
    "clip",
    "clock",
    "clog",
    "close",
    "cloth",
    "cloud",
    "clown",
    "club",
    "clump",
    "cluster",
    "clutch",
    "coach",
    "coast",
    "coconut",
    "code",
    "coffee",
    "coil",
    "coin",
    "collect",
    "color",
    "column",
    "combine",
    "come",
    "comfort",
    "comic",
    "common",
    "company",
    "concert",
    "conduct",
    "confirm",
    "congress",
    "connect",
    "consider",
    "control",
    "convince",
    "cook",
    "cool",
    "copper",
    "copy",
    "coral",
    "core",
    "corn",
    "correct",
    "cost",
    "cotton",
    "couch",
    "country",
    "couple",
    "course",
    "cousin",
    "cover",
    "coyote",
    "crack",
    "cradle",
    "craft",
    "cram",
    "crane",
    "crash",
    "crater",
    "crawl",
    "crazy",
    "cream",
    "credit",
    "creek",
    "crew",
    "cricket",
    "crime",
    "crisp",
    "critic",
    "crop",
    "cross",
    "crouch",
    "crowd",
    "crucial",
    "cruel",
    "cruise",
    "crumble",
    "crunch",
    "crush",
    "cry",
    "crystal",
    "cube",
    "culture",
    "cup",
    "cupboard",
    "curious",
    "current",
    "curtain",
    "curve",
    "cushion",
    "custom",
    "cute",
    "cycle",
    "dad",
    "damage",
    "damp",
    "dance",
    "danger",
    "daring",
    "dash",
    "daughter",
    "dawn",
    "day",
    "deal",
    "debate",
    "debris",
    "decade",
    "december",
    "decide",
    "decline",
    "decorate",
    "decrease",
    "deer",
    "defense",
    "define",
    "defy",
    "degree",
    "delay",
    "deliver",
    "demand",
    "demise",
    "denial",
    "dentist",
    "deny",
    "depart",
    "depend",
    "deposit",
    "depth",
    "deputy",
    "derive",
    "describe",
    "desert",
    "design",
    "desk",
    "despair",
    "destroy",
    "detail",
    "detect",
    "develop",
    "device",
    "devote",
    "diagram",
    "dial",
    "diamond",
    "diary",
    "dice",
    "diesel",
    "diet",
    "differ",
    "digital",
    "dignity",
    "dilemma",
    "dinner",
    "dinosaur",
    "direct",
    "dirt",
    "disagree",
    "discover",
    "disease",
    "dish",
    "dismiss",
    "disorder",
    "display",
    "distance",
    "divert",
    "divide",
    "divorce",
    "dizzy",
    "doctor",
    "document",
    "dog",
    "doll",
    "dolphin",
    "domain",
    "donate",
    "donkey",
    "donor",
    "door",
    "dose",
    "double",
    "dove",
    "draft",
    "dragon",
    "drama",
    "drastic",
    "draw",
    "dream",
    "dress",
    "drift",
    "drill",
    "drink",
    "drip",
    "drive",
    "drop",
    "drum",
    "dry",
    "duck",
    "dumb",
    "dune",
    "during",
    "dust",
    "dutch",
    "duty",
    "dwarf",
    "dynamic",
    "eager",
    "eagle",
    "early",
    "earn",
    "earth",
    "easily",
    "east",
    "easy",
    "echo",
    "ecology",
    "economy",
    "edge",
    "edit",
    "educate",
    "effort",
    "egg",
    "eight",
    "either",
    "elbow",
    "elder",
    "electric",
    "elegant",
    "element",
    "elephant",
    "elevator",
    "elite",
    "else",
    "embark",
    "embody",
    "embrace",
    "emerge",
    "emotion",
    "employ",
    "empower",
    "empty",
    "enable",
    "enact",
    "end",
    "endless",
    "endorse",
    "enemy",
    "energy",
    "enforce",
    "engage",
    "engine",
    "enhance",
    "enjoy",
    "enlist",
    "enough",
    "enrich",
    "enroll",
    "ensure",
    "enter",
    "entire",
    "entry",
    "envelope",
    "episode",
    "equal",
    "equip",
    "era",
    "erase",
    "erode",
    "erosion",
    "error",
    "erupt",
    "escape",
    "essay",
    "essence",
    "estate",
    "eternal",
    "ethics",
    "evidence",
    "evil",
    "evoke",
    "evolve",
    "exact",
    "example",
    "excess",
    "exchange",
    "excite",
    "exclude",
    "excuse",
    "execute",
    "exercise",
    "exhaust",
    "exhibit",
    "exile",
    "exist",
    "exit",
    "exotic",
    "expand",
    "expect",
    "expire",
    "explain",
    "expose",
    "express",
    "extend",
    "extra",
    "eye",
    "eyebrow",
    "fabric",
    "face",
    "faculty",
    "fade",
    "faint",
    "faith",
    "fall",
    "false",
    "fame",
    "family",
    "famous",
    "fan",
    "fancy",
    "fantasy",
    "farm",
    "fashion",
    "fat",
    "fatal",
    "father",
    "fatigue",
    "fault",
    "favorite",
    "feature",
    "february",
    "federal",
    "fee",
    "feed",
    "feel",
    "female",
    "fence",
    "festival",
    "fetch",
    "fever",
    "few",
    "fiber",
    "fiction",
    "field",
    "figure",
    "file",
    "film",
    "filter",
    "final",
    "find",
    "fine",
    "finger",
    "finish",
    "fire",
    "firm",
    "first",
    "fiscal",
    "fish",
    "fit",
    "fitness",
    "fix",
    "flag",
    "flame",
    "flash",
    "flat",
    "flavor",
    "flee",
    "flight",
    "flip",
    "float",
    "flock",
    "floor",
    "flower",
    "fluid",
    "flush",
    "fly",
    "foam",
    "focus",
    "fog",
    "foil",
    "fold",
    "follow",
    "food",
    "foot",
    "force",
    "forest",
    "forget",
    "fork",
    "fortune",
    "forum",
    "forward",
    "fossil",
    "foster",
    "found",
    "fox",
    "fragile",
    "frame",
    "frequent",
    "fresh",
    "friend",
    "fringe",
    "frog",
    "front",
    "frost",
    "frown",
    "frozen",
    "fruit",
    "fuel",
    "fun",
    "funny",
    "furnace",
    "fury",
    "future",
    "gadget",
    "gain",
    "galaxy",
    "gallery",
    "app",
    "gap",
    "garage",
    "garbage",
    "garden",
    "garlic",
    "garment",
    "gas",
    "gasp",
    "gate",
    "gather",
    "gauge",
    "gaze",
    "general",
    "genius",
    "genre",
    "gentle",
    "genuine",
    "gesture",
    "ghost",
    "giant",
    "gift",
    "giggle",
    "ginger",
    "giraffe",
    "girl",
    "give",
    "glad",
    "glance",
    "glare",
    "glass",
    "glide",
    "glimpse",
    "globe",
    "gloom",
    "glory",
    "glove",
    "glow",
    "glue",
    "goat",
    "goddess",
    "gold",
    "good",
    "goose",
    "gorilla",
    "gospel",
    "gossip",
    "govern",
    "gown",
    "grab",
    "grace",
    "grain",
    "grant",
    "grape",
    "grass",
    "gravity",
    "great",
    "green",
    "grid",
    "grief",
    "grit",
    "grocery",
    "group",
    "grow",
    "grunt",
    "guard",
    "guess",
    "guide",
    "guilt",
    "guitar",
    "gun",
    "gym",
    "habit",
    "hair",
    "half",
    "hammer",
    "hamster",
    "hand",
    "happy",
    "harbor",
    "hard",
    "harsh",
    "harvest",
    "hat",
    "have",
    "hawk",
    "hazard",
    "head",
    "health",
    "heart",
    "heavy",
    "hedgehog",
    "height",
    "hello",
    "helmet",
    "help",
    "hen",
    "hero",
    "hidden",
    "high",
    "hill",
    "hint",
    "hip",
    "hire",
    "history",
    "hobby",
    "hockey",
    "hold",
    "hole",
    "holiday",
    "hollow",
    "home",
    "honey",
    "hood",
    "hope",
    "horn",
    "horror",
    "horse",
    "hospital",
    "host",
    "hotel",
    "hour",
    "hover",
    "hub",
    "huge",
    "human",
    "humble",
    "humor",
    "hundred",
    "hungry",
    "hunt",
    "hurdle",
    "hurry",
    "hurt",
    "husband",
    "hybrid",
    "ice",
    "icon",
    "idea",
    "identify",
    "idle",
    "ignore",
    "ill",
    "illegal",
    "illness",
    "image",
    "imitate",
    "immense",
    "immune",
    "impact",
    "impose",
    "improve",
    "impulse",
    "inch",
    "include",
    "income",
    "increase",
    "index",
    "indicate",
    "indoor",
    "industry",
    "infant",
    "inflict",
    "inform",
    "inhale",
    "inherit",
    "initial",
    "inject",
    "injury",
    "inmate",
    "inner",
    "innocent",
    "input",
    "inquiry",
    "insane",
    "insect",
    "inside",
    "inspire",
    "install",
    "intact",
    "interest",
    "into",
    "invest",
    "invite",
    "involve",
    "iron",
    "island",
    "isolate",
    "issue",
    "item",
    "ivory",
    "jacket",
    "jaguar",
    "jar",
    "jazz",
    "jealous",
    "jeans",
    "jelly",
    "jewel",
    "job",
    "join",
    "joke",
    "journey",
    "joy",
    "judge",
    "juice",
    "jump",
    "jungle",
    "junior",
    "junk",
    "just",
    "kangaroo",
    "keen",
    "keep",
    "ketchup",
    "key",
    "kick",
    "kid",
    "kidney",
    "kind",
    "kingdom",
    "kiss",
    "kit",
    "kitchen",
    "kite",
    "kitten",
    "kiwi",
    "knee",
    "knife",
    "knock",
    "know",
    "lab",
    "label",
    "labor",
    "ladder",
    "lady",
    "lake",
    "lamp",
    "language",
    "laptop",
    "large",
    "later",
    "latin",
    "laugh",
    "laundry",
    "lava",
    "law",
    "lawn",
    "lawsuit",
    "layer",
    "lazy",
    "leader",
    "leaf",
    "learn",
    "leave",
    "lecture",
    "left",
    "leg",
    "legal",
    "legend",
    "leisure",
    "lemon",
    "lend",
    "length",
    "lens",
    "leopard",
    "lesson",
    "letter",
    "level",
    "liar",
    "liberty",
    "library",
    "license",
    "life",
    "lift",
    "light",
    "like",
    "limb",
    "limit",
    "link",
    "lion",
    "liquid",
    "list",
    "little",
    "live",
    "lizard",
    "load",
    "loan",
    "lobster",
    "local",
    "lock",
    "logic",
    "lonely",
    "long",
    "loop",
    "lottery",
    "loud",
    "lounge",
    "love",
    "loyal",
    "lucky",
    "luggage",
    "lumber",
    "lunar",
    "lunch",
    "luxury",
    "lyrics",
    "machine",
    "mad",
    "magic",
    "magnet",
    "maid",
    "mail",
    "main",
    "major",
    "make",
    "mammal",
    "man",
    "manage",
    "mandate",
    "mango",
    "mansion",
    "manual",
    "maple",
    "marble",
    "march",
    "margin",
    "marine",
    "market",
    "marriage",
    "mask",
    "mass",
    "master",
    "match",
    "material",
    "math",
    "matrix",
    "matter",
    "maximum",
    "maze",
    "meadow",
    "mean",
    "measure",
    "meat",
    "mechanic",
    "medal",
    "media",
    "melody",
    "melt",
    "member",
    "memory",
    "mention",
    "menu",
    "mercy",
    "merge",
    "merit",
    "merry",
    "mesh",
    "message",
    "metal",
    "method",
    "middle",
    "midnight",
    "milk",
    "million",
    "mimic",
    "mind",
    "minimum",
    "minor",
    "minute",
    "miracle",
    "mirror",
    "misery",
    "miss",
    "mistake",
    "mix",
    "mixed",
    "mixture",
    "mobile",
    "model",
    "modify",
    "mom",
    "moment",
    "monitor",
    "monkey",
    "monster",
    "month",
    "moon",
    "moral",
    "more",
    "morning",
    "mosquito",
    "mother",
    "motion",
    "motor",
    "mountain",
    "mouse",
    "move",
    "movie",
    "much",
    "muffin",
    "mule",
    "multiply",
    "muscle",
    "museum",
    "mushroom",
    "music",
    "must",
    "mutual",
    "myself",
    "mystery",
    "myth",
    "naive",
    "name",
    "napkin",
    "narrow",
    "nasty",
    "nation",
    "nature",
    "near",
    "neck",
    "need",
    "negative",
    "neglect",
    "neither",
    "nephew",
    "nerve",
    "nest",
    "net",
    "network",
    "neutral",
    "never",
    "news",
    "next",
    "nice",
    "night",
    "noble",
    "noise",
    "nominee",
    "noodle",
    "normal",
    "north",
    "nose",
    "notable",
    "note",
    "nothing",
    "notice",
    "novel",
    "now",
    "nuclear",
    "number",
    "nurse",
    "nut",
    "oak",
    "obey",
    "object",
    "oblige",
    "obscure",
    "observe",
    "obtain",
    "obvious",
    "occur",
    "ocean",
    "october",
    "odor",
    "off",
    "offer",
    "office",
    "often",
    "oil",
    "okay",
    "old",
    "olive",
    "olympic",
    "omit",
    "once",
    "one",
    "onion",
    "online",
    "only",
    "open",
    "opera",
    "opinion",
    "oppose",
    "option",
    "orange",
    "orbit",
    "orchard",
    "order",
    "ordinary",
    "organ",
    "orient",
    "original",
    "orphan",
    "ostrich",
    "other",
    "outdoor",
    "outer",
    "output",
    "outside",
    "oval",
    "oven",
    "over",
    "own",
    "owner",
    "oxygen",
    "oyster",
    "ozone",
    "pact",
    "paddle",
    "page",
    "pair",
    "palace",
    "palm",
    "panda",
    "panel",
    "panic",
    "panther",
    "paper",
    "parade",
    "parent",
    "park",
    "parrot",
    "party",
    "pass",
    "patch",
    "path",
    "patient",
    "patrol",
    "pattern",
    "pause",
    "pave",
    "payment",
    "peace",
    "peanut",
    "pear",
    "peasant",
    "pelican",
    "pen",
    "penalty",
    "pencil",
    "people",
    "pepper",
    "perfect",
    "permit",
    "person",
    "pet",
    "phone",
    "photo",
    "phrase",
    "physical",
    "piano",
    "picnic",
    "picture",
    "piece",
    "pig",
    "pigeon",
    "pill",
    "pilot",
    "pink",
    "pioneer",
    "pipe",
    "pistol",
    "pitch",
    "pizza",
    "place",
    "planet",
    "plastic",
    "plate",
    "play",
    "please",
    "pledge",
    "pluck",
    "plug",
    "plunge",
    "poem",
    "poet",
    "point",
    "polar",
    "pole",
    "police",
    "pond",
    "pony",
    "pool",
    "popular",
    "portion",
    "position",
    "possible",
    "post",
    "potato",
    "pottery",
    "poverty",
    "powder",
    "power",
    "practice",
    "praise",
    "predict",
    "prefer",
    "prepare",
    "present",
    "pretty",
    "prevent",
    "price",
    "pride",
    "primary",
    "print",
    "priority",
    "prison",
    "private",
    "prize",
    "problem",
    "process",
    "produce",
    "profit",
    "program",
    "project",
    "promote",
    "proof",
    "property",
    "prosper",
    "protect",
    "proud",
    "provide",
    "public",
    "pudding",
    "pull",
    "pulp",
    "pulse",
    "pumpkin",
    "punch",
    "pupil",
    "puppy",
    "purchase",
    "purity",
    "purpose",
    "purse",
    "push",
    "put",
    "puzzle",
    "pyramid",
    "quality",
    "quantum",
    "quarter",
    "question",
    "quick",
    "quit",
    "quiz",
    "quote",
    "rabbit",
    "raccoon",
    "race",
    "rack",
    "radar",
    "radio",
    "rail",
    "rain",
    "raise",
    "rally",
    "ramp",
    "ranch",
    "random",
    "range",
    "rapid",
    "rare",
    "rate",
    "rather",
    "raven",
    "raw",
    "razor",
    "ready",
    "real",
    "reason",
    "rebel",
    "rebuild",
    "recall",
    "receive",
    "recipe",
    "record",
    "recycle",
    "reduce",
    "reflect",
    "reform",
    "refuse",
    "region",
    "regret",
    "regular",
    "reject",
    "relax",
    "release",
    "relief",
    "rely",
    "remain",
    "remember",
    "remind",
    "remove",
    "render",
    "renew",
    "rent",
    "reopen",
    "repair",
    "repeat",
    "replace",
    "report",
    "require",
    "rescue",
    "resemble",
    "resist",
    "resource",
    "response",
    "result",
    "retire",
    "retreat",
    "return",
    "reunion",
    "reveal",
    "review",
    "reward",
    "rhythm",
    "rib",
    "ribbon",
    "rice",
    "rich",
    "ride",
    "ridge",
    "rifle",
    "right",
    "rigid",
    "ring",
    "riot",
    "ripple",
    "risk",
    "ritual",
    "rival",
    "river",
    "road",
    "roast",
    "robot",
    "robust",
    "rocket",
    "romance",
    "roof",
    "rookie",
    "room",
    "rose",
    "rotate",
    "rough",
    "round",
    "route",
    "royal",
    "rubber",
    "rude",
    "rug",
    "rule",
    "run",
    "runway",
    "rural",
    "sad",
    "saddle",
    "sadness",
    "safe",
    "sail",
    "salad",
    "salmon",
    "salon",
    "salt",
    "salute",
    "same",
    "sample",
    "sand",
    "satisfy",
    "satoshi",
    "sauce",
    "sausage",
    "save",
    "say",
    "scale",
    "scan",
    "scare",
    "scatter",
    "scene",
    "scheme",
    "school",
    "science",
    "scissors",
    "scorpion",
    "scout",
    "scrap",
    "screen",
    "script",
    "scrub",
    "sea",
    "search",
    "season",
    "seat",
    "second",
    "secret",
    "section",
    "security",
    "seed",
    "seek",
    "segment",
    "select",
    "sell",
    "seminar",
    "senior",
    "sense",
    "sentence",
    "series",
    "service",
    "session",
    "settle",
    "setup",
    "seven",
    "shadow",
    "shaft",
    "shallow",
    "share",
    "shed",
    "shell",
    "sheriff",
    "shield",
    "shift",
    "shine",
    "ship",
    "shiver",
    "shock",
    "shoe",
    "shoot",
    "shop",
    "short",
    "shoulder",
    "shove",
    "shrimp",
    "shrug",
    "shuffle",
    "shy",
    "sibling",
    "sick",
    "side",
    "siege",
    "sight",
    "sign",
    "silent",
    "silk",
    "silly",
    "silver",
    "similar",
    "simple",
    "since",
    "sing",
    "siren",
    "sister",
    "situate",
    "six",
    "size",
    "skate",
    "sketch",
    "ski",
    "skill",
    "skin",
    "skirt",
    "skull",
    "slab",
    "slam",
    "sleep",
    "slender",
    "slice",
    "slide",
    "slight",
    "slim",
    "slogan",
    "slot",
    "slow",
    "slush",
    "small",
    "smart",
    "smile",
    "smoke",
    "smooth",
    "snack",
    "snake",
    "snap",
    "sniff",
    "snow",
    "soap",
    "soccer",
    "social",
    "sock",
    "soda",
    "soft",
    "solar",
    "soldier",
    "solid",
    "solution",
    "solve",
    "someone",
    "song",
    "soon",
    "sorry",
    "sort",
    "soul",
    "sound",
    "soup",
    "source",
    "south",
    "space",
    "spare",
    "spatial",
    "spawn",
    "speak",
    "special",
    "speed",
    "spell",
    "spend",
    "sphere",
    "spice",
    "spider",
    "spike",
    "spin",
    "spirit",
    "split",
    "spoil",
    "sponsor",
    "spoon",
    "sport",
    "spot",
    "spray",
    "spread",
    "spring",
    "spy",
    "square",
    "squeeze",
    "squirrel",
    "stable",
    "stadium",
    "staff",
    "stage",
    "stairs",
    "stamp",
    "stand",
    "start",
    "state",
    "stay",
    "steak",
    "steel",
    "stem",
    "step",
    "stereo",
    "stick",
    "still",
    "sting",
    "stock",
    "stomach",
    "stone",
    "stool",
    "story",
    "stove",
    "strategy",
    "street",
    "strike",
    "strong",
    "struggle",
    "student",
    "stuff",
    "stumble",
    "style",
    "subject",
    "submit",
    "subway",
    "success",
    "such",
    "sudden",
    "suffer",
    "sugar",
    "suggest",
    "suit",
    "summer",
    "sun",
    "sunny",
    "sunset",
    "super",
    "supply",
    "supreme",
    "sure",
    "surface",
    "surge",
    "surprise",
    "surround",
    "survey",
    "suspect",
    "sustain",
    "swallow",
    "swamp",
    "swap",
    "swarm",
    "swear",
    "sweet",
    "swift",
    "swim",
    "swing",
    "switch",
    "sword",
    "symbol",
    "symptom",
    "syrup",
    "system",
    "table",
    "tackle",
    "tag",
    "tail",
    "talent",
    "talk",
    "tank",
    "tape",
    "target",
    "task",
    "taste",
    "tattoo",
    "taxi",
    "teach",
    "team",
    "tell",
    "ten",
    "tenant",
    "tennis",
    "tent",
    "term",
    "test",
    "text",
    "thank",
    "that",
    "theme",
    "then",
    "theory",
    "there",
    "they",
    "thing",
    "this",
    "thought",
    "three",
    "thrive",
    "throw",
    "thumb",
    "thunder",
    "ticket",
    "tide",
    "tiger",
    "tilt",
    "timber",
    "time",
    "tiny",
    "tip",
    "tired",
    "tissue",
    "title",
    "toast",
    "tobacco",
    "today",
    "toddler",
    "toe",
    "together",
    "toilet",
    "token",
    "tomato",
    "tomorrow",
    "tone",
    "tongue",
    "tonight",
    "tool",
    "tooth",
    "top",
    "topic",
    "topple",
    "torch",
    "tornado",
    "tortoise",
    "toss",
    "total",
    "tourist",
    "toward",
    "tower",
    "town",
    "toy",
    "track",
    "trade",
    "traffic",
    "tragic",
    "train",
    "transfer",
    "trap",
    "trash",
    "travel",
    "tray",
    "treat",
    "tree",
    "trend",
    "trial",
    "tribe",
    "trick",
    "trigger",
    "trim",
    "trip",
    "trophy",
    "trouble",
    "truck",
    "true",
    "truly",
    "trumpet",
    "trust",
    "truth",
    "try",
    "tube",
    "tuition",
    "tumble",
    "tuna",
    "tunnel",
    "turkey",
    "turn",
    "turtle",
    "twelve",
    "twenty",
    "twice",
    "twin",
    "twist",
    "two",
    "type",
    "typical",
    "ugly",
    "umbrella",
    "unable",
    "unaware",
    "uncle",
    "uncover",
    "under",
    "undo",
    "unfair",
    "unfold",
    "unhappy",
    "uniform",
    "unique",
    "unit",
    "universe",
    "unknown",
    "unlock",
    "until",
    "unusual",
    "unveil",
    "update",
    "upgrade",
    "uphold",
    "upon",
    "upper",
    "upset",
    "urban",
    "urge",
    "usage",
    "use",
    "used",
    "useful",
    "useless",
    "usual",
    "utility",
    "vacant",
    "vacuum",
    "vague",
    "valid",
    "valley",
    "valve",
    "van",
    "vanish",
    "vapor",
    "various",
    "vast",
    "vault",
    "vehicle",
    "velvet",
    "vendor",
    "venture",
    "venue",
    "verb",
    "verify",
    "version",
    "very",
    "vessel",
    "veteran",
    "viable",
    "vibrant",
    "vicious",
    "victory",
    "video",
    "view",
    "village",
    "vintage",
    "violin",
    "virtual",
    "virus",
    "visa",
    "visit",
    "visual",
    "vital",
    "vivid",
    "vocal",
    "voice",
    "void",
    "volcano",
    "volume",
    "vote",
    "voyage",
    "wage",
    "wagon",
    "wait",
    "walk",
    "wall",
    "walnut",
    "want",
    "warfare",
    "warm",
    "warrior",
    "wash",
    "wasp",
    "waste",
    "water",
    "wave",
    "way",
    "wealth",
    "weapon",
    "wear",
    "weasel",
    "weather",
    "web",
    "wedding",
    "weekend",
    "weird",
    "welcome",
    "west",
    "wet",
    "whale",
    "what",
    "wheat",
    "wheel",
    "when",
    "where",
    "whip",
    "whisper",
    "wide",
    "width",
    "wife",
    "wild",
    "will",
    "win",
    "window",
    "wine",
    "wing",
    "wink",
    "winner",
    "winter",
    "wire",
    "wisdom",
    "wise",
    "wish",
    "witness",
    "wolf",
    "woman",
    "wonder",
    "wood",
    "wool",
    "word",
    "work",
    "world",
    "worry",
    "worth",
    "wrap",
    "wreck",
    "wrestle",
    "wrist",
    "write",
    "wrong",
    "yard",
    "year",
    "yellow",
    "you",
    "young",
    "youth",
    "zebra",
    "zero",
    "zone",
    "zoo"
  ];

  // src/keys.ts
  function keyPairFromSeed(seed) {
    const s = typeof seed === "string" ? seedFromHex(seed) : seed;
    if (s.length !== 32) throw new Error("Private key must be 64 hex characters (32 bytes)");
    const publicKey = publicKeyFromSeed(s);
    return {
      seed: s,
      publicKey,
      address: encodeZbcAddress(publicKey, "ZBC"),
      nodeAddress: encodeZbcAddress(publicKey, "ZNK"),
      accountBytes: typedAddress(AccountType.ZooBC, publicKey)
    };
  }
  function seedFromHex(hex) {
    if (!isHex(hex, 64)) throw new Error("Private key must be 64 hex characters (32 bytes)");
    return hexToBytes(hex);
  }
  function randomSeed() {
    const s = new Uint8Array(32);
    globalThis.crypto.getRandomValues(s);
    return s;
  }
  function validateMnemonic(mnemonic) {
    const words2 = words(mnemonic);
    if (![12, 15, 18, 21, 24].includes(words2.length)) return false;
    let bits = "";
    for (const w of words2) {
      const i = BIP39_WORDS.indexOf(w);
      if (i < 0) return false;
      bits += i.toString(2).padStart(11, "0");
    }
    const cs = words2.length / 3;
    const entropy = new Uint8Array((bits.length - cs) / 8);
    for (let i = 0; i < entropy.length; i++) entropy[i] = parseInt(bits.slice(8 * i, 8 * i + 8), 2);
    const hash = sha256(entropy);
    return bits.slice(bits.length - cs) === hash[0].toString(2).padStart(8, "0").slice(0, cs);
  }
  function mnemonicFromEntropy(entropy) {
    if (entropy.length < 16 || entropy.length > 32 || entropy.length % 4 !== 0) throw new Error("entropy must be 16-32 bytes");
    let bits = "";
    for (const b of entropy) bits += b.toString(2).padStart(8, "0");
    const cs = entropy.length / 4;
    bits += sha256(entropy)[0].toString(2).padStart(8, "0").slice(0, cs);
    const words2 = [];
    for (let i = 0; i < bits.length / 11; i++) words2.push(BIP39_WORDS[parseInt(bits.slice(11 * i, 11 * i + 11), 2)]);
    return words2.join(" ");
  }
  function generateMnemonic(words2 = 24) {
    const entropy = new Uint8Array((words2 * 11 - words2 / 3) / 8);
    globalThis.crypto.getRandomValues(entropy);
    return mnemonicFromEntropy(entropy);
  }
  function mnemonicToSeed(mnemonic, passphrase = "") {
    return pbkdf2Sha512(utf8(words(mnemonic).join(" ")), utf8("mnemonic" + passphrase), 2048, 64);
  }
  function slip10Derive(path, seed) {
    if (!/^m(\/[0-9]+')+$/.test(path)) throw new Error("invalid derivation path: " + path);
    let I2 = hmacSha512(utf8("ed25519 seed"), seed);
    let key = I2.slice(0, 32), chain = I2.slice(32);
    for (const seg of path.split("/").slice(1)) {
      const index = Number(seg.slice(0, -1));
      if (index >= 2147483648) throw new Error("path index too large");
      const data = new Uint8Array(37);
      data.set(key, 1);
      new DataView(data.buffer).setUint32(33, index + 2147483648, false);
      I2 = hmacSha512(chain, data);
      key = I2.slice(0, 32);
      chain = I2.slice(32);
    }
    return key;
  }
  var ZOOBC_COIN_TYPE = 883;
  function walletAccount(mnemonic, index, passphrase = "") {
    const path = `m/44'/${ZOOBC_COIN_TYPE}'/${index}'`;
    const seed = slip10Derive(path, mnemonicToSeed(mnemonic, passphrase));
    return { ...keyPairFromSeed(seed), index, path };
  }
  var seedHex = (kp) => bytesToHex(kp.seed);
  var publicKeyHex = (kp) => bytesToHex(kp.publicKey);

  // src/message.ts
  var MESSAGE_SIGNING_SCHEME = "ZBC-MSG-v2";
  var MESSAGE_SIGNING_SCHEME_V1 = "ZBC-MSG-v1";
  var MESSAGE_SIGNING_V1_SUNSET = 1796083200;
  var TAG_V2 = utf8("ZBC-MSG-v2");
  var TAG_V1 = utf8("ZBC-MSG");
  function genesisBytes(genesis) {
    const g = typeof genesis === "string" ? isHex(genesis, 64) ? hexToBytes(genesis) : null : genesis;
    if (!g || g.length !== 32) throw new Error("ZBC-MSG-v2 binds the signature to one chain: it needs the chain's genesis hash (32 bytes, 64 hex)");
    return g;
  }
  function messageDigest(message, genesis) {
    return sha3_256(concat(TAG_V2, genesisBytes(genesis), message));
  }
  function messageDigestV1(message) {
    return sha3_256(concat(TAG_V1, message));
  }
  function signMessage(seed, message, genesis) {
    const kp = keyPairFromSeed(seed);
    const g = genesisBytes(genesis);
    const digest = messageDigest(message, g);
    return {
      scheme: MESSAGE_SIGNING_SCHEME,
      genesis_hash: bytesToHex(g),
      address: kp.address,
      public_key: bytesToHex(kp.publicKey),
      message_hex: bytesToHex(message),
      digest: bytesToHex(digest),
      signature: bytesToHex(sign(digest, kp.seed))
    };
  }
  function verifyMessageDetailed(address, message, signature, genesis, now = Math.floor(Date.now() / 1e3)) {
    const pub = publicKeyOfAddress(address);
    const sig = typeof signature === "string" ? isHex(signature, 128) ? hexToBytes(signature) : null : signature;
    const ok = (digest2) => !!pub && !!sig && sig.length === 64 && verify(digest2, sig, pub);
    let digest = null;
    if (genesis !== void 0) {
      let g = null;
      try {
        g = genesisBytes(genesis);
      } catch {
        g = null;
      }
      if (g) {
        digest = messageDigest(message, g);
        if (ok(digest)) return { valid: true, scheme: MESSAGE_SIGNING_SCHEME, digest };
      }
    }
    if (now < MESSAGE_SIGNING_V1_SUNSET) {
      const d1 = messageDigestV1(message);
      if (ok(d1)) return { valid: true, scheme: MESSAGE_SIGNING_SCHEME_V1 + " (accepted until 2026-12-01)", digest: d1 };
    }
    return { valid: false, scheme: MESSAGE_SIGNING_SCHEME, digest: digest ?? messageDigestV1(message) };
  }
  function verifyMessage(address, message, signature, genesis, now) {
    return verifyMessageDetailed(address, message, signature, genesis, now).valid;
  }
  function publicKeyOfAddress(address) {
    if (isHex(address, 64)) return hexToBytes(address);
    const d = decodeZbcAddress(address);
    return d && d.prefix === "ZBC" ? d.payload : null;
  }

  // src/transaction.ts
  var TX_SIGNING_TAG = utf8("ZBC-TX");
  var EMPTY_ACCOUNT = new ByteWriter().u32(AccountType.Empty).finish();
  function escrowApprover(e) {
    return e.approverBytes && e.approverBytes.length ? e.approverBytes : parseAccount(e.approver, "", "approver").bytes;
  }
  function signingContext(genesis) {
    if (typeof genesis === "string") {
      if (genesis === "v1" || genesis === "legacy") return { version: 1 };
      if (!isHex(genesis, 64)) throw new Error("--genesis must be the 64-hex genesis block hash (or 'v1' for the legacy digest)");
      return { version: 2, genesisHash: hexToBytes(genesis) };
    }
    if (genesis.length !== 32) throw new Error("genesis hash must be 32 bytes");
    return { version: 2, genesisHash: genesis };
  }
  function escrowBytes(e) {
    const instruction = utf8(e.instruction ?? "");
    const w = new ByteWriter().bytes(escrowApprover(e)).i64(e.commission).i64(e.timeout).u32(instruction.length).bytes(instruction);
    const request = BigInt(e.escrowRequestId ?? 0);
    return (request !== 0n ? w.u8(1).u32(0).i64(request) : w.u8(0)).finish();
  }
  function unsignedBytes(tx) {
    const w = new ByteWriter().u32(tx.type).u8(tx.version ?? 1).i64(tx.timestamp).bytes(tx.sender);
    const recipientEmpty = tx.recipient.length === 0 || tx.recipient.every((b) => b === 0);
    w.bytes(recipientEmpty ? EMPTY_ACCOUNT : tx.recipient);
    w.i64(tx.fee).u32(tx.body.length).bytes(tx.body);
    if (tx.escrow) w.bytes(escrowBytes(tx.escrow));
    else w.bytes(EMPTY_ACCOUNT);
    const msg = tx.message ?? new Uint8Array();
    w.u32(msg.length).bytes(msg);
    return w.finish();
  }
  function signingDigest(unsigned, ctx) {
    return ctx.version === 2 ? sha3_256(concat(TX_SIGNING_TAG, ctx.genesisHash, unsigned)) : sha3_256(unsigned);
  }
  function transactionHash(unsigned, signature) {
    return sha3_256(concat(unsigned, signature));
  }
  function transactionId(hash) {
    return readI64LE(hash, 0);
  }
  function signTransaction(tx, key, ctx) {
    if (isNodeAccount(tx.recipient)) throw new NodeAccountError(NODE_RECEIVES_NOTHING);
    if (tx.escrow && isNodeAccount(escrowApprover(tx.escrow))) throw new NodeAccountError(NODE_APPROVES_NO_ESCROW);
    const kp = key instanceof Uint8Array || typeof key === "string" ? keyPairFromSeed(key) : key;
    const unsigned = unsignedBytes(tx);
    const digest = signingDigest(unsigned, ctx);
    const signature = kp.signDigest ? kp.signDigest(digest) : sign(digest, kp.seed);
    const bytes = concat(unsigned, signature);
    const hash = sha3_256(bytes);
    const recipientForJson = tx.recipient.length === 0 ? "" : bytesToHex(tx.recipient);
    const payload = {
      version: tx.version ?? 1,
      timestamp: BigInt(tx.timestamp),
      sender_account_address: bytesToHex(tx.sender),
      recipient_account_address: recipientForJson,
      transaction_type: tx.type,
      fee: BigInt(tx.fee),
      transaction_body_bytes: bytesToHex(tx.body),
      signature: bytesToHex(signature)
    };
    if (tx.message && tx.message.length) payload.message_hex = bytesToHex(tx.message);
    if (tx.escrow) {
      payload.escrow = { approver_address: bytesToHex(escrowApprover(tx.escrow)), commission: BigInt(tx.escrow.commission), timeout: BigInt(tx.escrow.timeout) };
      if (tx.escrow.instruction) payload.escrow.instruction = tx.escrow.instruction;
      const request = BigInt(tx.escrow.escrowRequestId ?? 0);
      if (request !== 0n) {
        payload.escrow.multi_party = true;
        payload.escrow.escrow_request_id = request.toString();
      }
    }
    return { unsigned, digest, signature, bytes, hash, payload, signingVersion: ctx.version, genesisHash: ctx.version === 2 ? ctx.genesisHash : void 0 };
  }
  var TransactionType = { SendZBC: 1, ApprovalEscrow: 4 };
  function sendZbcBody(amount) {
    return new ByteWriter().i64(amount).finish();
  }
  var EscrowApproval = { approve: 0, reject: 1, expire: 2 };
  function approvalEscrowBody(approval, escrowedTransactionHash) {
    if (escrowedTransactionHash.length !== 32) throw new Error("Transaction hash must be 64 hex characters (the escrowed transaction's SHA3-256 hash)");
    return new ByteWriter().u32(approval).bytes(escrowedTransactionHash).finish();
  }

  // src/errors.ts
  var ExitCode = {
    ok: 0,
    internal: 1,
    usage: 2,
    node_unreachable: 3,
    insufficient_balance: 4,
    fee_too_low: 5,
    rejected: 6,
    not_found: 7,
    timeout: 8,
    node_busy: 9,
    verify_failed: 10
  };
  function errorClassOf(code) {
    for (const [k, v] of Object.entries(ExitCode)) if (v === code) return k;
    return "internal";
  }
  var ToolError = class extends Error {
    constructor(code, message, extra = {}) {
      super(message);
      __publicField(this, "code");
      __publicField(this, "extra");
      this.code = code;
      this.extra = extra;
    }
    get errorClass() {
      return errorClassOf(this.code);
    }
    toJSON() {
      return { success: false, error: this.message, exit_code: this.code, error_class: this.errorClass, ...this.extra };
    }
  };
  var usage = (msg) => new ToolError(ExitCode.usage, msg);
  var HEX_RUN = 48;
  var HEX_RUN_RE = /[0-9a-fA-F]{48,}/g;
  var MARKS = `"'=:,;/@?&()[]{}<>|`;
  var typed2 = [];
  var whole = [];
  function utf8Length(s) {
    let n = 0;
    for (const ch of s) {
      const c = ch.codePointAt(0);
      n += c < 128 ? 1 : c < 2048 ? 2 : c < 65536 ? 3 : 4;
    }
    return n;
  }
  function hexButForTwo(value) {
    const bytes = utf8Length(value);
    if (bytes < 60 || bytes > 130) return false;
    let hex = 0;
    for (let i = 0; i < value.length; i++) {
      const c = value.charCodeAt(i);
      if (c >= 48 && c <= 57 || c >= 65 && c <= 70 || c >= 97 && c <= 102) hex++;
    }
    const other = bytes - hex;
    return other >= 1 && other <= 2;
  }
  function mayBeAKey(value) {
    return /[0-9a-fA-F]{48,}/.test(value) || hexButForTwo(value);
  }
  function longestHexRun(text2) {
    return (text2.match(HEX_RUN_RE) ?? []).reduce((most, run) => Math.max(most, run.length), 0);
  }
  function noteWhole(part) {
    if (hexButForTwo(part)) whole.push(part, part.toLowerCase());
  }
  function noteTyped(...texts) {
    for (const text2 of texts) {
      for (const run of text2.match(HEX_RUN_RE) ?? []) typed2.push(run.toLowerCase());
      noteWhole(text2);
      const bare = text2.replace(/^-+/, "");
      if (text2.startsWith("-") && bare) noteWhole(bare);
      for (const marks of [MARKS + " 	\r\n", MARKS]) {
        const parts = [];
        let cur = "";
        for (const ch of text2) {
          if (marks.includes(ch)) {
            parts.push(cur);
            cur = "";
          } else cur += ch;
        }
        parts.push(cur);
        if (parts.length > 1) for (const part of parts) noteWhole(part);
      }
    }
  }
  function forgetTyped() {
    typed2 = [];
    whole = [];
  }
  var escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\\/-]/g, "\\$&");
  function withoutTypedKeys(text2) {
    if (typed2.length === 0 && whole.length === 0) return text2;
    for (const w of whole) text2 = text2.replace(new RegExp(escapeRe(w), "gi"), () => `<${[...w].length} characters, not repeated: they may be a key>`);
    return text2.replace(HEX_RUN_RE, (m) => {
      const run = m.toLowerCase();
      return typed2.some((t) => run.includes(t) || t.includes(run)) ? `<${run.length} hex characters, not repeated: they may be a key>` : m;
    });
  }
  function classifyNodeError(httpCode, text2) {
    if (httpCode === 0) return ExitCode.node_unreachable;
    if (httpCode >= 500) return ExitCode.node_busy;
    const t = text2.toLowerCase();
    if (t.includes("fee too low")) return ExitCode.fee_too_low;
    if (t.includes("insufficient balance") || t.includes("insufficient spendable") || t.includes("account does not exist")) return ExitCode.insufficient_balance;
    if (t.includes("not found") || t.includes("unknown token") || t.includes("unknown or expired token") || t.includes("unknown app")) return ExitCode.not_found;
    return ExitCode.rejected;
  }

  // src/util/base64.ts
  var ALPHABET2 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  function base64Encode(bytes) {
    let out = "";
    for (let i = 0; i < bytes.length; i += 3) {
      const n = bytes[i] << 16 | (bytes[i + 1] ?? 0) << 8 | (bytes[i + 2] ?? 0);
      out += ALPHABET2[n >> 18] + ALPHABET2[n >> 12 & 63] + (i + 1 < bytes.length ? ALPHABET2[n >> 6 & 63] : "=") + (i + 2 < bytes.length ? ALPHABET2[n & 63] : "=");
    }
    return out;
  }
  function base64Decode(text2) {
    if (text2.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(text2)) return null;
    const pad = text2.endsWith("==") ? 2 : text2.endsWith("=") ? 1 : 0;
    const out = new Uint8Array(text2.length / 4 * 3 - pad);
    let o = 0;
    for (let i = 0; i < text2.length; i += 4) {
      let n = 0;
      for (let k = 0; k < 4; k++) n = n << 6 | (text2[i + k] === "=" ? 0 : ALPHABET2.indexOf(text2[i + k]));
      if (o < out.length) out[o++] = n >> 16;
      if (o < out.length) out[o++] = n >> 8 & 255;
      if (o < out.length) out[o++] = n & 255;
    }
    return base64Encode(out) === text2 ? out : null;
  }

  // src/node-key.ts
  var NodeKeyType = { ed25519: 1, mlDsa44: 2 };
  var KINDS = { 1: { word: "ed25519", length: 32, signature: 65 }, 2: { word: "ml-dsa-44", length: 1312, signature: 2421 } };
  var NODE_PROOF_WORD = "ZBCNODE1:";
  var NODE_PROOF_LIFE_BLOCKS = 720;
  var NODE_KEY_HASH_TAG = utf8("ZBC-NODE-KEY-V1");
  var NODE_OWNER_DOMAIN = "ZBC-NODE-OWNER-V1";
  var NODE_DUTY_DOMAIN = "ZBC-DUTY-V1";
  var DUTY_COMMANDS = ["fee-vote-commit", "fee-vote-reveal", "governance-vote", "queue-attendance", "attest-event"];
  var PAID_BY_THE_NODE = ["queue-attendance"];
  var NODE_ONLY_COMMANDS = DUTY_COMMANDS.slice(0, 4);
  var NODE_KEY_COMMANDS = ["register-node", "update-node", "remove-node", "claim-node"];
  function nodeKeyFromTyped(typedKey) {
    if (typeof typedKey === "string" && !isHex(typedKey)) throw new Error("a typed node key must be hex");
    const typed3 = typeof typedKey === "string" ? hexToBytes(typedKey) : typedKey;
    if (typed3.length === 0) throw new Error("empty node key");
    const type = typed3[0], kind = KINDS[type];
    if (!kind) throw new Error(`unknown node key type ${type}`);
    if (typed3.length !== 1 + kind.length) throw new Error(`a node key of type ${kind.word} has ${kind.length} bytes, got ${typed3.length - 1}`);
    const hash = sha3_256(concat(NODE_KEY_HASH_TAG, typed3));
    let id = 0n;
    for (let i = 7; i >= 0; i--) id = id << 8n | BigInt(hash[i]);
    return {
      type,
      typeName: kind.word,
      key: typed3.slice(1),
      typed: typed3,
      hash,
      name: encodeZbcAddress(hash, "ZNK"),
      accountBytes: typedAddress(AccountType.Node, hash),
      id: id & 0x7fffffffffffffffn
    };
  }
  function nodeSign(domain, message, seed) {
    return concat(Uint8Array.of(NodeKeyType.ed25519), sign(concat(utf8(domain), Uint8Array.of(0), message), seed));
  }
  function isNodeKeyText(text2) {
    return /^(ed25519|ml-dsa-44):/i.test(text2);
  }
  function nodeKeyPair(text2) {
    if (text2.startsWith("ml-dsa-44:")) throw new Error("ML-DSA-44 node keys are data only here: this tool does not sign with them");
    if (!text2.startsWith("ed25519:") || !isHex(text2.slice(8), 64)) throw new Error("a node's key must be written ed25519:<64 hex characters>");
    const seed = hexToBytes(text2.slice(8));
    if (seed.every((b) => b === 0)) throw new Error("a node's key cannot be zero");
    const publicKey = publicKeyFromSeed(seed);
    const nodeKey = nodeKeyFromTyped(concat(Uint8Array.of(NodeKeyType.ed25519), publicKey));
    return {
      seed,
      publicKey,
      address: nodeKey.name,
      nodeAddress: nodeKey.name,
      accountBytes: nodeKey.accountBytes,
      nodeKey,
      signDigest: (digest) => nodeSign(NODE_DUTY_DOMAIN, digest, seed)
    };
  }
  function ownershipMessage(ownerAccount, block) {
    if (block.hash.length !== 32) throw new Error("block hash must be 32 bytes");
    return new ByteWriter().bytes(ownerAccount).bytes(block.hash).u32(block.height).finish();
  }
  function typedProofOfOwnership(ownerAccount, node, block) {
    const msg = ownershipMessage(ownerAccount, block);
    return concat(msg, nodeSign(NODE_OWNER_DOMAIN, msg, node.seed));
  }
  function hash32(h) {
    if (h.length !== 32) throw new Error("a node's key hash must be 32 bytes");
    return h;
  }
  function registerNodeBody(node, ownerAccount, lockedBalance, proof) {
    return new ByteWriter().bytes(node.typed).bytes(ownerAccount).i64(lockedBalance).bytes(proof).finish();
  }
  function updateNodeBody(currentKeyHash, lockedBalance, proof, newKey) {
    return new ByteWriter().bytes(hash32(currentKeyHash)).i64(lockedBalance).bytes(newKey ? newKey.typed : Uint8Array.of(0)).bytes(proof).finish();
  }
  function removeNodeBody(keyHash) {
    return hash32(keyHash).slice();
  }
  function claimNodeBody(keyHash, proof) {
    return concat(hash32(keyHash), proof);
  }
  var isNodeProofText = (text2) => strip(text2).startsWith(NODE_PROOF_WORD);
  function writeNodeProof(key, proof) {
    const b = concat(key.typed, proof);
    return NODE_PROOF_WORD + base64Encode(concat(b, sha3_256(b).slice(0, 4)));
  }
  function readNodeProof(line) {
    const damaged = "the node's proof is damaged: copy the whole line again";
    const text2 = strip(line);
    if (!text2.startsWith(NODE_PROOF_WORD)) throw new Error("this is not a node's proof: it begins with " + NODE_PROOF_WORD);
    const all = base64Decode(text2.slice(NODE_PROOF_WORD.length));
    if (!all || all.length < 5) throw new Error(damaged);
    const b = all.slice(0, all.length - 4);
    if (bytesToHex(sha3_256(b).slice(0, 4)) !== bytesToHex(all.slice(all.length - 4))) throw new Error(damaged);
    const kind = KINDS[b[0]];
    if (!kind) throw new Error("the node's proof names a key type this program does not know");
    const keySize = 1 + kind.length;
    if (b.length <= keySize + kind.signature) throw new Error("the node's proof is too short for its key type");
    const message = b.slice(keySize, b.length - kind.signature), signature = b.slice(b.length - kind.signature);
    const m = message.length;
    const blockHeight = (message[m - 4] | message[m - 3] << 8 | message[m - 2] << 16 | message[m - 1] << 24) >>> 0;
    return { key: nodeKeyFromTyped(b.slice(0, keySize)), message, signature, proof: concat(message, signature), blockHeight, verifiedHere: b[0] === NodeKeyType.ed25519 };
  }
  function checkNodeProof(p, account, tipHeight) {
    if (p.message.length !== account.length + 36 || bytesToHex(p.message.slice(0, account.length)) !== bytesToHex(account))
      throw usage("this proof was made for another account than the one that signs here: make it again on the node for this account");
    let good = p.signature[0] === p.key.type;
    if (good && p.key.type === NodeKeyType.ed25519) good = verify(concat(utf8(NODE_OWNER_DOMAIN), Uint8Array.of(0), p.message), p.signature.slice(1), p.key.key);
    if (!good) throw new ToolError(ExitCode.verify_failed, "the proof's signature is not the node key's: make it again on the node");
    if (tipHeight !== void 0 && tipHeight !== null && tipHeight + 1 > p.blockHeight + NODE_PROOF_LIFE_BLOCKS)
      throw usage(`this proof names block ${p.blockHeight} and the chain is at ${tipHeight}: it is too old (${NODE_PROOF_LIFE_BLOCKS} blocks at most); make it again on the node`);
  }
  function nodeArg(text2, nameWillDo = false) {
    if (isNodeProofText(text2)) {
      const proof = readNodeProof(text2);
      return { hash: proof.key.hash, name: proof.key.name, key: proof.key, proof };
    }
    if (isNodeName(text2)) {
      if (!nameWillDo) throw new Error("a node's name proves nothing: give the node's proof line or its key");
      let hash;
      try {
        hash = parseKey32(text2);
      } catch {
        throw new Error("not a valid ZNK_ name");
      }
      return { hash, name: encodeZbcAddress(hash, "ZNK") };
    }
    const pair = nodeKeyPair(text2);
    return { hash: pair.nodeKey.hash, name: pair.nodeKey.name, key: pair.nodeKey, pair };
  }
  var isTypedNodeText = (text2) => isNodeKeyText(text2) || isNodeProofText(text2);
  function typedNodeLayout(command, params) {
    if (!NODE_KEY_COMMANDS.includes(command)) return false;
    const node = params.node_privkey ?? "";
    return isTypedNodeText(node) || isNodeName(node) || command === "update-node" && (params.new_node_privkey ?? "") !== "";
  }
  function needsReferenceBlock(def, params) {
    if (!def.needs_node || !typedNodeLayout(def.command, params)) return def.needs_node;
    if (def.command === "claim-node") return true;
    const proving = def.command === "update-node" && params.new_node_privkey ? params.new_node_privkey : params.node_privkey ?? "";
    return !isNodeProofText(proving);
  }
  function readArg(text2, field, nameWillDo) {
    try {
      return nodeArg(text2, nameWillDo);
    } catch (e) {
      throw usage(`${field}: ${e.message}`);
    }
  }
  function nodeArgs(command, params) {
    const newText = command === "update-node" ? params.new_node_privkey ?? "" : "";
    const node = readArg(params.node_privkey ?? "", "node_privkey", command === "remove-node" || newText !== "");
    if (!newText) return { node };
    const next = readArg(newText, "new_node_privkey", false);
    if (bytesToHex(next.hash) === bytesToHex(node.hash)) throw usage("new_node_privkey is the node's present key: nothing to change");
    return { node, next };
  }
  function checkNodeArgs(def, params, sender) {
    if (!typedNodeLayout(def.command, params)) return;
    const { node, next } = nodeArgs(def.command, params);
    const proving = next ?? node;
    if (def.command !== "remove-node" && proving.proof) checkNodeProof(proving.proof, sender.accountBytes);
  }
  var KEY_CHANGE_NOTE = "The change takes effect node_key_change_delay_blocks after its block (GET /api/v1/blockchain/fee-params); until then the node works with its old key. The replaced key can never be used again.";
  function typedNodeKeys(info, feeParams) {
    if (typeof info.node_key_type === "string" && info.node_key_type !== "") return true;
    if (typeof feeParams !== "object" || feeParams === null || Array.isArray(feeParams)) return null;
    return "node_key_change_delay_blocks" in feeParams;
  }
  var isNodeCommand = (command) => NODE_KEY_COMMANDS.includes(command) || DUTY_COMMANDS.includes(command);
  function checkLayout(def, params, typed3) {
    if (typed3 === null || typed3 === void 0) return;
    if (!typed3) {
      if (def.params.some((p) => p.kind === "privkey" && !p.list && isTypedNodeText(params[p.name] ?? "")))
        throw usage("this chain has bare node keys: give the node's key as 64 hex characters, without a type word");
      if (def.command === "update-node" && (params.new_node_privkey ?? "") !== "") throw usage("this chain has bare node keys: a node's key cannot be changed there");
      return;
    }
    const node = params.node_privkey ?? "";
    if (NODE_KEY_COMMANDS.includes(def.command) && !(isTypedNodeText(node) || isNodeName(node)) || NODE_ONLY_COMMANDS.includes(def.command) && !isNodeKeyText(params[def.sender_key] ?? ""))
      throw usage("this chain has typed node keys: give the node's key as ed25519:<64 hex characters>");
  }
  function ownershipProof(a, sender, block) {
    if (a.proof) {
      checkNodeProof(a.proof, sender.accountBytes, block?.height);
      return a.proof.proof;
    }
    if (!block) throw new Error("proof of ownership needs the latest block");
    return typedProofOfOwnership(sender.accountBytes, a.pair, block);
  }
  function typedNodeFields(command, params, sender, computed, block) {
    const { node, next } = nodeArgs(command, params);
    computed.node_public_key = command === "register-node" ? node.key.typed : node.hash;
    const extra = { node_znk: node.name };
    if (node.key) {
      extra.node_key_type = node.key.typeName;
      extra.node_key_hash = bytesToHex(node.hash);
    }
    if (command === "remove-node") return extra;
    extra.owner_zbc = sender.address;
    if (next) {
      computed.proof_of_ownership = concat(next.key.typed, ownershipProof(next, sender, block));
      Object.assign(extra, { new_node_znk: next.name, new_node_key_type: next.key.typeName, new_node_key_hash: bytesToHex(next.hash), key_change: KEY_CHANGE_NOTE });
      if (next.proof) extra.proof_verified = next.proof.verifiedHere;
      return extra;
    }
    const proof = ownershipProof(node, sender, block);
    computed.proof_of_ownership = command === "update-node" ? concat(Uint8Array.of(0), proof) : proof;
    if (node.proof) extra.proof_verified = node.proof.verifiedHere;
    return extra;
  }

  // src/util/json.ts
  function stringifyJson(value, indent) {
    const pad = indent ? " ".repeat(indent) : "";
    const write = (v, depth) => {
      if (v !== null && typeof v === "object" && typeof v.toJSON === "function") v = v.toJSON();
      if (v === null) return "null";
      if (typeof v === "bigint") return v.toString();
      if (typeof v === "number") return Number.isFinite(v) ? String(v) : "null";
      if (typeof v === "boolean") return v ? "true" : "false";
      if (typeof v === "string") return JSON.stringify(v);
      if (typeof v !== "object") return void 0;
      const inner = depth + pad, nl = pad ? "\n" : "";
      if (v instanceof Uint8Array) v = Array.from(v);
      if (Array.isArray(v)) {
        if (v.length === 0) return "[]";
        return "[" + nl + v.map((x) => inner + (write(x, inner) ?? "null")).join("," + nl) + nl + depth + "]";
      }
      const parts = [];
      for (const k of Object.keys(v)) {
        const text2 = write(v[k], inner);
        if (text2 !== void 0) parts.push(inner + JSON.stringify(k) + (pad ? ": " : ":") + text2);
      }
      return parts.length === 0 ? "{}" : "{" + nl + parts.join("," + nl) + nl + depth + "}";
    };
    return write(value, "");
  }
  function parseJson(text2) {
    const plain = (v) => {
      if (typeof v === "bigint") return v.toString().replace("-", "").length < 16 ? Number(v) : v;
      if (Array.isArray(v)) return v.map(plain);
      if (isObject(v)) return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, plain(x)]));
      return v;
    };
    return plain(readJson(text2));
  }
  function readJson(text2) {
    let i = 0;
    const n = text2.length;
    const fail = () => {
      throw new SyntaxError("no JSON at character " + i);
    };
    const space = () => {
      while (i < n) {
        const c = text2.charCodeAt(i);
        if (c === 32 || c === 9 || c === 10 || c === 13) i++;
        else break;
      }
    };
    const word = (w) => {
      if (text2.startsWith(w, i)) {
        i += w.length;
        return true;
      }
      return false;
    };
    function str2() {
      i++;
      let out = "", from = i;
      for (; ; ) {
        if (i >= n) fail();
        const c = text2.charCodeAt(i);
        if (c === 34) {
          out += text2.slice(from, i);
          if (/\p{Surrogate}/u.test(out)) fail();
          i++;
          return out;
        }
        if (c < 32) fail();
        if (c === 92) {
          out += text2.slice(from, i);
          const e = text2[i + 1];
          i += 2;
          if (e === "u") {
            const h = text2.slice(i, i + 4);
            if (!/^[0-9a-fA-F]{4}$/.test(h)) fail();
            out += String.fromCharCode(parseInt(h, 16));
            i += 4;
          } else {
            const k = '"\\/bfnrt'.indexOf(e ?? "?");
            if (k < 0) fail();
            out += '"\\/\b\f\n\r	'[k];
          }
          from = i;
        } else i++;
      }
    }
    const digit = () => {
      const c = text2.charCodeAt(i);
      return c >= 48 && c <= 57;
    };
    function num() {
      const start = i;
      let whole3 = true;
      if (text2[i] === "-") i++;
      if (text2[i] === "0") i++;
      else if (digit()) {
        while (digit()) i++;
      } else fail();
      if (text2[i] === ".") {
        i++;
        if (!digit()) fail();
        while (digit()) i++;
        whole3 = false;
      }
      if (text2[i] === "e" || text2[i] === "E") {
        i++;
        if (text2[i] === "+" || text2[i] === "-") i++;
        if (!digit()) fail();
        while (digit()) i++;
        whole3 = false;
      }
      const lit = text2.slice(start, i);
      if (!whole3) return Number(lit);
      if (lit.length > 4300) fail();
      return BigInt(lit);
    }
    function value(depth) {
      if (depth > 900) fail();
      space();
      if (i >= n) fail();
      const c = text2[i];
      if (c === "{") {
        i++;
        const o = /* @__PURE__ */ Object.create(null);
        space();
        if (text2[i] === "}") {
          i++;
          return o;
        }
        for (; ; ) {
          space();
          if (text2[i] !== '"') fail();
          const k = str2();
          space();
          if (text2[i] !== ":") fail();
          i++;
          o[k] = value(depth + 1);
          space();
          if (text2[i] === ",") {
            i++;
            continue;
          }
          if (text2[i] === "}") {
            i++;
            return o;
          }
          fail();
        }
      }
      if (c === "[") {
        i++;
        const a = [];
        space();
        if (text2[i] === "]") {
          i++;
          return a;
        }
        for (; ; ) {
          a.push(value(depth + 1));
          space();
          if (text2[i] === ",") {
            i++;
            continue;
          }
          if (text2[i] === "]") {
            i++;
            return a;
          }
          fail();
        }
      }
      if (c === '"') return str2();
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
  function isObject(v) {
    return typeof v === "object" && v !== null && !Array.isArray(v);
  }
  function lineJson(value) {
    if (value === null || value === void 0) return "null";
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
    const o = value;
    return "{" + Object.keys(o).filter((k) => o[k] !== void 0).map((k) => lineJson(k) + ": " + lineJson(o[k])).join(", ") + "}";
  }

  // src/api.ts
  var ANSWER_LIMIT = 4 * 1024 * 1024;
  var TransportError = class extends Error {
    constructor(kind, message) {
      super(message);
      __publicField(this, "kind");
      this.kind = kind;
    }
  };
  var fetchTransport = async (method, url, headers, body, timeoutMs, limit) => {
    const ctl = new AbortController();
    let timedOut = false, connected = false;
    let timer = setTimeout(() => {
      timedOut = true;
      ctl.abort();
    }, timeoutMs);
    const again = () => {
      clearTimeout(timer);
      timer = setTimeout(() => {
        timedOut = true;
        ctl.abort();
      }, timeoutMs);
    };
    try {
      const res = await fetch(url, { method, headers, body, signal: ctl.signal, redirect: "manual", cache: "no-store" });
      connected = true;
      again();
      const status = res.type === "opaqueredirect" ? 302 : res.status;
      const location = res.headers.get("location") ?? "";
      const named = res.headers.get("content-length");
      const parts = [];
      let n = 0;
      const reader = res.body ? res.body.getReader() : null;
      while (reader && n <= limit) {
        const { done, value } = await reader.read();
        if (done) break;
        again();
        parts.push(value);
        n += value.length;
      }
      if (reader && n > limit) void reader.cancel().catch(() => void 0);
      const raw = new Uint8Array(Math.min(n, limit + 1));
      let o = 0;
      for (const p of parts) {
        const part = p.subarray(0, raw.length - o);
        raw.set(part, o);
        o += part.length;
      }
      if (n <= limit && named !== null && /^[0-9]+$/.test(named) && !res.headers.get("content-encoding") && method !== "HEAD" && status !== 204 && status !== 304 && Number(named) > n)
        throw new TransportError("broken", `the answer ended ${Number(named) - n} bytes before the length it names`);
      return { status, location, raw };
    } catch (e) {
      if (e instanceof TransportError) throw e;
      if (timedOut) throw new TransportError("timeout", "timed out");
      throw new TransportError(connected ? "broken" : "never_connected", e.message || String(e));
    } finally {
      clearTimeout(timer);
    }
  };
  var defaultTransport = fetchTransport;
  function setDefaultTransport(t) {
    defaultTransport = t;
  }
  var HEX_HOST = /^(?:0[xX])?[0-9a-fA-F]{48,}$/;
  var NO_MACHINE_START = "the node URL is refused: it is nothing but ";
  var noMachine = (hexCharacters) => `${NO_MACHINE_START}${hexCharacters} hex characters, which names no machine. They are not repeated: they may be a key given in the wrong place. Nothing was asked of it`;
  function hostAsRead(host) {
    try {
      return new URL(`http://${host}.x/`).hostname.slice(0, -2);
    } catch {
      return host;
    }
  }
  function urlMayBeAKey(url) {
    return nodeUrl(url).refused.startsWith(NO_MACHINE_START);
  }
  function nodeUrl(url) {
    const refused = (why) => ({ url: "", refused: `the node URL ${url} ${why}` });
    let scheme = "http", rest = url;
    if (url.slice(0, 8).toLowerCase() === "https://") {
      scheme = "https";
      rest = url.slice(8);
    } else if (url.slice(0, 7).toLowerCase() === "http://") rest = url.slice(7);
    else if (url.includes("://")) return refused("is neither http:// nor https://");
    const slash = rest.indexOf("/");
    const authority = slash < 0 ? rest : rest.slice(0, slash);
    const path = slash < 0 ? "" : rest.slice(slash);
    const bad = (c) => {
      const o = c.codePointAt(0);
      return o < 33 || o === 127 || c === "\\";
    };
    if ([...authority].some((c) => bad(c) || "@?#".includes(c)))
      return refused("is refused: its host part holds '@', '?', '#', a backslash, a space or a control character");
    if ([...path].some((c) => bad(c) || "?#".includes(c)))
      return refused("is refused: its path holds '?', '#', a backslash, a space or a control character");
    let port = null, host, named;
    if (authority.startsWith("[")) {
      const close = authority.indexOf("]");
      if (close < 0) return refused("opens an IPv6 address with '[' and does not close it");
      host = authority.slice(1, close);
      const after = authority.slice(close + 1);
      if (after) {
        if (after[0] !== ":") return refused("has something after its IPv6 address that is not a port");
        port = after.slice(1);
      }
      if (!/^[0-9a-fA-F:.]*$/.test(host)) return refused("has a malformed IPv6 address");
      named = `[${host.toLowerCase()}]`;
    } else {
      const colon = authority.indexOf(":");
      host = colon < 0 ? authority : authority.slice(0, colon);
      if (colon >= 0) {
        port = authority.slice(colon + 1);
        if (port.includes(":")) return refused("has more than one ':' (an IPv6 address goes in brackets)");
      }
      named = host.toLowerCase();
    }
    if (!host) return refused("names no host");
    if (HEX_HOST.test(host)) return { url: "", refused: noMachine(host.length) };
    const asked = hostAsRead(named);
    if (HEX_HOST.test(asked)) return { url: "", refused: noMachine(asked.length) };
    if (port !== null && !(/^[0-9]{1,5}$/.test(port) && Number(port) >= 1 && Number(port) <= 65535)) return refused("has a port that is not a number from 1 to 65535");
    return { url: `${scheme}://${named}${port !== null ? ":" + Number(port) : ""}${path.replace(/\/+$/, "")}`, refused: "" };
  }
  function gatewayCode(answer) {
    if (!isObject(answer) || "success" in answer || "code" in answer) return "";
    const code = answer.error;
    return typeof code === "string" && /^[A-Z][A-Z0-9_]{0,63}$/.test(code) ? code : "";
  }
  function judgePost(status, answer, txHash = "", api = "", location = "") {
    const obj = isObject(answer) ? answer : null;
    const said2 = obj && typeof obj.error === "string" ? obj.error : "";
    const code = gatewayCode(answer);
    if (status >= 200 && status < 300) {
      if (!txHash || obj && "transaction_hash" in obj && text(obj.transaction_hash).toLowerCase() === txHash) return { outcome: "accepted", code: 0, words: "" };
      return { outcome: "unknown", code: ExitCode.rejected, words: `the API answered HTTP ${status} without naming this transaction (no matching transaction_hash): it may not be a ZooBC node` };
    }
    const words2 = said2 || (typeof answer === "string" ? answer : lineJson(answer));
    if (status >= 300 && status < 400)
      return { outcome: "not_sent", code: ExitCode.node_unreachable, words: `the API at ${api} answered a redirect (HTTP ${status} to ${location || "no Location"}) and took nothing; give the address it names as --api` };
    if (status >= 500) return { outcome: status === 503 && said2 && !code ? "not_sent" : "unknown", code: ExitCode.node_busy, words: words2 };
    if (status === 429) return { outcome: "not_sent", code: ExitCode.node_busy, words: words2 };
    if (code) return { outcome: "not_sent", code: ExitCode.node_unreachable, words: `the gateway did not forward it (HTTP ${status} ${code}: ${"message" in obj ? text(obj.message) : ""}): no node received it from this request` };
    if (said2) return { outcome: "refused", code: classifyNodeError(status, said2), words: said2 };
    return { outcome: "unknown", code: ExitCode.node_unreachable, words: `the API answered HTTP ${status} in no node's words (${[...words2].slice(0, 200).join("")}): whether a node received it is unknown` };
  }
  function text(v) {
    return typeof v === "string" ? v : v === null ? "None" : v === true ? "True" : v === false ? "False" : lineJson(v);
  }
  var NoChainNamed = class extends ToolError {
  };
  var AnswerTooLong = class extends ToolError {
  };
  var HEADERS = { Accept: "application/json", "User-Agent": "zbc-cli/1.0" };
  var utf8Strict = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  var utf8Loose = new TextDecoder("utf-8", { ignoreBOM: true });
  var first200 = (s) => [...s.slice(0, 400)].slice(0, 200).join("");
  var quote = (s) => encodeURIComponent(s).replace(/[!*'()]/g, (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase());
  var Client = class {
    constructor(opts = {}, timeoutSeconds) {
      /** As it was given: the words of an error name it so. */
      __publicField(this, "givenApi");
      /** The URL that is asked. */
      __publicField(this, "api");
      /** Why the URL is refused ("" when it is not): no request is ever made. */
      __publicField(this, "refused");
      /** The header Location of the last answer: where a redirect points, which is reported and never followed. */
      __publicField(this, "location", "");
      __publicField(this, "timeoutSeconds");
      __publicField(this, "transport");
      const o = typeof opts === "string" ? { api: opts, timeoutSeconds } : opts;
      this.givenApi = o.api ?? "http://localhost:8080";
      const u = nodeUrl(this.givenApi);
      this.api = u.url;
      this.refused = u.refused;
      this.timeoutSeconds = o.timeoutSeconds ?? 20;
      this.transport = o.transport ?? defaultTransport;
    }
    /** The system's words for a failed connection, with the host as it was given: they name it as it was looked up, and that form of a typed key would not be known as one. */
    reason(words2) {
      const host = /^https?:\/\/([^:/]*)/.exec(this.api)?.[1] ?? "", asked = hostAsRead(host);
      return asked === host || asked === "" ? words2 : words2.split(asked).join(host);
    }
    /** One request: the status, the body as a text and as JSON (undefined when it is none). */
    async call(method, path, body) {
      if (this.refused) throw new ToolError(ExitCode.usage, "--api: " + this.refused, { outcome: "not_sent" });
      const headers = { ...HEADERS };
      if (body !== void 0) headers["Content-Type"] = "application/json";
      let answer;
      try {
        answer = await this.transport(method, this.api + path, headers, body === void 0 ? null : new TextEncoder().encode(body), this.timeoutSeconds * 1e3, ANSWER_LIMIT);
      } catch (e) {
        const kind = e instanceof TransportError ? e.kind : "never_connected";
        if (kind === "timeout") throw new ToolError(ExitCode.timeout, `Timed out: ${path} on ${this.api}`);
        const extra = kind === "never_connected" ? { outcome: "not_sent" } : {};
        throw new ToolError(ExitCode.node_unreachable, `Connection failed: ${path} on ${this.api}: ${this.reason(e.message)}`, extra);
      }
      this.location = answer.location;
      if (answer.raw.length > ANSWER_LIMIT)
        throw new AnswerTooLong(ExitCode.node_unreachable, `the answer of ${this.givenApi} to ${path.split("?")[0]} is longer than 4 MiB (${ANSWER_LIMIT} bytes) and was not read to its end: that is no answer of a ZooBC node`);
      let textOf, json;
      try {
        textOf = utf8Strict.decode(answer.raw);
        json = readJson(textOf);
      } catch {
        textOf = utf8Loose.decode(answer.raw);
        json = void 0;
      }
      return { status: answer.status, text: textOf, json };
    }
    /** GET a route: the HTTP status and the JSON (undefined when it is none). `quiet`: no answer at all is status 0 instead of an error. */
    async getJson(path, quiet = false) {
      try {
        const r = await this.call("GET", path);
        return { status: r.status, json: r.json };
      } catch (e) {
        if (quiet && e instanceof ToolError) return { status: 0, json: void 0 };
        throw e;
      }
    }
    /** GET a route whose answer is a JSON object; any other answer is an error with the contract's exit code. */
    async getOrRaise(path) {
      const { status, text: body, json } = await this.call("GET", path);
      if (status !== 200 || !isObject(json)) {
        const why = isObject(json) && "error" in json ? lineJson(json.error) : first200(body);
        throw new ToolError(status >= 500 ? ExitCode.node_busy : status === 404 ? ExitCode.not_found : ExitCode.rejected, `the node answered HTTP ${status}: ${why}`, { http_code: status });
      }
      return json;
    }
    /** DELETE /api/v1/transactions/pending/<hash> (commands.md 12.6): the HTTP status and the JSON or the text. */
    async cancelPending(txHash, signature, timestamp) {
      const r = await this.call("DELETE", "/api/v1/transactions/pending/" + txHash, stringifyJson({ signature: bytesToHex(signature), timestamp: BigInt(timestamp) }));
      return { status: r.status, body: r.json !== void 0 ? r.json : r.text };
    }
    /** GET /api/v1/node/info: the JSON as the node gave it ({} when it is none). */
    async nodeInfo() {
      const { status, json } = await this.call("GET", "/api/v1/node/info");
      if (status !== 200)
        throw new ToolError(
          status >= 500 ? ExitCode.node_busy : ExitCode.node_unreachable,
          `cannot read /api/v1/node/info from ${this.givenApi} (HTTP ${status}) to learn which chain to sign for; pass --genesis <hex> to sign for a known chain`,
          { http_code: status }
        );
      return json !== void 0 ? json : {};
    }
    /** GET /api/v1/blockchain/fee-params: which node keys the chain has (node-key.ts typedNodeKeys); null when it cannot be read. */
    async feeParams() {
      try {
        const { status, json } = await this.call("GET", "/api/v1/blockchain/fee-params");
        return status === 200 && isObject(json) ? json : null;
      } catch (e) {
        if (e instanceof ToolError) return null;
        throw e;
      }
    }
    /** GET /api/v1/blockchain/estimate-fee: the least fee of a transaction of these sizes (api.md 3c); null when it cannot be read. */
    async estimateFee(query) {
      let j, status;
      try {
        const q = Object.keys(query).map((k) => `${quote(k)}=${quote(String(query[k]))}`).join("&");
        ({ status, json: j } = await this.call("GET", "/api/v1/blockchain/estimate-fee?" + q));
      } catch (e) {
        if (e instanceof ToolError) return null;
        throw e;
      }
      const fee = status === 200 && isObject(j) ? j.minimum_fee : void 0;
      return typeof fee === "bigint" && fee >= 0n && fee < 1n << 64n ? fee : null;
    }
    /**
     * The chain to sign for, as the node names it (api.md 1): `signing_version`, a JSON integer of 2 or more that fits 64 bits
     * (read at its full width from the text, never cut to 32 bits and never through a number that rounds: 2.0 and 1e1 are none),
     * and a genesis hash of 64 hex characters. Any other answer names no chain: NoChainNamed, exit 3. Never the legacy digest.
     */
    async signingRule() {
      const info = await this.nodeInfo();
      const version = isObject(info) ? info.signing_version : void 0, g = isObject(info) ? info.genesis_hash : void 0;
      if (!(typeof version === "bigint" && version >= 2n && version < 1n << 64n && typeof g === "string" && isHex(g, 64)))
        throw new NoChainNamed(ExitCode.node_unreachable, `the API at ${this.givenApi} does not name a chain to sign for (no signing_version 2 and genesis hash in /api/v1/node/info); pass --genesis <hex> to sign for a known chain`);
      return { version: 2, genesisHash: hexToBytes(g), typedNodeKeys: typedNodeKeys(info) };
    }
    /** POST /api/v1/transactions: the HTTP code and the JSON or the text; `judgePost` says what it means. Throws ToolError without an answer. */
    async submit(payload) {
      const r = await this.call("POST", "/api/v1/transactions", stringifyJson(payload));
      return { status: r.status, body: r.json !== void 0 ? r.json : r.text };
    }
    /** The node's answer to an accepted transaction. Give its hash (hex): an answer that does not name it is no acceptance. */
    async submitOrRaise(payload, txHash = "") {
      const { status, body } = await this.submit(payload);
      const { outcome, code, words: words2 } = judgePost(status, body, txHash, this.givenApi, this.location);
      if (outcome !== "accepted") throw new ToolError(code, words2, { http_code: status, api_response: body, outcome });
      return body;
    }
    /** GET /api/v1/transactions/<hash>/status; a 404 answers status not_found rather than throwing. */
    async status(txHash) {
      const { status, text: body, json } = await this.call("GET", `/api/v1/transactions/${txHash}/status`);
      if (status !== 200 && status !== 404) throw new ToolError(classifyNodeError(status, body), body, { http_code: status, api_response: json !== void 0 ? json : body });
      return { transaction_hash: txHash, status: status === 404 ? "not_found" : "unknown", ...isObject(json) ? json : {}, http_code: status };
    }
    async transaction(txHash) {
      const { status, text: body, json } = await this.call("GET", `/api/v1/transactions/${txHash}`);
      if (status !== 200)
        throw new ToolError(status === 404 ? ExitCode.not_found : classifyNodeError(status, body), status === 404 ? "Transaction not found" : body, { http_code: status, api_response: json !== void 0 ? json : body });
      return json;
    }
    async account(address) {
      const { status, text: body, json } = await this.call("GET", `/api/v1/accounts/${quote(address)}`);
      if (status !== 200)
        throw new ToolError(status === 404 ? ExitCode.not_found : classifyNodeError(status, body), status === 404 ? "Account not found" : body, { http_code: status, api_response: json !== void 0 ? json : body });
      return json;
    }
    /** GET /api/v1/nodes: the node registry, each node with its node_public_key (the key hash on a chain with typed node keys) and owner account_address (hex). */
    async nodes() {
      const { status, json } = await this.call("GET", "/api/v1/nodes");
      if (status !== 200) throw new ToolError(ExitCode.internal, "Failed to fetch the registered node owner from " + this.api, { http_code: status });
      if (json === void 0) throw new ToolError(ExitCode.internal, "Cannot read the registered node owner: the reply is not JSON");
      return json;
    }
    /** The hash and height of the latest block, from `block_hash` (node) or `hash` (gateway). */
    async latestBlock() {
      const { status, json } = await this.call("GET", "/api/v1/blocks/latest");
      const j = isObject(json) ? json : {};
      const h = j.block_hash === void 0 || j.block_hash === null || j.block_hash === "" ? j.hash : j.block_hash;
      const height = j.height;
      if (status !== 200 || typeof h !== "string" || !isHex(h, 64) || typeof height !== "bigint" || height < 0n || height > 0xffffffffn) throw new ToolError(ExitCode.internal, "Failed to fetch latest block from " + this.api, { http_code: status });
      return { hash: hexToBytes(h), height: Number(height) };
    }
  };

  // src/body.ts
  var INT_LIMITS = {
    int64: [-(1n << 63n), (1n << 63n) - 1n],
    uint64: [0n, (1n << 64n) - 1n],
    uint32: [0n, (1n << 32n) - 1n],
    uint8: [0n, 255n]
  };
  function shown(value) {
    return mayBeAKey(value) ? "a text that may be a private key (not repeated here)" : `"${value}"`;
  }
  function digitsOnly(text2, minus = false) {
    let i = minus && text2.startsWith("-") ? 1 : 0;
    if (i === text2.length) return false;
    for (; i < text2.length; i++) {
      const c = text2.charCodeAt(i);
      if (c < 48 || c > 57) return false;
    }
    return true;
  }
  function parseInteger(value, kind, name) {
    if (!digitsOnly(value, true)) throw usage(`${name} must be a whole number, got ${shown(value)}`);
    const v = BigInt(value);
    if (value.startsWith("-") && (kind === "uint64" || kind === "uint32" || kind === "uint8")) throw usage(`${name} must not be negative, got: ${value}`);
    const lim = INT_LIMITS[kind] ?? INT_LIMITS.int64;
    if (v < lim[0] || v > lim[1]) throw usage(`${name} is out of range for ${kind}`);
    return v;
  }
  function validateParam(p, value) {
    const size = utf8(value).length;
    if (size < (p.min_bytes ?? 0)) throw usage(size === 0 ? `${p.name} must not be empty` : `${p.name} must be at least ${p.min_bytes} bytes long`);
    if (p.max_bytes !== void 0 && size > p.max_bytes) throw usage(`${p.name} must be at most ${p.max_bytes} bytes long, got ${size}`);
    switch (p.kind) {
      case "privkey": {
        const keys = p.list ? splitList(value) : [value];
        if (keys.length === 0 || !keys.every((k) => isHex(k, 64)))
          throw usage(p.list ? `${p.name} must be private keys of 64 hex characters, comma separated` : `${p.name} must be 64 hex characters (a 32-byte private key)`);
        return value;
      }
      case "address": {
        let account;
        try {
          account = parseAccount(value, "", p.name).bytes;
        } catch (e) {
          if (e instanceof NodeAccountError) throw usage(e.message);
          throw usage(`invalid ${p.name}: ${e.message}`);
        }
        if (p.zbc_only && (account[0] | account[1] | account[2] | account[3]) !== 0) throw usage(`invalid ${p.name}: a ZooBC account (ZBC_...) is needed here`);
        return value;
      }
      case "address_list":
        for (const a of splitList(value)) {
          try {
            parseAccount(a);
          } catch (e) {
            throw usage(`invalid ${p.name} entry ${a}: ${e.message}`);
          }
        }
        return value;
      case "split_list":
        for (const it of splitList(value)) if (isNodeName(it)) throw usage(`invalid ${p.name} entry ${it}: ${NODE_NAME}`);
        return value;
      case "key":
      case "key32":
        try {
          parseKey32(value);
        } catch (e) {
          throw usage(`invalid ${p.name}: ${e.message}`);
        }
        return value;
      case "int64":
      case "uint64":
      case "uint32":
      case "uint8": {
        const n = parseInteger(value, p.kind, p.name);
        if (value.startsWith("-") && (p.kind !== "int64" || (p.min ?? -1) >= 0)) throw usage(`${p.name} must not be negative, got: ${value}`);
        if (p.min !== void 0 && n < BigInt(p.min) || p.max !== void 0 && n > BigInt(p.max))
          throw usage(p.max === void 0 ? `${p.name} must be at least ${p.min}` : `${p.name} must be between ${p.min ?? 0} and ${p.max}`);
        if (p.not_zero && n === 0n) throw usage(`${p.name} must not be 0`);
        return value;
      }
      case "hex32":
        if (!isHex(value, 64)) throw usage(`${p.name} must be 64 hex characters (32 bytes)`);
        return value;
      case "hexbytes":
        if (!isHex(value)) throw usage(`${p.name} must be hex`);
        return value;
      default:
        return value;
    }
  }
  function splitList(s) {
    return s.split(",").map((x) => stripOf(x, " 	")).filter((x) => x.length > 0);
  }
  function conditionHolds(when, params) {
    const m = /^(\w+) != (0|'')$/.exec(when);
    if (!m) throw new Error("unsupported condition " + when);
    const v = params[m[1]] ?? "";
    return m[2] === "0" ? BigInt(v || "0") !== 0n : v !== "";
  }
  var SPLIT_POLICY_MAX_RECIPIENTS = 10;
  var SPLIT_POLICY_SCALE = 1e4;
  function percentToBasisPoints(pct, src = "share") {
    const dot = pct.indexOf(".");
    const intPart = dot < 0 ? pct : pct.slice(0, dot);
    let frac = dot < 0 ? "" : pct.slice(dot + 1);
    if (frac.length > 2) throw usage(`${src}: share ${shown(pct)} takes at most two decimals`);
    while (frac.length < 2) frac += "0";
    const digits = (intPart || "0") + frac;
    if (!digitsOnly(digits)) throw usage(`${src}: share ${shown(pct)} is not a number`);
    const n = digits.length > 12 ? SPLIT_POLICY_SCALE + 1 : Number(digits);
    if (n < 1 || n > SPLIT_POLICY_SCALE) throw usage(`${src}: share ${shown(pct)} must be between 0.01 and 100`);
    return n;
  }
  function encodeField(f, params, ctx) {
    const w = new ByteWriter();
    if (ctx.computed && f.name in ctx.computed) return ctx.computed[f.name];
    let value = params[f.from] ?? "";
    if (f.when_zero && (value === "" || BigInt(value) <= 0n)) value = params[f.when_zero] ?? "0";
    switch (f.encoding) {
      case "u8":
        return w.u8(Number(parseInteger(value, "uint8", f.name))).finish();
      case "u16le": {
        const n = parseInteger(value, "uint32", f.name);
        if (n > 65535n) throw usage(`${f.name} must be between 0 and 65535`);
        return w.u16(Number(n)).finish();
      }
      case "u32le":
        return w.u32(Number(parseInteger(value, "uint32", f.name))).finish();
      case "u64le":
        return w.i64(parseInteger(value, "int64", f.name)).finish();
      case "hex": {
        const b = hexToBytes(value);
        if (f.size !== void 0 && b.length !== f.size) throw usage(`${f.from} must be ${f.size} bytes (${2 * f.size} hex)`);
        return b;
      }
      case "hex16":
      case "str16": {
        const b = f.encoding === "hex16" ? hexToBytes(value) : utf8(value);
        if (b.length > 65535) throw usage(`${f.from} is longer than 65535 bytes`);
        return w.u16(b.length).bytes(b).finish();
      }
      case "bytes32": {
        const b = ctx.files && f.from in ctx.files ? ctx.files[f.from] : hexToBytes(value);
        return w.u32(b.length).bytes(b).finish();
      }
      case "str8": {
        const b = utf8(value);
        if (b.length > 255) throw usage(`${f.from} is longer than 255 bytes`);
        return w.u8(b.length).bytes(b).finish();
      }
      case "str32": {
        const b = utf8(value);
        return w.u32(b.length).bytes(b).finish();
      }
      case "address":
        return parseAccount(value, "", f.from).bytes;
      case "address32": {
        const a = parseAccount(value, "", f.from).bytes;
        return w.u32(a.length).bytes(a).finish();
      }
      case "address8": {
        const a = parseAccount(value, "", f.from).bytes;
        return w.u8(a.length).bytes(a).finish();
      }
      case "address_list": {
        for (const a of splitList(value)) w.bytes(parseAccount(a).bytes);
        return w.finish();
      }
      case "address_list8": {
        const items = splitList(value);
        if (items.length > 255) throw usage(`${f.from}: at most 255 entries`);
        w.u8(items.length);
        for (const a of items) w.bytes(parseAccount(a).bytes);
        return w.finish();
      }
      case "split_list8": {
        let items = splitList(value);
        if (items.length === 1 && (items[0] === "clear" || items[0] === "none")) items = [];
        if (items.length > SPLIT_POLICY_MAX_RECIPIENTS) throw usage(`${f.from}: at most ${SPLIT_POLICY_MAX_RECIPIENTS} recipients`);
        w.u8(items.length);
        let total = 0;
        for (const it of items) {
          const eq = it.indexOf("=");
          if (eq < 0) throw usage(`${f.from}: ${shown(it)} is not ADDRESS=PERCENT`);
          const bp = percentToBasisPoints(stripOf(it.slice(eq + 1), " 	"), f.from);
          total += bp;
          const a = parseAccount(stripOf(it.slice(0, eq), " 	")).bytes;
          w.u8(a.length).bytes(a).u16(bp);
        }
        if (total > SPLIT_POLICY_SCALE) throw usage(`${f.from}: shares add up to more than 100%`);
        return w.finish();
      }
      case "sender_address":
        return ctx.sender.accountBytes;
      case "pubkey_of_key": {
        if (!isHex(value, 64)) throw usage(`${f.from} must be 64 hex characters (a 32-byte private key)`);
        return keyPairFromSeed(value).publicKey;
      }
      case "key32":
        return parseKey32(value);
      case "literal":
        return hexToBytes(f.value ?? "");
      case "custom":
        throw new Error(`field ${f.name} of ${f.from} needs a custom hook`);
      default:
        throw new Error("unknown encoding " + f.encoding);
    }
  }
  function buildBody(def, params, ctx) {
    const w = new ByteWriter();
    for (const f of def.body) {
      if (f.when && !conditionHolds(f.when, params)) continue;
      w.bytes(encodeField(f, params, ctx));
    }
    return w.finish();
  }

  // src/custom.ts
  function proofOfOwnership(owner, node, block) {
    const msg = new ByteWriter().bytes(owner.accountBytes).bytes(block.hash).u32(block.height).finish();
    return concat(msg, sign(msg, node.seed));
  }
  var NODE_CLAIM_DELAY_BLOCKS = 40320;
  var withCommas = (n) => n.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  function claimNotice(registry, nodePublicKey, claimer, delayBlocks = NODE_CLAIM_DELAY_BLOCKS) {
    if (typeof registry !== "object" || registry === null || Array.isArray(registry)) throw new Error("Cannot read the registered node owner: the reply is not a JSON object");
    const nodes = registry.nodes || [];
    if (!Array.isArray(nodes)) throw new Error("Cannot read the registered node owner: nodes is not a list");
    const wanted = bytesToHex(nodePublicKey);
    for (const node of nodes) {
      if (typeof node !== "object" || node === null || Array.isArray(node)) throw new Error("Cannot read the registered node owner: a node is not a JSON object");
      const n = node;
      if ((n.node_public_key ?? "") !== wanted) continue;
      const owner = n.account_address ?? "";
      if (typeof owner !== "string" || !isHex(owner)) throw new Error("Cannot read the registered node owner: account_address is not hex");
      const recipient = hexToBytes(owner);
      if (bytesToHex(recipient) === bytesToHex(claimer)) return { recipient, message: "" };
      if (recipient.length === 0) throw new Error("The registered node has no owner account");
      return { recipient, message: `Claim on your node ${wanted}. It executes ${withCommas(delayBlocks)} blocks after the block that carries this claim, unless you remove the node with your owner key.` };
    }
    throw new Error("The node key is not in the node's registry");
  }
  var REGISTRY_KEY_PROOF = {
    "register-gateway": { what: "gateway", tag: "ZBC-REGISTER-GATEWAY" },
    "register-relay": { what: "relay", tag: "ZBC-REGISTER-RELAY" }
  };
  function registryKeyProofMessage(tag, genesisHash, senderAccount, body) {
    if (genesisHash.length !== 32) throw new Error("the key proof binds the chain's genesis hash (32 bytes)");
    return concat(utf8(tag), genesisHash, senderAccount, body);
  }
  function registryKeyProof(input, body) {
    const { def, params, sender, ctx } = input, { what, tag } = REGISTRY_KEY_PROOF[def.command];
    const keyText = params[what + "_privkey"] ?? "", given = params.key_proof ?? "";
    if (keyText !== "" === (given !== ""))
      throw usage(`the ${what} key signs its registration (rule registry_key_proof_of_possession): give ${what}_privkey or the key_proof it made, one of the two`);
    if (ctx.version !== 2 || ctx.genesisHash.length !== 32) throw usage(`the ${what} key's proof binds the chain's genesis hash: name the chain (--genesis <hex>, or a node), not v1`);
    const before = concat(...def.body.filter((f) => f.name !== "key_proof").map((f) => encodeField(f, params, body)));
    const message = registryKeyProofMessage(tag, ctx.genesisHash, sender.accountBytes, before), registered = before.slice(0, 32);
    if (keyText !== "") {
      if (!isHex(keyText, 64)) throw usage(`${what}_privkey must be 64 hex characters (a 32-byte private key)`);
      const kp = keyPairFromSeed(keyText);
      if (bytesToHex(kp.publicKey) !== bytesToHex(registered)) throw usage(`${what}_privkey is not the private key of the ${what} key named; nothing was signed`);
      return sign(message, kp.seed);
    }
    if (!isHex(given, 128)) throw usage("key_proof must be the 64-byte proof as 128 hex characters");
    const proof = hexToBytes(given);
    if (!verify(message, proof, registered))
      throw new ToolError(ExitCode.verify_failed, `the key proof was not made by the ${what} key for this registration (this sender, this chain, this key, domain and url); nothing was signed`);
    return proof;
  }
  function computeFields(input, body) {
    const { def, params, sender } = input;
    const computed = body.computed ?? (body.computed = {});
    const extra = {};
    if (typedNodeLayout(def.command, params)) return typedNodeFields(def.command, params, sender, computed, input.referenceBlock);
    if (def.command in REGISTRY_KEY_PROOF) {
      computed.key_proof = registryKeyProof(input, body);
      extra.key_proof = bytesToHex(computed.key_proof);
      return extra;
    }
    switch (def.command) {
      case "store-file":
        return storeFile(params, sender, computed);
      case "escrow-request": {
        let expiry = parseInteger(params.expiry || "0", "uint64", "expiry");
        if (expiry === 0n) {
          const left = parseInteger(params.timeout, "int64", "timeout") - BigInt(Math.floor(Date.now() / 1e3));
          const blocks = ((left > 0n ? left : 0n) + BigInt(SMITHING_PERIOD) - 1n) / BigInt(SMITHING_PERIOD);
          expiry = blocks > 1n ? blocks : 1n;
        }
        computed.expiry = new ByteWriter().i64(expiry).finish();
        return { expiry_blocks: expiry };
      }
      case "register-node":
      case "update-node":
      case "claim-node": {
        if (!input.referenceBlock) throw new Error("proof of ownership needs the latest block");
        if (!isHex(params.node_privkey ?? "", 64)) throw usage("node_privkey must be 64 hex characters (32 bytes)");
        const node = keyPairFromSeed(params.node_privkey);
        computed.proof_of_ownership = proofOfOwnership(sender, node, input.referenceBlock);
        extra.node_znk = node.nodeAddress;
        extra.owner_zbc = sender.address;
        break;
      }
      case "fee-vote-reveal": {
        if (sender.signDigest) {
          computed.voter_signature = new Uint8Array();
          break;
        }
        const info = new ByteWriter().bytes(hexToBytes(params.recent_block_hash)).u32(Number(parseInteger(params.recent_block_height, "uint32", "recent_block_height"))).i64(parseInteger(params.fee_vote, "int64", "fee_vote")).finish();
        const sig = sign(info, sender.seed);
        computed.voter_signature = new ByteWriter().u32(sig.length).bytes(sig).finish();
        break;
      }
      case "gateway-heartbeat": {
        if (!isHex(params.gateway_privkey, 64)) throw usage("gateway_privkey is not a valid key");
        const gw = keyPairFromSeed(params.gateway_privkey);
        const h = parseInteger(params.reference_height, "uint32", "reference_height");
        const hash = hexToBytes(params.reference_block_hash);
        if (hash.length !== 32) throw usage("reference_block_hash must be 32 bytes (64 hex)");
        const msg = new ByteWriter().bytes(gw.publicKey).u32(Number(h)).bytes(hash).finish();
        computed.signature = sign(msg, gw.seed);
        extra.gateway_key = bytesToHex(gw.publicKey);
        extra.reference_height = h;
        extra.reference_block_hash = params.reference_block_hash;
        break;
      }
    }
    return extra;
  }
  var SMITHING_PERIOD = 15;
  var STORED_PIECE_SIZE = 1 << 20;
  var STORE_FILE_MAX_PIECES = 1e5;
  var STORE_FILE_MAX_ALLOW = 16;
  function storedFileManifestRoot(pieceSize, totalSize, pieceIds) {
    return sha3_256(new ByteWriter().u32(pieceSize).i64(totalSize).bytes(pieceIds).finish());
  }
  function storedFileOwnerRoot(manifestRoot, owner, access) {
    return sha3_256(new ByteWriter().bytes(utf8("ZBC-STORED-FILE")).bytes(manifestRoot).u8(owner.length).bytes(owner).bytes(access).finish());
  }
  function storeFile(params, sender, computed) {
    const pieces = hexToBytes(params.piece_ids ?? "");
    if (pieces.length === 0 || pieces.length % 32 !== 0) throw usage("piece_ids must be a nonzero multiple of 32 bytes");
    const count = pieces.length / 32;
    const pieceSize = parseInteger(params.piece_size, "uint32", "piece_size");
    const total = parseInteger(params.total_size, "int64", "total_size");
    const piece = BigInt(STORED_PIECE_SIZE);
    if (pieceSize !== piece) throw usage(`piece_size must be ${STORED_PIECE_SIZE} (1 MiB): the chain refuses another piece size (rule stored_file_size_bound)`);
    if (count > STORE_FILE_MAX_PIECES) throw usage(`too many pieces: at most ${STORE_FILE_MAX_PIECES}`);
    if (!(BigInt(count - 1) * piece < total && total <= BigInt(count) * piece))
      throw usage(`total_size does not fit ${count} pieces of 1 MiB: it must be above ${(count - 1) * STORED_PIECE_SIZE} and at most ${count * STORED_PIECE_SIZE} bytes (rule stored_file_size_bound)`);
    const isPrivate = Object.prototype.hasOwnProperty.call(params, "--private");
    const allowText = Object.prototype.hasOwnProperty.call(params, "--allow") ? params["--allow"] : null;
    const access = new ByteWriter();
    let allow = [];
    if (isPrivate || allowText !== null) {
      allow = splitList(allowText ?? "");
      if (allowText !== null && allow.length === 0) throw usage("--allow needs at least one account");
      if (allow.length > STORE_FILE_MAX_ALLOW) throw usage(`--allow takes at most ${STORE_FILE_MAX_ALLOW} accounts`);
      access.u8((isPrivate ? 1 : 0) | (allow.length ? 2 : 0));
      if (allow.length) {
        access.u8(allow.length);
        for (const a of allow) {
          let b;
          try {
            b = parseAccount(a).bytes;
          } catch (e) {
            throw usage(`--allow: ${e.message}`);
          }
          access.u8(b.length).bytes(b);
        }
      }
    }
    const accessBytes = access.finish();
    const manifest = storedFileManifestRoot(Number(pieceSize), total, pieces);
    const given = params.file_root;
    if (given !== "auto" && given !== "AUTO") {
      if (!isHex(given, 64)) throw usage("file_root must be 'auto' or the manifest root as 64 hex characters");
      if (given.toLowerCase() !== bytesToHex(manifest)) throw usage(`file_root is not the manifest root of these pieces (${bytesToHex(manifest)}): nothing was signed`);
    }
    const root = storedFileOwnerRoot(manifest, sender.accountBytes, accessBytes);
    computed.file_root = root;
    computed.piece_count = new ByteWriter().u32(count).finish();
    computed.access = accessBytes;
    const extra = { file_root: bytesToHex(root), manifest_root: bytesToHex(manifest), root_form: "owner-bound (rule stored_file_owner_root)", piece_count: count };
    if (isPrivate) extra.access = "private";
    if (allow.length) extra.allow = allow;
    return extra;
  }
  function multisigParticipantDigest(genesisHash, multisigAddr, inner) {
    if (genesisHash.length !== 32) throw new Error("a participant's signature binds the chain's genesis hash (32 bytes)");
    return sha3_256(concat(utf8("ZBC-MSIG"), genesisHash, multisigAddr, inner));
  }
  function customBody(input) {
    switch (input.def.command) {
      case "multisig":
        return multisigBody(input);
      case "app-settle":
        return settleBody(input);
      default:
        throw new Error("no custom body for " + input.def.command);
    }
  }
  function multisigAddress(participants, nonce, minSignatures) {
    const sorted = participants.slice().sort(compareBytes);
    const w = new ByteWriter().u32(minSignatures).i64(nonce).u32(sorted.length);
    for (const a of sorted) w.bytes(a);
    return sha3_256(w.finish());
  }
  function compareBytes(a, b) {
    const n = Math.min(a.length, b.length);
    for (let i = 0; i < n; i++) if (a[i] !== b[i]) return a[i] - b[i];
    return a.length - b.length;
  }
  function multisigBody(input) {
    const p = input.params;
    if (input.ctx.version !== 2)
      throw usage("a multisig participant signature is bound to one chain (rule multisig_participant_tag): name the chain (--genesis <hex>, or a node), not v1");
    const participants = splitList(p.participants).map((a) => parseAccount(a).bytes);
    if (participants.length === 0) throw usage("Need at least one participant");
    const minSigs = Number(parseInteger(p.min_signatures, "uint32", "min_signatures"));
    const nonce = parseInteger(p.nonce || "0", "int64", "nonce");
    const signers = splitList(p.signer_privkeys);
    if (signers.length === 0) throw usage("Need at least one signer key");
    const recipient = parseAccount(p.recipient, "", "recipient");
    const amount = parseInteger(p.amount, "int64", "amount");
    const innerFee = parseInteger(p.inner_fee || "10000000", "int64", "inner_fee");
    const msAddr = multisigAddress(participants, nonce, minSigs);
    const innerSender = new ByteWriter().u32(0).bytes(msAddr).finish();
    const inner = unsignedBytes({
      type: TransactionType.SendZBC,
      timestamp: input.timestamp,
      sender: innerSender,
      recipient: recipient.bytes,
      fee: innerFee,
      body: new ByteWriter().i64(amount).finish()
    });
    const innerHash = sha3_256(inner);
    const innerDigest = multisigParticipantDigest(input.ctx.genesisHash, msAddr, inner);
    const sigs = [];
    for (const sk of signers) {
      if (!isHex(sk, 64)) throw usage("Invalid signer key");
      const kp = keyPairFromSeed(sk);
      sigs.push([bytesToHex(kp.accountBytes), sign(innerDigest, kp.seed)]);
    }
    sigs.sort((a, b) => a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0);
    const w = new ByteWriter().u32(1).u32(minSigs).i64(nonce).u32(participants.length);
    for (const a of participants) w.bytes(a);
    w.u32(inner.length).bytes(inner).u32(1).bytes(innerHash).u32(sigs.length);
    for (const [addrHex, sig] of sigs) w.bytes(hexToBytes(addrHex)).u32(sig.length).bytes(sig);
    const extra = {
      multisig_address: bytesToHex(msAddr),
      multisig_zbc_address: encodeZbcAddress(msAddr),
      min_signatures: minSigs,
      inner_tx_hash: bytesToHex(innerHash),
      inner_fee: innerFee,
      inner_timestamp: BigInt(input.timestamp),
      digest_form: "participant",
      participant_digest: bytesToHex(innerDigest),
      fund_hint: "send ZBC to multisig_zbc_address before the signatures complete, else the inner tx stays in mempool"
    };
    return { body: w.finish(), extra };
  }
  function settleBody(input) {
    const p = input.params;
    const appId = parseInteger(p.app_id, "int64", "app_id");
    if (!isHex(p.p0_privkey, 64) || !isHex(p.p1_privkey, 64)) throw usage("seat keys must be 64 hex");
    const seats = [keyPairFromSeed(p.p0_privkey), keyPairFromSeed(p.p1_privkey)];
    const turn = Number(parseInteger(p.opening_turn || "0", "uint8", "opening_turn"));
    if (turn !== 0 && turn !== 1) throw usage("opening_turn must be 0 or 1");
    const cells = splitList(p.moves).map((c) => Number(parseInteger(c, "uint8", "move")));
    if (cells.length === 0) throw usage("no moves given");
    const state = new Uint8Array(9);
    const entries = [];
    cells.forEach((cell, k) => {
      const seat = (turn + k) % 2;
      if (cell < 0 || cell > 8 || state[cell] !== 0) throw usage(`illegal move at seq ${k + 1}`);
      const move = new Uint8Array([cell]);
      const digest = sha3_256(new ByteWriter().i64(appId).u32(k + 1).bytes(sha3_256(state)).bytes(move).finish());
      const sig = sign(digest, seats[seat].seed);
      entries.push(new ByteWriter().u8(seat).u16(move.length).bytes(move).bytes(sig).finish());
      state[cell] = seat + 1;
    });
    const w = new ByteWriter().i64(appId).u32(cells.length).u32(cells.length);
    for (const e of entries) w.bytes(e);
    return { body: w.finish(), extra: { app_id: appId, opening_turn: turn, final_seq: cells.length } };
  }

  // src/crypto/salsa.ts
  var SIGMA2 = new Uint32Array([1634760805, 857760878, 2036477234, 1797285236]);
  var ROUNDS = [[0, 4, 8, 12], [5, 9, 13, 1], [10, 14, 2, 6], [15, 3, 7, 11], [0, 1, 2, 3], [5, 6, 7, 4], [10, 11, 8, 9], [15, 12, 13, 14]];
  function u32le(b, off) {
    return (b[off] | b[off + 1] << 8 | b[off + 2] << 16 | b[off + 3] << 24) >>> 0;
  }
  function putU32le(out, off, v) {
    out[off] = v & 255;
    out[off + 1] = v >>> 8 & 255;
    out[off + 2] = v >>> 16 & 255;
    out[off + 3] = v >>> 24 & 255;
  }
  function rotl2(v, c) {
    return (v << c | v >>> 32 - c) >>> 0;
  }
  function salsaRounds(x) {
    for (let i = 0; i < 10; i++) for (const [a, b, c, d] of ROUNDS) {
      x[b] ^= rotl2(x[a] + x[d] >>> 0, 7);
      x[c] ^= rotl2(x[b] + x[a] >>> 0, 9);
      x[d] ^= rotl2(x[c] + x[b] >>> 0, 13);
      x[a] ^= rotl2(x[d] + x[c] >>> 0, 18);
    }
  }
  function hsalsa20(key, input) {
    const x = new Uint32Array(16);
    x[0] = SIGMA2[0];
    x[5] = SIGMA2[1];
    x[10] = SIGMA2[2];
    x[15] = SIGMA2[3];
    for (let i = 0; i < 4; i++) {
      x[1 + i] = u32le(key, 4 * i);
      x[11 + i] = u32le(key, 16 + 4 * i);
      x[6 + i] = u32le(input, 4 * i);
    }
    salsaRounds(x);
    const out = new Uint8Array(32);
    [0, 5, 10, 15, 6, 7, 8, 9].forEach((w, i) => putU32le(out, 4 * i, x[w]));
    return out;
  }
  function salsa20Block(key, nonce8, counter) {
    const x0 = new Uint32Array(16);
    x0[0] = SIGMA2[0];
    x0[5] = SIGMA2[1];
    x0[10] = SIGMA2[2];
    x0[15] = SIGMA2[3];
    for (let i = 0; i < 4; i++) {
      x0[1 + i] = u32le(key, 4 * i);
      x0[11 + i] = u32le(key, 16 + 4 * i);
    }
    x0[6] = u32le(nonce8, 0);
    x0[7] = u32le(nonce8, 4);
    x0[8] = counter >>> 0;
    x0[9] = Math.floor(counter / 4294967296) >>> 0;
    const x = new Uint32Array(x0);
    salsaRounds(x);
    const out = new Uint8Array(64);
    for (let i = 0; i < 16; i++) putU32le(out, 4 * i, x[i] + x0[i] >>> 0);
    return out;
  }
  function xsalsa20Stream(key, nonce24, length) {
    const sub = hsalsa20(key, nonce24.subarray(0, 16)), nonce8 = nonce24.subarray(16, 24);
    const out = new Uint8Array(length);
    for (let i = 0, c = 0; i < length; i += 64, c++) out.set(salsa20Block(sub, nonce8, c).subarray(0, Math.min(64, length - i)), i);
    return out;
  }
  function poly1305(key32, msg) {
    const le = (b) => {
      let v = 0n;
      for (let i = b.length - 1; i >= 0; i--) v = v << 8n | BigInt(b[i]);
      return v;
    };
    const r = le(key32.subarray(0, 16)) & 0x0ffffffc0ffffffc0ffffffc0fffffffn, s = le(key32.subarray(16, 32));
    const p = (1n << 130n) - 5n;
    let acc = 0n;
    for (let i = 0; i < msg.length; i += 16) {
      const blk = msg.subarray(i, Math.min(i + 16, msg.length));
      acc = (acc + le(blk) + (1n << BigInt(8 * blk.length))) * r % p;
    }
    let t = acc + s & (1n << 128n) - 1n;
    const out = new Uint8Array(16);
    for (let i = 0; i < 16; i++) {
      out[i] = Number(t & 0xffn);
      t >>= 8n;
    }
    return out;
  }
  function secretbox(key, nonce, plaintext) {
    const stream = xsalsa20Stream(key, nonce, 32 + plaintext.length);
    const c = new Uint8Array(plaintext.length);
    for (let i = 0; i < c.length; i++) c[i] = plaintext[i] ^ stream[32 + i];
    const out = new Uint8Array(16 + c.length);
    out.set(poly1305(stream.subarray(0, 32), c), 0);
    out.set(c, 16);
    return out;
  }
  function secretboxOpen(key, nonce, boxed) {
    if (boxed.length < 16) return null;
    const c = boxed.subarray(16), stream = xsalsa20Stream(key, nonce, 32 + c.length);
    const tag = poly1305(stream.subarray(0, 32), c);
    let diff = 0;
    for (let i = 0; i < 16; i++) diff |= tag[i] ^ boxed[i];
    if (diff !== 0) return null;
    const out = new Uint8Array(c.length);
    for (let i = 0; i < c.length; i++) out[i] = c[i] ^ stream[32 + i];
    return out;
  }

  // src/crypto/x25519.ts
  var P2 = (1n << 255n) - 19n;
  var A24 = 121665n;
  function mod2(a) {
    const r = a % P2;
    return r < 0n ? r + P2 : r;
  }
  function pow2(b, e) {
    let r = 1n;
    b = mod2(b);
    while (e > 0n) {
      if (e & 1n) r = r * b % P2;
      b = b * b % P2;
      e >>= 1n;
    }
    return r;
  }
  function leToBig2(b) {
    let v = 0n;
    for (let i = b.length - 1; i >= 0; i--) v = v << 8n | BigInt(b[i]);
    return v;
  }
  function bigToLe2(v, n) {
    const o = new Uint8Array(n);
    for (let i = 0; i < n; i++) {
      o[i] = Number(v & 0xffn);
      v >>= 8n;
    }
    return o;
  }
  function x25519(scalar, u) {
    const k = new Uint8Array(scalar);
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
    const s = leToBig2(k);
    const x1 = leToBig2(u) & (1n << 255n) - 1n;
    let x2 = 1n, z2 = 0n, x3 = x1, z3 = 1n, swap = 0n;
    for (let t = 254; t >= 0; t--) {
      const kt = s >> BigInt(t) & 1n;
      swap ^= kt;
      if (swap) {
        [x2, x3] = [x3, x2];
        [z2, z3] = [z3, z2];
      }
      swap = kt;
      const a = mod2(x2 + z2), aa = a * a % P2, b = mod2(x2 - z2), bb = b * b % P2, e = mod2(aa - bb);
      const c = mod2(x3 + z3), d = mod2(x3 - z3), da = d * a % P2, cb = c * b % P2;
      x3 = pow2(mod2(da + cb), 2n);
      z3 = x1 * pow2(mod2(da - cb), 2n) % P2;
      x2 = aa * bb % P2;
      z2 = e * mod2(aa + A24 * e) % P2;
    }
    if (swap) {
      [x2, x3] = [x3, x2];
      [z2, z3] = [z3, z2];
    }
    return bigToLe2(x2 * pow2(z2, P2 - 2n) % P2, 32);
  }
  function x25519Base(scalar) {
    const nine = new Uint8Array(32);
    nine[0] = 9;
    return x25519(scalar, nine);
  }
  function ed25519PublicKeyToX25519(pk) {
    const y = leToBig2(pk) & (1n << 255n) - 1n;
    return bigToLe2(mod2(1n + y) * pow2(mod2(1n - y), P2 - 2n) % P2, 32);
  }
  function ed25519SeedToX25519(seed) {
    const h = sha512(seed).slice(0, 32);
    h[0] &= 248;
    h[31] &= 127;
    h[31] |= 64;
    return h;
  }

  // src/encryption.ts
  var SEALED_MAGIC = new Uint8Array([90, 66, 69, 49]);
  var SEALED_OVERHEAD = 52;
  function isSealed(field) {
    return field.length >= 4 && field[0] === 90 && field[1] === 66 && field[2] === 69 && field[3] === 49;
  }
  function boxKey(sk, pk) {
    return hsalsa20(x25519(sk, pk), new Uint8Array(16));
  }
  function nonceOf(ephemeralPk, recipientPkX) {
    return blake2b(concat(ephemeralPk, recipientPkX), 24);
  }
  function seal(plaintext, recipientPublicKey, ephemeralSecretKey) {
    if (recipientPublicKey.length !== 32) throw new Error("recipient public key must be 32 bytes");
    const esk = ephemeralSecretKey ?? globalThis.crypto.getRandomValues(new Uint8Array(32));
    if (esk.length !== 32) throw new Error("ephemeral secret key must be 32 bytes");
    const rpk = ed25519PublicKeyToX25519(recipientPublicKey), epk = x25519Base(esk);
    return concat(SEALED_MAGIC, epk, secretbox(boxKey(esk, rpk), nonceOf(epk, rpk), plaintext));
  }
  function openSealed(field, recipientSeed) {
    if (!isSealed(field) || field.length < SEALED_OVERHEAD || recipientSeed.length !== 32) return null;
    const sk = ed25519SeedToX25519(recipientSeed), pk = x25519Base(sk), epk = field.subarray(4, 36);
    return secretboxOpen(boxKey(sk, epk), nonceOf(epk, pk), field.subarray(36));
  }

  // src/commands.ts
  var SETUP_ACCOUNT_DATASET = 3;
  var REMOVE_ACCOUNT_DATASET = 259;
  var NONE = new Uint8Array();
  var built = (type, recipient, body, extra = {}, more = {}) => ({ type, recipient, body, extra, escrow: null, fee: null, feeTimes: 1, ...more });
  function accountOf(text2, chain, refusal, role = "") {
    try {
      return parseAccount(text2, chain, role).bytes;
    } catch (e) {
      if (e instanceof NodeAccountError) throw usage(e.message);
      throw usage(refusal);
    }
  }
  var I64_MAX = (1n << 63n) - 1n;
  function whole2(text2, name, least = 0n, most = I64_MAX) {
    const n = parseInteger(text2, "int64", name);
    if (text2.startsWith("-") && least >= 0n) throw usage(`${name} must not be negative, got: ${text2}`);
    if (n < least || n > most) throw usage(`${name} must be between ${least} and ${most}`);
    return n;
  }
  var str8 = (b) => new ByteWriter().u8(b.length).bytes(b).finish();
  var str16 = (b) => new ByteWriter().u16(b.length).bytes(b).finish();
  var str32 = (b) => new ByteWriter().u32(b.length).bytes(b).finish();
  var u64 = (v) => new ByteWriter().i64(v).finish();
  var u32 = (v) => new ByteWriter().u32(Number(v)).finish();
  var printable = (s) => /^[\x20-\x7e]*$/.test(s);
  var has = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
  function needGenesis(ctx, words2) {
    if (ctx.version !== 2 || ctx.genesisHash.length !== 32) throw usage(words2);
    return ctx.genesisHash;
  }
  var I64_MIN = -(1n << 63n);
  function ofKinds(row, kinds) {
    if (!isObject(row)) return false;
    for (const name of Object.keys(kinds)) {
      if (!has(row, name)) continue;
      const x = row[name], kind = kinds[name];
      if (kind === "whole" ? !(typeof x === "bigint" && x >= I64_MIN && x <= I64_MAX) : kind === "text" ? typeof x !== "string" : typeof x !== "boolean") return false;
    }
    return true;
  }
  var noAnswer = (about) => new ToolError(ExitCode.internal, `the node's answer about the ${about} is not the expected JSON`);
  function namedFee(answer, members, about) {
    const name = members.find((m) => has(answer, m));
    const fee = name === void 0 ? void 0 : answer[name];
    if (typeof fee !== "bigint" || fee < 0n || fee > I64_MAX) throw noAnswer(about);
    return fee;
  }
  function said(v) {
    return typeof v === "string" ? v : v === void 0 || v === null ? "" : typeof v === "bigint" || typeof v === "number" ? String(v) : v === true ? "True" : v === false ? "False" : JSON.stringify(v);
  }
  function checkValues(command, params, timestamp) {
    if (command === "swap-create" || command === "order-place" || command === "place-stop-order") {
      const expiry = BigInt(params.expiry || "0");
      const market = command === "order-place" && (BigInt(params.flags || "0") & 1n) === 1n;
      if (expiry !== 0n && expiry <= BigInt(timestamp) && !market)
        throw usage(`expiry ${expiry} is not after the transaction's time ${timestamp}: it is a Unix time in seconds (for example now + 3600), 0 = until cancelled`);
    }
    if ((command === "dfs-create-file" || command === "dfs-update-file" || command === "dfs-delete-file") && !params.path.startsWith("/")) throw usage("path must start with /");
    if (command === "set-member-permissions" && BigInt(params.spend_limit || "0") > 0n && BigInt(params.period_blocks || "0") === 0n)
      throw usage("period_blocks is required with a spend_limit");
  }
  var BATCH_MAX = { "send-zbc-batch": 25, "transfer-token-batch": 32 };
  var BATCH_MAX_LINES = 1e4;
  var unquoted = (field) => field.length > 1 && field[0] === '"' && field[field.length - 1] === '"' ? field.slice(1, -1) : field;
  var blankBreaksAKey = (line) => longestHexRun(line.replace(/[ \t]/g, "")) > longestHexRun(line);
  function readBatch(command, name, content, chain = "") {
    const tokens = command === "transfer-token-batch";
    const form = "expected " + (tokens ? "token_id,recipient,amount" : "recipient,amount");
    const acts = [];
    if (content.length >= 3 && content[0] === 239 && content[1] === 187 && content[2] === 191) content = content.subarray(3);
    const lines = new TextDecoder("utf-8", { ignoreBOM: true }).decode(content).split("\n");
    for (let n = 1; n <= lines.length; n++) {
      const raw = lines[n - 1];
      const line = (raw.endsWith("\r") ? raw.slice(0, -1) : raw).replace(/^[ \t]+/, "");
      if (!line || line[0] === "#") continue;
      noteTyped(line);
      const f = line.split(/[,\t ]/).filter((x) => x).map(unquoted);
      try {
        if (f.length !== (tokens ? 3 : 2)) throw usage(`${form} (${f.length} fields given)`);
        const token = tokens ? parseInteger(f[0], "int64", "token_id") : 0n;
        if (tokens && token === 0n) throw usage("token_id 0 is ZBC: use send-zbc-batch");
        const to = tokens ? f[1] : f[0];
        const recipient = accountOf(to, chain, "invalid recipient " + to, "recipient");
        const amount = whole2(f[f.length - 1], "amount");
        if (amount <= 0n) throw usage("amount must be > 0");
        acts.push({ line: n, token, recipient, amount });
      } catch (e) {
        if (!(e instanceof ToolError)) throw e;
        const why = blankBreaksAKey(line) ? form + "; nothing of the line is repeated: without its blanks it holds 48 or more hex characters in a row, which may be a private key" : withoutTypedKeys(e.message);
        throw usage(`${name} line ${n}: ${why}`);
      }
      if (acts.length > BATCH_MAX_LINES) throw usage(`${name}: more than ${BATCH_MAX_LINES} lines; split the file`);
    }
    if (acts.length === 0) throw usage(`${name}: no ${tokens ? "transfers" : "payments"} in the file`);
    return acts;
  }
  function batchBody(command, acts) {
    const w = new ByteWriter().u16(acts.length);
    for (const a of acts) {
      if (command === "transfer-token-batch") w.i64(a.token);
      w.bytes(str8(a.recipient)).i64(a.amount);
    }
    return w.finish();
  }
  var VOUCHER_MIN_AMOUNT = 1e7;
  var VOUCHER_CREATE = 63;
  var VOUCHER_CLAIM = 64;
  function voucherQr(genesisHash, seed) {
    return `ZBCV1:${bytesToHex(genesisHash.slice(0, 4))}:${bytesToHex(seed)}`.toUpperCase();
  }
  function parseVoucherQr(text2) {
    const m = /^zbcv1:([0-9a-f]{8}):([0-9a-f]{64})$/.exec(text2.toLowerCase());
    if (!m || text2.toLowerCase().length !== 79) throw usage("not a voucher's QR text (ZBCV1:<8 hex>:<64 hex>)");
    return { chain: m[1], seed: hexToBytes(m[2]) };
  }
  function voucherCreateBody(lifetimeBlocks, tokenId, entries) {
    const w = new ByteWriter().u32(Number(lifetimeBlocks)).u16(entries.length);
    if (BigInt(tokenId) !== 0n) w.i64(tokenId);
    for (const e of entries) w.bytes(e.key).i64(e.amount);
    return w.finish();
  }
  function checkVoucherAmount(amount, tokenId) {
    if (tokenId !== 0n && amount <= 0n) throw usage("amount: a token voucher holds at least one step of its token");
    if (tokenId === 0n && amount < BigInt(VOUCHER_MIN_AMOUNT)) throw usage(`amount: a voucher holds at least ${VOUCHER_MIN_AMOUNT} units (0.1 ZBC)`);
  }
  async function openVouchers(client, claimKey, createTxId = "") {
    const found = [];
    let why = "", listed = 0, cursor = "";
    for (let page = 0; page < 100; page++) {
      const { status, json: j } = await client.getJson(`/api/v1/vouchers/${bytesToHex(claimKey)}?limit=1000${cursor ? "&cursor=" + cursor : ""}`);
      if (status === 404) throw new ToolError(ExitCode.not_found, "no voucher is held under this claim key (never made, or finished and forgotten)");
      if (status !== 200) throw new ToolError(status >= 500 ? ExitCode.node_busy : ExitCode.rejected, `the node answered HTTP ${status} for the voucher`);
      if (!isObject(j) || !Array.isArray(j.vouchers)) throw noAnswer("voucher");
      let pastOpen = false;
      for (const c of j.vouchers) {
        if (!ofKinds(c, { create_tx_id: "text", status: "text", why_not: "text", claimable: "bool", blocks_left: "whole", amount: "whole", claim_yield: "whole" })) throw noAnswer("voucher");
        try {
          parseInteger(typeof c.create_tx_id === "string" ? c.create_tx_id : "", "int64", "create_tx_id");
        } catch {
          throw noAnswer("voucher");
        }
        listed++;
        if (!(c.status === "open" && (c.blocks_left ?? 0n) > 0n)) pastOpen = true;
        if (createTxId && c.create_tx_id !== createTxId) continue;
        if (c.claimable === true) found.push(c);
        else if (!why) why = said(c.why_not) || said(c.status) || "not claimable";
      }
      if (typeof j.next_cursor !== "string" || (createTxId ? found.length > 0 : pastOpen)) break;
      cursor = j.next_cursor;
      if (!/^[0-9a-f.-]*$/.test(cursor) || cursor.includes("\n")) throw new ToolError(ExitCode.internal, "the node's page cursor is not the expected text");
    }
    if (found.length === 0) {
      if (createTxId) throw new ToolError(ExitCode.rejected, "the voucher cannot be claimed now: " + (why || "no voucher of that creation under this key"));
      throw new ToolError(ExitCode.rejected, `no voucher under this claim key can be claimed now (${listed} listed${why ? "; the first: " + why : ""})`);
    }
    return found;
  }
  function senderEntry(genesisHash, holder, sender) {
    return sha3_256(concat(utf8("ZBC-SENDERS-1"), genesisHash, str8(holder), str8(sender)));
  }
  var ENTRY_NEEDS_CHAIN = "an entry is bound to one chain: it needs its genesis (a node, or --genesis <hex>)";
  var isEntry = (s) => s.length === 64 && /^[0-9a-f]+$/.test(s);
  function answeredHolder(answer, name) {
    const holder = has(answer, name) ? answer[name] : void 0;
    if (typeof holder !== "string" || holder === "" || !isHex(holder) || holder.length > 510) throw noAnswer("list");
    return hexToBytes(holder);
  }
  async function listHolder(v, sender, chain, client) {
    if (has(v, "--holder")) return accountOf(v["--holder"], chain, "--holder is not an address");
    if (!client) return sender.accountBytes;
    const me = bytesToHex(sender.accountBytes);
    const answer = await client.getOrRaise(`/api/v1/sender-list/entry?holder=${me}&sender=${me}`);
    return has(answer, "list_holder") ? answeredHolder(answer, "list_holder") : sender.accountBytes;
  }
  async function senderList(command, v, sender, ctx, chain, client) {
    if (command === "sender-list-mode") {
      const mode = v.mode;
      if (mode !== "accept" && mode !== "refuse" && mode !== "off") throw usage("the mode is accept, refuse or off");
      const off = mode === "off";
      const body = concat(str32(utf8("senders:mode")), str32(off ? NONE : utf8(mode)));
      return built(off ? REMOVE_ACCOUNT_DATASET : SETUP_ACCOUNT_DATASET, NONE, body, { property: "senders:mode", mode });
    }
    const which = v.list, who = v.sender;
    if (which !== "accept" && which !== "refuse") throw usage("the list is accept or refuse");
    const extra = { list: which };
    let entry;
    if (command === "sender-list-remove" && isEntry(who)) entry = who;
    else {
      const account = accountOf(who, chain, "not an address (any format the chain holds), nor a 64-hex entry: " + who);
      const holder = await listHolder(v, sender, chain, client);
      entry = bytesToHex(senderEntry(needGenesis(ctx, ENTRY_NEEDS_CHAIN), holder, account));
      extra.holder = bytesToHex(holder);
    }
    const prop = `senders:${which}:${entry}`;
    extra.entry = entry;
    extra.property = prop;
    return built(command === "sender-list-add" ? SETUP_ACCOUNT_DATASET : REMOVE_ACCOUNT_DATASET, NONE, concat(str32(utf8(prop)), str32(NONE)), extra);
  }
  var BLOCK_KINDS = ["everything", "funds", "tokens", "messages", "games", "trading", "records", "escrows", "requests", "nodes", "bridge", "governance"];
  var BLOCK_MAX_LINES = 32;
  var SET_BLOCK_LINES = 66;
  async function blockLines(command, v, sender, ctx, chain, client) {
    const setting = command === "block-set";
    let holder = null;
    const lines = [];
    const about = [];
    for (const part of v.lines.split(",")) {
      let w2 = words(part);
      if (w2.length === 0) continue;
      let op, opName;
      if (setting) {
        if (w2.length !== 3 || w2[0] !== "block" && w2[0] !== "allow") throw usage('a line is "block|allow <kind|everything> <everybody|me|address>": ' + part);
        op = w2[0] === "block" ? 1 : 2;
        opName = w2[0];
        w2 = w2.slice(1);
      } else {
        if (w2.length !== 2) throw usage('a removal is "<kind|everything> <everybody|me|address|64-hex entry>": ' + part);
        op = 0;
        opName = "remove";
      }
      const [kindName, who] = w2;
      if (!BLOCK_KINDS.includes(kindName))
        throw usage("the kind is everything, funds, tokens, messages, games, trading, records, escrows, requests, nodes, bridge or governance: " + kindName);
      let code = 2, entry = NONE, text2 = "";
      if (who === "everybody") {
        code = 0;
        text2 = "*";
      } else if (who === "me") {
        code = 1;
        text2 = "me";
      } else if (!setting && isEntry(who)) entry = hexToBytes(who);
      else {
        const account = accountOf(who, chain, `not everybody, me, an address (any format the chain holds)${setting ? "" : " nor a 64-hex entry"}: ${who}`);
        if (holder === null) holder = await listHolder(v, sender, chain, client);
        entry = senderEntry(needGenesis(ctx, ENTRY_NEEDS_CHAIN), holder, account);
      }
      about.push({ op: opName, kind: kindName, property: `block:${kindName}:${text2 || bytesToHex(entry)}` });
      lines.push({ op, kind: BLOCK_KINDS.indexOf(kindName), code, entry });
    }
    const refuse = (why) => usage(`SetBlockLines: ${why} (rule block_lines)`);
    if (lines.length < 1 || lines.length > BLOCK_MAX_LINES) throw refuse(`a body carries 1 to ${BLOCK_MAX_LINES} lines, not ${lines.length}`);
    const seen = [];
    lines.forEach((l, i) => {
      if (l.code === 1 && l.kind === 0) throw refuse(`line ${i}: an account cannot block itself from sending everything`);
      if (l.code === 1 && l.op === 2) throw refuse(`line ${i}: a line about the account's own sending only blocks`);
      const key = `${l.kind}:${l.code}:${bytesToHex(l.entry)}`;
      if (seen.includes(key)) throw refuse(`line ${i}: the body already names this line`);
      seen.push(key);
    });
    const w = new ByteWriter().u8(lines.length);
    for (const l of lines) w.u8(l.op).u8(l.kind).u8(l.code).bytes(l.entry);
    return built(SET_BLOCK_LINES, NONE, w.finish(), { lines: about }, { feeTimes: lines.length });
  }
  var DECLINE_REASON_MAX = 512;
  var typedAccount = (who) => who.length === 32 ? concat(new Uint8Array(4), who) : who;
  var hexOf = (value) => typeof value === "string" && isHex(value) ? hexToBytes(value) : NONE;
  async function counterparty(client, targetId, target, me) {
    const ask = target === "escrow" ? "name the counterparty as the 5th argument: the address of the escrowed transaction's sender (or '-' to leave it empty: it is then not told)" : `name the counterparty as the 5th argument: the requester's address, the account that sent escrow request ${targetId} (its requester_address on /api/v1/escrow_requests?address=<you>), or '-' to leave it empty: it is then not told`;
    if (target === "request") {
      const { status: status2, json: j2 } = await client.getJson("/api/v1/escrow_requests?address=" + bytesToHex(me), true);
      const rows = status2 === 200 && isObject(j2) && Array.isArray(j2.escrow_requests) ? j2.escrow_requests : [];
      for (const row of rows)
        if (isObject(row) && row.id_str === targetId.toString() && typedAccount(hexOf(row.requester_address)).length === 36) return typedAccount(hexOf(row.requester_address));
    }
    const { status, json: j } = await client.getJson(`/api/v1/transactions/${targetId}`, true);
    if (status === 0) throw usage(`cannot reach the node at ${client.api} to read ${target} ${targetId} (who to tell): ${ask}`);
    if (status !== 200)
      throw usage(`the node lists no open escrow request ${targetId} of yours and answered HTTP ${status} for its transaction (a node keeps a transaction for about a day): ${ask}`);
    if (!isObject(j) || !("sender_account_address" in j) || target === "request" && j.transaction_type !== 260n)
      throw usage(`transaction ${targetId} on the node is not ${target === "escrow" ? "an escrowed transaction" : "an escrow request"}: ${ask}`);
    const who = typedAccount(hexOf(j.sender_account_address));
    if (who.length !== 36) throw usage(`the node's transaction ${targetId} names no sender: ${ask}`);
    return who;
  }
  async function refusesEscrow(client, who) {
    const { status, json: j } = await client.getJson("/api/v1/accounts/" + bytesToHex(who), true);
    const policy = status === 200 && isObject(j) ? j.transact_policy : 0n;
    return typeof policy === "bigint" && (policy >> 5n & 1n) === 1n;
  }
  async function decline(v, sender, chain, client) {
    const targetId = parseInteger(v.target_id, "int64", "target_id");
    const reason = utf8(v.reason ?? ""), target = v.target || "request", who = v.counterparty ?? "";
    if (target !== "request" && target !== "escrow") throw usage("target must be 'request' or 'escrow'");
    if (reason.length > DECLINE_REASON_MAX) throw usage(`reason is longer than ${DECLINE_REASON_MAX} bytes`);
    const body = concat(u64(targetId), str16(reason), target === "escrow" ? Uint8Array.of(1) : NONE);
    let recipient = NONE, note = "";
    if (who === "-") note = "left empty on purpose: the other side is not told";
    else if (who) recipient = accountOf(who, chain, "invalid counterparty address", "recipient");
    else if (!client) note = "--offline: the other side is not told; name it as the counterparty to tell it";
    else {
      recipient = await counterparty(client, targetId, target, sender.accountBytes);
      if (await refusesEscrow(client, recipient)) {
        note = `left empty: ${bytesToHex(recipient)} refuses escrow transactions (its transact policy, bit 5), and a decline naming it would be refused`;
        recipient = NONE;
      }
    }
    const extra = { target_id: targetId.toString(), target, recipient: bytesToHex(recipient) };
    if (note) extra.recipient_note = note;
    return built(516, recipient, body, extra);
  }
  async function fundRequest(v, sender, client, o) {
    const requestId = parseInteger(v.request_id, "int64", "request_id"), me = sender.address;
    if (o.escrowGiven) throw usage("--escrow-* options are not used: the request fixes the escrow terms");
    const route = "/api/v1/escrow_requests?address=" + me;
    let j;
    if (has(v, "--request")) {
      const name = v["--request"];
      let content;
      try {
        if (!o.readFile) throw new Error("no file can be read here");
        content = o.readFile(name);
      } catch {
        throw usage("--request: cannot read " + name);
      }
      try {
        j = readJson(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(content));
      } catch {
        j = void 0;
      }
      if (isObject(j) && !("escrow_requests" in j)) j = { escrow_requests: [j] };
      else if (Array.isArray(j)) j = { escrow_requests: j };
      if (!isObject(j) || !Array.isArray(j.escrow_requests)) throw usage(`--request: ${name} holds no escrow request (GET ${route})`);
    } else if (!client) {
      throw usage(`fund-escrow-request --offline: the request's terms come from a node; pass --request <file> holding its answer to GET ${route} (or run it without --offline)`);
    } else {
      const r = await client.getJson(route);
      j = r.json;
      if (r.status !== 200) throw new ToolError(r.status >= 500 ? ExitCode.node_busy : ExitCode.rejected, `the node answered HTTP ${r.status} for the escrow requests`);
      if (!isObject(j) || !Array.isArray(j.escrow_requests)) throw new ToolError(ExitCode.internal, "unexpected escrow_requests answer from the node");
    }
    const rows = j.escrow_requests;
    const row = rows.find((r) => isObject(r) && r.id_str === requestId.toString());
    if (!row) throw new ToolError(ExitCode.not_found, `no escrow request ${requestId} names ${me} as the payer`);
    const incomplete = new ToolError(ExitCode.internal, `the node's escrow request ${requestId} is incomplete`);
    if (!ofKinds(row, {
      status_name: "text",
      requester_address: "text",
      approver_address: "text",
      proposed_amount: "whole",
      commission: "whole",
      timeout: "whole",
      instruction_hex: "text",
      instruction: "text"
    })) throw incomplete;
    if (row.status_name !== "pending") throw new ToolError(ExitCode.rejected, `escrow request ${requestId} is ${said(row.status_name)}, not pending`);
    const requester = typedAccount(hexOf(row.requester_address)), approver = hexOf(row.approver_address);
    const amount = row.proposed_amount ?? 0n, commission = row.commission ?? 0n, timeout = row.timeout ?? 0n;
    const sealed = row.instruction_hex ?? "";
    if (requester.length === 0 || approver.length === 0 || amount <= 0n || commission < 0n || timeout < 0n || sealed !== "" && !isHex(sealed)) throw incomplete;
    let instruction;
    try {
      instruction = sealed ? new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(hexToBytes(sealed)) : row.instruction ?? "";
    } catch {
      throw incomplete;
    }
    const escrow = { approver: "", commission, timeout, instruction, approverBytes: approver, escrowRequestId: requestId };
    return built(TransactionType.SendZBC, requester, u64(amount), { escrow_request_id: requestId.toString(), amount, requester: row.requester_address }, { escrow });
  }
  function escrowFact(v, chain) {
    const refuse = (why) => usage("ApproveEscrowWhen: " + why);
    const escrowHash = hexToBytes(v.escrow_hash), until = parseInteger(v.until_height, "uint32", "until_height");
    const fact = v.fact, a = v.a, b = v.b ?? "", c = v.c ?? "", d = v.d ?? "";
    let code, fields = NONE, height = 0n, least = 0n;
    if (fact === "height") {
      code = 1;
      height = whole2(a, "height", 0n, (1n << 32n) - 1n);
      fields = u32(height);
    } else if (fact === "event") code = 2;
    else if (fact === "app") {
      code = 3;
      fields = concat(u64(parseInteger(a, "int64", "app_id")), str8(b ? accountOf(b, chain, "invalid winner") : NONE));
    } else if (fact === "payment") {
      code = 4;
      const token = parseInteger(a, "int64", "token_id");
      least = whole2(b, "b");
      fields = concat(u64(token), u64(least), str8(accountOf(c, chain, "invalid payer")), str8(accountOf(d, chain, "invalid payee")));
    } else if (fact === "escrow") {
      code = 5;
      if (!isHex(a, 64)) throw usage("the other escrow's hash must be 64 hex characters");
      fields = hexToBytes(a);
    } else throw usage("fact must be height, event, app, payment or escrow");
    if (until === 0n) throw refuse("until_height is the last block the trigger waits in, above 0");
    if (fact === "height" && height === 0n) throw refuse("fact 1 names a height above 0");
    if (fact === "event") {
      const eventId = utf8(a), value = utf8(b);
      if (eventId.length < 1 || eventId.length > 128) throw refuse("fact 2: the event id is 1 to 128 bytes");
      if (value.length > 128) throw refuse("fact 2: the value is at most 128 bytes");
      if (!(printable(a) && printable(b))) throw refuse("fact 2: the event id and the value are printable ASCII (0x20-0x7e)");
      fields = concat(str8(eventId), str8(value));
    }
    if (fact === "payment" && least === 0n) throw refuse("fact 4: the payment's least amount is above 0");
    if (fact === "escrow" && bytesToHex(fields) === bytesToHex(escrowHash)) throw refuse("fact 5 names another escrow, not this one");
    const body = concat(escrowHash, u32(until), Uint8Array.of(code), fields);
    return built(68, NONE, body, { escrow_hash: v.escrow_hash, until_height: until, fact, body_hex: bytesToHex(body) });
  }
  var LABEL = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
  function sourceHost(url) {
    if (!url.startsWith("https://")) return "";
    const rest = url.slice(8), slash = rest.indexOf("/");
    const host = slash < 0 ? rest : rest.slice(0, slash), path = slash < 0 ? "" : rest.slice(slash + 1);
    const labels = host.split(".");
    if (host.length > 253 || labels.length < 2 || !labels.every((x) => LABEL.test(x) && !x.includes("\n")) || /^[0-9]+$/.test(labels[labels.length - 1])) return "";
    for (const ch of path) {
      const o = ch.codePointAt(0);
      if (!(o > 32 && o <= 126) || ch === "#" || ch === "\\") return "";
    }
    return host;
  }
  function outsideSource(v) {
    const refuse = (why) => usage("DeclareSource: " + why);
    const url = v.url, pointer = v.pointer;
    const first = parseInteger(v.first_height, "uint32", "first_height"), interval = parseInteger(v.interval, "uint32", "interval"), rounds = parseInteger(v.rounds, "uint32", "rounds");
    if (rounds > 65535n) throw usage("rounds must be between 1 and 1000");
    const decimals = parseInteger(v.decimals || "0", "uint8", "decimals");
    if (v.form !== "number" && v.form !== "text") throw usage("form must be number or text");
    const urlBytes = utf8(url), pointerBytes = utf8(pointer);
    if (urlBytes.length < 1 || urlBytes.length > 256) throw refuse("the URL is 1 to 256 bytes");
    if (!sourceHost(url))
      throw refuse("the URL is https:// and a host name (lower-case letters, digits, '-', '.'; two labels or more, the last not all digits; no IP address, no port, no user part), then nothing or a path from '/' of printable ASCII without space or '#'");
    if (pointerBytes.length > 128) throw refuse("the JSON pointer is at most 128 bytes");
    if (!printable(pointer) || pointer && pointer[0] !== "/") throw refuse("the JSON pointer is empty (the whole document) or begins with '/', in printable ASCII");
    if (rounds < 1n || rounds > 1000n) throw refuse("rounds is 1 to 1000");
    if (first === 0n) throw refuse("the first round's height is above 0");
    if (rounds === 1n && interval !== 0n) throw refuse("one round has interval 0");
    if (rounds > 1n && interval < 4n) throw refuse("the rounds are at least 4 blocks apart");
    if (first + interval * (rounds - 1n) > 0xffffffffn) throw refuse("the last round's height does not fit 4 bytes");
    if (v.form === "number" && decimals > 18n) throw refuse("a number is rounded to 0 to 18 decimals");
    if (v.form === "text" && decimals !== 0n) throw refuse("a text source has decimals 0");
    const body = new ByteWriter().bytes(str16(urlBytes)).bytes(str8(pointerBytes)).u32(Number(first)).u32(Number(interval)).u16(Number(rounds)).u8(v.form === "number" ? 0 : 1).u8(Number(decimals)).finish();
    return built(69, NONE, body, { url, pointer, first_height: first, interval, rounds, form: v.form, decimals, body_hex: bytesToHex(body) });
  }
  var GROUP_CONSENT = {
    "link-account": { who: "member", tag: "ZBC-GROUP-LINK", type: 55 },
    "transfer-group-control": { who: "new_controller", tag: "ZBC-GROUP-CONTROL", type: 58 }
  };
  function groupConsentDigest(tag, genesisHash, controller, second, validUntilHeight, linkSeq) {
    return sha3_256(concat(typeof tag === "string" ? utf8(tag) : tag, genesisHash, str8(controller), str8(second), u32(validUntilHeight), u32(linkSeq)));
  }
  function groupConsent(command, v, sender, ctx) {
    const { who, tag, type } = GROUP_CONSENT[command];
    const other = keyPairFromSeed(v[who + "_privkey"]);
    const until = parseInteger(v.valid_until_height, "uint32", "valid_until_height"), seq = parseInteger(v.link_seq || "0", "uint32", "link_seq");
    const genesis = needGenesis(ctx, "a group consent is bound to one chain: it needs the chain's genesis (a node, or --genesis <hex>)");
    const signature = sign(groupConsentDigest(tag, genesis, sender.accountBytes, other.accountBytes, until, seq), other.seed);
    const body = concat(Uint8Array.of(1), str8(other.accountBytes), u32(until), u32(seq), Uint8Array.of(0), str16(signature));
    return built(type, NONE, body, { [who]: other.address, valid_until_height: until, link_seq: seq });
  }
  var POLICY_CATEGORIES = ["payments", "apps", "tokens", "exchange", "data", "escrow", "node", "bridge", "governance"];
  function transactPolicy(v) {
    let mask = 0;
    const refused = [];
    for (const part of v.categories.split(",")) {
      const c = stripOf(part, " 	");
      if (c === "" || c === "none" || c === "0") continue;
      if (!POLICY_CATEGORIES.includes(c)) throw usage(`unknown category '${c}' (${POLICY_CATEGORIES.join(",")})`);
      mask |= 1 << POLICY_CATEGORIES.indexOf(c);
      refused.push(c);
    }
    return built(50, NONE, new ByteWriter().u16(mask).finish(), { mask, refused });
  }
  async function allowanceReply(v, client, messageBytes, feeGiven) {
    const offer = parseInteger(v.offer_tx_id, "int64", "offer_tx_id");
    if (!client) throw usage("allowance-reply asks the node for the allowance; it does not run --offline");
    const { status, json: a } = await client.getJson(`/api/v1/allowances/${offer}?message_bytes=${messageBytes}`);
    if (status === 404) throw new ToolError(ExitCode.not_found, "no reply allowance of this offer (never offered, or finished and forgotten)");
    if (status !== 200) throw new ToolError(status >= 500 ? ExitCode.node_busy : ExitCode.rejected, `the node answered HTTP ${status} for the allowance`);
    if (!ofKinds(a, { giver: "text", can_reply: "bool", why_not: "text", left: "whole", replies_left: "whole" }) || hexOf(a.giver).length === 0) throw noAnswer("allowance");
    if (a.can_reply !== true) throw new ToolError(ExitCode.rejected, `the allowance cannot pay a reply now: ${said(a.why_not) || "unknown"}`);
    return built(
      71,
      hexOf(a.giver),
      u64(offer),
      { offer_tx_id: offer.toString(), left: a.left ?? 0n, replies_left: a.replies_left ?? 0n },
      { fee: feeGiven ? null : namedFee(a, ["reply_minimum_fee"], "allowance") }
    );
  }
  var CUSTOM = [
    "send_message",
    "sender_list",
    "block_lines",
    "transact_policy",
    "decline",
    "fund_escrow_request",
    "escrow_fact",
    "outside_source",
    "group_consent",
    "allowance_reply"
  ];
  async function build(def, v, sender, ctx, o = {}) {
    const label = def.custom, command = def.command, chain = o.chain ?? "", client = o.client ?? null, messageBytes = o.messageBytes ?? 0;
    switch (label) {
      case "send_message":
        if (messageBytes === 0) throw usage("send-message carries only its message: give --message <text> (--encrypt seals it to the recipient)");
        return built(0, accountOf(v.recipient, chain, "invalid recipient address: " + shown(v.recipient), "recipient"), NONE);
      case "sender_list":
        return senderList(command, v, sender, ctx, chain, client);
      case "block_lines":
        return blockLines(command, v, sender, ctx, chain, client);
      case "transact_policy":
        return transactPolicy(v);
      case "decline":
        return decline(v, sender, chain, client);
      case "fund_escrow_request":
        return fundRequest(v, sender, client, o);
      case "escrow_fact":
        return escrowFact(v, chain);
      case "outside_source":
        return outsideSource(v);
      case "group_consent":
        return groupConsent(command, v, sender, ctx);
      case "allowance_reply":
        return allowanceReply(v, client, messageBytes, o.feeGiven === true);
      default:
        throw new Error("no builder for " + command);
    }
  }

  // src/generated/commands.ts
  var COMMANDS = [
    {
      "name": "AcceptDataset",
      "type": 44,
      "command": "accept-dataset",
      "binary": null,
      "description": "Accept a pending dataset transfer.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "object_id",
          "kind": "hex32",
          "required": true,
          "help": "dataset object id"
        }
      ],
      "body": [
        {
          "name": "object_id",
          "encoding": "hex",
          "from": "object_id",
          "size": 32
        }
      ],
      "example": {
        "object_id": "1111111111111111111111111111111111111111111111111111111111111111"
      },
      "notes": [],
      "rules": []
    },
    {
      "name": "AddPrepaidStorage",
      "type": 9,
      "command": "add-prepaid-storage",
      "binary": "zbc-storage-prepay",
      "description": "Fund the account's prepaid storage balance (dataset rent).",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "amount",
          "kind": "int64",
          "required": true,
          "help": "atomic ZBC",
          "min": 0
        }
      ],
      "body": [
        {
          "name": "amount",
          "encoding": "u64le",
          "from": "amount"
        }
      ],
      "example": {
        "amount": "100000000"
      },
      "notes": [],
      "rules": []
    },
    {
      "name": "OfferReplyAllowance",
      "type": 70,
      "command": "allowance-offer",
      "binary": null,
      "description": "Offer an account ZBC it may spend only on the fees of its replies to this offer.",
      "sender_key": "sender_privkey",
      "recipient": "required",
      "options": [
        "message",
        "encrypt",
        "chain"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "recipient",
          "kind": "address",
          "required": true,
          "help": "the account that may reply"
        },
        {
          "name": "amount",
          "kind": "int64",
          "required": true,
          "help": "atomic ZBC held for the replies' fees; what is left comes back",
          "min": 1
        },
        {
          "name": "replies",
          "kind": "uint32",
          "required": true,
          "help": "how many replies it pays at most",
          "min": 1,
          "max": 100
        },
        {
          "name": "lifetime_blocks",
          "kind": "uint32",
          "required": true,
          "help": "blocks until what is left comes back (30 days is 172800)",
          "min": 2,
          "max": 172800
        }
      ],
      "body": [
        {
          "name": "amount",
          "encoding": "u64le",
          "from": "amount"
        },
        {
          "name": "replies",
          "encoding": "u16le",
          "from": "replies"
        },
        {
          "name": "lifetime_blocks",
          "encoding": "u32le",
          "from": "lifetime_blocks"
        }
      ],
      "example": {
        "recipient": "ZBC_2BFLEMTU_FO2KWOQT_NC6UMFPE_43ICESVX_DIAWXL4F_ECRTFSLX_Q43UIV2I",
        "amount": "100000000",
        "replies": "3",
        "lifetime_blocks": "172800"
      },
      "notes": [],
      "rules": [],
      "vector": {
        "message": "will you come?"
      }
    },
    {
      "name": "AllowanceReply",
      "type": 71,
      "command": "allowance-reply",
      "binary": null,
      "description": "Reply to an allowance offer; the offer's allowance pays the fee.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": "allowance_reply",
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "offer_tx_id",
          "kind": "int64",
          "required": true,
          "help": "the id of the OfferReplyAllowance"
        }
      ],
      "body": [
        {
          "name": "offer_tx_id",
          "encoding": "u64le",
          "from": "offer_tx_id"
        }
      ],
      "example": {
        "offer_tx_id": "42"
      },
      "notes": [
        "commands.md 5. The node names the recipient (the offer's giver) and the fee; it does not run --offline.",
        "Its vectors are in commands.json."
      ],
      "rules": [],
      "vector": {
        "file": "commands.json"
      }
    },
    {
      "name": "ClaimAppTimeout",
      "type": 28,
      "command": "app-claim",
      "binary": "zbc-app-claim",
      "description": "Claim the win when an opponent missed the per-move deadline.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "app_id",
          "kind": "int64",
          "required": true,
          "help": "app id"
        }
      ],
      "body": [
        {
          "name": "app_id",
          "encoding": "u64le",
          "from": "app_id"
        }
      ],
      "example": {
        "app_id": "5"
      },
      "notes": [],
      "rules": []
    },
    {
      "name": "CreateApp",
      "type": 24,
      "command": "app-create",
      "binary": "zbc-app-create",
      "description": "Open an on-chain app (game): type, stake, seats, optional params and opponent.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "app_type",
          "kind": "uint8",
          "required": true,
          "help": "1 tic-tac-toe, 3 connect-4, 6 gomoku, 16 dice, 17 coin flip",
          "min": 0
        },
        {
          "name": "stake_token",
          "kind": "int64",
          "required": true,
          "help": "0 = ZBC"
        },
        {
          "name": "stake_amount",
          "kind": "int64",
          "required": true,
          "help": "stake (atomic)",
          "min": 0
        },
        {
          "name": "seats",
          "kind": "uint8",
          "required": false,
          "help": "2 = player vs player, 1 = solo",
          "default": "2",
          "min": 0
        },
        {
          "name": "params_hex",
          "kind": "hexbytes",
          "required": false,
          "help": "app parameters (solo bet, e.g. coin flip choice '00')",
          "default": ""
        },
        {
          "name": "opponent",
          "kind": "address",
          "required": false,
          "help": "the invited opponent, any kind that can sign (an open seat if empty)",
          "default": ""
        }
      ],
      "body": [
        {
          "name": "app_type",
          "encoding": "u8",
          "from": "app_type"
        },
        {
          "name": "stake_token",
          "encoding": "u64le",
          "from": "stake_token"
        },
        {
          "name": "stake_amount",
          "encoding": "u64le",
          "from": "stake_amount"
        },
        {
          "name": "seats",
          "encoding": "u8",
          "from": "seats"
        },
        {
          "name": "params_hex",
          "encoding": "hex16",
          "from": "params_hex"
        },
        {
          "name": "opponent",
          "encoding": "address32",
          "from": "opponent",
          "when": "opponent != ''"
        }
      ],
      "example": {
        "app_type": "1",
        "stake_token": "0",
        "stake_amount": "100000000",
        "seats": "2",
        "params_hex": "",
        "opponent": "ZBC_2BFLEMTU_FO2KWOQT_NC6UMFPE_43ICESVX_DIAWXL4F_ECRTFSLX_Q43UIV2I"
      },
      "notes": [
        "zbc-app-create takes (app_type, stake_token, stake_amount, seats, channel) and cannot pass params or an opponent."
      ],
      "rules": []
    },
    {
      "name": "JoinApp",
      "type": 25,
      "command": "app-join",
      "binary": "zbc-app-join",
      "description": "Join an open app seat, locking an equal stake.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "app_id",
          "kind": "int64",
          "required": true,
          "help": "app id"
        }
      ],
      "body": [
        {
          "name": "app_id",
          "encoding": "u64le",
          "from": "app_id"
        }
      ],
      "example": {
        "app_id": "5"
      },
      "notes": [],
      "rules": []
    },
    {
      "name": "AppMove",
      "type": 26,
      "command": "app-move",
      "binary": "zbc-app-move",
      "description": "Submit one move.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "app_id",
          "kind": "int64",
          "required": true,
          "help": "app id"
        },
        {
          "name": "move_hex",
          "kind": "hexbytes",
          "required": true,
          "help": "move bytes, e.g. tic-tac-toe cell 4 = '04'"
        }
      ],
      "body": [
        {
          "name": "app_id",
          "encoding": "u64le",
          "from": "app_id"
        },
        {
          "name": "move_hex",
          "encoding": "hex16",
          "from": "move_hex"
        }
      ],
      "example": {
        "app_id": "5",
        "move_hex": "04"
      },
      "notes": [],
      "rules": []
    },
    {
      "name": "ResignApp",
      "type": 27,
      "command": "app-resign",
      "binary": "zbc-app-resign",
      "description": "Resign; your stake share goes to the opponent(s).",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "app_id",
          "kind": "int64",
          "required": true,
          "help": "app id"
        }
      ],
      "body": [
        {
          "name": "app_id",
          "encoding": "u64le",
          "from": "app_id"
        }
      ],
      "example": {
        "app_id": "5"
      },
      "notes": [],
      "rules": []
    },
    {
      "name": "SettleApp",
      "type": 39,
      "command": "app-settle",
      "binary": "zbc-app-settle",
      "description": "Settle a two-seat tic-tac-toe state channel: replay the signed moves on chain.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": "settle",
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "app_id",
          "kind": "int64",
          "required": true,
          "help": "the channel app id"
        },
        {
          "name": "p0_privkey",
          "kind": "privkey",
          "required": true,
          "help": "seat 0 key, signs seat 0 vouchers"
        },
        {
          "name": "p1_privkey",
          "kind": "privkey",
          "required": true,
          "help": "seat 1 key"
        },
        {
          "name": "opening_turn",
          "kind": "uint8",
          "required": false,
          "help": "seat that moves first, 0 or 1",
          "default": "0",
          "min": 0,
          "max": 1
        },
        {
          "name": "moves",
          "kind": "string",
          "required": true,
          "help": "cells in play order, comma-separated, e.g. 0,3,1,4,2"
        }
      ],
      "body": [
        {
          "name": "app_id",
          "encoding": "u64le",
          "from": "app_id"
        },
        {
          "name": "count",
          "encoding": "u32le",
          "from": "moves",
          "computed": "number of moves"
        },
        {
          "name": "final_seq",
          "encoding": "u32le",
          "from": "moves",
          "computed": "number of moves"
        },
        {
          "name": "entries",
          "encoding": "custom",
          "from": "moves",
          "computed": "per move: seat u8, move_bytes hex16, 64-byte voucher signature = Ed25519(seat key, SHA3-256(app_id u64le \u2016 seq u32le \u2016 SHA3-256(9-byte board before the move) \u2016 move_bytes)); the board marks cells with seat+1"
        }
      ],
      "example": {
        "app_id": "5",
        "p0_privkey": "1111111111111111111111111111111111111111111111111111111111111111",
        "p1_privkey": "2222222222222222222222222222222222222222222222222222222222222222",
        "opening_turn": "0",
        "moves": "0,3,1,4,2"
      },
      "notes": [],
      "rules": []
    },
    {
      "name": "ApprovalEscrow",
      "type": 4,
      "command": "approve-escrow",
      "binary": "zbc-escrow-approve",
      "description": "Approve (0), reject (1) or expire (2) an escrowed transaction, named by its full hash.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "approval",
          "kind": "uint32",
          "required": true,
          "help": "0 = approve, 1 = reject, 2 = expire",
          "min": 0,
          "max": 2
        },
        {
          "name": "transaction_hash",
          "kind": "hex32",
          "required": true,
          "help": "the escrowed transaction's hash, 64 hex"
        }
      ],
      "body": [
        {
          "name": "approval",
          "encoding": "u32le",
          "from": "approval"
        },
        {
          "name": "transaction_hash",
          "encoding": "hex",
          "from": "transaction_hash",
          "size": 32
        }
      ],
      "example": {
        "approval": "0",
        "transaction_hash": "1111111111111111111111111111111111111111111111111111111111111111"
      },
      "notes": [
        "The tool reports escrowed_transaction_hash and transaction_id (int64 of the escrowed hash) next to its own transaction_hash."
      ],
      "rules": []
    },
    {
      "name": "RegisterArchival",
      "type": 46,
      "command": "archival-register",
      "binary": "zbc-archival-register",
      "description": "Announce a registered node as archival: it serves history and the read API.",
      "sender_key": "owner_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "owner_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key (64 hex). Named owner_privkey: ZBC_KEY does not apply; '-' = standard input"
        },
        {
          "name": "node_public_key",
          "kind": "key",
          "required": true,
          "help": "the node's ZNK_ address or 64 hex"
        },
        {
          "name": "domain",
          "kind": "string",
          "required": true,
          "help": "public domain",
          "min_bytes": 1
        },
        {
          "name": "url",
          "kind": "string",
          "required": true,
          "help": "public API base URL",
          "min_bytes": 1
        }
      ],
      "body": [
        {
          "name": "node_public_key",
          "encoding": "key32",
          "from": "node_public_key"
        },
        {
          "name": "domain",
          "encoding": "str32",
          "from": "domain"
        },
        {
          "name": "url",
          "encoding": "str32",
          "from": "url"
        }
      ],
      "example": {
        "node_public_key": "2222222222222222222222222222222222222222222222222222222222222222",
        "domain": "archive.example.org",
        "url": "https://archive.example.org"
      },
      "notes": [
        "No zbc-cli subcommand."
      ],
      "rules": []
    },
    {
      "name": "UnregisterArchival",
      "type": 47,
      "command": "archival-unregister",
      "binary": "zbc-archival-unregister",
      "description": "Withdraw an archival announcement; the node stays registered.",
      "sender_key": "owner_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "owner_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key (64 hex). Named owner_privkey: ZBC_KEY does not apply; '-' = standard input"
        },
        {
          "name": "node_public_key",
          "kind": "key",
          "required": true,
          "help": "the node's ZNK_ address or 64 hex"
        }
      ],
      "body": [
        {
          "name": "node_public_key",
          "encoding": "key32",
          "from": "node_public_key"
        }
      ],
      "example": {
        "node_public_key": "2222222222222222222222222222222222222222222222222222222222222222"
      },
      "notes": [
        "No zbc-cli subcommand."
      ],
      "rules": []
    },
    {
      "name": "AttestEvent",
      "type": 17,
      "command": "attest-event",
      "binary": "zbc-event-attest",
      "description": "Oracle attestation of an external (event_id, value) by an authorised node account.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "event_id",
          "kind": "string",
          "required": true,
          "help": "external event id",
          "min_bytes": 1
        },
        {
          "name": "value",
          "kind": "string",
          "required": true,
          "help": "attested value"
        }
      ],
      "body": [
        {
          "name": "event_id",
          "encoding": "str32",
          "from": "event_id"
        },
        {
          "name": "value",
          "encoding": "str32",
          "from": "value"
        }
      ],
      "example": {
        "event_id": "match-2026-09-16",
        "value": "home"
      },
      "notes": [
        "On a chain with typed node keys a node sends it from its own account, with fee 0 and no escrow (../node-keys.md 5); an ordinary account may send it too, and pays."
      ],
      "rules": []
    },
    {
      "name": "SetBlockLines",
      "type": 66,
      "command": "block-remove",
      "binary": null,
      "description": "Remove lines of your blocking list.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "holder",
        "chain"
      ],
      "needs_node": false,
      "custom": "block_lines",
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "lines",
          "kind": "string",
          "required": true,
          "help": '"<kind|everything> <everybody|me|address|64-hex entry>", comma separated'
        }
      ],
      "body": [
        {
          "name": "lines",
          "encoding": "custom",
          "from": "lines",
          "computed": "as block-set, with op 0 (remove)"
        }
      ],
      "example": {
        "lines": "games everybody,games ZBC_2BFLEMTU_FO2KWOQT_NC6UMFPE_43ICESVX_DIAWXL4F_ECRTFSLX_Q43UIV2I,funds 1111111111111111111111111111111111111111111111111111111111111111"
      },
      "notes": [
        "commands.md 11."
      ],
      "rules": []
    },
    {
      "name": "SetBlockLines",
      "type": 66,
      "command": "block-set",
      "binary": null,
      "description": "Write lines of your one blocking list, up to 32 in one transaction.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "holder",
        "chain"
      ],
      "needs_node": false,
      "custom": "block_lines",
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "lines",
          "kind": "string",
          "required": true,
          "help": '"block|allow <kind|everything> <everybody|me|address>", comma separated'
        }
      ],
      "body": [
        {
          "name": "lines",
          "encoding": "custom",
          "from": "lines",
          "computed": "u8 count \u2016 per line: u8 op (1 block, 2 allow) \u2016 u8 kind (0 to 11) \u2016 u8 who (0 everybody, 1 me, 2 an account) \u2016 for an account its 32-byte entry"
        }
      ],
      "example": {
        "lines": "block games everybody,allow games ZBC_2BFLEMTU_FO2KWOQT_NC6UMFPE_43ICESVX_DIAWXL4F_ECRTFSLX_Q43UIV2I,block funds me"
      },
      "notes": [
        "commands.md 11. Without a fee given, the default fee is paid once per line."
      ],
      "rules": []
    },
    {
      "name": "BurnToken",
      "type": 13,
      "command": "burn-token",
      "binary": "zbc-token-burn",
      "description": "Burn units of a redeemable token: their share of the backing comes back to you. Any other token is refused.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "token_id",
          "kind": "int64",
          "required": true,
          "help": "token id"
        },
        {
          "name": "amount",
          "kind": "int64",
          "required": true,
          "help": "amount (atomic)",
          "min": 0
        }
      ],
      "body": [
        {
          "name": "token_id",
          "encoding": "u64le",
          "from": "token_id"
        },
        {
          "name": "amount",
          "encoding": "u64le",
          "from": "amount"
        }
      ],
      "example": {
        "token_id": "123456789",
        "amount": "1000"
      },
      "notes": [],
      "rules": []
    },
    {
      "name": "CancelSchedule",
      "type": 30,
      "command": "cancel-schedule",
      "binary": null,
      "description": "Cancel a scheduled transfer (sender) or decline it (recipient).",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "schedule_id",
          "kind": "int64",
          "required": true,
          "help": "schedule id"
        }
      ],
      "body": [
        {
          "name": "schedule_id",
          "encoding": "u64le",
          "from": "schedule_id"
        }
      ],
      "example": {
        "schedule_id": "11"
      },
      "notes": [],
      "rules": []
    },
    {
      "name": "CancelTrigger",
      "type": 16,
      "command": "cancel-trigger",
      "binary": "zbc-trigger-cancel",
      "description": "Cancel a pending trigger you own; the locked amount is refunded.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "trigger_id",
          "kind": "int64",
          "required": true,
          "help": "trigger id"
        }
      ],
      "body": [
        {
          "name": "trigger_id",
          "encoding": "u64le",
          "from": "trigger_id"
        }
      ],
      "example": {
        "trigger_id": "77"
      },
      "notes": [],
      "rules": []
    },
    {
      "name": "ClaimNodeRegistration",
      "type": 770,
      "command": "claim-node",
      "binary": "zbc-node-claim",
      "description": "Claim a node's lock: the owner's own claim is an exit (as remove-node); another account's claim, proved by the node key, executes 40,320 blocks later unless the owner removes the node first (a claim on a leaving node is void).",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": true,
      "custom": "proof_of_ownership",
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "node_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the node: its private key (64 hex; ed25519:<64 hex> on a chain with typed node keys), or the proof line ZBCNODE1:... its installer wrote (typed node keys; nothing secret)",
          "env": "ZBC_NODE_KEY"
        }
      ],
      "body": [
        {
          "name": "node_public_key",
          "encoding": "pubkey_of_key",
          "from": "node_privkey"
        },
        {
          "name": "proof_of_ownership",
          "encoding": "custom",
          "from": "proof_of_ownership",
          "computed": "as register-node"
        }
      ],
      "example": {
        "node_privkey": "2222222222222222222222222222222222222222222222222222222222222222"
      },
      "notes": [
        "zbc-node-claim takes (node_privkey, owner_privkey).",
        "The envelope's recipient is the node's owner account, read from GET /api/v1/nodes (the entry whose node_public_key is the node key in lower-case hex; its account_address is the typed account in hex). A node key not in that list, or listed with no owner, is an error (exit 1).",
        `When the signer is not the owner, the message is the claim notice "Claim on your node <node key hex>. It executes D blocks after the block that carries this claim, unless you remove the node with your owner key." D is the chain's wait, the member node_claim_delay_blocks of GET /api/v1/blockchain/fee-params when it is a whole number above 0, else 40320, written with a comma between groups of three digits (40,320). The notice names no block number: the block that carries the claim is not known when it is signed. It replaces --message (and --encrypt seals it to the owner). The owner's own claim carries no message.`,
        "On a chain with typed node keys the body differs: ../node-keys.md 4."
      ],
      "rules": []
    },
    {
      "name": "CloseLongevity",
      "type": 309,
      "command": "close-longevity",
      "binary": "zbc-close-longevity",
      "description": "Close the longevity record of a transaction you sent; the remaining deposit goes to the longevity node pool.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "target_tx_id",
          "kind": "int64",
          "required": true,
          "help": "the transaction whose record to close, as its int64 id (not 0)",
          "not_zero": true
        }
      ],
      "body": [
        {
          "name": "target_tx_id",
          "encoding": "u64le",
          "from": "target_tx_id"
        }
      ],
      "example": {
        "target_tx_id": "-1234567890123456789"
      },
      "notes": [
        "Also zbc-cli close-longevity.",
        "Only the target's owner may close it (the account that sent it; for a group member, any member of that group).",
        "Nothing is refunded: the owner's own survival and every top-up alike go to the longevity node pool (rule survival_field)."
      ],
      "rules": []
    },
    {
      "name": "CreateTrigger",
      "type": 15,
      "command": "create-trigger",
      "binary": "zbc-trigger-create",
      "description": "Lock amount now and send it to recipient at fire_height, or when an oracle event resolves.",
      "sender_key": "sender_privkey",
      "recipient": "required",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "recipient",
          "kind": "address",
          "required": true,
          "help": "where the scheduled SendZBC pays"
        },
        {
          "name": "fire_height",
          "kind": "int64",
          "required": true,
          "help": "future block height",
          "min": 0
        },
        {
          "name": "amount",
          "kind": "int64",
          "required": true,
          "help": "atomic ZBC locked now",
          "min": 0
        },
        {
          "name": "event_id",
          "kind": "string",
          "required": false,
          "help": "oracle event id; when set the trigger fires on the event",
          "default": ""
        }
      ],
      "body": [
        {
          "name": "fire_height",
          "encoding": "u64le",
          "from": "fire_height"
        },
        {
          "name": "amount",
          "encoding": "u64le",
          "from": "amount"
        },
        {
          "name": "event_id",
          "encoding": "str32",
          "from": "event_id",
          "when": "event_id != ''"
        }
      ],
      "example": {
        "recipient": "ZBC_2BFLEMTU_FO2KWOQT_NC6UMFPE_43ICESVX_DIAWXL4F_ECRTFSLX_Q43UIV2I",
        "fire_height": "100000",
        "amount": "100000000",
        "event_id": ""
      },
      "notes": [],
      "rules": []
    },
    {
      "name": "DeclareSource",
      "type": 69,
      "command": "declare-source",
      "binary": null,
      "description": "Declare an outside source: the registry nodes fetch an https URL at each round and attest what a JSON pointer finds there.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": "outside_source",
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "url",
          "kind": "string",
          "required": true,
          "help": "https://<host name>/<path> (no IP address, no port)"
        },
        {
          "name": "pointer",
          "kind": "string",
          "required": true,
          "help": "RFC 6901 JSON pointer, e.g. /price ('' = the whole document)"
        },
        {
          "name": "first_height",
          "kind": "uint32",
          "required": true,
          "help": "the first round's block",
          "min": 0
        },
        {
          "name": "interval",
          "kind": "uint32",
          "required": true,
          "help": "blocks between rounds (0 for one round, else at least 4)",
          "min": 0
        },
        {
          "name": "rounds",
          "kind": "uint32",
          "required": true,
          "help": "1 to 1000",
          "min": 0
        },
        {
          "name": "form",
          "kind": "string",
          "required": true,
          "help": "number | text"
        },
        {
          "name": "decimals",
          "kind": "uint8",
          "required": false,
          "help": "a number: rounded to 0 to 18 decimals",
          "default": "0",
          "min": 0
        }
      ],
      "body": [
        {
          "name": "url",
          "encoding": "str16",
          "from": "url"
        },
        {
          "name": "pointer",
          "encoding": "str8",
          "from": "pointer"
        },
        {
          "name": "first_height",
          "encoding": "u32le",
          "from": "first_height"
        },
        {
          "name": "interval",
          "encoding": "u32le",
          "from": "interval"
        },
        {
          "name": "rounds",
          "encoding": "u16le",
          "from": "rounds"
        },
        {
          "name": "form",
          "encoding": "custom",
          "from": "form",
          "computed": "u8: 0 number, 1 text"
        },
        {
          "name": "decimals",
          "encoding": "u8",
          "from": "decimals"
        }
      ],
      "example": {
        "url": "https://prices.example.org/zbc",
        "pointer": "/price",
        "first_height": "200000",
        "interval": "240",
        "rounds": "30",
        "form": "number",
        "decimals": "8"
      },
      "notes": [
        "commands.md 8: what a URL, a pointer and the rounds must be."
      ],
      "rules": []
    },
    {
      "name": "DeclineEscrowRequest",
      "type": 516,
      "command": "decline-escrow-request",
      "binary": null,
      "description": "Decline an escrow request (as the payer) or a pending escrow (as the recipient).",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt",
        "chain"
      ],
      "needs_node": false,
      "custom": "decline",
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "target_id",
          "kind": "int64",
          "required": true,
          "help": "the EscrowRequest's id, or the escrowed transaction's id"
        },
        {
          "name": "reason",
          "kind": "string",
          "required": false,
          "help": "why (UTF-8, at most 512 bytes)",
          "default": ""
        },
        {
          "name": "target",
          "kind": "string",
          "required": false,
          "help": "'request' (you are the payer) or 'escrow' (you are the recipient)",
          "default": "request"
        },
        {
          "name": "counterparty",
          "kind": "string",
          "required": false,
          "help": "who is told; left out: read from the node; '-' leaves it empty",
          "default": ""
        }
      ],
      "body": [
        {
          "name": "target_id",
          "encoding": "u64le",
          "from": "target_id"
        },
        {
          "name": "reason",
          "encoding": "str16",
          "from": "reason"
        },
        {
          "name": "target",
          "encoding": "custom",
          "from": "target",
          "computed": "nothing for a request; one byte 01 for an escrow"
        }
      ],
      "example": {
        "target_id": "42",
        "reason": "not mine",
        "target": "escrow",
        "counterparty": "ZBC_2BFLEMTU_FO2KWOQT_NC6UMFPE_43ICESVX_DIAWXL4F_ECRTFSLX_Q43UIV2I"
      },
      "notes": [
        "commands.md 6.1. The envelope's recipient is the other side: the counterparty given, or read from the node."
      ],
      "rules": []
    },
    {
      "name": "DeleteDataset",
      "type": 45,
      "command": "delete-dataset",
      "binary": null,
      "description": "Vote to delete a dataset (its owner, or a funder with money left on it); it goes when the votes hold more than half of that money, its deposit to the longevity pool.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "object_id",
          "kind": "hex32",
          "required": true,
          "help": "dataset object id"
        }
      ],
      "body": [
        {
          "name": "object_id",
          "encoding": "hex",
          "from": "object_id",
          "size": 32
        }
      ],
      "example": {
        "object_id": "1111111111111111111111111111111111111111111111111111111111111111"
      },
      "notes": [],
      "rules": []
    },
    {
      "name": "DFSCreateFile",
      "type": 8,
      "command": "dfs-create-file",
      "binary": "zbc-dfs-create-file",
      "description": "Create an on-chain file at path with the given content (up to 64 KB).",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "path",
          "kind": "string",
          "required": true,
          "help": "absolute path, e.g. /docs/readme.txt"
        },
        {
          "name": "content_file",
          "kind": "file",
          "required": true,
          "help": "local file whose bytes become the content"
        }
      ],
      "body": [
        {
          "name": "path",
          "encoding": "str32",
          "from": "path"
        },
        {
          "name": "content",
          "encoding": "bytes32",
          "from": "content_file",
          "computed": "the file's bytes"
        }
      ],
      "example": {
        "path": "/docs/hello.txt",
        "content_file": "<a file containing the 12 bytes 'hello zoobc\\n'>"
      },
      "notes": [],
      "rules": []
    },
    {
      "name": "DFSDeleteFile",
      "type": 520,
      "command": "dfs-delete-file",
      "binary": "zbc-dfs-delete-file",
      "description": "Delete an on-chain file of yours; each payer of its deposit gets its unused part back.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "path",
          "kind": "string",
          "required": true,
          "help": "absolute path of a file you created"
        }
      ],
      "body": [
        {
          "name": "path",
          "encoding": "str32",
          "from": "path"
        }
      ],
      "example": {
        "path": "/docs/hello.txt"
      },
      "notes": [
        "commands.md 1: the path begins with /."
      ],
      "rules": []
    },
    {
      "name": "DFSUpdateFile",
      "type": 264,
      "command": "dfs-update-file",
      "binary": null,
      "description": "Replace the content of an on-chain file of yours (the whole body at most 64 KB).",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "path",
          "kind": "string",
          "required": true,
          "help": "absolute path of a file you created"
        },
        {
          "name": "content_file",
          "kind": "file",
          "required": true,
          "help": "local file whose bytes become the new content"
        }
      ],
      "body": [
        {
          "name": "path",
          "encoding": "str32",
          "from": "path"
        },
        {
          "name": "content",
          "encoding": "bytes32",
          "from": "content_file",
          "computed": "the file's bytes"
        }
      ],
      "example": {
        "path": "/docs/hello.txt",
        "content_file": "<a file containing the 12 bytes 'hello zoobc\\n'>"
      },
      "notes": [
        "commands.md 1: the path begins with /."
      ],
      "rules": []
    },
    {
      "name": "ApproveEscrowWhen",
      "type": 68,
      "command": "escrow-approve-when",
      "binary": null,
      "description": "Approver: let the chain approve an escrow when a fact is proved.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt",
        "chain"
      ],
      "needs_node": false,
      "custom": "escrow_fact",
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "escrow_hash",
          "kind": "hex32",
          "required": true,
          "help": "the escrowed transaction's hash"
        },
        {
          "name": "until_height",
          "kind": "uint32",
          "required": true,
          "help": "the last block the trigger waits in",
          "min": 0
        },
        {
          "name": "fact",
          "kind": "string",
          "required": true,
          "help": "height | event | app | payment | escrow"
        },
        {
          "name": "a",
          "kind": "string",
          "required": true,
          "help": "height: the block; event: its id; app: its id; payment: the coin (0 = ZBC, else a token id); escrow: the other escrowed transaction's hash"
        },
        {
          "name": "b",
          "kind": "string",
          "required": false,
          "help": "event: the value; app: the winner (empty = a draw); payment: the least amount, atomic",
          "default": ""
        },
        {
          "name": "c",
          "kind": "string",
          "required": false,
          "help": "payment: the payer",
          "default": ""
        },
        {
          "name": "d",
          "kind": "string",
          "required": false,
          "help": "payment: the payee",
          "default": ""
        }
      ],
      "body": [
        {
          "name": "escrow_hash",
          "encoding": "hex",
          "from": "escrow_hash",
          "size": 32
        },
        {
          "name": "until_height",
          "encoding": "u32le",
          "from": "until_height"
        },
        {
          "name": "fact",
          "encoding": "custom",
          "from": "fact",
          "computed": "u8 1 to 5, then the fact's fields: commands.md 7"
        }
      ],
      "example": {
        "escrow_hash": "1111111111111111111111111111111111111111111111111111111111111111",
        "until_height": "200000",
        "fact": "payment",
        "a": "0",
        "b": "100000000",
        "c": "ZBC_2BFLEMTU_FO2KWOQT_NC6UMFPE_43ICESVX_DIAWXL4F_ECRTFSLX_Q43UIV2I",
        "d": "ZBC_L2HLFDOM_VKKKTEXX_C2P2M6LG_EB6ZNKSV_356SJUWW_5QPVHDE7_EFJA3PEX"
      },
      "notes": [
        "commands.md 7."
      ],
      "rules": []
    },
    {
      "name": "EscrowRequest",
      "type": 260,
      "command": "escrow-request",
      "binary": "zbc-escrow-request",
      "description": "Recipient-initiated escrow: ask proposed_sender to pay amount through an approver.",
      "sender_key": "sender_privkey",
      "recipient": "from:proposed_sender",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": "escrow_request",
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "proposed_sender",
          "kind": "address",
          "required": true,
          "help": "who is asked to pay"
        },
        {
          "name": "amount",
          "kind": "int64",
          "required": true,
          "help": "proposed amount (atomic units)",
          "min": 0
        },
        {
          "name": "approver",
          "kind": "address",
          "required": true,
          "help": "third-party approver"
        },
        {
          "name": "commission",
          "kind": "int64",
          "required": false,
          "help": "approver commission (atomic units)",
          "default": "0",
          "min": 0
        },
        {
          "name": "timeout",
          "kind": "int64",
          "required": true,
          "help": "escrow timeout, future Unix seconds",
          "min": 0
        },
        {
          "name": "instruction",
          "kind": "string",
          "required": false,
          "help": "instructions",
          "default": ""
        },
        {
          "name": "expiry",
          "kind": "uint64",
          "required": false,
          "help": "blocks the request stays open (a block count, not a time); 0 or omitted = the blocks until timeout at 15 s a block",
          "default": "0",
          "min": 0,
          "max": 9223372036854775807n
        }
      ],
      "body": [
        {
          "name": "proposed_sender",
          "encoding": "address",
          "from": "proposed_sender"
        },
        {
          "name": "amount",
          "encoding": "u64le",
          "from": "amount"
        },
        {
          "name": "approver",
          "encoding": "address",
          "from": "approver"
        },
        {
          "name": "commission",
          "encoding": "u64le",
          "from": "commission"
        },
        {
          "name": "timeout",
          "encoding": "u64le",
          "from": "timeout"
        },
        {
          "name": "instruction",
          "encoding": "str32",
          "from": "instruction"
        },
        {
          "name": "expiry",
          "encoding": "u64le",
          "from": "expiry",
          "computed": "the expiry given when it is above 0; else max(1, ceil((timeout - now) / 15)), now = this machine's clock in Unix seconds (not --timestamp), and a timeout not after now counts as 0 seconds"
        }
      ],
      "example": {
        "proposed_sender": "ZBC_2BFLEMTU_FO2KWOQT_NC6UMFPE_43ICESVX_DIAWXL4F_ECRTFSLX_Q43UIV2I",
        "amount": "250000000",
        "approver": "ZBC_L2HLFDOM_VKKKTEXX_C2P2M6LG_EB6ZNKSV_356SJUWW_5QPVHDE7_EFJA3PEX",
        "commission": "1000",
        "timeout": "1800000000",
        "instruction": "pay on delivery",
        "expiry": "240"
      },
      "notes": [
        "zbc-escrow-request names its first field requester_privkey; zbc-cli uses sender_privkey (ZBC_KEY applies there).",
        "The envelope's recipient is the proposed sender (the payer), so its wallet is told and its history lists the request.",
        "The request's expiry is a number of BLOCKS: the request closes at its own block's height + expiry. A Unix time here would keep it open for centuries."
      ],
      "rules": []
    },
    {
      "name": "FeeVoteCommitment",
      "type": 7,
      "command": "fee-vote-commit",
      "binary": "zbc-fee-vote-commit",
      "description": "Commit a hashed fee vote during the commit phase.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "vote_hash",
          "kind": "hex32",
          "required": true,
          "help": "32-byte vote hash"
        }
      ],
      "body": [
        {
          "name": "vote_hash",
          "encoding": "hex",
          "from": "vote_hash",
          "size": 32
        }
      ],
      "example": {
        "vote_hash": "1111111111111111111111111111111111111111111111111111111111111111"
      },
      "notes": [
        "On a chain with typed node keys the node's own account sends it, with fee 0 and no escrow: ../node-keys.md 5."
      ],
      "rules": []
    },
    {
      "name": "FeeVoteReveal",
      "type": 263,
      "command": "fee-vote-reveal",
      "binary": "zbc-fee-vote-reveal",
      "description": "Reveal the fee vote during the reveal phase; the body carries the sender's signature over the 44 vote bytes.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": "voter_signature",
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "recent_block_hash",
          "kind": "hex32",
          "required": true,
          "help": "reference block hash"
        },
        {
          "name": "recent_block_height",
          "kind": "uint32",
          "required": true,
          "help": "reference block height",
          "min": 0
        },
        {
          "name": "fee_vote",
          "kind": "int64",
          "required": true,
          "help": "proposed fee multiplier",
          "min": 0
        }
      ],
      "body": [
        {
          "name": "recent_block_hash",
          "encoding": "hex",
          "from": "recent_block_hash",
          "size": 32
        },
        {
          "name": "recent_block_height",
          "encoding": "u32le",
          "from": "recent_block_height"
        },
        {
          "name": "fee_vote",
          "encoding": "u64le",
          "from": "fee_vote"
        },
        {
          "name": "voter_signature",
          "encoding": "bytes32",
          "from": "voter_signature",
          "computed": "u32le length (64) then Ed25519(sender seed, the 44 bytes above), no tag"
        }
      ],
      "example": {
        "recent_block_hash": "1111111111111111111111111111111111111111111111111111111111111111",
        "recent_block_height": "1000",
        "fee_vote": "3"
      },
      "notes": [
        "On a chain with typed node keys the node's own account sends it, with fee 0 and no escrow: ../node-keys.md 5.",
        "On a chain with typed node keys the body differs: ../node-keys.md 4."
      ],
      "rules": []
    },
    {
      "name": "FinanceToken",
      "type": 14,
      "command": "finance-token",
      "binary": "zbc-token-finance",
      "description": "Top up a token's survival financing; the fee buys persistence.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "token_id",
          "kind": "int64",
          "required": true,
          "help": "token id"
        },
        {
          "name": "amount",
          "kind": "int64",
          "required": true,
          "help": "ZBC (atomic) that buys persistence, above 0; the fee pays the processing",
          "min": 1
        }
      ],
      "body": [
        {
          "name": "token_id",
          "encoding": "u64le",
          "from": "token_id"
        },
        {
          "name": "amount",
          "encoding": "u64le",
          "from": "amount"
        }
      ],
      "example": {
        "token_id": "123456789",
        "amount": "100000000"
      },
      "notes": [
        "Rule uniform_fee_refund: every chain refuses a 8-byte body without the amount."
      ],
      "rules": []
    },
    {
      "name": "SendZBC",
      "type": 1,
      "command": "fund-escrow-request",
      "binary": null,
      "description": "Fund an escrow request that names you as the payer: a SendZBC escrowed on the request's terms.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt",
        "request"
      ],
      "needs_node": false,
      "custom": "fund_escrow_request",
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "request_id",
          "kind": "int64",
          "required": true,
          "help": "the EscrowRequest's id"
        }
      ],
      "body": [
        {
          "name": "amount",
          "encoding": "custom",
          "from": "amount",
          "computed": "u64le: the request's proposed_amount"
        }
      ],
      "example": {
        "request_id": "42"
      },
      "notes": [
        "commands.md 6.2. The recipient is the requester; the envelope's escrow block names the request (signing.md 3).",
        "Its vectors are in commands.json."
      ],
      "rules": [],
      "vector": {
        "file": "commands.json"
      }
    },
    {
      "name": "FundLongevity",
      "type": 52,
      "command": "fund-longevity",
      "binary": "zbc-fund-longevity",
      "description": "Attach a rent deposit to a transaction so pruning keeps it.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "target_tx_id",
          "kind": "int64",
          "required": true,
          "help": "the transaction to keep, as its int64 id"
        },
        {
          "name": "amount",
          "kind": "int64",
          "required": true,
          "help": "deposit (atomic), minimum 0.1 ZBC",
          "min": 0
        },
        {
          "name": "target_height",
          "kind": "uint32",
          "required": false,
          "help": "block height of the target (GET /api/v1/longevity/quote: state_target_height); omit both target fields to take them from the node",
          "min": 0
        },
        {
          "name": "target_bytes",
          "kind": "int64",
          "required": false,
          "help": "billable size of the target: body + message bytes (quote: state_target_bytes)",
          "min": 0
        }
      ],
      "body": [
        {
          "name": "target_tx_id",
          "encoding": "u64le",
          "from": "target_tx_id"
        },
        {
          "name": "amount",
          "encoding": "u64le",
          "from": "amount"
        },
        {
          "name": "target_height",
          "encoding": "u32le",
          "from": "target_height"
        },
        {
          "name": "target_bytes",
          "encoding": "u64le",
          "from": "target_bytes"
        }
      ],
      "example": {
        "target_tx_id": "-1234567890123456789",
        "amount": "10000000",
        "target_height": "1200",
        "target_bytes": "256"
      },
      "notes": [
        "No zbc-cli subcommand.",
        "The body states the target's height and billable size (rule longevity_stated_target, in force from block 0 on the relaunched chains); a node that predates the rule takes the 16-byte body without them."
      ],
      "rules": []
    },
    {
      "name": "FundStoredFile",
      "type": 296,
      "command": "fund-stored-file",
      "binary": "zbc-fund-stored-file",
      "description": "Add to an active stored file's rent deposit; anyone may, and nothing added comes back.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "file_root",
          "kind": "hex32",
          "required": true,
          "help": "the stored file's root"
        },
        {
          "name": "amount",
          "kind": "int64",
          "required": true,
          "help": "atomic ZBC to add",
          "min": 1e6
        }
      ],
      "body": [
        {
          "name": "file_root",
          "encoding": "hex",
          "from": "file_root",
          "size": 32
        },
        {
          "name": "amount",
          "encoding": "u64le",
          "from": "amount"
        }
      ],
      "example": {
        "file_root": "1111111111111111111111111111111111111111111111111111111111111111",
        "amount": "1000000"
      },
      "notes": [],
      "rules": []
    },
    {
      "name": "GatewayHeartbeat",
      "type": 37,
      "command": "gateway-heartbeat",
      "binary": null,
      "description": "Liveness proof signed by the gateway key over a recent block; any account may relay it.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": "gateway_signature",
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "gateway_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the gateway's own private key",
          "env": "ZBC_REGISTERED_KEY"
        },
        {
          "name": "reference_height",
          "kind": "uint32",
          "required": true,
          "help": "height of a recent confirmed block",
          "min": 0
        },
        {
          "name": "reference_block_hash",
          "kind": "hex32",
          "required": true,
          "help": "that block's hash"
        }
      ],
      "body": [
        {
          "name": "gateway_key",
          "encoding": "pubkey_of_key",
          "from": "gateway_privkey"
        },
        {
          "name": "reference_height",
          "encoding": "u32le",
          "from": "reference_height"
        },
        {
          "name": "reference_block_hash",
          "encoding": "hex",
          "from": "reference_block_hash",
          "size": 32
        },
        {
          "name": "signature",
          "encoding": "hex",
          "from": "signature",
          "size": 64,
          "computed": "Ed25519(gateway seed, the 68 bytes above), no tag"
        }
      ],
      "example": {
        "gateway_privkey": "2222222222222222222222222222222222222222222222222222222222222222",
        "reference_height": "41154",
        "reference_block_hash": "1111111111111111111111111111111111111111111111111111111111111111"
      },
      "notes": [],
      "rules": []
    },
    {
      "name": "SetConsensusParam",
      "type": 51,
      "command": "governance-vote",
      "binary": "zbc-governance-vote",
      "description": "A registry node votes a value for a governable parameter (at the snapshot cycle's end it becomes the average over the counted registry nodes; a vote counts within +20 % / half of today's value).",
      "sender_key": "node_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "node_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key (64 hex). Named node_privkey: ZBC_KEY does not apply; '@env' = ZBC_NODE_KEY, '-' = standard input",
          "env": "ZBC_NODE_KEY"
        },
        {
          "name": "parameter",
          "kind": "string",
          "required": true,
          "help": "parameter name"
        },
        {
          "name": "value",
          "kind": "int64",
          "required": true,
          "help": "the value voted for, raw units",
          "min": 0
        }
      ],
      "body": [
        {
          "name": "parameter",
          "encoding": "str32",
          "from": "parameter"
        },
        {
          "name": "value",
          "encoding": "u64le",
          "from": "value"
        }
      ],
      "example": {
        "parameter": "min_fee",
        "value": "2500000"
      },
      "notes": [
        "No zbc-cli subcommand; the node's own key signs.",
        "On a chain with typed node keys the node's own account sends it, with fee 0 and no escrow: ../node-keys.md 5."
      ],
      "rules": []
    },
    {
      "name": "IssueToken",
      "type": 10,
      "command": "issue-token",
      "binary": "zbc-token-issue",
      "description": "Issue a token backed by ZBC.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "symbol",
          "kind": "string",
          "required": true,
          "help": "2-10 upper-case letters or digits, not a reserved symbol"
        },
        {
          "name": "name",
          "kind": "string",
          "required": true,
          "help": "token name"
        },
        {
          "name": "decimals",
          "kind": "uint8",
          "required": true,
          "help": "0-8, display only",
          "min": 0,
          "max": 8
        },
        {
          "name": "supply",
          "kind": "int64",
          "required": true,
          "help": "total supply (atomic, 10^8 per unit)",
          "min": 0
        },
        {
          "name": "backing",
          "kind": "int64",
          "required": true,
          "help": "ZBC locked as backing (atomic); 0 = unbacked",
          "min": 0
        },
        {
          "name": "flags",
          "kind": "uint8",
          "required": false,
          "help": "bit0 redeemable, bit1 mintable, bit3 unbacked",
          "default": "1",
          "min": 0
        }
      ],
      "body": [
        {
          "name": "decimals",
          "encoding": "u8",
          "from": "decimals"
        },
        {
          "name": "flags",
          "encoding": "u8",
          "from": "flags"
        },
        {
          "name": "supply",
          "encoding": "u64le",
          "from": "supply"
        },
        {
          "name": "backing",
          "encoding": "u64le",
          "from": "backing"
        },
        {
          "name": "symbol",
          "encoding": "str16",
          "from": "symbol"
        },
        {
          "name": "name",
          "encoding": "str16",
          "from": "name"
        }
      ],
      "example": {
        "symbol": "GOLD",
        "name": "Gold token",
        "decimals": "2",
        "supply": "100000000000",
        "backing": "100000000",
        "flags": "1"
      },
      "notes": [],
      "rules": []
    },
    {
      "name": "LinkAccount",
      "type": 55,
      "command": "link-account",
      "binary": null,
      "description": "Link another address into your account group; it consents with its key.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": "group_consent",
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "member_privkey",
          "kind": "privkey",
          "required": true,
          "help": "private key (64 hex) of the ZBC address that joins; it signs its consent"
        },
        {
          "name": "valid_until_height",
          "kind": "uint32",
          "required": true,
          "help": "the consent expires after this block height",
          "min": 0
        },
        {
          "name": "link_seq",
          "kind": "uint32",
          "required": false,
          "help": "the group's current link_seq (0 for a new group)",
          "default": "0",
          "min": 0
        }
      ],
      "body": [
        {
          "name": "version",
          "encoding": "literal",
          "from": "version",
          "value": "01"
        },
        {
          "name": "member",
          "encoding": "custom",
          "from": "member",
          "computed": "u8 36 \u2016 the member's account: 00000000 \u2016 its public key"
        },
        {
          "name": "valid_until_height",
          "encoding": "u32le",
          "from": "valid_until_height"
        },
        {
          "name": "link_seq",
          "encoding": "u32le",
          "from": "link_seq"
        },
        {
          "name": "consent",
          "encoding": "custom",
          "from": "consent",
          "computed": "u8 0 \u2016 u16le 64 \u2016 the member's Ed25519 signature: commands.md 9"
        }
      ],
      "example": {
        "member_privkey": "1111111111111111111111111111111111111111111111111111111111111111",
        "valid_until_height": "200000",
        "link_seq": "0"
      },
      "notes": [
        "commands.md 9."
      ],
      "rules": []
    },
    {
      "name": "LiquidPaymentStop",
      "type": 262,
      "command": "liquid-payment-stop",
      "binary": "zbc-liquid-stop",
      "description": "Stop a liquid payment; the vested part goes to the recipient, the rest back.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "transaction_id",
          "kind": "int64",
          "required": true,
          "help": "the liquid payment's transaction id (first 8 bytes of its hash, int64 LE; often negative)"
        }
      ],
      "body": [
        {
          "name": "transaction_id",
          "encoding": "u64le",
          "from": "transaction_id"
        }
      ],
      "example": {
        "transaction_id": "-1234567890123456789"
      },
      "notes": [],
      "rules": []
    },
    {
      "name": "LiquidPayment",
      "type": 6,
      "command": "liquid-payment",
      "binary": "zbc-liquid-pay",
      "description": "Stream ZBC (or a token) to a recipient, vesting linearly over complete_minutes.",
      "sender_key": "sender_privkey",
      "recipient": "required",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "recipient",
          "kind": "address",
          "required": true,
          "help": "recipient address"
        },
        {
          "name": "amount",
          "kind": "int64",
          "required": true,
          "help": "amount (atomic units)",
          "min": 0
        },
        {
          "name": "complete_minutes",
          "kind": "uint64",
          "required": true,
          "help": "minutes until fully vested",
          "min": 0
        },
        {
          "name": "token_id",
          "kind": "int64",
          "required": false,
          "help": "token to stream instead of ZBC (--token); 0 = ZBC",
          "default": "0"
        }
      ],
      "body": [
        {
          "name": "amount",
          "encoding": "u64le",
          "from": "amount"
        },
        {
          "name": "complete_minutes",
          "encoding": "u64le",
          "from": "complete_minutes"
        },
        {
          "name": "token_id",
          "encoding": "u64le",
          "from": "token_id",
          "when": "token_id != 0"
        }
      ],
      "example": {
        "recipient": "ZBC_2BFLEMTU_FO2KWOQT_NC6UMFPE_43ICESVX_DIAWXL4F_ECRTFSLX_Q43UIV2I",
        "amount": "500000000",
        "complete_minutes": "60"
      },
      "notes": [
        "--token <id> says the same as token_id; two different ones are refused (cli-contract.md 1). zbc-liquid-pay has --token alone."
      ],
      "rules": []
    },
    {
      "name": "CreateMarket",
      "type": 21,
      "command": "market-create",
      "binary": "zbc-market-create",
      "description": "Open a (base, quote) order-book market, paying a rent deposit.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "base_token",
          "kind": "int64",
          "required": true,
          "help": "base token, 0 = ZBC"
        },
        {
          "name": "quote_token",
          "kind": "int64",
          "required": true,
          "help": "quote token, 0 = ZBC"
        },
        {
          "name": "deposit",
          "kind": "int64",
          "required": false,
          "help": "rent deposit (atomic)",
          "default": "0",
          "min": 0
        }
      ],
      "body": [
        {
          "name": "base_token",
          "encoding": "u64le",
          "from": "base_token"
        },
        {
          "name": "quote_token",
          "encoding": "u64le",
          "from": "quote_token"
        },
        {
          "name": "deposit",
          "encoding": "u64le",
          "from": "deposit"
        }
      ],
      "example": {
        "base_token": "123456789",
        "quote_token": "0",
        "deposit": "100000000"
      },
      "notes": [],
      "rules": []
    },
    {
      "name": "MintToken",
      "type": 12,
      "command": "mint-token",
      "binary": "zbc-token-mint",
      "description": "Mint more of a mintable token (adds backing).",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "token_id",
          "kind": "int64",
          "required": true,
          "help": "token id"
        },
        {
          "name": "amount",
          "kind": "int64",
          "required": true,
          "help": "amount (atomic)",
          "min": 0
        }
      ],
      "body": [
        {
          "name": "token_id",
          "encoding": "u64le",
          "from": "token_id"
        },
        {
          "name": "amount",
          "encoding": "u64le",
          "from": "amount"
        }
      ],
      "example": {
        "token_id": "123456789",
        "amount": "1000"
      },
      "notes": [],
      "rules": []
    },
    {
      "name": "MultiSignature",
      "type": 5,
      "command": "multisig",
      "binary": "zbc-multisig",
      "description": "N-of-M multisig SendZBC: the inner transaction plus the participant signatures gathered so far.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": "multisig",
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "participants",
          "kind": "address_list",
          "required": true,
          "help": "comma-separated participant addresses"
        },
        {
          "name": "min_signatures",
          "kind": "uint32",
          "required": true,
          "help": "signatures required (N of M)",
          "min": 0
        },
        {
          "name": "nonce",
          "kind": "int64",
          "required": false,
          "help": "multisig account nonce",
          "default": "0",
          "min_bytes": 1,
          "min": 0
        },
        {
          "name": "signer_privkeys",
          "kind": "privkey",
          "required": true,
          "help": "comma-separated participant keys that sign now",
          "list": true
        },
        {
          "name": "recipient",
          "kind": "address",
          "required": true,
          "help": "inner SendZBC recipient"
        },
        {
          "name": "amount",
          "kind": "int64",
          "required": true,
          "help": "inner amount (atomic)",
          "min": 0
        },
        {
          "name": "inner_fee",
          "kind": "int64",
          "required": false,
          "help": "inner fee (atomic); empty = the node's price for the inner payment, at least 10000000. A second signer gives the same inner_fee and --timestamp",
          "min": 0
        }
      ],
      "body": [
        {
          "name": "info_present",
          "encoding": "literal",
          "from": "info_present",
          "value": "01000000"
        },
        {
          "name": "min_signatures",
          "encoding": "u32le",
          "from": "min_signatures"
        },
        {
          "name": "nonce",
          "encoding": "u64le",
          "from": "nonce"
        },
        {
          "name": "participant_count",
          "encoding": "u32le",
          "from": "participants",
          "computed": "number of participants"
        },
        {
          "name": "participants",
          "encoding": "address_list",
          "from": "participants",
          "computed": "each 36-byte address, in the order given"
        },
        {
          "name": "inner",
          "encoding": "bytes32",
          "from": "inner",
          "computed": "the inner unsigned SendZBC envelope: sender = 36-byte address whose 32-byte key is the multisig address, timestamp = --timestamp or now, fee = inner_fee, body = amount u64le, no escrow, no message"
        },
        {
          "name": "signatures_present",
          "encoding": "literal",
          "from": "signatures_present",
          "value": "01000000"
        },
        {
          "name": "inner_hash",
          "encoding": "hex",
          "from": "inner_hash",
          "size": 32,
          "computed": "SHA3-256(inner) (bare, no tag)"
        },
        {
          "name": "signature_count",
          "encoding": "u32le",
          "from": "signature_count",
          "computed": "number of signer keys"
        },
        {
          "name": "signatures",
          "encoding": "custom",
          "from": "signatures",
          "computed": "sorted by the signer's 36-byte address hex: address (36) \u2016 u32le 64 \u2016 Ed25519(signer seed, participant digest), participant digest = SHA3-256('ZBC-MSIG' (8 ASCII bytes) \u2016 the chain's genesis hash (32) \u2016 the multisig address (32) \u2016 the inner bytes)"
        }
      ],
      "example": {
        "participants": "ZBC_L2HLFDOM_VKKKTEXX_C2P2M6LG_EB6ZNKSV_356SJUWW_5QPVHDE7_EFJA3PEX,ZBC_2BFLEMTU_FO2KWOQT_NC6UMFPE_43ICESVX_DIAWXL4F_ECRTFSLX_Q43UIV2I",
        "min_signatures": "1",
        "nonce": "0",
        "signer_privkeys": "1111111111111111111111111111111111111111111111111111111111111111",
        "recipient": "ZBC_2BFLEMTU_FO2KWOQT_NC6UMFPE_43ICESVX_DIAWXL4F_ECRTFSLX_Q43UIV2I",
        "amount": "1000",
        "inner_fee": "10000000"
      },
      "notes": [
        "multisig address = SHA3-256(min_signatures u32le \u2016 nonce u64le \u2016 count u32le \u2016 the participant addresses sorted bytewise).",
        "The multisig account must be funded (send ZBC to its ZBC_ form) before the inner transaction can execute.",
        "The inner fee has no default of its own (api.md 3c): left empty, the node is asked GET /api/v1/blockchain/estimate-fee?type=1&body_length=8&message_length=0 once the chain is known, and the higher of 10000000 and its answer is signed; a typed one stands and nothing is asked for it; with --offline, or without an answer, 10000000 is signed and standard error says that it is assumed.",
        "The answer names inner_fee and inner_timestamp, with inner_tx_hash, also when the send did not succeed: a second signer gives both again (the inner fee, --timestamp) and so signs the same inner transaction.",
        "Rule multisig_participant_tag: a participant signs the participant digest, which binds the chain and the multisig account, never the ordinary transaction digest of the inner bytes. So --genesis v1 is a usage error: the chain's genesis hash is needed.",
        "inner_hash stays SHA3-256 of the inner bytes: it is the key the chain collects the signatures under, not what is signed.",
        'The output names digest_form "participant" and participant_digest (hex).'
      ],
      "rules": [
        "multisig_participant_tag"
      ]
    },
    {
      "name": "CancelOrder",
      "type": 23,
      "command": "order-cancel",
      "binary": "zbc-order-cancel",
      "description": "Cancel a resting order; the held remainder is refunded.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "order_id",
          "kind": "int64",
          "required": true,
          "help": "order id"
        }
      ],
      "body": [
        {
          "name": "order_id",
          "encoding": "u64le",
          "from": "order_id"
        }
      ],
      "example": {
        "order_id": "99"
      },
      "notes": [],
      "rules": []
    },
    {
      "name": "PlaceOrder",
      "type": 22,
      "command": "order-place",
      "binary": "zbc-order-place",
      "description": "Place a limit or market order on a market.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "market_id",
          "kind": "int64",
          "required": true,
          "help": "market id"
        },
        {
          "name": "side",
          "kind": "uint8",
          "required": true,
          "help": "0 = buy, 1 = sell",
          "min": 0,
          "max": 1
        },
        {
          "name": "price",
          "kind": "int64",
          "required": true,
          "help": "quote per base, scaled by 10^8",
          "min": 0
        },
        {
          "name": "amount",
          "kind": "int64",
          "required": true,
          "help": "base amount (atomic)",
          "min": 0
        },
        {
          "name": "flags",
          "kind": "uint8",
          "required": false,
          "help": "bit0 market order, bit1 post-only",
          "default": "0",
          "min": 0
        },
        {
          "name": "expiry",
          "kind": "int64",
          "required": false,
          "help": "Unix seconds, 0 = good till cancelled",
          "default": "0",
          "min": 0
        }
      ],
      "body": [
        {
          "name": "market_id",
          "encoding": "u64le",
          "from": "market_id"
        },
        {
          "name": "side",
          "encoding": "u8",
          "from": "side"
        },
        {
          "name": "price",
          "encoding": "u64le",
          "from": "price"
        },
        {
          "name": "amount",
          "encoding": "u64le",
          "from": "amount"
        },
        {
          "name": "flags",
          "encoding": "u8",
          "from": "flags"
        },
        {
          "name": "expiry",
          "encoding": "u64le",
          "from": "expiry"
        }
      ],
      "example": {
        "market_id": "7",
        "side": "0",
        "price": "150000000",
        "amount": "1000",
        "flags": "0",
        "expiry": "0"
      },
      "notes": [],
      "rules": []
    },
    {
      "name": "PlaceStopOrder",
      "type": 278,
      "command": "place-stop-order",
      "binary": null,
      "description": "Place an order that enters the book when a trade reaches its trigger price.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "market_id",
          "kind": "int64",
          "required": true,
          "help": "market id"
        },
        {
          "name": "side",
          "kind": "uint8",
          "required": true,
          "help": "0 = bid (buy base), 1 = ask",
          "min": 0,
          "max": 1
        },
        {
          "name": "price",
          "kind": "int64",
          "required": true,
          "help": "quote per base x 1e8",
          "min": 1
        },
        {
          "name": "amount",
          "kind": "int64",
          "required": true,
          "help": "base amount, atomic",
          "min": 1
        },
        {
          "name": "trigger_price",
          "kind": "int64",
          "required": true,
          "help": "quote per base x 1e8",
          "min": 1
        },
        {
          "name": "trigger_direction",
          "kind": "uint8",
          "required": true,
          "help": "0 = fire when a trade is at or below the trigger, 1 = at or above",
          "min": 0,
          "max": 1
        },
        {
          "name": "flags",
          "kind": "uint8",
          "required": false,
          "help": "bit0 market",
          "default": "0",
          "min": 0,
          "max": 1
        },
        {
          "name": "expiry",
          "kind": "int64",
          "required": false,
          "help": "Unix seconds, 0 = good till cancelled",
          "default": "0",
          "min": 0
        }
      ],
      "body": [
        {
          "name": "market_id",
          "encoding": "u64le",
          "from": "market_id"
        },
        {
          "name": "side",
          "encoding": "u8",
          "from": "side"
        },
        {
          "name": "price",
          "encoding": "u64le",
          "from": "price"
        },
        {
          "name": "amount",
          "encoding": "u64le",
          "from": "amount"
        },
        {
          "name": "flags",
          "encoding": "u8",
          "from": "flags"
        },
        {
          "name": "expiry",
          "encoding": "u64le",
          "from": "expiry"
        },
        {
          "name": "trigger_price",
          "encoding": "u64le",
          "from": "trigger_price"
        },
        {
          "name": "trigger_direction",
          "encoding": "u8",
          "from": "trigger_direction"
        }
      ],
      "example": {
        "market_id": "7",
        "side": "1",
        "price": "250000000",
        "amount": "100000000",
        "trigger_price": "240000000",
        "trigger_direction": "0",
        "flags": "0",
        "expiry": "1800000000"
      },
      "notes": [
        "commands.md 1: an expiry that is not 0 must be after the transaction's timestamp."
      ],
      "rules": []
    },
    {
      "name": "QueueAttendance",
      "type": 59,
      "command": "queue-attendance",
      "binary": null,
      "description": "A queued node proves that it is online in this window.",
      "sender_key": "node_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "node_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key (64 hex). Named node_privkey: ZBC_KEY does not apply; '@env' = ZBC_NODE_KEY, '-' = standard input",
          "env": "ZBC_NODE_KEY"
        },
        {
          "name": "block_height",
          "kind": "uint32",
          "required": true,
          "help": "height of a block at most 120 blocks old",
          "min": 0
        },
        {
          "name": "block_hash",
          "kind": "hex32",
          "required": true,
          "help": "that block's hash"
        }
      ],
      "body": [
        {
          "name": "block_height",
          "encoding": "u32le",
          "from": "block_height"
        },
        {
          "name": "block_hash",
          "encoding": "hex",
          "from": "block_hash",
          "size": 32
        }
      ],
      "example": {
        "block_height": "1000",
        "block_hash": "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"
      },
      "notes": [
        "Typed node keys only: the node's own account sends it (../node-keys.md 5), without an escrow.",
        "It is the one command a node's own account may pay for: the default fee applies and a fee given is sent (a queued node pays from its stake)."
      ],
      "rules": [],
      "vector": {
        "key": "ed25519:2222222222222222222222222222222222222222222222222222222222222222"
      }
    },
    {
      "name": "ReassignSchedule",
      "type": 31,
      "command": "reassign-schedule",
      "binary": null,
      "description": "Redirect a schedule's future fires to a new recipient.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "schedule_id",
          "kind": "int64",
          "required": true,
          "help": "schedule id"
        },
        {
          "name": "new_recipient",
          "kind": "address",
          "required": true,
          "help": "new recipient"
        }
      ],
      "body": [
        {
          "name": "schedule_id",
          "encoding": "u64le",
          "from": "schedule_id"
        },
        {
          "name": "new_recipient",
          "encoding": "address",
          "from": "new_recipient"
        }
      ],
      "example": {
        "schedule_id": "11",
        "new_recipient": "ZBC_2BFLEMTU_FO2KWOQT_NC6UMFPE_43ICESVX_DIAWXL4F_ECRTFSLX_Q43UIV2I"
      },
      "notes": [],
      "rules": []
    },
    {
      "name": "RegisterGateway",
      "type": 36,
      "command": "register-gateway",
      "binary": "zbc-gateway-register",
      "description": "Announce a gateway you run, locking the registration stake.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": "key_proof",
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "gateway_key",
          "kind": "key",
          "required": true,
          "help": "gateway public key: 64 hex or ZBG_ address"
        },
        {
          "name": "domain",
          "kind": "string",
          "required": true,
          "help": "public domain, 1-256 bytes",
          "min_bytes": 1,
          "max_bytes": 256
        },
        {
          "name": "url",
          "kind": "string",
          "required": true,
          "help": "base URL",
          "min_bytes": 1
        },
        {
          "name": "gateway_privkey",
          "kind": "privkey",
          "required": false,
          "help": "the gateway key's own private key (64 hex), which signs the registration",
          "env": "ZBC_REGISTERED_KEY"
        },
        {
          "name": "key_proof",
          "kind": "hexbytes",
          "required": false,
          "help": "instead of gateway_privkey: the 64-byte proof the gateway key made for this registration, 128 hex"
        }
      ],
      "body": [
        {
          "name": "gateway_key",
          "encoding": "key32",
          "from": "gateway_key"
        },
        {
          "name": "domain",
          "encoding": "str32",
          "from": "domain"
        },
        {
          "name": "url",
          "encoding": "str32",
          "from": "url"
        },
        {
          "name": "key_proof",
          "encoding": "custom",
          "from": "key_proof",
          "computed": "64 bytes: Ed25519(the gateway key's seed, 'ZBC-REGISTER-GATEWAY' \u2016 the chain's genesis hash (32) \u2016 the sender's 36-byte account \u2016 the body before it), or the key_proof given; rule registry_key_proof_of_possession"
        }
      ],
      "example": {
        "gateway_key": "a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0",
        "domain": "gw.example.org",
        "url": "https://gw.example.org",
        "gateway_privkey": "2222222222222222222222222222222222222222222222222222222222222222"
      },
      "notes": [
        "zbc-gateway-register names its first field owner_privkey.",
        "Exactly one of the registered key's private key and key_proof is given; a registration without the proof is refused by the chain (rule registry_key_proof_of_possession), and here before signing.",
        "The proof binds the chain: --genesis v1 is a usage error.",
        "A private key that is not the registered key's is a usage error; a key_proof the registered key did not make for this sender, chain, key, domain and url is exit 10 (verify_failed). Nothing is signed in either case."
      ],
      "rules": [
        "registry_key_proof_of_possession"
      ]
    },
    {
      "name": "NodeRegistration",
      "type": 2,
      "command": "register-node",
      "binary": "zbc-node-register",
      "description": "Register a node with a locked stake; the owner proves control of the node key.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": true,
      "custom": "proof_of_ownership",
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "node_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the node: its private key (64 hex; ed25519:<64 hex> on a chain with typed node keys), or the proof line ZBCNODE1:... its installer wrote (typed node keys; nothing secret)",
          "env": "ZBC_NODE_KEY"
        },
        {
          "name": "locked_balance",
          "kind": "int64",
          "required": true,
          "help": "stake to lock (atomic)",
          "min": 0
        }
      ],
      "body": [
        {
          "name": "node_public_key",
          "encoding": "pubkey_of_key",
          "from": "node_privkey"
        },
        {
          "name": "owner",
          "encoding": "sender_address",
          "from": "owner",
          "computed": "the owner's 36-byte account"
        },
        {
          "name": "locked_balance",
          "encoding": "u64le",
          "from": "locked_balance"
        },
        {
          "name": "proof_of_ownership",
          "encoding": "custom",
          "from": "proof_of_ownership",
          "computed": "136 bytes: owner address (36) \u2016 latest block hash (32) \u2016 latest block height u32le \u2016 Ed25519(node seed, those 72 bytes); block from GET /api/v1/blocks/latest"
        }
      ],
      "example": {
        "node_privkey": "2222222222222222222222222222222222222222222222222222222222222222",
        "locked_balance": "100000000000"
      },
      "notes": [
        "zbc-node-register takes (node_privkey, owner_privkey, locked_balance): node key first, then the owner key that signs.",
        "On a chain with typed node keys the body differs: ../node-keys.md 4."
      ],
      "rules": []
    },
    {
      "name": "RegisterRelay",
      "type": 48,
      "command": "register-relay",
      "binary": "zbc-relay-register",
      "description": "Announce a relay a gateway runs.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": "key_proof",
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "relay_key",
          "kind": "key",
          "required": true,
          "help": "the relay's ZBR_ address or 64 hex"
        },
        {
          "name": "gateway_key",
          "kind": "key",
          "required": true,
          "help": "the ZBG_ address or 64 hex of the gateway it serves"
        },
        {
          "name": "domain",
          "kind": "string",
          "required": true,
          "help": "public domain, 1-256 bytes",
          "min_bytes": 1,
          "max_bytes": 256
        },
        {
          "name": "url",
          "kind": "string",
          "required": true,
          "help": "base URL",
          "min_bytes": 1
        },
        {
          "name": "relay_privkey",
          "kind": "privkey",
          "required": false,
          "help": "the relay key's own private key (64 hex), which signs the registration",
          "env": "ZBC_REGISTERED_KEY"
        },
        {
          "name": "key_proof",
          "kind": "hexbytes",
          "required": false,
          "help": "instead of relay_privkey: the 64-byte proof the relay key made for this registration, 128 hex"
        }
      ],
      "body": [
        {
          "name": "relay_key",
          "encoding": "key32",
          "from": "relay_key"
        },
        {
          "name": "gateway_key",
          "encoding": "key32",
          "from": "gateway_key"
        },
        {
          "name": "domain",
          "encoding": "str32",
          "from": "domain"
        },
        {
          "name": "url",
          "encoding": "str32",
          "from": "url"
        },
        {
          "name": "key_proof",
          "encoding": "custom",
          "from": "key_proof",
          "computed": "64 bytes: Ed25519(the relay key's seed, 'ZBC-REGISTER-RELAY' \u2016 the chain's genesis hash (32) \u2016 the sender's 36-byte account \u2016 the body before it), or the key_proof given; rule registry_key_proof_of_possession"
        }
      ],
      "example": {
        "relay_key": "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737",
        "gateway_key": "2222222222222222222222222222222222222222222222222222222222222222",
        "domain": "relay.example.org",
        "url": "https://relay.example.org",
        "relay_privkey": "1111111111111111111111111111111111111111111111111111111111111111"
      },
      "notes": [
        "Named relay-register until the ports followed the 0.7.2 tools; the single program is still zbc-relay-register, which names its first field owner_privkey.",
        "Exactly one of the registered key's private key and key_proof is given; a registration without the proof is refused by the chain (rule registry_key_proof_of_possession), and here before signing.",
        "The proof binds the chain: --genesis v1 is a usage error.",
        "A private key that is not the registered key's is a usage error; a key_proof the registered key did not make for this sender, chain, key, domain and url is exit 10 (verify_failed). Nothing is signed in either case."
      ],
      "rules": [
        "registry_key_proof_of_possession"
      ]
    },
    {
      "name": "RegisterRelease",
      "type": 32,
      "command": "register-release",
      "binary": null,
      "description": "Publish a signed binary release (release authority only).",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "version",
          "kind": "string",
          "required": true,
          "help": "release version, 1-256 bytes",
          "min_bytes": 1,
          "max_bytes": 256
        },
        {
          "name": "manifest_hash",
          "kind": "hex32",
          "required": true,
          "help": "manifest hash"
        },
        {
          "name": "release_address",
          "kind": "address",
          "required": true,
          "help": "the release's on-chain address"
        }
      ],
      "body": [
        {
          "name": "version",
          "encoding": "str32",
          "from": "version"
        },
        {
          "name": "manifest_hash",
          "encoding": "hex",
          "from": "manifest_hash",
          "size": 32
        },
        {
          "name": "release_address",
          "encoding": "address",
          "from": "release_address"
        }
      ],
      "example": {
        "version": "0.4.2",
        "manifest_hash": "1111111111111111111111111111111111111111111111111111111111111111",
        "release_address": "ZBC_2BFLEMTU_FO2KWOQT_NC6UMFPE_43ICESVX_DIAWXL4F_ECRTFSLX_Q43UIV2I"
      },
      "notes": [],
      "rules": []
    },
    {
      "name": "UnregisterRelay",
      "type": 49,
      "command": "relay-unregister",
      "binary": "zbc-relay-unregister",
      "description": "Withdraw a relay announcement.",
      "sender_key": "owner_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "owner_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key (64 hex). Named owner_privkey: ZBC_KEY does not apply; '-' = standard input"
        },
        {
          "name": "relay_key",
          "kind": "key",
          "required": true,
          "help": "the relay's ZBR_ address or 64 hex"
        }
      ],
      "body": [
        {
          "name": "relay_key",
          "encoding": "key32",
          "from": "relay_key"
        }
      ],
      "example": {
        "relay_key": "1111111111111111111111111111111111111111111111111111111111111111"
      },
      "notes": [
        "No zbc-cli subcommand."
      ],
      "rules": []
    },
    {
      "name": "ReleaseAuthorityAccept",
      "type": 34,
      "command": "release-authority-accept",
      "binary": null,
      "description": "Accept a pending release-authority handover. Empty body.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        }
      ],
      "body": [],
      "example": {},
      "notes": [],
      "rules": []
    },
    {
      "name": "ReleaseAuthorityPropose",
      "type": 33,
      "command": "release-authority-propose",
      "binary": null,
      "description": "Propose handing the release authority to another account.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "new_authority",
          "kind": "address",
          "required": true,
          "help": "proposed new authority, a ZooBC account",
          "zbc_only": true
        }
      ],
      "body": [
        {
          "name": "new_authority",
          "encoding": "address",
          "from": "new_authority"
        }
      ],
      "example": {
        "new_authority": "ZBC_2BFLEMTU_FO2KWOQT_NC6UMFPE_43ICESVX_DIAWXL4F_ECRTFSLX_Q43UIV2I"
      },
      "notes": [],
      "rules": []
    },
    {
      "name": "RemoveAccountDataset",
      "type": 259,
      "command": "remove-dataset",
      "binary": "zbc-dataset-remove",
      "description": "Remove a key-value property (or your record of a dataset at its ZBS_ address); same body layout as setup-dataset.",
      "sender_key": "sender_privkey",
      "recipient": "required",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "recipient",
          "kind": "address",
          "required": true,
          "help": "dataset subject address"
        },
        {
          "name": "property",
          "kind": "string",
          "required": true,
          "help": "key"
        },
        {
          "name": "value",
          "kind": "string",
          "required": true,
          "help": "value"
        }
      ],
      "body": [
        {
          "name": "property",
          "encoding": "str32",
          "from": "property"
        },
        {
          "name": "value",
          "encoding": "str32",
          "from": "value"
        }
      ],
      "example": {
        "recipient": "ZBC_2BFLEMTU_FO2KWOQT_NC6UMFPE_43ICESVX_DIAWXL4F_ECRTFSLX_Q43UIV2I",
        "property": "role",
        "value": "tester"
      },
      "notes": [
        "Node 0.6.0: the body is property and value only (the node does not compare the value); the setter and subject accounts that used to follow are gone."
      ],
      "rules": []
    },
    {
      "name": "RemoveNodeRegistration",
      "type": 514,
      "command": "remove-node",
      "binary": "zbc-node-remove",
      "description": "Remove a node from the registry; the locked balance returns to the owner.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "node_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the node: its private key (64 hex; ed25519:<64 hex> on a chain with typed node keys), or the proof line ZBCNODE1:... its installer wrote (typed node keys; nothing secret); the node's ZNK_ name will do",
          "env": "ZBC_NODE_KEY"
        }
      ],
      "body": [
        {
          "name": "node_public_key",
          "encoding": "pubkey_of_key",
          "from": "node_privkey"
        }
      ],
      "example": {
        "node_privkey": "2222222222222222222222222222222222222222222222222222222222222222"
      },
      "notes": [
        "zbc-node-remove takes (node_privkey, owner_privkey).",
        "On a chain with typed node keys the body differs: ../node-keys.md 4."
      ],
      "rules": []
    },
    {
      "name": "RevokeRelease",
      "type": 35,
      "command": "revoke-release",
      "binary": null,
      "description": "Revoke a published release.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "version",
          "kind": "string",
          "required": true,
          "help": "version to revoke",
          "min_bytes": 1,
          "max_bytes": 256
        }
      ],
      "body": [
        {
          "name": "version",
          "encoding": "str32",
          "from": "version"
        }
      ],
      "example": {
        "version": "0.4.2"
      },
      "notes": [],
      "rules": []
    },
    {
      "name": "ScheduledTransfer",
      "type": 29,
      "command": "scheduled-transfer",
      "binary": null,
      "description": "Recurring or vested transfers to a recipient.",
      "sender_key": "sender_privkey",
      "recipient": "required",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "recipient",
          "kind": "address",
          "required": true,
          "help": "paid on each fire"
        },
        {
          "name": "token_id",
          "kind": "int64",
          "required": false,
          "help": "0 = ZBC",
          "default": "0"
        },
        {
          "name": "per_fire_amount",
          "kind": "int64",
          "required": true,
          "help": "amount per fire (atomic), > 0",
          "min": 0
        },
        {
          "name": "interval_seconds",
          "kind": "int64",
          "required": false,
          "help": "seconds between fires",
          "default": "0",
          "min": 0
        },
        {
          "name": "remaining_fires",
          "kind": "uint32",
          "required": true,
          "help": "number of fires, >= 1",
          "min": 0,
          "max": 2147483647
        },
        {
          "name": "cliff_seconds",
          "kind": "int64",
          "required": false,
          "help": "delay before the first fire",
          "default": "0",
          "min": 0
        },
        {
          "name": "funding_mode",
          "kind": "uint8",
          "required": false,
          "help": "0 pre-lock now, 1 pull at fire",
          "default": "0",
          "min": 0,
          "max": 1
        },
        {
          "name": "cancel_policy",
          "kind": "uint8",
          "required": false,
          "help": "0 or 1",
          "default": "0",
          "min": 0,
          "max": 1
        },
        {
          "name": "end_time",
          "kind": "int64",
          "required": false,
          "help": "Unix-seconds cutoff, 0 = none",
          "default": "0",
          "min": 0
        }
      ],
      "body": [
        {
          "name": "token_id",
          "encoding": "u64le",
          "from": "token_id"
        },
        {
          "name": "per_fire_amount",
          "encoding": "u64le",
          "from": "per_fire_amount"
        },
        {
          "name": "interval_seconds",
          "encoding": "u64le",
          "from": "interval_seconds"
        },
        {
          "name": "remaining_fires",
          "encoding": "u32le",
          "from": "remaining_fires"
        },
        {
          "name": "cliff_seconds",
          "encoding": "u64le",
          "from": "cliff_seconds"
        },
        {
          "name": "funding_mode",
          "encoding": "u8",
          "from": "funding_mode"
        },
        {
          "name": "cancel_policy",
          "encoding": "u8",
          "from": "cancel_policy"
        },
        {
          "name": "end_time",
          "encoding": "u64le",
          "from": "end_time"
        },
        {
          "name": "reserved",
          "encoding": "literal",
          "from": "reserved",
          "value": "00"
        }
      ],
      "example": {
        "recipient": "ZBC_2BFLEMTU_FO2KWOQT_NC6UMFPE_43ICESVX_DIAWXL4F_ECRTFSLX_Q43UIV2I",
        "token_id": "0",
        "per_fire_amount": "100000000",
        "interval_seconds": "86400",
        "remaining_fires": "3",
        "cliff_seconds": "0",
        "funding_mode": "0",
        "cancel_policy": "0",
        "end_time": "0"
      },
      "notes": [],
      "rules": []
    },
    {
      "name": "Empty",
      "type": 0,
      "command": "send-message",
      "binary": null,
      "description": "Send a message to a recipient, with no other effect.",
      "sender_key": "sender_privkey",
      "recipient": "required",
      "options": [
        "message",
        "encrypt",
        "chain"
      ],
      "needs_node": false,
      "custom": "send_message",
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "recipient",
          "kind": "address",
          "required": true,
          "help": "recipient address"
        }
      ],
      "body": [],
      "example": {
        "recipient": "ZBC_2BFLEMTU_FO2KWOQT_NC6UMFPE_43ICESVX_DIAWXL4F_ECRTFSLX_Q43UIV2I"
      },
      "notes": [
        "commands.md 2. --message is required (usage error without it); --encrypt seals it to the recipient.",
        "The body is empty."
      ],
      "rules": [],
      "vector": {
        "message": "hello zoobc"
      }
    },
    {
      "name": "SendZBCBatch",
      "type": 257,
      "command": "send-zbc-batch",
      "binary": null,
      "description": "Send ZBC to many recipients from a file, 25 payments in one transaction.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "chain"
      ],
      "needs_node": false,
      "custom": "batch",
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "file",
          "kind": "file",
          "required": true,
          "help": "path of a file of `recipient,amount` lines"
        }
      ],
      "body": [
        {
          "name": "count",
          "encoding": "custom",
          "from": "count",
          "computed": "u16le: the payments in this transaction, 1 to 25"
        },
        {
          "name": "payments",
          "encoding": "custom",
          "from": "payments",
          "computed": "per payment: u8 length \u2016 the typed address bytes \u2016 amount u64le"
        }
      ],
      "example": {
        "file": "<a file of recipient,amount lines>"
      },
      "notes": [
        "commands.md 3: the file's form, the refusals, the split into transactions, the fee per payment, the one answer.",
        "Its vectors are in commands.json."
      ],
      "rules": [],
      "vector": {
        "file": "commands.json"
      }
    },
    {
      "name": "SendZBC",
      "type": 1,
      "command": "send-zbc",
      "binary": "zbc-send",
      "description": "Send ZBC from the sender to a recipient; optionally escrowed.",
      "sender_key": "sender_privkey",
      "recipient": "required",
      "options": [
        "message",
        "encrypt",
        "escrow",
        "chain"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "recipient",
          "kind": "address",
          "required": true,
          "help": "recipient address (ZBC_, 64 hex, or another chain's address)"
        },
        {
          "name": "amount",
          "kind": "int64",
          "required": true,
          "help": "amount in atomic units (1 ZBC = 100000000)",
          "min": 0
        }
      ],
      "body": [
        {
          "name": "amount",
          "encoding": "u64le",
          "from": "amount"
        }
      ],
      "example": {
        "recipient": "ZBC_L2HLFDOM_VKKKTEXX_C2P2M6LG_EB6ZNKSV_356SJUWW_5QPVHDE7_EFJA3PEX",
        "amount": "100000000"
      },
      "notes": [
        "zbc-send also accepts --liquid <minutes>, which makes it a LiquidPayment (type 6) instead."
      ],
      "rules": []
    },
    {
      "name": "SetupAccountDataset",
      "type": 3,
      "command": "sender-list-add",
      "binary": null,
      "description": "Add a sender to your accept or refuse list: its hash, never the address.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "holder",
        "chain"
      ],
      "needs_node": false,
      "custom": "sender_list",
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "list",
          "kind": "string",
          "required": true,
          "help": "accept or refuse"
        },
        {
          "name": "sender",
          "kind": "string",
          "required": true,
          "help": "the sender's address, any format the chain holds"
        }
      ],
      "body": [
        {
          "name": "property",
          "encoding": "custom",
          "from": "property",
          "computed": "str32 'senders:<list>:<entry, 64 lower-case hex>'"
        },
        {
          "name": "value",
          "encoding": "custom",
          "from": "value",
          "computed": "str32 empty"
        }
      ],
      "example": {
        "list": "refuse",
        "sender": "ZBC_2BFLEMTU_FO2KWOQT_NC6UMFPE_43ICESVX_DIAWXL4F_ECRTFSLX_Q43UIV2I"
      },
      "notes": [
        "commands.md 10."
      ],
      "rules": []
    },
    {
      "name": "SetupAccountDataset",
      "type": 3,
      "command": "sender-list-mode",
      "binary": null,
      "description": "Switch your sender list: accept only its senders, refuse its senders, or off.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [],
      "needs_node": false,
      "custom": "sender_list",
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "mode",
          "kind": "string",
          "required": true,
          "help": "accept, refuse or off"
        }
      ],
      "body": [
        {
          "name": "property",
          "encoding": "custom",
          "from": "property",
          "computed": "str32 'senders:mode'"
        },
        {
          "name": "value",
          "encoding": "custom",
          "from": "value",
          "computed": "str32 the mode; empty for off"
        }
      ],
      "example": {
        "mode": "accept"
      },
      "notes": [
        "commands.md 10. The mode off is type 259 (RemoveAccountDataset)."
      ],
      "rules": []
    },
    {
      "name": "RemoveAccountDataset",
      "type": 259,
      "command": "sender-list-remove",
      "binary": null,
      "description": "Remove a sender from your accept or refuse list.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "holder",
        "chain"
      ],
      "needs_node": false,
      "custom": "sender_list",
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "list",
          "kind": "string",
          "required": true,
          "help": "accept or refuse"
        },
        {
          "name": "sender",
          "kind": "string",
          "required": true,
          "help": "the sender's address, or its 64-hex entry"
        }
      ],
      "body": [
        {
          "name": "property",
          "encoding": "custom",
          "from": "property",
          "computed": "str32 'senders:<list>:<entry, 64 lower-case hex>'"
        },
        {
          "name": "value",
          "encoding": "custom",
          "from": "value",
          "computed": "str32 empty"
        }
      ],
      "example": {
        "list": "refuse",
        "sender": "ZBC_2BFLEMTU_FO2KWOQT_NC6UMFPE_43ICESVX_DIAWXL4F_ECRTFSLX_Q43UIV2I"
      },
      "notes": [
        "commands.md 10."
      ],
      "rules": []
    },
    {
      "name": "SetDatasetPolicy",
      "type": 43,
      "command": "set-dataset-policy",
      "binary": null,
      "description": "Set a dataset's mode (owner only): 0 private (only the owner writes), 1 open (anyone writes, each in its own keys), 2 public (anyone writes, one shared key space), 3 public and final (as public, and the mode never changes again).",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "object_id",
          "kind": "hex32",
          "required": true,
          "help": "dataset object id"
        },
        {
          "name": "mode",
          "kind": "uint8",
          "required": true,
          "help": "0 private, 1 open, 2 public, 3 public and final",
          "min": 0,
          "max": 3
        }
      ],
      "body": [
        {
          "name": "object_id",
          "encoding": "hex",
          "from": "object_id",
          "size": 32
        },
        {
          "name": "mode",
          "encoding": "u8",
          "from": "mode"
        }
      ],
      "example": {
        "object_id": "1111111111111111111111111111111111111111111111111111111111111111",
        "mode": "1"
      },
      "notes": [],
      "rules": []
    },
    {
      "name": "SetMemberPermissions",
      "type": 57,
      "command": "set-member-permissions",
      "binary": null,
      "description": "Set what a member of the sender's account group may spend (controller only).",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "member",
          "kind": "address",
          "required": true,
          "help": "the member address"
        },
        {
          "name": "flags",
          "kind": "uint8",
          "required": true,
          "help": "1 = may spend, 3 = may spend and move tokens, 0 = receive only",
          "min": 0,
          "max": 3
        },
        {
          "name": "spend_limit",
          "kind": "int64",
          "required": false,
          "help": "atomic ZBC per period (0 = no limit)",
          "default": "0",
          "min": 0
        },
        {
          "name": "period_blocks",
          "kind": "uint32",
          "required": false,
          "help": "blocks per limit window (required when spend_limit > 0)",
          "default": "0",
          "min": 0
        }
      ],
      "body": [
        {
          "name": "version",
          "encoding": "literal",
          "from": "version",
          "value": "01"
        },
        {
          "name": "member",
          "encoding": "address8",
          "from": "member"
        },
        {
          "name": "flags",
          "encoding": "u8",
          "from": "flags"
        },
        {
          "name": "spend_limit",
          "encoding": "u64le",
          "from": "spend_limit"
        },
        {
          "name": "period_blocks",
          "encoding": "u32le",
          "from": "period_blocks"
        }
      ],
      "example": {
        "member": "ZBC_2BFLEMTU_FO2KWOQT_NC6UMFPE_43ICESVX_DIAWXL4F_ECRTFSLX_Q43UIV2I",
        "flags": "1",
        "spend_limit": "100000000",
        "period_blocks": "5760"
      },
      "notes": [
        "zbc-cli set-member-permissions; no single program.",
        "Rule account_groups: accepted from its activation height.",
        "A spend_limit above 0 with period_blocks 0 is refused (commands.md 1)."
      ],
      "rules": []
    },
    {
      "name": "SetSplitPolicy",
      "type": 54,
      "command": "set-split-policy",
      "binary": "zbc-split-policy",
      "description": "Forward every incoming credit of the sender's own account to up to 10 recipients by share. Shares are basis points and may sum below 10000: what they do not cover stays in the account, and so does anything too small to divide. Tokens split the same way. A forwarded share is a plain credit, so a recipient's own policy does not cascade. An empty list clears the policy.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "recipients",
          "kind": "split_list",
          "required": true,
          "help": "ADDRESS=PERCENT, comma separated (max 10); 'clear' or empty removes the policy"
        }
      ],
      "body": [
        {
          "name": "recipients",
          "encoding": "split_list8",
          "from": "recipients"
        }
      ],
      "example": {
        "recipients": "ZBC_2BFLEMTU_FO2KWOQT_NC6UMFPE_43ICESVX_DIAWXL4F_ECRTFSLX_Q43UIV2I=70,ZBC_L2HLFDOM_VKKKTEXX_C2P2M6LG_EB6ZNKSV_356SJUWW_5QPVHDE7_EFJA3PEX=29.5"
      },
      "notes": [
        "Consensus: accepted only by a chain launched with node v0.4.5 or later.",
        "Also zbc-cli set-split-policy.",
        "The account cannot be its own recipient; leave the share unassigned instead."
      ],
      "rules": []
    },
    {
      "name": "SetTransactPolicy",
      "type": 50,
      "command": "set-transact-policy",
      "binary": null,
      "description": "Refuse whole categories of transactions, sent or received.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": "transact_policy",
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "categories",
          "kind": "string",
          "required": true,
          "help": "comma list of categories to REFUSE: payments,apps,tokens,exchange,data,escrow,node,bridge,governance, or 'none' to allow all"
        }
      ],
      "body": [
        {
          "name": "mask",
          "encoding": "custom",
          "from": "mask",
          "computed": "u16le: bit 0 payments, 1 apps, 2 tokens, 3 exchange, 4 data, 5 escrow, 6 node, 7 bridge, 8 governance"
        }
      ],
      "example": {
        "categories": "apps,exchange"
      },
      "notes": [
        "commands.md 1: 'none' and '0' add nothing; another word is a usage error."
      ],
      "rules": []
    },
    {
      "name": "SetupAccountDataset",
      "type": 3,
      "command": "setup-dataset",
      "binary": "zbc-dataset-setup",
      "description": "Set a key-value property on an account (the recipient is the subject); with a dataset's ZBS_ address as the recipient, write a record into that dataset.",
      "sender_key": "sender_privkey",
      "recipient": "required",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "recipient",
          "kind": "address",
          "required": true,
          "help": "dataset subject address"
        },
        {
          "name": "property",
          "kind": "string",
          "required": true,
          "help": "key"
        },
        {
          "name": "value",
          "kind": "string",
          "required": true,
          "help": "value",
          "min_bytes": 1
        }
      ],
      "body": [
        {
          "name": "property",
          "encoding": "str32",
          "from": "property"
        },
        {
          "name": "value",
          "encoding": "str32",
          "from": "value"
        }
      ],
      "example": {
        "recipient": "ZBC_2BFLEMTU_FO2KWOQT_NC6UMFPE_43ICESVX_DIAWXL4F_ECRTFSLX_Q43UIV2I",
        "property": "role",
        "value": "tester"
      },
      "notes": [
        "Node 0.6.0: the body is property and value only; the setter and subject accounts that used to follow are gone (the envelope carries both)."
      ],
      "rules": []
    },
    {
      "name": "StoreFile",
      "type": 40,
      "command": "store-file",
      "binary": null,
      "description": "Anchor a decentralised-storage manifest (root and piece ids) with a rent deposit.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt",
        "private",
        "allow"
      ],
      "needs_node": false,
      "custom": "store_file",
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "file_root",
          "kind": "string",
          "required": true,
          "help": "'auto' (computed here), or the manifest root (64 hex) as the upload route returns it"
        },
        {
          "name": "total_size",
          "kind": "int64",
          "required": true,
          "help": "file size in bytes: above (count - 1) MiB and at most count MiB, count = the number of pieces",
          "min": 0
        },
        {
          "name": "piece_size",
          "kind": "uint32",
          "required": true,
          "help": "piece size in bytes: 1048576 (1 MiB)",
          "min": 0
        },
        {
          "name": "deposit",
          "kind": "int64",
          "required": true,
          "help": "rent deposit (atomic): at least one period's rent",
          "min": 0
        },
        {
          "name": "piece_ids",
          "kind": "hexbytes",
          "required": true,
          "help": "piece id hashes concatenated, count x 32 bytes"
        }
      ],
      "body": [
        {
          "name": "file_root",
          "encoding": "custom",
          "from": "file_root",
          "computed": "32 bytes: SHA3-256('ZBC-STORED-FILE' (15 ASCII bytes) \u2016 the manifest root (32) \u2016 u8 36 \u2016 the sender's 36-byte account \u2016 the access block exactly as the body ends with it (nothing when there is none)); the manifest root = SHA3-256(piece_size u32le \u2016 total_size u64le \u2016 piece_ids)"
        },
        {
          "name": "total_size",
          "encoding": "u64le",
          "from": "total_size"
        },
        {
          "name": "piece_size",
          "encoding": "u32le",
          "from": "piece_size"
        },
        {
          "name": "deposit",
          "encoding": "u64le",
          "from": "deposit"
        },
        {
          "name": "piece_count",
          "encoding": "u32le",
          "from": "piece_ids",
          "computed": "len(piece_ids) / 32"
        },
        {
          "name": "piece_ids",
          "encoding": "hex",
          "from": "piece_ids"
        },
        {
          "name": "access",
          "encoding": "custom",
          "from": "access",
          "computed": "nothing without --private and --allow; else u8 flags (bit0 = --private, bit1 = an allow list follows), then with --allow: u8 count \u2016 per address: u8 length \u2016 the typed address bytes, in the order given"
        }
      ],
      "example": {
        "file_root": "auto",
        "total_size": "1500000",
        "piece_size": "1048576",
        "deposit": "100000000",
        "piece_ids": "11111111111111111111111111111111111111111111111111111111111111112222222222222222222222222222222222222222222222222222222222222222"
      },
      "notes": [
        "Rule stored_file_size_bound: piece_size must be 1048576, piece_ids a non-empty multiple of 32 bytes of at most 100000 pieces, and (count - 1) x 1048576 < total_size <= count x 1048576. Anything else is a usage error.",
        "Rule stored_file_owner_root: the body's first 32 bytes are the owner-bound root, not the manifest root. file_root is 'auto' (or 'AUTO'), or the manifest root as 64 hex, which must equal the one computed from these pieces (usage error otherwise).",
        "--private: the node serves the pieces to the owner alone. --allow <a,b,...>: also to these accounts, 1 to 16 of them, comma separated (a node's name is refused as everywhere). Neither is encryption. With neither the body carries no access block.",
        "The output names file_root (the owner-bound root), manifest_root, root_form, piece_count, and access / allow when given."
      ],
      "rules": [
        "stored_file_size_bound",
        "stored_file_owner_root"
      ]
    },
    {
      "name": "AcceptSwapOffer",
      "type": 19,
      "command": "swap-accept",
      "binary": "zbc-swap-accept",
      "description": "Fill an open swap offer at the terms you name: the offer's give and want, as you saw them.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "offer_id",
          "kind": "int64",
          "required": true,
          "help": "offer id"
        },
        {
          "name": "give_token",
          "kind": "int64",
          "required": true,
          "help": "the token the maker gives, which you receive (0 = ZBC)"
        },
        {
          "name": "give_amount",
          "kind": "int64",
          "required": true,
          "help": "atomic, what you receive, above 0",
          "min": 1
        },
        {
          "name": "want_token",
          "kind": "int64",
          "required": true,
          "help": "the token the maker wants, which you pay (0 = ZBC)"
        },
        {
          "name": "want_amount",
          "kind": "int64",
          "required": true,
          "help": "atomic, what you pay, above 0",
          "min": 1
        }
      ],
      "body": [
        {
          "name": "offer_id",
          "encoding": "u64le",
          "from": "offer_id"
        },
        {
          "name": "give_token",
          "encoding": "u64le",
          "from": "give_token"
        },
        {
          "name": "give_amount",
          "encoding": "u64le",
          "from": "give_amount"
        },
        {
          "name": "want_token",
          "encoding": "u64le",
          "from": "want_token"
        },
        {
          "name": "want_amount",
          "encoding": "u64le",
          "from": "want_amount"
        }
      ],
      "example": {
        "offer_id": "42",
        "give_token": "0",
        "give_amount": "100000000",
        "want_token": "123456789",
        "want_amount": "5000"
      },
      "notes": [
        "Rule swap_accept_terms: the chain fills the offer only while it still holds exactly these terms (40-byte body)."
      ],
      "rules": []
    },
    {
      "name": "CancelSwapOffer",
      "type": 20,
      "command": "swap-cancel",
      "binary": "zbc-swap-cancel",
      "description": "Cancel your open swap offer; the held amount is refunded.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "offer_id",
          "kind": "int64",
          "required": true,
          "help": "offer id"
        }
      ],
      "body": [
        {
          "name": "offer_id",
          "encoding": "u64le",
          "from": "offer_id"
        }
      ],
      "example": {
        "offer_id": "42"
      },
      "notes": [],
      "rules": []
    },
    {
      "name": "CreateSwapOffer",
      "type": 18,
      "command": "swap-create",
      "binary": "zbc-swap-create",
      "description": "Offer give_amount of give_token for want_amount of want_token; the give side is held.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "give_token",
          "kind": "int64",
          "required": true,
          "help": "token to give, 0 = ZBC"
        },
        {
          "name": "give_amount",
          "kind": "int64",
          "required": true,
          "help": "atomic",
          "min": 0
        },
        {
          "name": "want_token",
          "kind": "int64",
          "required": true,
          "help": "token wanted, 0 = ZBC"
        },
        {
          "name": "want_amount",
          "kind": "int64",
          "required": true,
          "help": "atomic",
          "min": 0
        },
        {
          "name": "expiry",
          "kind": "int64",
          "required": false,
          "help": "Unix seconds, 0 = good till cancelled",
          "default": "0",
          "min": 0
        },
        {
          "name": "counterparty",
          "kind": "address",
          "required": false,
          "help": "the only account that may take the offer, any kind that can sign (empty = an open offer)",
          "default": ""
        }
      ],
      "body": [
        {
          "name": "give_token",
          "encoding": "u64le",
          "from": "give_token"
        },
        {
          "name": "give_amount",
          "encoding": "u64le",
          "from": "give_amount"
        },
        {
          "name": "want_token",
          "encoding": "u64le",
          "from": "want_token"
        },
        {
          "name": "want_amount",
          "encoding": "u64le",
          "from": "want_amount"
        },
        {
          "name": "expiry",
          "encoding": "u64le",
          "from": "expiry"
        },
        {
          "name": "counterparty",
          "encoding": "address32",
          "from": "counterparty",
          "when": "counterparty != ''"
        }
      ],
      "example": {
        "give_token": "0",
        "give_amount": "100000000",
        "want_token": "123456789",
        "want_amount": "5000",
        "expiry": "0",
        "counterparty": "ZBC_2BFLEMTU_FO2KWOQT_NC6UMFPE_43ICESVX_DIAWXL4F_ECRTFSLX_Q43UIV2I"
      },
      "notes": [
        "Node 0.6.0: the counterparty is length-prefixed (u32le) and typed; the node refuses a kind that cannot sign. zbc-swap-create (the single program) takes no counterparty: an open offer only."
      ],
      "rules": []
    },
    {
      "name": "TransferDataset",
      "type": 42,
      "command": "transfer-dataset",
      "binary": null,
      "description": "Propose transferring a dataset object to a new owner.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "object_id",
          "kind": "hex32",
          "required": true,
          "help": "dataset object id = the creating transaction hash"
        },
        {
          "name": "new_owner",
          "kind": "address",
          "required": true,
          "help": "new owner"
        }
      ],
      "body": [
        {
          "name": "object_id",
          "encoding": "hex",
          "from": "object_id",
          "size": 32
        },
        {
          "name": "new_owner",
          "encoding": "address",
          "from": "new_owner"
        }
      ],
      "example": {
        "object_id": "1111111111111111111111111111111111111111111111111111111111111111",
        "new_owner": "ZBC_2BFLEMTU_FO2KWOQT_NC6UMFPE_43ICESVX_DIAWXL4F_ECRTFSLX_Q43UIV2I"
      },
      "notes": [],
      "rules": []
    },
    {
      "name": "TransferGroupControl",
      "type": 58,
      "command": "transfer-group-control",
      "binary": null,
      "description": "Hand control of your group to another member; it consents with its key.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": "group_consent",
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "new_controller_privkey",
          "kind": "privkey",
          "required": true,
          "help": "private key (64 hex) of the member taking control; it signs its consent"
        },
        {
          "name": "valid_until_height",
          "kind": "uint32",
          "required": true,
          "help": "the consent expires after this block height",
          "min": 0
        },
        {
          "name": "link_seq",
          "kind": "uint32",
          "required": false,
          "help": "the group's current link_seq",
          "default": "0",
          "min": 0
        }
      ],
      "body": [
        {
          "name": "version",
          "encoding": "literal",
          "from": "version",
          "value": "01"
        },
        {
          "name": "new_controller",
          "encoding": "custom",
          "from": "new_controller",
          "computed": "u8 36 \u2016 the new controller's account: 00000000 \u2016 its public key"
        },
        {
          "name": "valid_until_height",
          "encoding": "u32le",
          "from": "valid_until_height"
        },
        {
          "name": "link_seq",
          "encoding": "u32le",
          "from": "link_seq"
        },
        {
          "name": "consent",
          "encoding": "custom",
          "from": "consent",
          "computed": "u8 0 \u2016 u16le 64 \u2016 the new controller's Ed25519 signature: commands.md 9"
        }
      ],
      "example": {
        "new_controller_privkey": "1111111111111111111111111111111111111111111111111111111111111111",
        "valid_until_height": "200000",
        "link_seq": "3"
      },
      "notes": [
        "commands.md 9."
      ],
      "rules": []
    },
    {
      "name": "TransferTokenBatch",
      "type": 267,
      "command": "transfer-token-batch",
      "binary": null,
      "description": "Transfer tokens to many recipients from a file, 32 transfers in one transaction.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "chain"
      ],
      "needs_node": false,
      "custom": "batch",
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "file",
          "kind": "file",
          "required": true,
          "help": "path of a file of `token_id,recipient,amount` lines"
        }
      ],
      "body": [
        {
          "name": "count",
          "encoding": "custom",
          "from": "count",
          "computed": "u16le: the transfers in this transaction, 1 to 32"
        },
        {
          "name": "transfers",
          "encoding": "custom",
          "from": "transfers",
          "computed": "per transfer: token id u64le \u2016 u8 length \u2016 the typed address bytes \u2016 amount u64le"
        }
      ],
      "example": {
        "file": "<a file of token_id,recipient,amount lines>"
      },
      "notes": [
        "commands.md 3.",
        "Its vectors are in commands.json."
      ],
      "rules": [],
      "vector": {
        "file": "commands.json"
      }
    },
    {
      "name": "TransferToken",
      "type": 11,
      "command": "transfer-token",
      "binary": "zbc-token-transfer",
      "description": "Transfer a token to a recipient.",
      "sender_key": "sender_privkey",
      "recipient": "required",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "recipient",
          "kind": "address",
          "required": true,
          "help": "recipient address"
        },
        {
          "name": "token_id",
          "kind": "int64",
          "required": true,
          "help": "token id"
        },
        {
          "name": "amount",
          "kind": "int64",
          "required": true,
          "help": "amount (atomic), > 0",
          "min": 1
        }
      ],
      "body": [
        {
          "name": "token_id",
          "encoding": "u64le",
          "from": "token_id"
        },
        {
          "name": "amount",
          "encoding": "u64le",
          "from": "amount"
        }
      ],
      "example": {
        "recipient": "ZBC_2BFLEMTU_FO2KWOQT_NC6UMFPE_43ICESVX_DIAWXL4F_ECRTFSLX_Q43UIV2I",
        "token_id": "-4611686018427387904",
        "amount": "500"
      },
      "notes": [],
      "rules": []
    },
    {
      "name": "UnlinkAccount",
      "type": 56,
      "command": "unlink-account",
      "binary": null,
      "description": "Remove a member address from the sender's account group, or leave it. It takes nothing with it.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "member",
          "kind": "address",
          "required": true,
          "help": "the address leaving the group (your own to leave; any member if you are the controller)"
        }
      ],
      "body": [
        {
          "name": "version",
          "encoding": "literal",
          "from": "version",
          "value": "01"
        },
        {
          "name": "member",
          "encoding": "address8",
          "from": "member"
        }
      ],
      "example": {
        "member": "ZBC_2BFLEMTU_FO2KWOQT_NC6UMFPE_43ICESVX_DIAWXL4F_ECRTFSLX_Q43UIV2I"
      },
      "notes": [
        "zbc-cli unlink-account; no single program.",
        "Rule account_groups: accepted from its activation height."
      ],
      "rules": []
    },
    {
      "name": "UnregisterGateway",
      "type": 38,
      "command": "unregister-gateway",
      "binary": "zbc-gateway-unregister",
      "description": "Withdraw a gateway you registered; the stake is refunded.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "gateway_key",
          "kind": "key",
          "required": true,
          "help": "gateway public key"
        }
      ],
      "body": [
        {
          "name": "gateway_key",
          "encoding": "key32",
          "from": "gateway_key"
        }
      ],
      "example": {
        "gateway_key": "2222222222222222222222222222222222222222222222222222222222222222"
      },
      "notes": [
        "zbc-gateway-unregister names its first field owner_privkey."
      ],
      "rules": []
    },
    {
      "name": "NodeRegistrationUpdate",
      "type": 258,
      "command": "update-node",
      "binary": "zbc-node-update",
      "description": "Change a node registration's locked balance, or the node's key (typed node keys).",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": true,
      "custom": "proof_of_ownership",
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "node_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the node: its private key (64 hex; ed25519:<64 hex> on a chain with typed node keys), or the proof line ZBCNODE1:... its installer wrote (typed node keys; nothing secret); in a key change the node's ZNK_ name will do",
          "env": "ZBC_NODE_KEY"
        },
        {
          "name": "locked_balance",
          "kind": "int64",
          "required": true,
          "help": "new stake (atomic); in a key change the present stake, or 0 for a node that locks nothing",
          "min": 0
        },
        {
          "name": "new_node_privkey",
          "kind": "privkey",
          "required": false,
          "help": "typed node keys only, to change the node's key: the new key as ed25519:<64 hex>, or the proof line ZBCNODE1:... made with the new key for this owner. The replaced key can never be used again. ZBC_NEW_NODE_KEY is read only for @env",
          "env": "ZBC_NEW_NODE_KEY"
        }
      ],
      "body": [
        {
          "name": "node_public_key",
          "encoding": "pubkey_of_key",
          "from": "node_privkey"
        },
        {
          "name": "locked_balance",
          "encoding": "u64le",
          "from": "locked_balance"
        },
        {
          "name": "proof_of_ownership",
          "encoding": "custom",
          "from": "proof_of_ownership",
          "computed": "as register-node"
        }
      ],
      "example": {
        "node_privkey": "2222222222222222222222222222222222222222222222222222222222222222",
        "locked_balance": "200000000000"
      },
      "notes": [
        "zbc-node-update takes (node_privkey, owner_privkey, new_locked_balance).",
        "On a chain with typed node keys the body differs: ../node-keys.md 4.",
        "new_node_privkey changes the node's key: ../node-keys.md 9. It is no part of the body on a chain with bare node keys."
      ],
      "rules": []
    },
    {
      "name": "ClaimVoucher",
      "type": 64,
      "command": "voucher-claim",
      "binary": null,
      "description": "Claim a voucher from its QR text into an account; the voucher pays the fee.",
      "sender_key": "voucher_qr",
      "recipient": "none",
      "options": [
        "create-tx-id",
        "chain"
      ],
      "needs_node": false,
      "custom": "voucher_claim",
      "params": [
        {
          "name": "voucher_qr",
          "kind": "voucher",
          "required": true,
          "help": "the voucher's QR text, ZBCV1:<8 hex>:<64 hex>: '-' reads standard input, '@env' or nothing reads ZBC_VOUCHER",
          "env": "ZBC_VOUCHER"
        },
        {
          "name": "receiver",
          "kind": "address",
          "required": true,
          "help": "the account that receives"
        }
      ],
      "body": [
        {
          "name": "create_tx_id",
          "encoding": "custom",
          "from": "create_tx_id",
          "computed": "u64le: the id of the CreateVoucher, as the node lists it"
        }
      ],
      "example": {
        "receiver": "ZBC_2BFLEMTU_FO2KWOQT_NC6UMFPE_43ICESVX_DIAWXL4F_ECRTFSLX_Q43UIV2I"
      },
      "notes": [
        "commands.md 4.2. The voucher's own key signs; the envelope's recipient is the receiver. It asks a node and does not run --offline.",
        "Its vectors are in commands.json."
      ],
      "rules": [],
      "vector": {
        "file": "commands.json"
      }
    },
    {
      "name": "CreateVoucher",
      "type": 63,
      "command": "voucher-create",
      "binary": null,
      "description": "Make 1 to 100 vouchers in one transaction, each held under a fresh claim key and claimed once before its end.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "qr-file"
      ],
      "needs_node": false,
      "custom": "voucher_create",
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "count",
          "kind": "uint32",
          "required": true,
          "help": "how many vouchers",
          "min": 1,
          "max": 100
        },
        {
          "name": "amount",
          "kind": "int64",
          "required": true,
          "help": "per voucher, atomic: ZBC (at least 10000000 = 0.1 ZBC), or units of the token (a multiple of its step)",
          "min": 0
        },
        {
          "name": "lifetime_blocks",
          "kind": "uint32",
          "required": true,
          "help": "blocks until a voucher ends and goes back to you (30 days is 172800)",
          "min": 1,
          "max": 2102400
        },
        {
          "name": "token_id",
          "kind": "int64",
          "required": false,
          "help": "what the vouchers hold: 0 = ZBC, or a genesis coin's or user token's id",
          "default": "0"
        }
      ],
      "body": [
        {
          "name": "lifetime_blocks",
          "encoding": "u32le",
          "from": "lifetime_blocks"
        },
        {
          "name": "count",
          "encoding": "u16le",
          "from": "count"
        },
        {
          "name": "token_id",
          "encoding": "u64le",
          "from": "token_id",
          "when": "token_id != 0"
        },
        {
          "name": "entries",
          "encoding": "custom",
          "from": "entries",
          "computed": "per voucher: its claim key's 32-byte public key \u2016 amount u64le"
        }
      ],
      "example": {
        "count": "2",
        "amount": "10000000",
        "lifetime_blocks": "172800",
        "token_id": "0"
      },
      "notes": [
        "commands.md 4.1: the QR texts, the file they are written to BEFORE anything is signed, what the node's answer does to that file.",
        "The claim keys are drawn at random on every run; commands.json has transactions of the C++ tool with their claim seeds."
      ],
      "rules": [],
      "vector": {
        "file": "commands.json"
      }
    },
    {
      "name": "ExtendVoucher",
      "type": 65,
      "command": "voucher-extend",
      "binary": null,
      "description": "Pay a waiting voucher a longer life; anybody may.",
      "sender_key": "sender_privkey",
      "recipient": "none",
      "options": [
        "message",
        "encrypt"
      ],
      "needs_node": false,
      "custom": null,
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "create_tx_id",
          "kind": "int64",
          "required": true,
          "help": "the id of the CreateVoucher that made the voucher"
        },
        {
          "name": "claim_key",
          "kind": "hex32",
          "required": true,
          "help": "the voucher's PUBLIC claim key (64 hex), never its QR text"
        },
        {
          "name": "extra_blocks",
          "kind": "uint32",
          "required": true,
          "help": "blocks to add (30 days is 172800)",
          "min": 1,
          "max": 2102400
        }
      ],
      "body": [
        {
          "name": "create_tx_id",
          "encoding": "u64le",
          "from": "create_tx_id"
        },
        {
          "name": "claim_key",
          "encoding": "hex",
          "from": "claim_key",
          "size": 32
        },
        {
          "name": "extra_blocks",
          "encoding": "u32le",
          "from": "extra_blocks"
        }
      ],
      "example": {
        "create_tx_id": "-1234567890123456789",
        "claim_key": "a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0",
        "extra_blocks": "172800"
      },
      "notes": [],
      "rules": []
    }
  ];
  var COMMAND_BY_NAME = new Map(COMMANDS.map((c) => [c.command, c]));
  var HELPERS = new Map([
    {
      "command": "registration-proof",
      "description": "Make a gateway's or relay's key proof for a registration another account sends (no transaction)",
      "params": [
        {
          "name": "kind",
          "kind": "string",
          "required": true,
          "help": "gateway or relay"
        },
        {
          "name": "owner",
          "kind": "address",
          "required": true,
          "help": "the account that sends the registration"
        },
        {
          "name": "domain",
          "kind": "string",
          "required": true,
          "help": "the domain the registration names"
        },
        {
          "name": "url",
          "kind": "string",
          "required": true,
          "help": "the url the registration names"
        },
        {
          "name": "gateway_key",
          "kind": "string",
          "required": false,
          "help": "for a relay: the gateway it serves (ZBG_ address or 64 hex); empty for a gateway",
          "default": ""
        },
        {
          "name": "registered_privkey",
          "kind": "privkey",
          "required": false,
          "help": "the gateway's (or relay's) private key: ZBC_REGISTERED_KEY, or '-' for standard input",
          "env": "ZBC_REGISTERED_KEY",
          "default": ""
        }
      ],
      "options": [],
      "section": "commands.md 12.1"
    },
    {
      "command": "sender-list-entry",
      "description": "The entry (hash) and the two row names of a sender on a holder's list, computed here",
      "params": [
        {
          "name": "holder",
          "kind": "string",
          "required": true,
          "help": "the list's account"
        },
        {
          "name": "sender",
          "kind": "string",
          "required": true,
          "help": "the sender's account"
        }
      ],
      "options": [
        "chain"
      ],
      "section": "commands.md 12.2"
    },
    {
      "command": "block-entry",
      "description": "The entry (hash) of a sender on a holder's lines, computed here",
      "params": [
        {
          "name": "holder",
          "kind": "string",
          "required": true,
          "help": "the lines' account"
        },
        {
          "name": "sender",
          "kind": "string",
          "required": true,
          "help": "the sender's account"
        }
      ],
      "options": [
        "chain"
      ],
      "section": "commands.md 12.2"
    },
    {
      "command": "sender-list-check",
      "description": "Would the next block accept a payment from this sender to this account? (its sender list)",
      "params": [
        {
          "name": "recipient",
          "kind": "string",
          "required": true,
          "help": "the account paid"
        },
        {
          "name": "sender",
          "kind": "string",
          "required": true,
          "help": "the account that would send"
        }
      ],
      "options": [
        "chain"
      ],
      "section": "commands.md 12.3"
    },
    {
      "command": "block-check",
      "description": "Would the next block let this sender's transaction reach this account? (its lines)",
      "params": [
        {
          "name": "recipient",
          "kind": "string",
          "required": true,
          "help": "the account it reaches"
        },
        {
          "name": "sender",
          "kind": "string",
          "required": true,
          "help": "the account that would send"
        },
        {
          "name": "type",
          "kind": "string",
          "required": false,
          "help": "the transaction type number",
          "default": "1"
        }
      ],
      "options": [
        "chain"
      ],
      "section": "commands.md 12.3"
    },
    {
      "command": "sender-list-show",
      "description": "Show an account's sender list (mode, counts, entries)",
      "params": [
        {
          "name": "account",
          "kind": "string",
          "required": true,
          "help": "the list's account"
        }
      ],
      "options": [
        "chain",
        "test"
      ],
      "section": "commands.md 12.4"
    },
    {
      "command": "block-show",
      "description": "Show an account's blocking lines",
      "params": [
        {
          "name": "account",
          "kind": "string",
          "required": true,
          "help": "the lines' account"
        }
      ],
      "options": [
        "chain",
        "test"
      ],
      "section": "commands.md 12.4"
    },
    {
      "command": "storage-duty",
      "description": "Show a registry node's counted missed storage rounds and their charges",
      "params": [
        {
          "name": "node",
          "kind": "string",
          "required": false,
          "help": "node id, ZNK_ name or key hash, 64 hex (default: the node the API runs on)",
          "default": ""
        }
      ],
      "options": [
        "node"
      ],
      "section": "commands.md 12.5"
    },
    {
      "command": "cancel-pending",
      "description": "Ask the node to drop YOUR pending transaction (signed; local to that node)",
      "params": [
        {
          "name": "sender_privkey",
          "kind": "privkey",
          "required": true,
          "help": "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY"
        },
        {
          "name": "transaction_hash",
          "kind": "string",
          "required": true,
          "help": "hash of your pending transaction (64 hex)"
        }
      ],
      "options": [],
      "section": "commands.md 12.6"
    },
    {
      "command": "verify-wallet-notice",
      "description": "Check the chain's wallet.release notice in a node's answer: set and signed by the wallet publisher (no node asked)",
      "params": [
        {
          "name": "publisher",
          "kind": "string",
          "required": true,
          "help": "the chain's pinned wallet publisher (ZBC_, or 72 / 64 hex): never an account a node names"
        },
        {
          "name": "answer_file",
          "kind": "string",
          "required": true,
          "help": "a file holding the node's answer to GET /api/v1/accounts/<publisher>/datasets/own/wallet.release"
        }
      ],
      "options": [],
      "section": "commands.md 12.7"
    }
  ].map((h) => [h.command, h]));

  // src/helpers.ts
  var has2 = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
  var str = (v) => typeof v === "string" ? v : v === void 0 || v === null ? "" : typeof v === "object" ? lineJson(v) : String(v);
  function two(v, a, b, chain) {
    return [accountOf(v[a], chain, "not an address: " + v[a]), accountOf(v[b], chain, "not an address: " + v[b])];
  }
  function entryOf(command, ctx, holder, sender) {
    const genesis = needGenesis(ctx, ENTRY_NEEDS_CHAIN);
    const entry = bytesToHex(senderEntry(genesis, holder, sender));
    const out = { holder: bytesToHex(holder), sender: bytesToHex(sender), genesis_hash: bytesToHex(genesis), entry };
    if (command === "block-entry") {
      out.property = "block:funds:" + entry;
      return { code: 0, out, verbose: `Entry:    ${entry}
Property: block:<kind>:${entry}
` };
    }
    out.accept_property = "senders:accept:" + entry;
    out.refuse_property = "senders:refuse:" + entry;
    return { code: 0, out, verbose: `Entry:   ${entry}
Accept:  ${out.accept_property}
Refuse:  ${out.refuse_property}
` };
  }
  async function check(command, v, client, chain) {
    const [recipient, sender] = two(v, "recipient", "sender", chain);
    if (command === "sender-list-check") {
      const j2 = await client.getOrRaise(`/api/v1/accounts/${bytesToHex(recipient)}/sender-list/check?sender=${bytesToHex(sender)}`);
      const ok = j2.accepted === true;
      return { code: ok ? 0 : ExitCode.rejected, out: j2, verbose: `${ok ? "ACCEPTED" : "REFUSED"} (${str(j2.mode)}): ${str(j2.reason)}
` };
    }
    const kind = v.type || "1";
    if (!/^[0-9]+$/.test(kind)) throw usage("the type is a transaction type number");
    const j = await client.getOrRaise(`/api/v1/accounts/${bytesToHex(recipient)}/block-lines/check?sender=${bytesToHex(sender)}&type=${kind}`);
    const blocked = j.blocked === true;
    return { code: blocked ? ExitCode.rejected : 0, out: j, verbose: `${blocked ? "BLOCKED: " : "ARRIVES: "}${str(j.reason)}
` };
  }
  async function show(command, v, o) {
    const lists = command === "sender-list-show", chain = o.chain ?? "";
    const account = accountOf(v.account, chain, "not an address: " + v.account);
    const route = lists ? "sender-list?limit=2001" : "block-lines?limit=2000", member = lists ? "entries" : "lines";
    const kinds = lists ? { list: "text", entry: "text" } : { action: "text", kind: "text", who: "text" };
    let rows = [];
    let out = null;
    let after = "";
    for (let page = 0; page < 10; page++) {
      const p = await o.client.getOrRaise(`/api/v1/accounts/${bytesToHex(account)}/${route}${after ? "&after=" + after : ""}`);
      if (!out || Object.keys(out).length === 0) out = { ...p };
      const listed = p[member] ?? [];
      if (!Array.isArray(listed) || !listed.every((row) => ofKinds(row, kinds))) throw noAnswer("list");
      rows = rows.concat(listed);
      if (typeof p.next !== "string") break;
      after = p.next;
    }
    const answer = out ?? {};
    answer[member] = rows;
    delete answer.next;
    if (has2(v, "--test")) {
      const genesis = needGenesis(await o.context(), ENTRY_NEEDS_CHAIN);
      let content;
      try {
        if (!o.readFile) throw new Error("no file can be read here");
        content = o.readFile(v["--test"]);
      } catch {
        throw usage("--test: cannot read " + v["--test"]);
      }
      const addresses = new TextDecoder("utf-8", { ignoreBOM: true }).decode(content).split("\n").map((x) => stripOf(x, " 	\r"));
      const holder = answeredHolder(answer, "holder");
      const tested = [];
      for (const text2 of addresses) {
        if (!text2 || text2[0] === "#") continue;
        let entry;
        try {
          entry = bytesToHex(senderEntry(genesis, holder, parseAccount(text2, chain).bytes));
        } catch {
          tested.push({ address: text2, error: "not an address" });
          continue;
        }
        const row = { address: text2, entry };
        if (lists) {
          const on = rows.filter((r) => r.entry === entry).map((r) => r.list);
          row.on_accept_list = on.includes("accept");
          row.on_refuse_list = on.some((x) => x !== "accept");
        } else row.lines = rows.filter((r) => r.who === entry).map((r) => `${str(r.action)} ${str(r.kind)}`);
        tested.push(row);
      }
      answer.tested = tested;
    }
    return { code: 0, out: answer, verbose: stringifyJson(answer, 2) + "\n" };
  }
  async function storageDuty(v, client) {
    let node = v.node ?? "";
    if (has2(v, "--node")) {
      if (node && node !== v["--node"]) throw usage("the node is named twice (an argument and --node)");
      node = v["--node"];
    }
    if (node.startsWith("ZNK_")) {
      try {
        node = bytesToHex(parseKey32(node));
      } catch (e) {
        throw usage(`--node: ${e.message}`);
      }
    }
    if (node && !/^[0-9]+$/.test(node) && !isHex(node, 64)) throw usage("--node must be a node id, its ZNK_ name or its key hash (64 hex): " + node);
    const j = await client.getOrRaise("/api/v1/storage/duty" + (node ? "?node=" + node : ""));
    return { code: 0, out: j, verbose: stringifyJson(j, 2) + "\n" };
  }
  var CANCEL_AT_A_GATEWAY = "this address takes no cancel (a gateway passes only GET and POST): give the API of the node that holds the transaction, --api http://<node>:8080";
  function cancelPendingDigest(genesisHash, transactionHash2, timestamp) {
    return sha3_256(concat(utf8("ZBC-CANCEL-v2"), genesisHash, transactionHash2, new ByteWriter().i64(timestamp).finish()));
  }
  async function cancelPending(v, o) {
    if (!isHex(v.sender_privkey, 64)) throw usage("sender_privkey must be 64 hex characters (a 32-byte private key)");
    const kp = keyPairFromSeed(v.sender_privkey);
    if (!isHex(v.transaction_hash, 64)) throw usage("transaction hash must be 64 hex characters");
    if (o.offline)
      throw usage("cancel-pending asks a node to drop a transaction it holds, so it does not run --offline: run it without --offline, against the node that holds the transaction");
    const genesis = needGenesis(await o.context(), "the cancel request is bound to one chain: it needs the chain's genesis (a node, or --genesis <hex>)");
    const txHash = v.transaction_hash.toLowerCase(), timestamp = BigInt(o.timestamp);
    const digest = cancelPendingDigest(genesis, hexToBytes(txHash), timestamp);
    const signature = sign(digest, kp.seed);
    const { status, body } = await o.client.cancelPending(txHash, signature, timestamp);
    const code = status === 200 ? 0 : status === 404 ? ExitCode.not_found : status === 403 ? ExitCode.verify_failed : status >= 500 ? ExitCode.node_busy : ExitCode.rejected;
    const out = isObject(body) ? { ...body } : { raw: body };
    Object.assign(out, { http_code: status, timestamp, digest: bytesToHex(digest), signature: bytesToHex(signature) });
    if (status === 405) out.hint = CANCEL_AT_A_GATEWAY;
    return { code, out, verbose: `Signed at: ${timestamp}
Digest:    ${bytesToHex(digest)}
${lineJson(body)}
` };
  }
  async function registrationProof(v, o) {
    const kind = v.kind;
    if (kind !== "gateway" && kind !== "relay") throw usage(`kind must be gateway or relay, got "${kind}"`);
    let owner;
    try {
      owner = parseAccount(v.owner);
    } catch (e) {
      throw usage(`owner: ${e.message}`);
    }
    const domain = v.domain, url = v.url;
    let gateway = v.gateway_key ?? "";
    if (utf8(domain).length < 1 || utf8(domain).length > 256) throw usage("domain length must be 1-256");
    if (utf8(url).length < 1 || utf8(url).length > 1024) throw usage("url length must be 1-1024");
    if (kind === "gateway" && gateway) throw usage("a gateway's registration names no gateway key: leave gateway_key empty");
    if (kind === "relay" && !gateway) throw usage("a relay's registration names the gateway it serves: give gateway_key");
    if (kind === "relay") {
      try {
        gateway = bytesToHex(parseKey32(gateway));
      } catch (e) {
        throw usage(`gateway_key: ${e.message}`);
      }
    }
    if (!v.registered_privkey) throw usage(`the ${kind} key's private key signs the proof: set ZBC_REGISTERED_KEY or pass - to read it from stdin`);
    if (!isHex(v.registered_privkey, 64)) throw usage("registered_privkey: Private key must be 64 hex characters (32 bytes)");
    const kp = keyPairFromSeed(v.registered_privkey);
    const genesis = needGenesis(await o.context(), "the key proof binds the chain's genesis hash: name the chain (--genesis <hex>, or a node), not v1");
    const registration = { [`${kind}_key`]: bytesToHex(kp.publicKey) };
    if (kind === "relay") registration.gateway_key = gateway;
    registration.domain = domain;
    registration.url = url;
    const def = COMMAND_BY_NAME.get("register-" + kind);
    const tag = REGISTRY_KEY_PROOF[def.command].tag;
    const body = concat(...def.body.filter((f) => f.name !== "key_proof").map((f) => encodeField(f, registration, { sender: kp })));
    const message = registryKeyProofMessage(tag, genesis, owner.bytes, body);
    const proof = bytesToHex(sign(message, kp.seed));
    registration.key_proof = proof;
    const out = {
      success: true,
      kind,
      tag,
      genesis_hash: bytesToHex(genesis),
      owner: owner.display,
      owner_account_hex: bytesToHex(owner.bytes),
      registered_key: bytesToHex(kp.publicKey),
      signed_message_bytes: message.length,
      proof,
      registration
    };
    return { code: 0, out, verbose: `Key proof:    ${proof}
Registration: ${lineJson(registration)}
(the owner adds sender_privkey and sends it: zbc-cli register-${kind} --json-input)
` };
  }
  var NOTICE_FUTURE_SLACK = 600n;
  var MILLISECONDS_FROM = 100000000000n;
  function publisherKey(text2) {
    if (typeof text2 !== "string") return "";
    if (text2.startsWith("ZBC_")) {
      const key = publicKeyOfAddress(text2);
      return key ? bytesToHex(key) : "";
    }
    let h = text2.toLowerCase();
    if (h.length === 72 && h.startsWith("00000000")) h = h.slice(8);
    return isHex(h, 64) ? h : "";
  }
  function httpsAddress(u) {
    if (u.length > 512 || !u.startsWith("https://")) return false;
    for (const c of u) {
      const o = c.codePointAt(0);
      if (!(o > 32 && o < 127) || "\"'\\<>`".includes(c)) return false;
    }
    const rest = u.slice(8), host = rest.split(/[/?#]/)[0];
    return !["", "/", ":", "@"].includes(rest.slice(0, 1)) && host !== "" && !host.includes("@");
  }
  function checkWalletNotice(answer, publisher, now) {
    const refused = (why) => ({ verdict: "refused", fields: { reason: why } });
    const key = publisherKey(publisher);
    if (!key) return refused("the publisher is not an account address");
    if (isObject(answer) && "found" in answer && !("datasets" in answer)) {
      if (typeof answer.found !== "boolean") return refused("the node's answer is not one row");
      if (answer.found && !(publisherKey(answer.setter) === key && key === publisherKey(answer.recipient)))
        return refused(`the node answered a row the publisher did not set on itself (setter ${[...str(answer.setter || "")].slice(0, 16).join("")}\u2026): not the publisher's notice`);
      answer = { datasets: answer.found ? [answer] : [] };
    }
    if (!isObject(answer) || !Array.isArray(answer.datasets)) return refused("the node's answer holds no datasets list");
    let newest = null, tie = false, others = 0;
    const valueOf = (row) => "value" in row ? lineJson(row.value) : '""';
    for (const row of answer.datasets) {
      if (!isObject(row) || row.property !== "wallet.release") continue;
      if (publisherKey(row.setter) !== key) {
        others++;
        continue;
      }
      const height = row.height;
      if (typeof height !== "bigint" || height < 0n || height >= 1n << 63n) continue;
      if (newest === null || height > newest.height) {
        newest = row;
        tie = false;
      } else if (height === newest.height && valueOf(row) !== valueOf(newest)) tie = true;
    }
    if (newest === null) return { verdict: "none", fields: { reason: "no wallet.release set by the publisher" + (others ? ` (${others} row(s) set by other accounts ignored)` : "") } };
    if (tie) return refused("two different notices set at one height");
    let n;
    try {
      n = typeof (newest.value ?? "") === "string" ? readJson(newest.value ?? "") : void 0;
    } catch {
      n = void 0;
    }
    if (!isObject(n)) return refused("the notice is not a JSON object");
    const field = (k) => typeof n[k] === "string" ? n[k] : "";
    const version = field("version"), sha2562 = field("sha256"), url = field("url"), sig = field("sig");
    const published = n.published;
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$/.test(version)) return refused("the notice's version is not a version");
    if (!isHex(sha2562, 64)) return refused("the notice's sha256 is not 64 hex");
    if (!httpsAddress(url)) return refused("the notice's url is not an https address");
    if (typeof published !== "bigint" || published <= 0n) return refused("the notice's published is not a time");
    if (published >= MILLISECONDS_FROM) return refused("the notice's published time reads as milliseconds, not seconds");
    if (published > BigInt(now) + NOTICE_FUTURE_SLACK) return refused(`the notice is published ${published - BigInt(now)} s after this box's clock (more than 10 minutes ahead)`);
    if (!isHex(sig, 128)) return refused("the notice carries no signature");
    const text2 = `ZBC-UPDATE-NOTICE-v1|${version}|${sha2562.toLowerCase()}|${url}|${published}`;
    if (!verify(utf8(text2), hexToBytes(sig), hexToBytes(key))) return refused("the notice's signature is not the publisher's");
    return { verdict: "ok", fields: { version, sha256: sha2562.toLowerCase(), url, published, height: newest.height } };
  }
  function verifyWalletNotice(v, o) {
    const name = v.answer_file;
    let content;
    try {
      if (!o.readFile) throw new Error("no file can be read here");
      content = o.readFile(name);
    } catch {
      throw usage("cannot read the answer file " + name);
    }
    if (content.length > 16 * 1024 * 1024) throw usage("the answer file is larger than 16 MiB");
    let answer;
    try {
      answer = readJson(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(content));
    } catch {
      answer = void 0;
    }
    const { verdict, fields } = checkWalletNotice(answer, v.publisher, o.now ?? Math.floor(Date.now() / 1e3));
    const code = verdict === "ok" ? 0 : verdict === "none" ? ExitCode.not_found : ExitCode.verify_failed;
    const out = { success: verdict === "ok", verdict, exit_code: code, error_class: errorClassOf(code), ...fields };
    const line = verdict === "ok" ? `ok ${fields.version} ${fields.sha256} ${fields.published} ${fields.height} ${fields.url}` : `${verdict} ${fields.reason}`;
    return { code, out, verbose: line + "\n" };
  }
  async function runHelper(command, v, o) {
    const chain = o.chain ?? "";
    if (command === "sender-list-entry" || command === "block-entry") {
      const [holder, sender] = two(v, "holder", "sender", chain);
      return entryOf(command, await o.context(), holder, sender);
    }
    if (command === "registration-proof") return registrationProof(v, o);
    if (command === "verify-wallet-notice") return verifyWalletNotice(v, o);
    if (command === "cancel-pending") return cancelPending(v, o);
    if (o.offline) throw usage(command + " reads the node; it does not run --offline");
    if (command === "sender-list-check" || command === "block-check") return check(command, v, o.client, chain);
    if (command === "sender-list-show" || command === "block-show") return show(command, v, o);
    if (command === "storage-duty") return storageDuty(v, o.client);
    throw new Error("no such helper: " + command);
  }
  return __toCommonJS(index_exports);
})();
if (typeof module !== "undefined" && module.exports) module.exports = ZBC;
