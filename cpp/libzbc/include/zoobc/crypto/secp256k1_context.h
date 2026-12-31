// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#ifndef ZOOBC_CRYPTO_SECP256K1_CONTEXT_H
#define ZOOBC_CRYPTO_SECP256K1_CONTEXT_H

#include <cstdio>
#include <secp256k1.h>

namespace zoobc {
namespace crypto {

// libsecp256k1 checks some of its arguments itself (a recovery id in 0..3, input pointers that are not null, an output
// buffer long enough) and its default answer to a bad one is abort(). Every call the node makes is guarded before it
// reaches the library; this callback is the second line: with it the library call returns 0, which every caller reads
// as a refusal, instead of ending the process on bytes a stranger chose.
inline void RefuseIllegalSecp256k1Argument(const char* message, void*) {
    std::fprintf(stderr, "[libsecp256k1] illegal argument refused: %s\n", message ? message : "");
}

// A context for the node's own calls, with the refusing callback installed.
inline secp256k1_context* NewSecp256k1Context(unsigned int flags) {
    secp256k1_context* ctx = secp256k1_context_create(flags);
    if (ctx) secp256k1_context_set_illegal_callback(ctx, RefuseIllegalSecp256k1Argument, nullptr);
    return ctx;
}

}  // namespace crypto
}  // namespace zoobc

#endif  // ZOOBC_CRYPTO_SECP256K1_CONTEXT_H
