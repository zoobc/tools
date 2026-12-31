// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#pragma once
// One signer for every account type the node lets send a transaction (TransactionUtil::IsSigningAccountType): from a
// private key, the typed account it sends from, the address its own chain's wallets write for it, and a signature over
// the 32-byte signing digest in the envelope the node verifies (Signature::VerifySignature, src/crypto/signature.cpp).
// zbc-send and zbc-token-transfer sign with it (tools/tx_common.h, one flag per kind); the genesis formats test signs
// with it too. Nothing here is consensus: it makes what the node already checks.
//
//   kind        flag            key                                   account (type)     envelope the node verifies
//   ZBC         (default)       Ed25519 seed, 32 bytes                ZBC_ (0)           Ed25519, 64 bytes
//   ETH         --eth           secp256k1 key, 32 bytes               0x... (4)          r||s||v, v 27/28, Keccak-256
//   BTC_P2PKH   --btc           secp256k1 key, 32 bytes               1... (5)           [len][33-byte key][compact ECDSA]
//   BTC_P2SH    --btc-p2sh      secp256k1 key, 32 bytes               3... BIP49 (6)     the same; HASH160(0x0014 HASH160(key))
//   BTC_P2WPKH  --btc-segwit    secp256k1 key, 32 bytes               bc1q... (7)        the same as P2PKH
//   BTC_P2TR    --btc-taproot   secp256k1 key, 32 bytes (internal)    bc1p... (9)        BIP-340 Schnorr, BIP-86 key path
//   SOL         --sol           Ed25519 seed, 32 bytes                base58 (11)        Ed25519, 64 bytes
//   DOT         --dot           sr25519 mini-secret, 32 bytes         SS58 (12)          sr25519, context "substrate"
//   ADA         --ada           Ed25519 seed, 32 bytes, or a          addr1v... (13)     [32,0][key][Ed25519 signature]
//                               BIP32-Ed25519 extended key kL||kR, 64
//   XRP         --xrp           secp256k1 key, 32 bytes               r... (14)          as P2PKH
//   TRX         --trx           secp256k1 key, 32 bytes               T... (15)          as Ethereum
//   XTZ         --xtz           Ed25519 seed, 32 bytes                tz1... (16)        [32,0][key][Ed25519 signature]
//   QUANTUM     --quantum       one secret, 32 bytes                  ZBQ_ (18)          both public keys, an Ed25519 and an
//                                                                                        ML-DSA-44 signature: 3,828 bytes
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include <secp256k1.h>
#include <secp256k1_extrakeys.h>
#include <secp256k1_schnorrsig.h>
#include <sodium.h>

#include "sr25519_keys.h"
#include "zoobc/common/result.h"
#include "zoobc/crypto/bitcoin_signature.h"
#include "zoobc/crypto/ethereum_signature.h"
#include "zoobc/crypto/hash.h"
#include "zoobc/crypto/quantum_account.h"
#include "zoobc/crypto/signature.h"
#include "zoobc/crypto/slip10.h"
#include "zoobc/crypto/sr25519.h"
#include "zoobc/crypto/ss58.h"
#include "zoobc/util/transaction_util.h"

namespace zbcsign {

enum class Kind { ZBC, ETH, BTC_P2PKH, BTC_P2SH, BTC_P2WPKH, BTC_P2TR, SOL, DOT, ADA, XRP, TRX, XTZ, QUANTUM };

using Bytes = std::vector<uint8_t>;
using TU = zoobc::util::TransactionUtil;

// ------------------------------------------------------------------ address texts, as each chain's wallets write them
inline Bytes Typed(int32_t type, const Bytes& payload) {
    Bytes a;
    TU::WriteInt32LE(a, type);
    a.insert(a.end(), payload.begin(), payload.end());
    return a;
}
inline Bytes Blake2b(const Bytes& in, size_t n) {
    Bytes h(n);
    crypto_generichash_blake2b(h.data(), n, in.data(), in.size(), nullptr, 0);
    return h;
}
inline std::string Base58Check(Bytes payload, bool ripple = false) {
    const Bytes c = zoobc::crypto::Hash::DoubleSHA256(payload).Value();
    payload.insert(payload.end(), c.begin(), c.begin() + 4);
    std::string s = zoobc::crypto::Base58Encode(payload);
    if (ripple) {   // the same 58 symbols in Ripple's order
        static const std::string kBitcoin = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
        static const std::string kRipple = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz";
        for (auto& ch : s) ch = kRipple[kBitcoin.find(ch)];
    }
    return s;
}
inline Bytes To5Bits(const Bytes& in) {
    Bytes out;
    int acc = 0, bits = 0;
    for (uint8_t b : in) {
        acc = ((acc << 8) | b) & 0xffff;
        bits += 8;
        while (bits >= 5) { bits -= 5; out.push_back(static_cast<uint8_t>((acc >> bits) & 31)); }
    }
    if (bits > 0) out.push_back(static_cast<uint8_t>((acc << (5 - bits)) & 31));
    return out;
}
// BIP-173 (bech32) or BIP-350 (bech32m) over 5-bit data.
inline std::string Bech32(const std::string& hrp, const Bytes& data5, bool m) {
    auto polymod = [](const Bytes& v) {
        static const uint32_t G[5] = {0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3};
        uint32_t chk = 1;
        for (uint8_t x : v) {
            const uint8_t top = static_cast<uint8_t>(chk >> 25);
            chk = ((chk & 0x1ffffff) << 5) ^ x;
            for (int i = 0; i < 5; i++) if ((top >> i) & 1) chk ^= G[i];
        }
        return chk;
    };
    Bytes v;
    for (char c : hrp) v.push_back(static_cast<uint8_t>(c) >> 5);
    v.push_back(0);
    for (char c : hrp) v.push_back(static_cast<uint8_t>(c) & 31);
    v.insert(v.end(), data5.begin(), data5.end());
    v.insert(v.end(), 6, 0);
    const uint32_t mod = polymod(v) ^ (m ? 0x2bc830a3u : 1u);
    static const char* C = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    std::string out = hrp + "1";
    for (uint8_t d : data5) out += C[d];
    for (int i = 0; i < 6; i++) out += C[(mod >> (5 * (5 - i))) & 31];
    return out;
}
inline std::string Segwit(int version, const Bytes& program) {
    Bytes d = {static_cast<uint8_t>(version)};
    const Bytes p = To5Bits(program);
    d.insert(d.end(), p.begin(), p.end());
    return Bech32("bc", d, version != 0);
}
// The Cardano enterprise address of a 28-byte payment key hash: what the account (type 13) is written as.
inline std::string CardanoEnterprise(const Bytes& key_hash28) {
    Bytes raw = {0x61};
    raw.insert(raw.end(), key_hash28.begin(), key_hash28.end());
    return Bech32("addr", To5Bits(raw), false);
}
// The address text of a typed account, for the kinds this file signs (empty for another kind).
inline std::string AddressText(const Bytes& account) {
    if (account.size() < 4) return {};
    const int32_t t = TU::ReadInt32LE(account.data());
    const Bytes p(account.begin() + 4, account.end());
    auto with = [&](uint8_t prefix) { Bytes r = {prefix}; r.insert(r.end(), p.begin(), p.end()); return r; };
    switch (t) {
        case TU::ACCOUNT_TYPE_ZBC: return p.size() == 32 ? zoobc::crypto::ZoobcAddress::Encode(p, "ZBC") : std::string();
        case TU::ACCOUNT_TYPE_QUANTUM: return zoobc::crypto::quantum_account::AddressText(account);
        case TU::ACCOUNT_TYPE_ETH: return zoobc::crypto::EthereumSignature::ToChecksumAddress(p);
        case TU::ACCOUNT_TYPE_BTC_P2PKH: return Base58Check(with(0x00));
        case TU::ACCOUNT_TYPE_BTC_P2SH: return Base58Check(with(0x05));
        case TU::ACCOUNT_TYPE_BTC_P2WPKH: return Segwit(0, p);
        case TU::ACCOUNT_TYPE_BTC_P2TR: return Segwit(1, p);
        case TU::ACCOUNT_TYPE_SOLANA: return zoobc::crypto::Base58Encode(p);
        case TU::ACCOUNT_TYPE_POLKADOT: return zoobc::crypto::Ss58Encode(p, 0);
        case TU::ACCOUNT_TYPE_CARDANO: return CardanoEnterprise(p);
        case TU::ACCOUNT_TYPE_RIPPLE: return Base58Check(with(0x00), true);
        case TU::ACCOUNT_TYPE_TRON: return Base58Check(with(0x41));
        case TU::ACCOUNT_TYPE_TEZOS: { Bytes r = {0x06, 0xa1, 0x9f}; r.insert(r.end(), p.begin(), p.end()); return Base58Check(r); }
        default: return {};
    }
}

// ------------------------------------------------------------------ keys
struct Key {
    Kind kind = Kind::ZBC;
    Bytes secret;       // the private key as given (32 bytes; 64 for a Cardano extended key)
    Bytes public_key;   // ZBC/SOL/XTZ/ADA: the Ed25519 key; DOT: the sr25519 key; BTC kinds and XRP: the 33-byte
                        // compressed key; ETH/TRX: the 64-byte uncompressed key; BTC_P2TR: the 32-byte output key;
                        // QUANTUM: the Ed25519 key and the ML-DSA-44 key, 1,344 bytes
    Bytes account;      // the typed account it sends from
    std::string address;
    std::string label;
};

inline secp256k1_context* Secp() {
    static secp256k1_context* ctx = secp256k1_context_create(SECP256K1_CONTEXT_SIGN | SECP256K1_CONTEXT_VERIFY);
    return ctx;
}

// BIP-86: the key-path-only Taproot output key pair of an internal private key (t = TapTweak(P), Q = P + tG).
inline bool TaprootKeypair(const Bytes& secret, secp256k1_keypair& out) {
    if (secret.size() != 32 || !secp256k1_keypair_create(Secp(), &out, secret.data())) return false;
    secp256k1_xonly_pubkey internal;
    if (!secp256k1_keypair_xonly_pub(Secp(), &internal, nullptr, &out)) return false;
    uint8_t px[32];
    secp256k1_xonly_pubkey_serialize(Secp(), px, &internal);
    const std::string tag = "TapTweak";
    const Bytes th = zoobc::crypto::Hash::SHA256(Bytes(tag.begin(), tag.end())).Value();
    Bytes pre = th;
    pre.insert(pre.end(), th.begin(), th.end());
    pre.insert(pre.end(), px, px + 32);
    const Bytes tweak = zoobc::crypto::Hash::SHA256(pre).Value();
    return secp256k1_keypair_xonly_tweak_add(Secp(), &out, tweak.data()) == 1;
}

// A Cardano BIP32-Ed25519 extended key kL||kR signs as an ordinary Ed25519 key whose public key is kL*B (RFC 8032
// with the scalar kL and the nonce prefix kR): what Cardano's own wallets do, and what the node's check accepts.
inline Bytes ExtendedPublicKey(const Bytes& ext) {
    Bytes a(32);
    if (ext.size() != 64 || crypto_scalarmult_ed25519_base_noclamp(a.data(), ext.data()) != 0) return {};
    return a;
}
inline Bytes ExtendedSign(const Bytes& ext, const Bytes& msg) {
    const Bytes a = ExtendedPublicKey(ext);
    if (a.empty()) return {};
    uint8_t h[64], r[32], k[32], kl_wide[64] = {0}, kl[32], hk[32], s[32], R[32];
    crypto_hash_sha512_state st;
    crypto_hash_sha512_init(&st);
    crypto_hash_sha512_update(&st, ext.data() + 32, 32);
    crypto_hash_sha512_update(&st, msg.data(), msg.size());
    crypto_hash_sha512_final(&st, h);
    crypto_core_ed25519_scalar_reduce(r, h);
    if (crypto_scalarmult_ed25519_base_noclamp(R, r) != 0) return {};
    crypto_hash_sha512_init(&st);
    crypto_hash_sha512_update(&st, R, 32);
    crypto_hash_sha512_update(&st, a.data(), 32);
    crypto_hash_sha512_update(&st, msg.data(), msg.size());
    crypto_hash_sha512_final(&st, h);
    crypto_core_ed25519_scalar_reduce(k, h);
    std::memcpy(kl_wide, ext.data(), 32);
    crypto_core_ed25519_scalar_reduce(kl, kl_wide);
    crypto_core_ed25519_scalar_mul(hk, k, kl);
    crypto_core_ed25519_scalar_add(s, hk, r);
    Bytes sig(R, R + 32);
    sig.insert(sig.end(), s, s + 32);
    sodium_memzero(h, sizeof h); sodium_memzero(r, sizeof r); sodium_memzero(kl_wide, sizeof kl_wide); sodium_memzero(kl, sizeof kl);
    return sig;
}

inline Bytes KeyCarrying(const Bytes& key, const Bytes& sig) {   // [2-byte LE key length][key][signature]
    Bytes b = {static_cast<uint8_t>(key.size() & 0xff), static_cast<uint8_t>(key.size() >> 8)};
    b.insert(b.end(), key.begin(), key.end());
    b.insert(b.end(), sig.begin(), sig.end());
    return b;
}

// The typed account a key of `kind` sends from, from its public key in the form Key::public_key holds.
inline Bytes AccountOfPublicKey(Kind kind, const Bytes& pub) {
    switch (kind) {
        case Kind::ZBC: return Typed(TU::ACCOUNT_TYPE_ZBC, pub);
        case Kind::SOL: return Typed(TU::ACCOUNT_TYPE_SOLANA, pub);
        case Kind::XTZ: return Typed(TU::ACCOUNT_TYPE_TEZOS, Blake2b(pub, 20));
        case Kind::ADA: return Typed(TU::ACCOUNT_TYPE_CARDANO, Blake2b(pub, 28));
        case Kind::DOT: return Typed(TU::ACCOUNT_TYPE_POLKADOT, pub);
        case Kind::BTC_P2TR: return Typed(TU::ACCOUNT_TYPE_BTC_P2TR, pub);
        case Kind::QUANTUM: { auto a = zoobc::crypto::quantum_account::AddressOf(pub); return a.IsOk() ? a.Value() : Bytes{}; }
        case Kind::ETH: return Typed(TU::ACCOUNT_TYPE_ETH, zoobc::crypto::EthereumSignature::GetAddress20(pub));
        case Kind::TRX: return Typed(TU::ACCOUNT_TYPE_TRON, zoobc::crypto::EthereumSignature::GetAddress20(pub));
        case Kind::BTC_P2PKH: case Kind::BTC_P2SH: case Kind::BTC_P2WPKH: case Kind::XRP: {
            auto h = zoobc::crypto::BitcoinSignature::Hash160(pub);
            if (h.IsErr()) return {};
            Bytes hash = h.Value();
            if (kind == Kind::BTC_P2SH) {   // BIP49: the script hash of the P2WPKH redeem script 0x00 0x14 <hash160(key)>
                Bytes redeem = {0x00, 0x14};
                redeem.insert(redeem.end(), hash.begin(), hash.end());
                hash = zoobc::crypto::BitcoinSignature::Hash160(redeem).Value();
            }
            const int32_t t = kind == Kind::BTC_P2PKH ? TU::ACCOUNT_TYPE_BTC_P2PKH : kind == Kind::BTC_P2SH ? TU::ACCOUNT_TYPE_BTC_P2SH
                            : kind == Kind::BTC_P2WPKH ? TU::ACCOUNT_TYPE_BTC_P2WPKH : TU::ACCOUNT_TYPE_RIPPLE;
            return Typed(t, hash);
        }
    }
    return {};
}

inline zoobc::Result<zoobc::crypto::quantum_account::Key> QuantumKey(const Bytes& secret) {
    auto s = zoobc::crypto::NodeSecret::FromBytes(secret.data(), secret.size());
    if (s.IsErr()) return zoobc::Error{s.GetError()};
    return zoobc::crypto::quantum_account::Key::FromSecret(s.Value());
}

inline zoobc::Result<Key> FromSecret(Kind kind, const Bytes& secret) {
    auto refuse = [](const std::string& why) { return zoobc::Error{zoobc::ErrorCode::ValidationError, why}; };
    const bool ext = kind == Kind::ADA && secret.size() == 64;
    if (secret.size() != 32 && !ext)
        return refuse(kind == Kind::ADA ? "a Cardano key is a 32-byte Ed25519 seed (64 hex) or a 64-byte extended key kL||kR (128 hex)"
                                        : "the private key must be 32 bytes (64 hex)");
    Key k;
    k.kind = kind;
    k.secret = secret;
    auto ed25519 = [&](Bytes& pub) {
        Bytes sk(crypto_sign_SECRETKEYBYTES);
        pub.assign(crypto_sign_PUBLICKEYBYTES, 0);
        crypto_sign_seed_keypair(pub.data(), sk.data(), secret.data());
        sodium_memzero(sk.data(), sk.size());
    };
    zoobc::crypto::BitcoinSignature btc;
    zoobc::crypto::EthereumSignature eth;
    switch (kind) {
        case Kind::ZBC: case Kind::SOL: case Kind::XTZ: {
            ed25519(k.public_key);
            k.label = kind == Kind::ZBC ? "ZBC" : kind == Kind::SOL ? "Solana" : "Tezos";
            break;
        }
        case Kind::ADA: {
            if (ext) k.public_key = ExtendedPublicKey(secret);
            else ed25519(k.public_key);
            if (k.public_key.empty()) return refuse("the Cardano extended key gives no public key");
            k.label = ext ? "Cardano (extended key)" : "Cardano";
            break;
        }
        case Kind::DOT: {
            zbctool::Sr25519Key sr;
            if (!zbctool::Sr25519FromMiniSecret(secret, sr)) return refuse("no sr25519 key from this mini-secret");
            k.public_key = sr.public_key;
            k.label = "Polkadot (sr25519)";
            break;
        }
        case Kind::ETH: case Kind::TRX: {
            auto pub = eth.GetPublicKeyFromPrivateKey(secret);
            if (pub.IsErr()) return zoobc::Error{pub.GetError()};
            k.public_key = pub.Value();
            k.label = kind == Kind::ETH ? "ETH" : "Tron";
            break;
        }
        case Kind::BTC_P2PKH: case Kind::BTC_P2SH: case Kind::BTC_P2WPKH: case Kind::XRP: {
            auto pub = btc.GetPublicKeyFromPrivateKey(secret);   // 33-byte compressed
            if (pub.IsErr()) return zoobc::Error{pub.GetError()};
            k.public_key = pub.Value();
            k.label = kind == Kind::BTC_P2PKH ? "BTC" : kind == Kind::BTC_P2SH ? "BTC P2SH (BIP49)"
                    : kind == Kind::BTC_P2WPKH ? "BTC P2WPKH" : "Ripple";
            break;
        }
        case Kind::BTC_P2TR: {
            secp256k1_keypair kp;
            if (!TaprootKeypair(secret, kp)) return refuse("not a secp256k1 private key");
            secp256k1_xonly_pubkey q;
            secp256k1_keypair_xonly_pub(Secp(), &q, nullptr, &kp);
            k.public_key.assign(32, 0);
            secp256k1_xonly_pubkey_serialize(Secp(), k.public_key.data(), &q);
            k.label = "BTC P2TR";
            break;
        }
        case Kind::QUANTUM: {
            auto q = QuantumKey(secret);
            if (q.IsErr()) return zoobc::Error{q.GetError()};
            k.public_key = q.Value().PublicKeys();
            k.label = "Quantum";
            break;
        }
    }
    k.account = AccountOfPublicKey(kind, k.public_key);
    if (k.account.size() <= 4) return refuse("no account for this key");
    k.address = AddressText(k.account);
    return k;
}

// The signature over a 32-byte signing digest, in the envelope the node verifies for the key's account.
inline zoobc::Result<Bytes> SignDigest(const Key& k, const Bytes& digest) {
    auto refuse = [](const std::string& why) { return zoobc::Error{zoobc::ErrorCode::CryptoError, why}; };
    switch (k.kind) {
        case Kind::ZBC: case Kind::SOL: case Kind::XTZ: case Kind::ADA: {
            Bytes sig;
            if (k.kind == Kind::ADA && k.secret.size() == 64) {
                sig = ExtendedSign(k.secret, digest);
            } else {
                Bytes pk(crypto_sign_PUBLICKEYBYTES), sk(crypto_sign_SECRETKEYBYTES);
                crypto_sign_seed_keypair(pk.data(), sk.data(), k.secret.data());
                sig.assign(crypto_sign_BYTES, 0);
                crypto_sign_detached(sig.data(), nullptr, digest.data(), digest.size(), sk.data());
                sodium_memzero(sk.data(), sk.size());
            }
            if (sig.size() != 64) return refuse("the Ed25519 signature could not be made");
            return (k.kind == Kind::XTZ || k.kind == Kind::ADA) ? KeyCarrying(k.public_key, sig) : sig;
        }
        case Kind::DOT: {
            zbctool::Sr25519Key sr;
            if (!zbctool::Sr25519FromMiniSecret(k.secret, sr)) return refuse("no sr25519 key from this mini-secret");
            static const Bytes ctx = {'s', 'u', 'b', 's', 't', 'r', 'a', 't', 'e'};
            Bytes sig = zoobc::crypto::Sr25519Sign(sr.scalar, sr.public_key, ctx, digest);
            sodium_memzero(sr.scalar.data(), sr.scalar.size());
            if (sig.size() != 64) return refuse("the sr25519 signature could not be made");
            return sig;
        }
        case Kind::ETH: case Kind::TRX: {   // EthereumSignature::Sign applies Keccak-256 itself, as the node's recovery does
            zoobc::crypto::EthereumSignature e;
            return e.Sign(k.secret, digest);
        }
        case Kind::BTC_P2PKH: case Kind::BTC_P2SH: case Kind::BTC_P2WPKH: case Kind::XRP: {   // double SHA-256 inside
            zoobc::crypto::BitcoinSignature b;
            auto s = b.Sign(k.secret, digest);
            if (s.IsErr()) return zoobc::Error{s.GetError()};
            return KeyCarrying(k.public_key, s.Value());
        }
        case Kind::BTC_P2TR: {
            secp256k1_keypair kp;
            if (digest.size() != 32 || !TaprootKeypair(k.secret, kp)) return refuse("the Taproot key could not be made");
            Bytes sig(64);
            if (!secp256k1_schnorrsig_sign32(Secp(), sig.data(), digest.data(), &kp, nullptr)) return refuse("the Schnorr signature failed");
            return sig;
        }
        case Kind::QUANTUM: {
            auto q = QuantumKey(k.secret);
            if (q.IsErr()) return zoobc::Error{q.GetError()};
            return q.Value().Sign(digest);
        }
    }
    return refuse("unknown key kind");
}

}  // namespace zbcsign
