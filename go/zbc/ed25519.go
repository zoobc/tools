// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

package zbc

import (
	"crypto/ed25519"
	"encoding/hex"
)

// SmallOrder holds the points of small order as they may stand in a key or a signature (signing.md 1a): ten encodings,
// because the comparison leaves the sign bit, the top bit of the last byte, out. A public key or an R among them is
// refused, as libsodium and so the node do: with such a key one signature holds for every message.
var SmallOrder = func() [][]byte {
	var out [][]byte
	for _, h := range []string{
		"0100000000000000000000000000000000000000000000000000000000000000",
		"0100000000000000000000000000000000000000000000000000000000000080",
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
		"0000000000000000000000000000000000000000000000000000000000000000",
		"0000000000000000000000000000000000000000000000000000000000000080",
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"} {
		b, _ := hex.DecodeString(h)
		out = append(out, b)
	}
	return out
}()

func withoutSign(point []byte) string {
	b := append([]byte{}, point...)
	b[31] &= 0x7f
	return string(b)
}

var smallOrderMasked = func() map[string]bool {
	m := map[string]bool{}
	for _, p := range SmallOrder {
		m[withoutSign(p)] = true
	}
	return m
}()

// HasSmallOrder says whether these 32 bytes are a point of small order, compared with the sign bit (the top bit of the
// last byte) left out.
func HasSmallOrder(point []byte) bool {
	return len(point) == 32 && smallOrderMasked[withoutSign(point)]
}

// canonicalPoint says whether the 32 bytes hold a y below 2^255 - 19: the one encoding of a point (signing.md 1a).
func canonicalPoint(b []byte) bool {
	if b[31]&0x7f != 0x7f {
		return true
	}
	for i := 1; i < 31; i++ {
		if b[i] != 0xff {
			return true
		}
	}
	return b[0] < 0xed
}

// Ed25519Verify says whether signature is a valid signature of message by pub. It refuses what libsodium refuses, and
// so the node: a public key or an R of small order, whatever its sign bit, and a key or an R that is no canonical
// encoding. The test stands before the standard library is called, which takes some of those.
func Ed25519Verify(message, signature, pub []byte) bool {
	if len(signature) != 64 || len(pub) != 32 || HasSmallOrder(pub) || HasSmallOrder(signature[:32]) {
		return false
	}
	if !canonicalPoint(pub) || !canonicalPoint(signature[:32]) {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pub), message, signature)
}
