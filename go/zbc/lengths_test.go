// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

package zbc

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
)

// commands.md 1, transactions/README.md: a length is never cut. Every encoding that writes one takes the most its length
// holds and refuses one byte more; 65536 bytes were signed as none, with the bytes behind the body.
func TestALengthIsNeverCut(t *testing.T) {
	ctx := &BodyContext{}
	for _, c := range []struct {
		encoding string
		most     int
		prefix   int
	}{{"str8", 255, 1}, {"str16", 65535, 2}, {"hex16", 65535, 2}} {
		value := func(n int) string {
			if c.encoding == "hex16" {
				return strings.Repeat("ab", n)
			}
			return strings.Repeat("a", n)
		}
		f := FieldDef{Name: "x", Encoding: c.encoding, From: "x"}
		b, err := EncodeField(f, map[string]string{"x": value(c.most)}, ctx)
		if err != nil || len(b) != c.prefix+c.most || b[0] != 0xff || b[c.prefix-1] != 0xff {
			t.Errorf("%s of %d bytes: %d bytes, %v", c.encoding, c.most, len(b), err)
		}
		for _, n := range []int{c.most + 1, 65536, 65537, 131072} {
			_, err := EncodeField(f, map[string]string{"x": value(n)}, ctx)
			if err == nil || AsToolError(err).Code != ExitUsage || AsToolError(err).Message != fmt.Sprintf("x is longer than %d bytes", c.most) {
				t.Errorf("%s of %d bytes: %v", c.encoding, n, err)
			}
		}
	}
	// four bytes hold what a transaction can be
	for _, encoding := range []string{"str32", "bytes32"} {
		value := strings.Repeat("ab", 65536)
		b, err := EncodeField(FieldDef{Name: "x", Encoding: encoding, From: "x"}, map[string]string{"x": value}, ctx)
		want := map[string]int{"str32": 131072, "bytes32": 65536}[encoding]
		if err != nil || len(b) != 4+want || binary.LittleEndian.Uint32(b) != uint32(want) {
			t.Errorf("%s of 65536: %d bytes, %v", encoding, len(b), err)
		}
	}
	// a number of two bytes
	f := FieldDef{Name: "n", Encoding: "u16le", From: "n"}
	if b, err := EncodeField(f, map[string]string{"n": "65535"}, ctx); err != nil || !bytes.Equal(b, []byte{0xff, 0xff}) {
		t.Errorf("65535 in two bytes: %x %v", b, err)
	}
	if _, err := EncodeField(f, map[string]string{"n": "65536"}, ctx); err == nil || AsToolError(err).Code != ExitUsage {
		t.Errorf("65536 in two bytes: %v", err)
	}
	if _, err := EncodeField(FieldDef{Name: "n", Encoding: "u8", From: "n"}, map[string]string{"n": "256"}, ctx); err == nil {
		t.Error("256 in one byte was taken")
	}
	// the commands: issue-token's symbol and name, app-create's params_hex, app-move's move_hex
	sender, _ := KeyPairFromHex(strings.Repeat("11", 32))
	long, longHex := strings.Repeat("a", 65536), strings.Repeat("ab", 65536)
	for _, c := range []struct {
		command, param, value, good string
	}{{"issue-token", "symbol", long, long[1:]}, {"issue-token", "name", long, long[1:]}, {"app-create", "params_hex", longHex, longHex[2:]}, {"app-move", "move_hex", longHex, longHex[2:]}} {
		def := CommandByName[c.command]
		params := map[string]string{}
		for _, p := range def.Params {
			params[p.Name] = orDefault(def.Example[p.Name], p.Default)
		}
		params[c.param] = c.value
		_, err := BuildBody(def, params, &BodyContext{Sender: sender})
		if err == nil || AsToolError(err).Code != ExitUsage || AsToolError(err).Message != c.param+" is longer than 65535 bytes" {
			t.Errorf("%s, %s of 65536 bytes: %v", c.command, c.param, err)
		}
		params[c.param] = c.good
		if body, err := BuildBody(def, params, &BodyContext{Sender: sender}); err != nil || len(body) < 65537 || !bytes.Contains(body, []byte{0xff, 0xff}) {
			t.Errorf("%s, %s of 65535 bytes: a body of %d bytes, %v", c.command, c.param, len(body), err)
		}
	}
	// the parts a command writes itself: a decline's reason, a source's URL and pointer, an event of a fact
	for what, err := range map[string]error{
		"a reason of 513 bytes": func() error {
			_, err := Build(CommandByName["decline-escrow-request"], map[string]string{"target_id": "42", "reason": strings.Repeat("a", 513), "target": "escrow", "counterparty": "-"}, BuildInput{Sender: sender})
			return err
		}(),
		"a reason of 65536 bytes": func() error {
			_, err := Build(CommandByName["decline-escrow-request"], map[string]string{"target_id": "42", "reason": long, "target": "escrow", "counterparty": "-"}, BuildInput{Sender: sender})
			return err
		}(),
		"a URL of 65536 bytes": func() error {
			_, err := Build(CommandByName["declare-source"], map[string]string{"url": "https://prices.example.org/" + long, "pointer": "/price", "first_height": "200000", "interval": "240", "rounds": "30", "form": "number", "decimals": "8"}, BuildInput{Sender: sender})
			return err
		}(),
		"a pointer of 256 bytes": func() error {
			_, err := Build(CommandByName["declare-source"], map[string]string{"url": "https://prices.example.org/zbc", "pointer": "/" + long[:255], "first_height": "200000", "interval": "240", "rounds": "30", "form": "number", "decimals": "8"}, BuildInput{Sender: sender})
			return err
		}(),
		"an event id of 256 bytes": func() error {
			_, err := Build(CommandByName["escrow-approve-when"], map[string]string{"escrow_hash": strings.Repeat("ab", 32), "until_height": "5", "fact": "event", "a": long[:256], "b": "x"}, BuildInput{Sender: sender})
			return err
		}(),
		"an event value of 65536 bytes": func() error {
			_, err := Build(CommandByName["escrow-approve-when"], map[string]string{"escrow_hash": strings.Repeat("ab", 32), "until_height": "5", "fact": "event", "a": "x", "b": long}, BuildInput{Sender: sender})
			return err
		}(),
	} {
		if err == nil || AsToolError(err).Code != ExitUsage {
			t.Errorf("%s: %v", what, err)
		}
	}
}
