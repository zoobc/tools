// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

package cli

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zoobc/tools/go/zbc"
)

func load(t *testing.T, name string, into any) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "spec", "vectors", name))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, into); err != nil {
		t.Fatal(err)
	}
}

// loadStrict reads the list `key` of a vector file; a field of a vector that the test does not know is an error, so that
// no part of a vector is left out without a word.
func loadStrict[T any](t *testing.T, name, key string) []T {
	t.Helper()
	var top map[string]json.RawMessage
	load(t, name, &top)
	var raw []json.RawMessage
	if err := json.Unmarshal(top[key], &raw); err != nil || len(raw) == 0 {
		t.Fatalf("%s: no list %s: %v", name, key, err)
	}
	out := make([]T, len(raw))
	for i, one := range raw {
		dec := json.NewDecoder(bytes.NewReader(one))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&out[i]); err != nil {
			t.Fatalf("%s, %s %d: %v", name, key, i, err)
		}
	}
	return out
}

func run(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := Run(args, strings.NewReader(stdin), &out, &errb)
	return code, out.String(), errb.String()
}

func clearEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{"ZBC_KEY", "ZBC_API", "ZBC_TIMEOUT", "ZOOBC_GENESIS_HASH", "ZBC_NODE_KEY", "ZBC_NEW_NODE_KEY", "ZBC_REGISTERED_KEY", "ZBC_VOUCHER"} {
		t.Setenv(k, "")
	}
}

func answer(t *testing.T, out string) map[string]any {
	t.Helper()
	var j map[string]any
	if err := json.Unmarshal([]byte(out), &j); err != nil {
		t.Fatalf("the answer is no JSON: %v: %s", err, out)
	}
	return j
}

type vec struct {
	Name, Command, Key, Genesis, Chain string
	Params                             map[string]string
	Options                            map[string]any
	Fee, Timestamp                     int64
	Message                            *string
	Escrow                             *struct {
		Approver            string
		Commission, Timeout int64
		Instruction         string
	}
	// what only the library's tests use (package zbc): named here so that a field nobody reads is an error
	Type           uint32
	ReferenceBlock any `json:"reference_block"`
	Files          any
	NodeRegistry   any `json:"node_registry"`
	Expected       struct {
		Body             string `json:"body"`
		Digest           string `json:"digest"`
		Signature        string `json:"signature"`
		TransactionBytes string `json:"transaction_bytes"`
		TransactionHash  string `json:"transaction_hash"`
		UnsignedBytes    string `json:"unsigned_bytes"`
		SigningVersion   int    `json:"signing_version"`
		Payload          map[string]any
	}
}

// optionArgs is what a vector adds to the command line: the rules of its description stated as on, --chain, the
// command's own options.
func optionArgs(v vec, def *zbc.TxDef) []string {
	var args []string
	for _, rule := range def.Rules {
		args = append(args, "--rule", rule+"=on")
	}
	if v.Chain != "" {
		args = append(args, "--chain", v.Chain)
	}
	names := make([]string, 0, len(v.Options))
	for k := range v.Options {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		args = append(args, "--"+k)
		if v.Options[k] != true {
			args = append(args, fmt.Sprint(v.Options[k]))
		}
	}
	return args
}

// offlineVectors is every vector the command line can reproduce without a node; a file comes with its vector.
func offlineVectors(t *testing.T) []vec {
	t.Helper()
	core, all, typed := loadStrict[vec](t, "transactions.json", "vectors"), loadStrict[vec](t, "transactions-all.json", "vectors"), loadStrict[vec](t, "node-keys.json", "transactions")
	if len(all) < 83 || len(typed) < 20 {
		t.Fatalf("vectors missing: %d, %d and %d read", len(core), len(all), len(typed))
	}
	var out []vec
	for _, v := range append(append(core, all...), typed...) {
		def := zbc.CommandByName[v.Command]
		if def == nil {
			t.Fatalf("%s: no such command: %s", v.Name, v.Command)
		}
		if def.NeedsNode {
			continue
		}
		for _, p := range def.Params {
			if _, has := filesOf(t, v)[p.Name]; p.Kind == "file" && !has {
				t.Fatalf("%s: the vector does not bring the file of %s", v.Name, p.Name)
			}
		}
		out = append(out, v)
	}
	return out
}

// filesOf is the content of the files a vector brings, by the parameter that names each.
func filesOf(t *testing.T, v vec) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	if v.Files == nil {
		return out
	}
	files, ok := v.Files.(map[string]any)
	if !ok {
		t.Fatalf("%s: files is no object", v.Name)
	}
	for name, content := range files {
		text, isText := content.(string)
		b, err := hex.DecodeString(text)
		if !isText || err != nil {
			t.Fatalf("%s: the file of %s is no hex", v.Name, name)
		}
		out[name] = b
	}
	return out
}

func vectorArgs(t *testing.T, v vec, def *zbc.TxDef, withToken bool) []string {
	t.Helper()
	args := []string{v.Command, v.Key}
	files := filesOf(t, v)
	for _, p := range def.Params[1:] {
		if withToken && v.Command == "liquid-payment" && p.Name == "token_id" {
			continue
		}
		val, ok := v.Params[p.Name]
		if !ok {
			val = p.Default
		}
		if p.Kind == "file" { // the vector's file, written where the command line reads it
			val = filepath.Join(t.TempDir(), p.Name)
			if err := os.WriteFile(val, files[p.Name], 0o600); err != nil {
				t.Fatal(err)
			}
		}
		args = append(args, val)
	}
	args = append(args, "--fee", strconv.FormatInt(v.Fee, 10), "--timestamp", strconv.FormatInt(v.Timestamp, 10), "--genesis", v.Genesis, "--offline")
	return append(args, optionArgs(v, def)...)
}

func TestOfflineReproducesEveryVector(t *testing.T) {
	clearEnv(t)
	vectors := offlineVectors(t)
	for _, v := range vectors {
		def := zbc.CommandByName[v.Command]
		args := vectorArgs(t, v, def, true)
		if v.Message != nil && *v.Message != "" {
			args = append(args, "--message", *v.Message)
		}
		if v.Escrow != nil {
			args = append(args, "--escrow-approver", v.Escrow.Approver, "--escrow-commission", strconv.FormatInt(v.Escrow.Commission, 10), "--escrow-timeout", strconv.FormatInt(v.Escrow.Timeout, 10))
			if v.Escrow.Instruction != "" {
				args = append(args, "--escrow-instruction", v.Escrow.Instruction)
			}
		}
		if v.Command == "liquid-payment" && v.Params["token_id"] != "" && v.Params["token_id"] != "0" {
			args = append(args, "--token", v.Params["token_id"])
		}
		code, out, errs := run(t, "", args...)
		if code != 0 {
			t.Errorf("%s: exit %d %s %s", v.Name, code, out, errs)
			continue
		}
		j := answer(t, out)
		for k, want := range map[string]string{"transaction_hash": v.Expected.TransactionHash, "unsigned_bytes": v.Expected.UnsignedBytes, "digest": v.Expected.Digest,
			"signature": v.Expected.Signature, "transaction_bytes": v.Expected.TransactionBytes} {
			if want == "" || j[k] != want {
				t.Errorf("%s: %s is %v, want %s", v.Name, k, j[k], want)
			}
		}
		if v.Expected.SigningVersion == 0 || j["signing_version"] != float64(v.Expected.SigningVersion) {
			t.Errorf("%s: signing_version is %v, want %d", v.Name, j["signing_version"], v.Expected.SigningVersion)
		}
		if v.Expected.Payload == nil || !reflect.DeepEqual(j["payload"], v.Expected.Payload) {
			t.Errorf("%s: payload %v != %v", v.Name, j["payload"], v.Expected.Payload)
		}
	}
	if len(vectors) < 80 {
		t.Errorf("only %d vectors went through the command line", len(vectors))
	}
}

// Every case of cli.json and of node-keys.json: the exit code, the error class, what the error says, what the answer
// holds, standard error where the case names it, and that no private key is in the output.
func TestExitCodes(t *testing.T) {
	clearEnv(t)
	type cliCase struct {
		Case           string
		Args           []string
		Stdin          *string
		ExitCode       *int              `json:"exit_code"`
		Class          *string           `json:"error_class"`
		Success        *bool             `json:"success"`
		Env            map[string]string `json:"env"`
		OutputExcludes []string          `json:"output_excludes"`
		OutputHas      map[string]any    `json:"output_has"`
		ErrorHas       *string           `json:"error_has"`
		Stderr         *string           `json:"stderr"`
	}
	cases, typed := loadStrict[cliCase](t, "cli.json", "vectors"), loadStrict[cliCase](t, "node-keys.json", "cli")
	if len(cases) != 164 || len(typed) != 97 {
		t.Errorf("%d cases of cli.json and %d of node-keys.json, want 164 and 97", len(cases), len(typed))
	}
	for _, c := range append(cases, typed...) {
		if c.ExitCode == nil {
			t.Errorf("%s: the case names no exit code", c.Case)
			continue
		}
		stdin := ""
		if c.Stdin != nil {
			stdin = *c.Stdin
		}
		clearEnv(t)
		for k, v := range c.Env {
			t.Setenv(k, v)
		}
		code, out, errs := run(t, stdin, c.Args...)
		for _, secret := range c.OutputExcludes {
			if strings.Contains(out+errs, secret) {
				t.Errorf("%s: a private key is in the output", c.Case)
			}
		}
		if code != *c.ExitCode {
			t.Errorf("%s: exit %d, want %d: %s %s", c.Case, code, *c.ExitCode, out, errs)
			continue
		}
		var j map[string]any
		_ = json.Unmarshal([]byte(out), &j)
		if c.Class != nil && *c.Class != "" && j["error_class"] != *c.Class {
			t.Errorf("%s: error_class %v, want %s", c.Case, j["error_class"], *c.Class)
		}
		if c.Success != nil && j != nil && j["success"] != *c.Success {
			t.Errorf("%s: success %v, want %v", c.Case, j["success"], *c.Success)
		}
		for k, want := range c.OutputHas {
			if !reflect.DeepEqual(j[k], want) {
				t.Errorf("%s: %s is %v, want %v", c.Case, k, j[k], want)
			}
		}
		if c.ErrorHas != nil {
			if said, _ := j["error"].(string); !strings.Contains(said, *c.ErrorHas) {
				t.Errorf("%s: the error %q does not hold %q", c.Case, said, *c.ErrorHas)
			}
		}
		if c.Stderr != nil {
			kept := ""
			for _, line := range strings.SplitAfter(errs, "\n") {
				if !(strings.HasPrefix(line, "fee: ") && strings.Contains(line, "assumed")) {
					kept += line
				}
			}
			if kept != *c.Stderr {
				t.Errorf("%s: standard error %q, want %q", c.Case, kept, *c.Stderr)
			}
		}
	}
}

func TestMessagesThroughCLI(t *testing.T) {
	clearEnv(t)
	type messageVector struct {
		Seed        string `json:"seed"`
		Message     string `json:"message"`
		MessageHex  string `json:"message_hex"`
		GenesisHash string `json:"genesis_hash"`
		Address     string `json:"address"`
		Signature   string `json:"signature"`
		Digest      string `json:"digest"`
		HexInput    bool   `json:"hex_input"`
	}
	var d struct {
		Vectors  []messageVector
		LegacyV1 []messageVector `json:"legacy_v1"`
		Invalid  []struct {
			Case, Address, Message, Signature, GenesisHash string
			ExitCode                                       int `json:"exit_code"`
		}
	}
	load(t, "messages.json", &d)
	text := func(v messageVector) (string, []string) {
		if v.HexInput {
			return v.MessageHex, []string{"--hex"}
		}
		return v.Message, nil
	}
	for _, v := range d.Vectors {
		msg, flag := text(v)
		code, out, _ := run(t, "", append([]string{"sign-message", v.Seed, msg, "--genesis", v.GenesisHash}, flag...)...)
		var j map[string]any
		_ = json.Unmarshal([]byte(out), &j)
		if code != 0 || j["signature"] != v.Signature || j["scheme"] != zbc.MessageSigningScheme || j["genesis_hash"] != v.GenesisHash {
			t.Errorf("sign-message %s: %d %v", v.Seed, code, j)
		}
		if code, out, _ := run(t, "", append([]string{"sign-message", v.Seed, msg, "--genesis", "v1"}, flag...)...); code != zbc.ExitUsage {
			t.Errorf("sign-message %s without a chain: exit %d %s", v.Seed, code, out)
		}
		code, out, _ = run(t, "", append([]string{"verify-message", v.Address, msg, v.Signature, "--genesis", v.GenesisHash}, flag...)...)
		_ = json.Unmarshal([]byte(out), &j)
		if code != 0 || j["valid"] != true || j["scheme"] != zbc.MessageSigningScheme || j["digest"] != v.Digest {
			t.Errorf("verify-message %s: %d %v", v.Seed, code, j)
		}
		if code, _, _ := run(t, "", append([]string{"verify-message", v.Address, msg, v.Signature, "--genesis", "v1"}, flag...)...); code != zbc.ExitVerifyFailed {
			t.Errorf("verify-message %s without its chain: exit %d", v.Seed, code)
		}
	}
	// Legacy v1 signatures verify (scheme says so) until the sunset, with or without a genesis; after it they are invalid.
	wantCode, wantScheme := zbc.ExitVerifyFailed, zbc.MessageSigningScheme
	if time.Now().Unix() < zbc.MessageSigningV1Sunset {
		wantCode, wantScheme = 0, zbc.MessageSigningV1Accepted
	}
	for _, v := range d.LegacyV1 {
		msg, flag := text(v)
		for _, genesis := range [][]string{{"--genesis", d.Vectors[0].GenesisHash}, {"--genesis", "v1"}, nil} {
			code, out, _ := run(t, "", append(append([]string{"verify-message", v.Address, msg, v.Signature}, genesis...), flag...)...)
			var j map[string]any
			_ = json.Unmarshal([]byte(out), &j)
			if code != wantCode || j["scheme"] != wantScheme {
				t.Errorf("legacy verify-message %s %v: exit %d %v", v.Seed, genesis, code, j)
			}
		}
	}
	for _, n := range d.Invalid {
		args := []string{"verify-message", n.Address, n.Message, n.Signature}
		if n.GenesisHash != "" {
			args = append(args, "--genesis", n.GenesisHash)
		}
		if code, _, _ := run(t, "", args...); code != n.ExitCode {
			t.Errorf("%s: exit %d, want %d", n.Case, code, n.ExitCode)
		}
	}
}

func TestJSONInputAndEnvKey(t *testing.T) {
	clearEnv(t)
	var d struct{ Vectors []vec }
	load(t, "transactions.json", &d)
	v := d.Vectors[0]
	stdin, _ := json.Marshal(map[string]any{"sender_privkey": v.Key, "recipient": v.Params["recipient"], "amount": v.Params["amount"], "fee": v.Fee, "timestamp": v.Timestamp, "offline": true})
	code, out, errs := run(t, string(stdin), "send-zbc", "--json-input", "--genesis", v.Genesis)
	var j map[string]any
	_ = json.Unmarshal([]byte(out), &j)
	if code != 0 || j["transaction_hash"] != v.Expected.TransactionHash {
		t.Errorf("json-input: %d %s %s", code, out, errs)
	}
	t.Setenv("ZBC_KEY", v.Key)
	for _, args := range [][]string{{v.Params["recipient"], v.Params["amount"]}, {"-", v.Params["recipient"], v.Params["amount"]}} {
		code, out, errs := run(t, "", append(append([]string{"send-zbc"}, args...), "--timestamp", strconv.FormatInt(v.Timestamp, 10), "--genesis", v.Genesis, "--offline")...)
		_ = json.Unmarshal([]byte(out), &j)
		if code != 0 || j["transaction_hash"] != v.Expected.TransactionHash {
			t.Errorf("ZBC_KEY %v: %d %s %s", args, code, out, errs)
		}
	}
}

func TestUnreachableNode(t *testing.T) {
	clearEnv(t)
	var d struct{ Vectors []vec }
	load(t, "transactions.json", &d)
	v := d.Vectors[0]
	code, out, _ := run(t, "", "send-zbc", v.Key, v.Params["recipient"], "1", "--api", "http://127.0.0.1:9", "--genesis", "v1", "--timeout", "2")
	var j map[string]any
	_ = json.Unmarshal([]byte(out), &j)
	if code != 3 || j["error_class"] != "node_unreachable" {
		t.Errorf("unreachable: %d %s", code, out)
	}
}
