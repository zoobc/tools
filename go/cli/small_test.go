// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

package cli

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zoobc/tools/go/zbc"
)

// commands.md 12.6: a private key that is none is a usage error of cancel-pending, as of every command.
func TestCancelPendingWithAKeyThatIsNone(t *testing.T) {
	clearEnv(t)
	url, asked := askedNode(t)
	t.Setenv("ZBC_API", url)
	hash := strings.Repeat("ab", 32)
	for _, key := range []string{"", "x", seed1[:62], seed1 + "11", "0x" + seed1, strings.Repeat("zz", 32), seed1[:63] + "\n", "ed25519:" + seed1} {
		for _, more := range [][]string{nil, {"--genesis", genesis}} {
			code, out, _ := run(t, "", with([]string{"cancel-pending", key, hash}, more...)...)
			if key == "" { // an empty place: a missing argument
				if code != 2 {
					t.Errorf("no key: exit %d", code)
				}
				continue
			}
			if j := answer(t, out); code != 2 || j["error_class"] != "usage" || j["error"] != "sender_privkey must be 64 hex characters (a 32-byte private key)" {
				t.Errorf("cancel-pending with the key %.12q: exit %d %v", key, code, j["error"])
			}
		}
	}
	if asked.Load() != 0 {
		t.Errorf("a node was asked %d times", asked.Load())
	}
}

// commands.md 4.1: a refused creation names the hour its keys are kept for, unless no calendar holds that time.
func TestARefusedVoucherCreationNamesItsHour(t *testing.T) {
	clearEnv(t)
	refusing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(400)
		w.Write([]byte(`{"error": "Insufficient balance"}`))
	}))
	defer refusing.Close()
	for timestamp, expires := range map[string]any{"1700000000": "2023-11-14 23:13:20 UTC", "253402297199": "9999-12-31 23:59:59 UTC", "253402297200": nil,
		"9223372036854775807": nil, "9223372036854772207": nil, "9223372036854772208": nil} {
		path := filepath.Join(t.TempDir(), "v.txt")
		code, out, _ := run(t, "", "voucher-create", seed1, "1", "10000000", "100", "--qr-file", path, "--genesis", genesis, "--timestamp", timestamp, "--fee", "5000000", "--api", refusing.URL)
		j := answer(t, out)
		if code == 0 || j["outcome"] != "refused" || j["qr_file"] != path+".refused" || j["qr_file_expires"] != expires {
			t.Errorf("a creation of the time %s, refused: exit %d, outcome %v, the file %v, kept until %v", timestamp, code, j["outcome"], j["qr_file_state"], j["qr_file_expires"])
		}
		if _, err := os.Stat(path + ".refused"); err != nil {
			t.Errorf("the keys of the refused attempt: %v", err)
		}
	}
}

// cli-contract.md 9: a rule stated twice is refused, also when both say the same.
func TestARuleStatedTwice(t *testing.T) {
	clearEnv(t)
	for _, twice := range [][]string{{"X=on", "X=on"}, {"X=on", "X=off"}, {"X=off", "X=off"}, {"multisig_participant_tag=on", "multisig_participant_tag=on"}} {
		code, out, _ := run(t, "", "send-zbc", seed1, toAddr, "5", "--offline", "--genesis", genesis, "--rule", twice[0], "--rule", twice[1])
		name, _, _ := strings.Cut(twice[0], "=")
		if j := answer(t, out); code != 2 || j["error"] != "--rule "+name+" is given twice" {
			t.Errorf("--rule %v: exit %d %v", twice, code, j["error"])
		}
	}
	code, out, _ := run(t, "", "send-zbc", seed1, toAddr, "5", "--offline", "--genesis", genesis, "--rule", "X=on", "--rule", "Y=on")
	if code != 0 {
		t.Errorf("two rules: exit %d %s", code, out)
	}
	for _, none := range []string{"X", "=on", "X=maybe", "", "X=ON"} {
		code, out, _ := run(t, "", "send-zbc", seed1, toAddr, "5", "--offline", "--genesis", genesis, "--rule", none)
		if j := answer(t, out); code != 2 || j["error"] != "--rule takes <name>=on or <name>=off" {
			t.Errorf("--rule %q: exit %d %v", none, code, j["error"])
		}
	}
}

// cli-contract.md 3: the refusals of an IPv6 host. addresses.md 3: the other names of a chain.
func TestAnIPv6HostAndTheNamesOfAChain(t *testing.T) {
	clearEnv(t)
	for api, words := range map[string]string{
		"http://[::1":           "opens an IPv6 address with '[' and does not close it",
		"http://[::1]x":         "has something after its IPv6 address that is not a port",
		"http://[::1]:80x":      "has a port that is not a number from 1 to 65535",
		"http://[::g]:8080":     "has a malformed IPv6 address",
		"http://[]:8080":        "names no host",
		"http://[fe80::1%25]:1": "has a malformed IPv6 address",
		"http://::1:8080":       "has more than one ':' (an IPv6 address goes in brackets)",
		"http://fe80::1":        "has more than one ':' (an IPv6 address goes in brackets)",
		"http://host:8080:8080": "has more than one ':' (an IPv6 address goes in brackets)",
	} {
		code, out, _ := run(t, "", "send-zbc", seed1, toAddr, "5", "--api", api)
		if j := answer(t, out); code != 2 || !strings.Contains(fmt.Sprint(j["error"]), words) {
			t.Errorf("--api %s: exit %d %v", api, code, j["error"])
		}
		if _, refused := zbc.NodeURL(api); !strings.Contains(refused, words) {
			t.Errorf("the library, %s: %q", api, refused)
		}
	}
	for _, api := range []string{"http://[::1]:8080", "http://[::1]", "http://[::ffff:127.0.0.1]:8080/a", "http://[FE80::1]:1"} {
		if _, refused := zbc.NodeURL(api); refused != "" {
			t.Errorf("%s is refused: %s", api, refused)
		}
	}
	hash := func(more ...string) any {
		t.Helper()
		code, out, _ := run(t, "", with([]string{"send-zbc", seed1, "--offline", "--genesis", genesis, "--timestamp", "1700000100"}, more...)...)
		if code != 0 {
			t.Errorf("%v: exit %d %s", more, code, out)
		}
		return answer(t, out)["transaction_hash"]
	}
	eth40, oneHex := "d8dA6BF26964aF9D7eEd9e03E53415D37aA96045", strings.Repeat("ab", 32)
	for other, name := range map[string]string{"evm": "eth", "EVM": "ethereum", "Ethereum": "eth"} {
		if hash(eth40, "5", "--chain", other) != hash(eth40, "5", "--chain", name) {
			t.Errorf("--chain %s is not --chain %s", other, name)
		}
	}
	if hash(oneHex, "5", "--chain", "zoobc") != hash(oneHex, "5", "--chain", "zbc") {
		t.Error("--chain zoobc is not --chain zbc")
	}
	for other, name := range map[string]string{"substrate": "dot", "Substrate": "polkadot", "dataset": "zbs", "DATASET": "zbs"} {
		a, _ := zbc.ParseAddress(oneHex, other)
		b, err := zbc.ParseAddress(oneHex, name)
		if (err == nil) != (a.Display != "" || a.Payload != nil) || fmt.Sprint(a) != fmt.Sprint(b) {
			t.Errorf("--chain %s is not read as --chain %s", other, name)
		}
	}
}

// cli-contract.md 1 and 2: an argument that is no UTF-8 is a usage error, never repeated with other characters in it; a
// variable that is no UTF-8 is never taken for one that is not set.
func TestWhatIsNoUTF8IsRefused(t *testing.T) {
	url, asked := askedNode(t)
	offline := []string{"--offline", "--genesis", genesis}
	pay := []string{"send-zbc", seed1, toAddr, "5"}
	for _, bad := range []string{"\xff", "a\xffb", "\xed\xa0\x80"} {
		clearEnv(t)
		for _, args := range [][]string{
			with([]string{"send-zbc", seed1, toAddr, "5", "--message", bad}, offline...), with([]string{"sign-message", seed1, bad}, offline...),
			with([]string{"send-zbc", seed1, toAddr, "5", "--escrow-approver", toAddr, "--escrow-timeout", "1800000000", "--escrow-instruction", bad}, offline...),
			with(pay, "--genesis", genesis, "--api", url+"/"+bad), with(pay, "--api", url, bad),
		} {
			code, out, errs := run(t, "", args...)
			if j := answer(t, out); code != 2 || j["error_class"] != "usage" || j["transaction_hash"] != nil || strings.Contains(out+errs, "\uFFFD") {
				t.Errorf("%q: exit %d %s%s", args[4:], code, out, errs)
			}
		}
		for name, value := range map[string]string{"ZBC_API": url + "/" + bad, "ZOOBC_GENESIS_HASH": genesis + bad, "ZBC_KEY": seed1 + bad} {
			clearEnv(t)
			t.Setenv("ZBC_API", url)
			t.Setenv(name, value)
			args := with([]string{"send-zbc", "-", toAddr, "5"}, "--genesis", genesis)
			if name != "ZBC_KEY" {
				args[1] = seed1
				t.Setenv("ZBC_KEY", "")
			}
			if name == "ZOOBC_GENESIS_HASH" {
				args = args[:4]
			}
			code, out, errs := run(t, "", args...)
			if j := answer(t, out); code != 2 || j["transaction_hash"] != nil || strings.Contains(out+errs, "\uFFFD") {
				t.Errorf("%s with %q in it: exit %d %s%s", name, bad, code, out, errs)
			}
		}
	}
	if asked.Load() != 0 {
		t.Errorf("a node was asked %d times", asked.Load())
	}
	clearEnv(t)
	t.Setenv("ZBC_API", url+"/\xff")
	if code, out, _ := run(t, "", with(pay, offline...)...); code != 0 { // not looked at
		t.Errorf("--offline: exit %d %s", code, out)
	}
}
