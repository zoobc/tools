// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

package cli

import (
	"fmt"
	"strings"
	"testing"

	"github.com/zoobc/tools/go/zbc"
)

// cli-contract.md 1: an empty text in the place of a parameter that has a default is the default, typed or in the JSON;
// "0" is a default like another. A parameter with min_bytes is not read so: a multisig's empty nonce is refused.
func TestAnEmptyTextIsTheDefault(t *testing.T) {
	clearEnv(t)
	fixed := []string{"--offline", "--genesis", genesis, "--timestamp", "1700000100"}
	checked := 0
	for _, def := range zbc.Commands {
		if def.NeedsNode || def.Custom != "" || def.Command == "multisig" {
			continue
		}
		var args, emptied []string
		members, emptyMembers := []string{}, []string{}
		defaults := 0
		for i, p := range def.Params {
			value := def.Example[p.Name]
			if i == 0 {
				value = seed1
			}
			if p.Kind == "file" || (p.Kind == "privkey" && i > 0) || p.Env != "" {
				defaults = -1000 // a file or a second key: not this test's
			}
			empty := value
			if p.Default != "" && p.MinBytes == nil {
				defaults++
				value, empty = p.Default, ""
			}
			args, emptied = append(args, value), append(emptied, empty)
			members = append(members, zbc.JSONText(p.Name)+": "+zbc.JSONText(value))
			emptyMembers = append(emptyMembers, zbc.JSONText(p.Name)+": "+zbc.JSONText(empty))
		}
		if defaults <= 0 {
			continue
		}
		code, out, _ := run(t, "", with(with([]string{def.Command}, args...), fixed...)...)
		if code != 0 {
			continue // an example that needs more than its parameters (an option, a rule)
		}
		want := answer(t, out)["transaction_hash"]
		code, out, _ = run(t, "", with(with([]string{def.Command}, emptied...), fixed...)...)
		if j := answer(t, out); code != 0 || j["transaction_hash"] != want {
			t.Errorf("%s with empty places: exit %d %v", def.Command, code, j["error"])
		}
		for _, input := range []string{object(members...), object(emptyMembers...)} {
			code, out, _ = run(t, input, with([]string{def.Command, "--json-input"}, fixed...)...)
			if j := answer(t, out); code != 0 || j["transaction_hash"] != want {
				t.Errorf("%s with %s: exit %d %v", def.Command, input[70:], code, j["error"])
			}
		}
		checked++
	}
	if checked < 8 {
		t.Errorf("%d commands with a default were run", checked)
	}
	// a multisig's nonce: left out it is 0, given empty it is refused, typed and in the JSON
	var multisig vec
	for _, x := range loadStrict[vec](t, "transactions-all.json", "vectors") {
		if x.Name == "multisig/example" {
			multisig = x
		}
	}
	def := zbc.CommandByName["multisig"]
	if multisig.Name == "" || def.Params[3].Name != "nonce" || def.Params[3].MinBytes == nil || def.Params[3].Default != "0" {
		t.Fatal("the vector multisig/example, or the nonce's row, is not what this test reads")
	}
	args := vectorArgs(t, multisig, def, false)
	code, out, _ := run(t, "", args...)
	if j := answer(t, out); code != 0 || j["transaction_hash"] != multisig.Expected.TransactionHash {
		t.Fatalf("multisig/example: exit %d %v", code, j["error"])
	}
	empty := append([]string{}, args...)
	empty[4] = ""
	code, out, _ = run(t, "", empty...)
	if j := answer(t, out); code != 2 || j["error"] != "nonce must not be empty" {
		t.Errorf("an empty nonce: exit %d %v", code, j["error"])
	}
	members := func(nonce string) string {
		var m []string
		for i, p := range def.Params {
			switch {
			case p.Name == "nonce" && nonce == "left out":
			case p.Name == "nonce":
				m = append(m, `"nonce": `+nonce)
			default:
				m = append(m, zbc.JSONText(p.Name)+": "+zbc.JSONText(args[i+1]))
			}
		}
		return object(m...)
	}
	rest := with([]string{"multisig", "--json-input"}, args[1+len(def.Params):]...)
	for nonce, wantCode := range map[string]int{`""`: 2, `"0"`: 0, `0`: 0, "left out": 0} {
		code, out, _ = run(t, members(nonce), rest...)
		j := answer(t, out)
		if code != wantCode || (code == 0 && j["transaction_hash"] != multisig.Expected.TransactionHash) || (code == 2 && j["error"] != "nonce must not be empty") {
			t.Errorf("the nonce %s in the JSON: exit %d %v", nonce, code, j["error"])
		}
	}
}

// transactions/README.md: the bounds of a description are data, checked in one place before anything is asked. Every
// parameter of the table that has one is refused outside it, as words and in the JSON, and no node is asked.
func TestTheBoundsOfTheTable(t *testing.T) {
	clearEnv(t)
	url, asked := askedNode(t)
	t.Setenv("ZBC_API", url)
	eth := "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045"
	rows := map[string]int{}
	for _, def := range zbc.Commands {
		for at, p := range def.Params {
			var bad []string
			if p.MinBytes != nil {
				bad = append(bad, "")
				rows["min_bytes"]++
			}
			if p.MaxBytes != nil {
				bad = append(bad, strings.Repeat("a", *p.MaxBytes+1), strings.Repeat("\u00e9", *p.MaxBytes/2+1))
				rows["max_bytes"]++
			}
			if p.NotZero {
				bad = append(bad, "0")
				rows["not_zero"]++
			}
			if p.ZbcOnly {
				bad = append(bad, eth)
				rows["zbc_only"]++
			}
			if p.Kind == "key" || p.Kind == "key32" {
				bad = append(bad, toAddr, strings.ToLower(toAddr))
				rows["key"]++
			}
			for _, value := range bad {
				var args, members []string
				for i, q := range def.Params {
					x := def.Example[q.Name]
					switch {
					case i == at:
						x = value
					case i == 0 && q.Name == "sender_privkey":
						x = seed1
					case q.Kind == "privkey":
						x = strings.Repeat("22", 32)
					case x == "":
						x = q.Default
					}
					args = append(args, x)
					members = append(members, zbc.JSONText(q.Name)+": "+zbc.JSONText(x))
				}
				for _, more := range [][]string{nil, {"--offline", "--genesis", genesis}} {
					code, out, _ := run(t, "", with(with([]string{def.Command}, args...), more...)...)
					j := answer(t, out)
					if said := fmt.Sprint(j["error"]); code != 2 || !strings.Contains(said, p.Name) {
						t.Errorf("%s, %s as %.20q %v: exit %d %s", def.Command, p.Name, value, more, code, said)
					}
					code, out, _ = run(t, object(members...), with([]string{def.Command, "--json-input"}, more...)...)
					if j2 := answer(t, out); code != 2 || j2["error"] != j["error"] {
						t.Errorf("%s, %s as %.20q in the JSON %v: exit %d %v", def.Command, p.Name, value, more, code, j2["error"])
					}
				}
			}
		}
	}
	if rows["min_bytes"] != 11 || rows["max_bytes"] != 4 || rows["not_zero"] != 1 || rows["zbc_only"] != 1 || rows["key"] == 0 {
		t.Errorf("the rows with a bound: %v", rows)
	}
	if asked.Load() != 0 {
		t.Errorf("a node was asked %d times for values outside their bounds", asked.Load())
	}
	// at the bound a value is taken
	for _, c := range []struct {
		p     zbc.ParamDef
		value string
	}{
		{zbc.CommandByName["register-release"].Params[1], strings.Repeat("a", 256)}, {zbc.CommandByName["register-release"].Params[1], strings.Repeat("\u00e9", 128)},
		{zbc.CommandByName["register-release"].Params[1], "a"}, {zbc.CommandByName["close-longevity"].Params[1], "1"}, {zbc.CommandByName["close-longevity"].Params[1], "-1"},
		{zbc.CommandByName["release-authority-propose"].Params[1], toAddr},
	} {
		if _, err := zbc.ValidateParam(c.p, c.value); err != nil {
			t.Errorf("%s as %.20q: %v", c.p.Name, c.value, err)
		}
	}
	if p := zbc.CommandByName["register-release"].Params[1]; p.Name != "version" || p.MaxBytes == nil || *p.MaxBytes != 256 {
		t.Error("register-release's version is not the row this test reads")
	}
	// set-member-permissions: a limit needs its window; without a limit the window is not looked at
	member := []string{"set-member-permissions", seed1, toAddr, "1"}
	for limits, wantCode := range map[[2]string]int{{"100", "0"}: 2, {"100", ""}: 2, {"100", "5760"}: 0, {"0", "0"}: 0, {"", ""}: 0} {
		code, out, _ := run(t, "", with(member, limits[0], limits[1], "--offline", "--genesis", genesis)...)
		if j := answer(t, out); code != wantCode || (code == 2 && j["error"] != "period_blocks is required with a spend_limit") {
			t.Errorf("a limit of %q in a window of %q: exit %d %v", limits[0], limits[1], code, j["error"])
		}
	}
}
