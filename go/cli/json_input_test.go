// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

package cli

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// askedNode is a stand-in node that counts what it is asked and answers nothing a command can use.
func askedNode(t *testing.T) (url string, asked *atomic.Int64) {
	t.Helper()
	asked = &atomic.Int64{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		http.Error(w, `{"error": "a test's node"}`, 500)
	}))
	t.Cleanup(server.Close)
	return server.URL, asked
}

func object(members ...string) string { return "{" + strings.Join(members, ", ") + "}" }

// cli-contract.md 1: every member of the object of --json-input is read or refused, never passed over. A refusal is
// exit 2, in the words of the table, and no node is asked.
func TestEveryMemberOfTheJSONIsReadOrRefused(t *testing.T) {
	clearEnv(t)
	url, asked := askedNode(t)
	t.Setenv("ZBC_API", url)
	key, to, amount := `"sender_privkey": "`+seed1+`"`, `"recipient": "`+toAddr+`"`, `"amount": "5"`
	const unknown = " (an option such as --encrypt, --chain or --genesis is typed on the command line)"
	const anEscrow = "escrow must be an object with approver, commission, timeout and instruction, got: "
	for _, c := range []struct{ member, words string }{
		// the names are exact: no other letter case, no blank
		{`"Amount": "5"`, "unknown field in the JSON: Amount" + unknown},
		{`"AMOUNT": "5"`, "unknown field in the JSON: AMOUNT" + unknown},
		{`"amount ": "5"`, "unknown field in the JSON: amount " + unknown},
		{`"Offline": true`, "unknown field in the JSON: Offline" + unknown},
		{`"Escrow": {}`, "unknown field in the JSON: Escrow" + unknown},
		{`"no_such": 1`, "unknown field in the JSON: no_such" + unknown},
		{`"encrypt": true`, "unknown field in the JSON: encrypt" + unknown},
		{`"chain": "eth"`, "unknown field in the JSON: chain" + unknown},
		{`"genesis": "` + genesis + `"`, "unknown field in the JSON: genesis" + unknown},
		{`"survival": 5`, "unknown field in the JSON: survival" + unknown},
		{`"expiry": 5`, "unknown field in the JSON: expiry" + unknown},
		{`"token_id": 5`, "unknown field in the JSON: token_id" + unknown},
		{`"": 5`, "unknown field in the JSON: " + unknown},
		// a parameter is a text or a whole number of 64 bits
		{`"amount": true`, "amount must be a whole number or a text (in quotes), got: true"},
		{`"amount": false`, "amount must be a whole number or a text (in quotes), got: false"},
		{`"amount": null`, "amount must be a whole number or a text (in quotes), got: null"},
		{`"amount": [5]`, "amount must be a whole number or a text (in quotes), got: a list"},
		{`"amount": {"a": 5}`, "amount must be a whole number or a text (in quotes), got: an object"},
		{`"amount": 1.5`, "amount must be a whole number or a text (in quotes), got: 1.5"},
		{`"amount": 5.0`, "amount must be a whole number or a text (in quotes), got: 5.0"},
		{`"amount": 1e3`, "amount must be a whole number or a text (in quotes), got: 1e3"},
		{`"amount": 18446744073709551616`, "amount must be a whole number or a text (in quotes), got: 18446744073709551616"},
		{`"amount": -9223372036854775809`, "amount must be a whole number or a text (in quotes), got: -9223372036854775809"},
		{`"recipient": ["` + toAddr + `"]`, "recipient must be a whole number or a text (in quotes), got: a list"},
		{`"sender_privkey": null`, "sender_privkey must be a whole number or a text (in quotes), got: null"},
		// true or false, and nothing that looks like it
		{`"offline": "true"`, "offline must be true or false, got: a text"},
		{`"offline": 1`, "offline must be true or false, got: 1"},
		{`"offline": null`, "offline must be true or false, got: null"},
		{`"hex": 1`, "hex must be true or false, got: 1"},
		{`"hex": "false"`, "hex must be true or false, got: a text"},
		{`"verbose": "yes"`, "verbose must be true or false, got: a text"},
		{`"verbose": []`, "verbose must be true or false, got: a list"},
		// a text
		{`"api_url": 5`, "api_url must be a text (in quotes), got: 5"},
		{`"api_url": null`, "api_url must be a text (in quotes), got: null"},
		{`"message": 5`, "message must be a text (in quotes), got: 5"},
		{`"message": null`, "message must be a text (in quotes), got: null"},
		{`"message": ["x"]`, "message must be a text (in quotes), got: a list"},
		// an escrow
		{`"escrow": "` + toAddr + `"`, anEscrow + "a text"},
		{`"escrow": null`, anEscrow + "null"},
		{`"escrow": []`, anEscrow + "a list"},
		{`"escrow": true`, anEscrow + "true"},
		{`"escrow": 5`, anEscrow + "5"},
		{`"escrow": {}`, "Escrow requires --escrow-approver"},
		{`"escrow": {"timeout": 1800000000}`, "Escrow requires --escrow-approver"},
		{`"escrow": {"approver": "` + toAddr + `", "timeout": 1800000000, "Commission": 1}`, "unknown field in the JSON: escrow.Commission"},
		{`"escrow": {"approver": "` + toAddr + `", "timeout": 1800000000, "aprover": "x"}`, "unknown field in the JSON: escrow.aprover"},
		{`"escrow": {"approver": 5, "timeout": 1800000000}`, "escrow.approver must be a text (in quotes), got: 5"},
		{`"escrow": {"approver": null, "timeout": 1800000000}`, "escrow.approver must be a text (in quotes), got: null"},
		{`"escrow": {"approver": "` + toAddr + `", "timeout": 1800000000, "instruction": 5}`, "escrow.instruction must be a text (in quotes), got: 5"},
		{`"escrow": {"approver": "` + toAddr + `", "timeout": 1800000000, "instruction": ["x"]}`, "escrow.instruction must be a text (in quotes), got: a list"},
		{`"escrow": {"approver": "` + toAddr + `", "timeout": true}`, "escrow.timeout must be a whole number (a JSON integer or a text of digits), got: true"},
		{`"escrow": {"approver": "` + toAddr + `", "timeout": 1800000000, "commission": 1.5}`, "escrow.commission must be a whole number (a JSON integer or a text of digits), got: 1.5"},
		// the numbers of section 7
		{`"fee": true`, "fee must be a whole number (a JSON integer or a text of digits), got: true"},
		{`"fee": 1.5`, "fee must be a whole number (a JSON integer or a text of digits), got: 1.5"},
		{`"fee": -1`, "fee must not be negative, got: -1"},
		{`"timestamp": null`, "timestamp must be a whole number (a JSON integer or a text of digits), got: null"},
		{`"timeout_seconds": [5]`, "timeout_seconds must be a whole number (a JSON integer or a text of digits), got: a list"},
		{`"fee": ["ab\tcd"]`, "fee must be a whole number (a JSON integer or a text of digits), got: a list"},
		{`"timestamp": {"a": 5}`, "timestamp must be a whole number (a JSON integer or a text of digits), got: an object"},
		{`"escrow": {"approver": "` + toAddr + `", "timeout": {"ab\tcd": 1}}`, "escrow.timeout must be a whole number (a JSON integer or a text of digits), got: an object"},
		{`"escrow": {"approver": "` + toAddr + `", "timeout": 1800000000, "commission": []}`, "escrow.commission must be a whole number (a JSON integer or a text of digits), got: a list"},
	} {
		members := []string{key, to, amount, c.member}
		if name, _, _ := strings.Cut(c.member, ":"); name == `"amount"` || name == `"recipient"` || name == `"sender_privkey"` {
			members = []string{key, to, amount}
			for i, m := range members {
				if strings.HasPrefix(m, name+":") {
					members[i] = c.member
				}
			}
		}
		for _, more := range [][]string{nil, {"--offline", "--genesis", genesis}} {
			code, out, errs := run(t, object(members...), with([]string{"send-zbc", "--json-input"}, more...)...)
			if j := answer(t, out); code != 2 || j["error"] != c.words || j["error_class"] != "usage" || errs != "" {
				t.Errorf("%s %v: exit %d, %v%s", c.member, more, code, j["error"], errs)
			}
		}
	}
	// the first member that is wrong speaks, in the order they are written
	code, out, _ := run(t, object(`"zz": 1`, key, `"aa": 1`, to, amount), "send-zbc", "--json-input")
	if j := answer(t, out); code != 2 || j["error"] != "unknown field in the JSON: zz"+unknown {
		t.Errorf("two unknown members: %v", j["error"])
	}
	code, out, _ = run(t, object(key, to, amount, `"escrow": {"zz": 1, "approver": 5, "aa": 1}`), "send-zbc", "--json-input")
	if j := answer(t, out); code != 2 || j["error"] != "unknown field in the JSON: escrow.zz" {
		t.Errorf("two unknown parts of an escrow: %v", j["error"])
	}
	// the input itself is an object
	for _, input := range []string{`[]`, `"x"`, `5`, `null`, `true`, `{`, `{"amount": 5,}`, `{'amount': 5}`, `{"amount": 05}`, `{"amount": NaN}`, `{} {}`, `{"amount": +5}`} {
		code, out, _ := run(t, input, "send-zbc", "--json-input")
		if j := answer(t, out); code != 2 || j["error"] != "Invalid JSON input" {
			t.Errorf("the input %s: exit %d, %v", input, code, j["error"])
		}
	}
	if asked.Load() != 0 {
		t.Errorf("a node was asked %d times for input that was refused", asked.Load())
	}
}

// cli-contract.md 1: what the JSON says is what is signed. Of two members of a name the last counts, a number keeps
// every digit, a typed option stays whatever the JSON says, and a parameter called as an option is the parameter.
func TestWhatTheJSONSaysIsSigned(t *testing.T) {
	clearEnv(t)
	url, asked := askedNode(t)
	t.Setenv("ZBC_API", url)
	key, to := `"sender_privkey": "`+seed1+`"`, `"recipient": "`+toAddr+`"`
	fixed := []string{"--genesis", genesis, "--timestamp", "1700000100"}
	words := func(amount string, more ...string) map[string]any {
		t.Helper()
		code, out, _ := run(t, "", with(with([]string{"send-zbc", seed1, toAddr, amount, "--offline"}, fixed...), more...)...)
		if code != 0 {
			t.Fatalf("send-zbc %s %v: exit %d %s", amount, more, code, out)
		}
		return answer(t, out)
	}
	said := func(typed []string, members ...string) (int, map[string]any) {
		t.Helper()
		code, out, _ := run(t, object(append([]string{key, to}, members...)...), with(with([]string{"send-zbc", "--json-input"}, fixed...), typed...)...)
		return code, answer(t, out)
	}
	offline := []string{"--offline"}
	for _, c := range []struct {
		members []string
		typed   []string
		same    map[string]any
	}{
		{[]string{`"amount": "5"`, `"amount": "7"`}, offline, words("7")}, // the last of two
		{[]string{`"amount": 7`}, offline, words("7")},
		{[]string{`"amount": -0`}, offline, words("0")}, // the number 0
		{[]string{`"amount": 9223372036854775807`}, offline, words("9223372036854775807")},
		{[]string{`"amount": "9223372036854775807"`}, offline, words("9223372036854775807")},
		{[]string{`"amount": "7"`, `"offline": true`}, nil, words("7")},
		{[]string{`"amount": "7"`, `"offline": false`}, offline, words("7")}, // typed: it stays offline, nothing is sent
		{[]string{`"amount": "7"`, `"offline": false`, `"hex": false`, `"verbose": false`}, offline, words("7")},
		{[]string{`"amount": "7"`, `"fee": 6000000`}, offline, words("7", "--fee", "6000000")},
		{[]string{`"amount": "7"`, `"fee": "6000000"`}, offline, words("7", "--fee", "6000000")},
		{[]string{`"amount": "7"`, `"message": "hello"`}, offline, words("7", "--message", "hello")},
		{[]string{`"amount": "7"`, `"message": ""`}, offline, words("7")},
		{[]string{`"amount": "7"`, `"escrow": {"approver": "` + oneAddr + `", "timeout": 1800000000, "commission": "3", "instruction": "x"}`}, offline,
			words("7", "--escrow-approver", oneAddr, "--escrow-timeout", "1800000000", "--escrow-commission", "3", "--escrow-instruction", "x")},
		{[]string{`"amount": "7"`, `"escrow": {"timeout": 5}`, `"escrow": {"approver": "` + oneAddr + `", "timeout": 1800000000}`}, offline,
			words("7", "--escrow-approver", oneAddr, "--escrow-timeout", "1800000000")},
	} {
		code, j := said(c.typed, c.members...)
		if code != 0 || j["offline"] != true || j["transaction_hash"] != c.same["transaction_hash"] || j["transaction_bytes"] != c.same["transaction_bytes"] {
			t.Errorf("%v %v: exit %d, %v, not the transaction of the same words", c.members, c.typed, code, j["error"])
		}
	}
	// the escrow that was said is in what is signed
	_, withEscrow := said(offline, `"amount": "7"`, `"escrow": {"approver": "`+oneAddr+`", "timeout": 1800000000}`)
	if payload, _ := withEscrow["payload"].(map[string]any); payload["escrow"] == nil || withEscrow["transaction_hash"] == words("7")["transaction_hash"] {
		t.Error("the escrow of the JSON is not in the payload")
	}
	if asked.Load() != 0 {
		t.Errorf("a node was asked %d times by runs that are offline", asked.Load())
	}
	// "verbose": true is read; a parameter called message is the parameter, not the option
	code, out, _ := run(t, object(key, to, `"amount": "7"`, `"offline": true`, `"verbose": true`), with([]string{"send-zbc", "--json-input"}, fixed...)...)
	if code != 0 || !strings.HasPrefix(out, "OFFLINE: transaction built and signed, not submitted") {
		t.Errorf("verbose in the JSON: exit %d %.60s", code, out)
	}
	code, out, _ = run(t, object(key, `"message": "hello"`), "sign-message", "--json-input", "--genesis", genesis)
	if j := answer(t, out); code != 0 || j["message"] != "hello" {
		t.Errorf("sign-message's message: exit %d %v", code, j["error"])
	}
	code, out, _ = run(t, object(key, `"message": 5`), "sign-message", "--json-input", "--genesis", genesis)
	if j := answer(t, out); code != 0 || j["message"] != "5" { // a parameter may be a whole number
		t.Errorf("sign-message's message as a number: exit %d %v", code, j["error"])
	}
	code, out, _ = run(t, object(key, `"message": "6869"`, `"hex": true`), "sign-message", "--json-input", "--genesis", genesis)
	if j := answer(t, out); code != 0 || j["message_hex"] != "6869" {
		t.Errorf("hex in the JSON: exit %d %v", code, j)
	}
	// liquid-payment's token: the JSON's token_id is what --token says, and two that differ are refused
	liquid := func(typed []string, token string) (int, map[string]any) {
		code, out, _ := run(t, object(key, to, `"amount": "500000000"`, `"complete_minutes": "60"`, token), with(with([]string{"liquid-payment", "--json-input", "--offline"}, fixed...), typed...)...)
		return code, answer(t, out)
	}
	_, byJSON := liquid(nil, `"token_id": 123456789`)
	_, byOption := liquid([]string{"--token", "123456789"}, `"complete_minutes": "60"`)
	_, byBoth := liquid([]string{"--token", "123456789"}, `"token_id": "123456789"`)
	_, zbcOnly := liquid(nil, `"token_id": 0`)
	if byJSON["transaction_hash"] == nil || byJSON["transaction_hash"] != byOption["transaction_hash"] || byBoth["transaction_hash"] != byJSON["transaction_hash"] ||
		zbcOnly["transaction_hash"] == byJSON["transaction_hash"] {
		t.Errorf("liquid-payment's token: %v %v %v", byJSON["error"], byOption["error"], byBoth["error"])
	}
	if code, j := liquid([]string{"--token", "5"}, `"token_id": 123456789`); code != 2 || j["error"] != "token_id and --token disagree; give it once" {
		t.Errorf("two tokens: exit %d %v", code, j["error"])
	}
	// the positional parameter too: compared as numbers, 0 is ZBC, an empty one names none, and --token is a number
	for _, c := range []struct {
		named, token string
		code         int
	}{{"7", "9", 2}, {"0", "9", 2}, {"7", "0", 2}, {"7", "07", 0}, {"", "9", 0}, {"7", "", 2}, {"7", "x", 2}, {"0", "7.0", 2}, {"", "9223372036854775808", 2}} {
		code, out, _ := run(t, "", with([]string{"liquid-payment", seed1, toAddr, "5", "60", c.named, "--token", c.token, "--offline"}, fixed...)...)
		if j := answer(t, out); code != c.code || (j["transaction_hash"] != nil) != (c.code == 0) {
			t.Errorf("token_id %q and --token %q: exit %d %v", c.named, c.token, code, j["error"])
		}
	}
}

// cli-contract.md 4: what the JSON says counts as typed, not only how it is written: a key with one character written
// as an escape is the key. And half of a surrogate pair is no character: nothing is signed with what a reader puts in
// its place.
func TestAKeyWrittenWithAnEscapeIsNotRepeated(t *testing.T) {
	clearEnv(t)
	url, asked := askedNode(t)
	t.Setenv("ZBC_API", url)
	escaped := testKey[:9] + fmt.Sprintf(`\u%04x`, testKey[9]) + testKey[10:]
	upper := strings.ToUpper(testKey[:20]) + fmt.Sprintf(`\u%04X`, testKey[20]) + strings.ToUpper(testKey[21:])
	key, to := `"sender_privkey": "`+seed1+`"`, `"recipient": "`+toAddr+`"`
	runs := 0
	for _, written := range []string{escaped, upper} {
		for _, input := range []string{
			object(key, to, `"amount": "`+written+`"`), object(key, `"recipient": "`+written+`"`, `"amount": "5"`), object(key, to, `"amount": "5"`, `"`+written+`": 1`),
			object(key, to, `"amount": "5"`, `"message": ["`+written+`"]`), object(key, to, `"amount": "5"`, `"escrow": {"`+written+`": 1}`),
			object(key, to, `"amount": "5"`, `"escrow": {"approver": "`+written+`", "timeout": 1800000000}`), object(key, to, `"amount": "5"`, `"api_url": "http://`+written+`"`),
			object(key, to, `"amount": "5"`, `"fee": "`+written+`"`), object(key, to, `"amount": "5"`, `"escrow": [{"a": ["`+written+`"]}]`),
		} {
			for _, more := range [][]string{nil, {"--verbose"}} {
				code, out, errs := run(t, input, with([]string{"send-zbc", "--json-input"}, more...)...)
				if code != 2 || strings.Contains(strings.ToLower(out+errs), testKey) || strings.Contains(strings.ToLower(out+errs), testKey[10:]) {
					t.Errorf("a key with an escape in %.70s: exit %d %s%s", input, code, out, errs)
				}
				runs++
			}
		}
	}
	if runs != 36 {
		t.Errorf("%d runs", runs)
	}
	for _, half := range []string{`\ud800`, `\udc00`, `\uD83D`, `a\ud800b`, `\ud800\ud800`, `\udc00\ud800`, `\ud83d\u0041`, "\xff", "a\xffb", "\xed\xa0\x80"} { // and bytes that are no UTF-8
		for _, input := range []string{object(key, to, `"amount": "`+half+`"`), object(key, to, `"amount": "5"`, `"message": "`+half+`"`), object(key, to, `"amount": "5"`, `"`+half+`": 1`)} {
			code, out, _ := run(t, input, "send-zbc", "--json-input", "--offline", "--genesis", genesis)
			if j := answer(t, out); code != 2 || j["error_class"] != "usage" || j["error"] != "Invalid JSON input" || j["transaction_hash"] != nil {
				t.Errorf("half a pair, %s: exit %d %v", input, code, j["error"])
			}
		}
	}
	for _, whole := range []string{`\ud83d\ude00`, `\\ud800`, `\\\\udc00 \u0041`, `\u00e9\"\\`} { // a pair, and what only looks like an escape
		code, out, _ := run(t, object(key, to, `"amount": "5"`, `"message": "`+whole+`"`), "send-zbc", "--json-input", "--offline", "--genesis", genesis)
		var said string
		json.Unmarshal([]byte(`"`+whole+`"`), &said)
		if j := answer(t, out); code != 0 || j["message"] != said {
			t.Errorf("the message %s: exit %d %v", whole, code, j["error"])
		}
	}
	if asked.Load() != 0 {
		t.Errorf("a node was asked %d times", asked.Load())
	}
}
