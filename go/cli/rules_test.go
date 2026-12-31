// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/zoobc/tools/go/internal/standin"
	"github.com/zoobc/tools/go/zbc"
)

var (
	seed1   = strings.Repeat("11", 32)
	genesis = strings.Repeat("ab", 32)
	testKey = strings.Repeat("3a7c", 16)                                 // no key of the vectors
	slipKey = strings.Repeat("11", 15) + "1O" + strings.Repeat("11", 16) // a key with 'O' for a digit in its middle
	toAddr  = func() string { kp, _ := zbc.KeyPairFromHex(strings.Repeat("22", 32)); return kp.Address() }()
	oneAddr = func() string { kp, _ := zbc.KeyPairFromHex(seed1); return kp.Address() }()
)

func with(args []string, more ...string) []string {
	return append(append([]string{}, args...), more...)
}

// cli-contract.md 4: a key in the place of every argument of every recorded command, as an argument and inside
// --json-input, as typed and in capitals with 0x. Whatever the tool then says, it does not say the key.
func TestNoRefusalRepeatsATypedKey(t *testing.T) {
	clearEnv(t)
	runs, refusals := 0, 0
	try := func(where string, stdin string, args []string) {
		code, out, errs := run(t, stdin, args...)
		runs++
		if code != 0 {
			refusals++
			if strings.Contains(strings.ToLower(out+errs), testKey) {
				t.Errorf("%s: the key is repeated: %s%s", where, out, errs)
			}
		}
	}
	for _, v := range offlineVectors(t) {
		def := zbc.CommandByName[v.Command]
		args := vectorArgs(t, v, def, false)
		for i := 2; i < len(args); i++ {
			if args[i] == "--offline" || args[i] == "--genesis" || args[i-1] == "--genesis" {
				continue // a genesis hash of 64 hex is one, and chain_genesis names it
			}
			for _, typed := range []string{testKey, "0x" + strings.ToUpper(testKey)} {
				changed := append([]string{}, args...)
				changed[i] = typed
				try(fmt.Sprintf("%s, argument %d", v.Name, i), "", changed)
			}
		}
		fields := map[string]any{"fee": strconv.FormatInt(v.Fee, 10), "timestamp": v.Timestamp}
		names := []string{}
		for i, p := range def.Params {
			fields[p.Name] = args[1+i]
			if i > 0 {
				names = append(names, p.Name)
			}
		}
		for _, k := range append(names, "fee", "timestamp") {
			changed := map[string]any{}
			for name, x := range fields {
				changed[name] = x
			}
			changed[k] = testKey
			stdin, _ := json.Marshal(changed)
			try(fmt.Sprintf("%s, field %s", v.Name, k), string(stdin), append([]string{v.Command, "--json-input", "--genesis", v.Genesis, "--offline"}, optionArgs(v, def)...))
		}
	}
	if refusals <= 500 {
		t.Errorf("%d refusals in %d runs: the sweep is too small", refusals, runs)
	}
	t.Logf("%d runs, %d refusals", runs, refusals)
}

// cli-contract.md 2: a URL that is nothing but hex is refused before anything is looked up, also with --offline, and
// the refusal does not repeat it.
func TestAURLThatIsNothingButHexNamesNoMachine(t *testing.T) {
	clearEnv(t)
	pay := []string{"send-zbc", seed1, toAddr, "1", "--genesis", genesis}
	for _, args := range [][]string{{"--api", testKey}, {"--api", testKey, "--offline"}, {"1000", testKey}, {"--api", "http://0x" + testKey + ":8080/x", "--offline"}} {
		code, out, errs := run(t, "", with(pay, args...)...)
		if code != 2 || answer(t, out)["error_class"] != "usage" || strings.Contains(out+errs, testKey) {
			t.Errorf("%v: %d %s%s", args[:1], code, out, errs)
		}
	}
	t.Setenv("ZBC_API", testKey)
	if code, out, errs := run(t, "", with(pay, "--offline")...); code != 2 || strings.Contains(out+errs, testKey) {
		t.Errorf("ZBC_API: %d %s%s", code, out, errs)
	}
	clearEnv(t)
	stdin, _ := json.Marshal(map[string]any{"sender_privkey": seed1, "recipient": toAddr, "amount": "1", "api_url": testKey})
	if code, out, errs := run(t, string(stdin), "send-zbc", "--json-input", "--genesis", genesis, "--offline"); code != 2 || strings.Contains(out+errs, testKey) {
		t.Errorf("api_url: %d %s%s", code, out, errs)
	}
	if code, out, _ := run(t, "", with(pay, "--offline", "--api", "ftp://nowhere")...); code != 0 { // --offline: nothing else of the URL is looked at
		t.Errorf("--offline with another scheme: %d %s", code, out)
	}
	// A URL the tests before the hex test refuse is refused in their words when a node is asked, and is not looked at
	// with --offline, a key in it or not.
	for url, words := range map[string]string{"ftp://" + testKey: "is neither http:// nor https://", testKey + "/a b": "its path holds", "u@" + testKey: "its host part holds", "[" + testKey: "does not close it"} {
		code, out, errs := run(t, "", with(pay, "--api", url)...)
		said, _ := answer(t, out)["error"].(string)
		if code != 2 || !strings.Contains(said, words) || strings.Contains(out+errs, testKey) {
			t.Errorf("%s: %d %s%s", words, code, out, errs)
		}
		code, out, errs = run(t, "", with(pay, "--api", url, "--offline")...)
		if code != 0 || strings.Contains(out+errs, testKey) {
			t.Errorf("%s, --offline: %d %s%s", words, code, out, errs)
		}
	}
}

// api.md 3c: with no inner fee given and no price named, 10000000 is signed and standard error says that it is assumed,
// offline too. The answer names inner_fee and inner_timestamp; a second signer who gives both again signs the same
// inner transaction.
func TestAMultisigNamesWhatTheSecondSignerGives(t *testing.T) {
	clearEnv(t)
	tail := []string{"--fee", "7000000", "--timestamp", "1700000123", "--genesis", genesis, "--rule", "multisig_participant_tag=on", "--offline"}
	code, out, errs := run(t, "", with([]string{"multisig", seed1, oneAddr + "," + toAddr, "2", "0", seed1, toAddr, "1000"}, tail...)...)
	first := answer(t, out)
	if code != 0 || first["inner_fee"] != float64(10000000) || first["inner_timestamp"] != float64(1700000123) {
		t.Fatalf("the first signer: %d %s%s", code, out, errs)
	}
	if want := "inner fee: none was given and no node is asked (--offline), so 10000000 atomic units (0.1 ZBC) is assumed. This inner transaction can cost more: " +
		"ask a node GET /api/v1/blockchain/estimate-fee?type=1&body_length=8&message_length=0 and give it as inner_fee.\n"; errs != want {
		t.Errorf("standard error: %q", errs)
	}
	seed2 := strings.Repeat("22", 32)
	code, out, errs = run(t, "", with([]string{"multisig", seed2, oneAddr + "," + toAddr, "2", "0", seed2, toAddr, "1000", "10000000"}, tail...)...)
	second := answer(t, out)
	if code != 0 || errs != "" {
		t.Fatalf("the second signer: %d %s%s", code, out, errs)
	}
	for _, k := range []string{"inner_tx_hash", "inner_fee", "inner_timestamp", "participant_digest"} {
		if first[k] == nil || second[k] != first[k] {
			t.Errorf("%s: %v and %v", k, first[k], second[k])
		}
	}
	if second["transaction_hash"] == first["transaction_hash"] {
		t.Error("the two signers sent the same outer transaction")
	}
	if code, out, _ := run(t, "", "multisig", seed1, oneAddr+","+toAddr, "2", "0", seed1, toAddr, "1000", "--genesis", "v1", "--offline"); code != 2 {
		t.Errorf("a multisig signed for no chain: %d %s", code, out)
	}
}

// cli-contract.md 2: ZBC_TIMEOUT is the default of --timeout when it is digits only and from 1 to 86400; anything else
// is not used and is no error; what is typed wins, a typed 20 too.
func TestTheTimeOutOfTheEnvironment(t *testing.T) {
	clearEnv(t)
	e := newEnv(strings.NewReader(""), io.Discard, io.Discard)
	cases := []struct {
		value string
		want  int
	}{{"1", 1}, {"86400", 86400}, {"007", 7}, {"abc", 20}, {"12abc", 20}, {"0", 20}, {"86401", 20}, {"-5", 20}, {" 5", 20}, {"+5", 20}, {"+1", 20}, {"5\n", 20}, {"", 20}, {"\u0665", 20},
		{"99999999999999999999999", 20}}
	for _, c := range cases {
		t.Setenv("ZBC_TIMEOUT", c.value)
		if _, o := parseArgs(nil, e); o.timeout != c.want {
			t.Errorf("ZBC_TIMEOUT=%q: %d, want %d", c.value, o.timeout, c.want)
		}
		if _, o := parseArgs([]string{"--timeout", "20"}, e); o.timeout != 20 {
			t.Errorf("ZBC_TIMEOUT=%q and --timeout 20: %d", c.value, o.timeout)
		}
		if _, o := parseArgs([]string{"--timeout-seconds", "3"}, e); o.timeout != 3 {
			t.Errorf("ZBC_TIMEOUT=%q and --timeout-seconds 3: %d", c.value, o.timeout)
		}
	}
	clearEnv(t)
	for _, bad := range []string{"0", "86401", "-1", "1.5", "+5", "99999999999999999999999"} {
		if code, out, _ := run(t, "", "send-zbc", seed1, toAddr, "1", "--genesis", genesis, "--offline", "--timeout", bad); code != 2 {
			t.Errorf("--timeout %s: %d %s", bad, code, out)
		}
	}
}

// cli-contract.md 4: what the environment gives the tool counts as typed: a refusal that quotes one does not repeat it.
func TestWhatTheEnvironmentGivesCountsAsTyped(t *testing.T) {
	cases := []struct {
		name, value string
		args        []string
	}{{"ZBC_API", "ftp://" + testKey, []string{"--genesis", genesis}}, {"ZBC_API", "http://" + testKey + ".example:99999", []string{"--genesis", genesis}},
		{"ZOOBC_GENESIS_HASH", testKey + "zz", []string{"--offline"}}, {"ZOOBC_GENESIS_HASH", slipKey, []string{"--offline"}}}
	for _, c := range cases {
		clearEnv(t)
		t.Setenv(c.name, c.value)
		code, out, errs := run(t, "", with([]string{"send-zbc", seed1, toAddr, "1", "--fee", "1000"}, c.args...)...)
		if code != 2 || strings.Contains(out+errs, testKey) || strings.Contains(out+errs, slipKey) {
			t.Errorf("%s=%s...: %d %s%s", c.name, c.value[:12], code, out, errs)
		}
	}
}

// commands.md 3: a line of the file counts as typed. A key in any column, whole, cut short or with a wrong character,
// is named by its line and its place and not shown by the command.
func TestALineOfABatchFileRepeatsNoKey(t *testing.T) {
	clearEnv(t)
	good := map[string]string{"send-zbc-batch": toAddr + ",1\n", "transfer-token-batch": "42," + toAddr + ",1\n"}
	runs := 0
	for _, bad := range []string{testKey, testKey[:48], slipKey, strings.ToUpper(testKey)} {
		for _, c := range [][2]string{{"send-zbc-batch", bad + ",2"}, {"send-zbc-batch", toAddr + "," + bad}, {"transfer-token-batch", "42," + bad + ",2"},
			{"transfer-token-batch", bad + "," + toAddr + ",2"}, {"transfer-token-batch", "42," + toAddr + "," + bad}} {
			path := filepath.Join(t.TempDir(), "pay.csv")
			if err := os.WriteFile(path, []byte(good[c[0]]+c[1]+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			code, out, errs := run(t, "", c[0], seed1, path, "--genesis", genesis, "--offline")
			if code != 2 || !strings.Contains(out, "pay.csv line 2: ") || strings.Contains(strings.ToLower(out+errs), strings.ToLower(bad)) {
				t.Errorf("%s, %q: %d %s%s", c[0], c[1][:10], code, out, errs)
			}
			runs++
		}
	}
	if runs != 20 {
		t.Errorf("%d runs, want 20", runs)
	}
}

// commands.md 12.6: a 405 is a gateway's answer; the hint is in the JSON, and with --verbose on standard error.
func TestCancelAtAGatewayNamesTheWayOut(t *testing.T) {
	clearEnv(t)
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.WriteHeader(405)
		io.WriteString(w, `{"error": "Method Not Allowed"}`)
	}))
	defer gateway.Close()
	args := []string{"cancel-pending", seed1, genesis, "--genesis", strings.Repeat("cd", 32), "--timestamp", "1700000000", "--api", gateway.URL}
	code, out, errs := run(t, "", args...)
	j := answer(t, out)
	hint, _ := j["hint"].(string)
	if code != 6 || j["http_code"] != float64(405) || errs != "" || !strings.HasPrefix(hint, "this address takes no cancel (a gateway passes only GET and POST): give the API of the node") {
		t.Errorf("the cancel: %d %s%s", code, out, errs)
	}
	code, _, errs = run(t, "", with(args, "--verbose")...)
	if want := "Hint: this address takes no cancel (a gateway passes only GET and POST): give the API of the node that holds the transaction, --api http://<node>:8080\n"; code != 6 || errs != want {
		t.Errorf("the cancel with --verbose: %d %q", code, errs)
	}
}

// cli-contract.md 7: a number is the digits 0 to 9 and nothing else: no plus sign, no space or line end around it, no
// digit of another script. A number that is no number in --json-input is a usage error, never an internal one.
func TestANumberIsDigitsOnly(t *testing.T) {
	clearEnv(t)
	off := []string{"--genesis", genesis, "--timestamp", "1700000000", "--offline"}
	held := []string{"--escrow-approver", toAddr, "--escrow-timeout"}
	usage := func(what string, stdin string, args []string) {
		t.Helper()
		code, out, _ := run(t, stdin, with(args, off...)...)
		if code != 2 || answer(t, out)["error_class"] != "usage" {
			t.Errorf("%s: %d %s", what, code, out)
		}
	}
	pay := []string{"send-zbc", seed1, toAddr, "5"}
	for i, args := range [][]string{with(pay, "--fee", "+5"), with(pay, "--fee", " 5"), with(pay, "--fee", "5 "), {"send-zbc", seed1, toAddr, "+5"},
		{"send-zbc", seed1, toAddr, " 5 "}, with(pay, "+7"), with(pay, " 7"), {"mint-token", seed1, "+7", "1"}, {"mint-token", seed1, " -7", "1"},
		with(with(pay, held...), "+1800000000"), with(with(pay, held...), "1800000000", "--escrow-commission", " 1")} {
		usage(fmt.Sprintf("form %d", i), "", args)
	}
	js := func(more map[string]any) string {
		j := map[string]any{"sender_privkey": seed1, "recipient": toAddr, "amount": "5"}
		for k, v := range more {
			j[k] = v
		}
		b, _ := json.Marshal(j)
		return string(b)
	}
	esc := func(k string, v any) map[string]any {
		return map[string]any{"escrow": map[string]any{"approver": toAddr, "timeout": 1800000000, k: v}}
	}
	for i, more := range []map[string]any{{"fee": "+5"}, {"fee": " 5"}, {"amount": " 5"}, {"amount": "+5"}, {"timestamp": "+1700000000"}, esc("timeout", "+1800000000"),
		esc("timeout", " 1800000000"), esc("commission", "7 "), esc("commission", ""), esc("timeout", json.RawMessage("1e9")), {"fee": json.RawMessage("5.0")}, {"fee": true}, {"fee": nil},
		{"fee": json.RawMessage("-5")}, esc("timeout", json.RawMessage("1800000000.5"))} {
		usage(fmt.Sprintf("json form %d", i), js(more), []string{"send-zbc", "--json-input"})
	}
	// The digits are 0 to 9 and a line end is a space like any other.
	refused := 0
	for _, form := range []string{"\u0661\u0662", "\uff11\uff12", "7\n", "\n7", "7\r"} {
		runs := [][]string{{"send-zbc", seed1, toAddr, form}, with(pay, "--fee", form), with(pay, form), with(pay, "--timeout", form), with(with(pay, held...), form),
			with(with(pay, held...), "1800000000", "--escrow-commission", form), {"mint-token", seed1, form, "1"}, {"mint-token", seed1, "7", form},
			{"set-split-policy", seed1, toAddr + "=" + form}}
		for _, args := range runs {
			usage(fmt.Sprintf("%s with %q", args[0], form), "", args)
			refused++
		}
		for _, more := range []map[string]any{{"fee": form}, {"amount": form}, {"timestamp": form}, esc("timeout", form), esc("commission", form)} {
			usage(fmt.Sprintf("json with %q", form), js(more), []string{"send-zbc", "--json-input"})
			refused++
		}
		code, out, _ := run(t, "", "send-zbc", seed1, toAddr, "5", "--timestamp", form, "--genesis", genesis, "--offline")
		if code != 2 || answer(t, out)["error_class"] != "usage" {
			t.Errorf("--timestamp %q: %d %s", form, code, out)
		}
	}
	if refused != 70 {
		t.Errorf("%d forms refused, want 70", refused)
	}
	for _, bad := range []string{strings.Repeat("ab", 31) + "a\n", strings.Repeat("ab", 31) + "\na"} { // the same of a key: 63 hex characters and a line end are no 64
		usage("a key that ends in a line end", "", []string{"send-zbc", bad, toAddr, "5"})
	}
	good := []struct {
		stdin string
		args  []string
	}{{"", with(pay, "7")}, {"", []string{"mint-token", seed1, "-7", "1", "--fee", "0"}},
		{js(map[string]any{"fee": "7", "escrow": map[string]any{"approver": toAddr, "timeout": "1800000000", "commission": 0}}), []string{"send-zbc", "--json-input"}}}
	for _, c := range good {
		if code, out, _ := run(t, c.stdin, with(c.args, off...)...); code != 0 {
			t.Errorf("%v: %d %s", c.args[:1], code, out)
		}
	}
}

// api.md: an answer longer than 4 MiB is an error of its own, exit 3; and the help says what --timeout bounds.
func TestAnAnswerOfANodeIsReadUpTo4MiB(t *testing.T) {
	clearEnv(t)
	info := []byte(`{"signing_version": 2, "genesis_hash": "` + genesis + `"}`)
	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		size := 2
		if r.URL.Path == "/long/api/v1/node/info" {
			size = zbc.AnswerLimit + 1
		}
		w.Header().Set("Content-Length", strconv.Itoa(size))
		if size == 2 {
			w.WriteHeader(404)
			io.WriteString(w, "{}")
			return
		}
		w.Write(append(append([]byte{}, info...), bytes.Repeat([]byte(" "), size-len(info))...))
	}))
	defer node.Close()
	code, out, _ := run(t, "", "send-zbc", seed1, toAddr, "5", "--fee", "1000", "--api", node.URL+"/long")
	j := answer(t, out)
	said, _ := j["error"].(string)
	if code != 3 || j["exit_code"] != float64(3) || j["error_class"] != "node_unreachable" || !strings.Contains(said, "longer than 4 MiB") {
		t.Errorf("an answer that is too long: %d %s", code, out)
	}
	// --timeout bounds each wait on the node, not the whole call: the help says so
	_, out, _ = run(t, "", "send-zbc", "--help")
	if !strings.Contains(out, "Bound for each wait on the node") || strings.Contains(out, "Bound for each HTTP call") || !strings.Contains(out, "An answer is read up to 4 MiB") {
		t.Errorf("the help of --timeout: %s", out)
	}
}

func lastFee(t *testing.T, posted *standin.Posted) any {
	t.Helper()
	all := posted.All()
	if len(all) == 0 {
		return nil
	}
	return answer(t, string(all[len(all)-1]))["fee"]
}

// api.md: an answer cut short is no answer. For the chain: nothing is signed. For the price: the default fee. For a
// submission: unknown.
func TestAnAnswerCutShortIsNoAnswer(t *testing.T) {
	clearEnv(t)
	posted := &standin.Posted{}
	node := standin.CutShortNode(`{"signing_version": 2, "genesis_hash": "`+genesis+`"}`, posted)
	defer node.Close()
	pay := []string{"send-zbc", seed1, toAddr, "5"}
	code, out, _ := run(t, "", with(pay, "--fee", "1000", "--api", node.URL+"/cutinfo")...)
	if code != 3 || answer(t, out)["error_class"] != "node_unreachable" || len(posted.All()) != 0 {
		t.Errorf("node/info cut short: %d %s (%d posted)", code, out, len(posted.All()))
	}
	code, out, errs := run(t, "", with(pay, "--api", node.URL+"/cutprice", "--genesis", genesis, "--timestamp", "1700000000")...)
	// the default; this stand-in names no hash, so exit 6
	if code != 6 || lastFee(t, posted) != float64(5000000) || strings.Contains(errs, "the node names") {
		t.Errorf("the price cut short: %d %s%s (fee %v)", code, out, errs, lastFee(t, posted))
	}
	code, out, errs = run(t, "", with(pay, "--api", node.URL+"/whole", "--genesis", genesis, "--timestamp", "1700000000")...)
	if lastFee(t, posted) != float64(5200000) || !strings.Contains(errs, "fee: 5200000 atomic units, the minimum the node names") {
		t.Errorf("the whole price: %d %s%s (fee %v)", code, out, errs, lastFee(t, posted))
	}
	for _, cut := range []string{"cutpost", "cut500"} {
		code, out, _ := run(t, "", with(pay, "--fee", "1000", "--api", node.URL+"/"+cut)...)
		j := answer(t, out)
		if code != 3 || j["error_class"] != "node_unreachable" || j["outcome"] != "unknown" || j["transaction_bytes"] == nil {
			t.Errorf("%s: %d %s", cut, code, out)
		}
	}
}

// api.md: an answer with NaN, Infinity, bytes that are no UTF-8 or half of a surrogate pair is no JSON at all: it names no chain and no price,
// refuses nothing and accepts nothing.
func TestAnAnswerThatIsNoJSONIsNoAnswerOfANode(t *testing.T) {
	clearEnv(t)
	posted := &standin.Posted{}
	node := standin.OddJSONNode(genesis, posted)
	defer node.Close()
	pay := []string{"send-zbc", seed1, toAddr, "5", "--timestamp", "1700000000"}
	known := []string{"--genesis", genesis}
	if code, out, _ := run(t, "", with(with(pay, "--fee", "1000", "--api", node.URL+"/post200/whole"), known...)...); code != 0 {
		t.Errorf("a whole acceptance: %d %s", code, out)
	}
	if code, out, _ := run(t, "", with(with(pay, "--fee", "1000", "--api", node.URL+"/post400/whole"), known...)...); code != 4 { // a node's refusal: insufficient balance
		t.Errorf("a whole refusal: %d %s", code, out)
	}
	if code, out, _ := run(t, "", with(pay, "--fee", "1000", "--api", node.URL+"/info/whole")...); code == 3 {
		t.Errorf("a whole node/info: %d %s", code, out)
	}
	taken := 0
	for _, how := range []string{"nan", "inf", "ninf", "utf8", "half"} {
		posted.Reset()
		code, out, _ := run(t, "", with(pay, "--fee", "1000", "--api", node.URL+"/info/"+how)...) // the chain: nothing is signed for it
		if code != 3 || len(posted.All()) != 0 {
			t.Errorf("%s, node/info: %d %s (%d posted)", how, code, out, len(posted.All()))
		}
		_, out, errs := run(t, "", with(with(pay, "--api", node.URL+"/price/"+how), known...)...) // the price: no answer
		if lastFee(t, posted) != float64(5000000) || strings.Contains(errs, "the node names") {
			t.Errorf("%s, the price: %s%s (fee %v)", how, out, errs, lastFee(t, posted))
		}
		code, out, _ = run(t, "", with(with(pay, "--fee", "1000", "--api", node.URL+"/post400/"+how), known...)...) // a 400: in no node's words, so no refusal
		j := answer(t, out)
		if code != 3 || j["error_class"] != "node_unreachable" || j["outcome"] != "unknown" {
			t.Errorf("%s, a 400: %d %s", how, code, out)
		}
		code, out, _ = run(t, "", with(with(pay, "--fee", "1000", "--api", node.URL+"/post200/"+how), known...)...) // a 200 with the hash: names no transaction
		j = answer(t, out)
		if code != 6 || j["error_class"] != "rejected" || j["outcome"] != "unknown" {
			t.Errorf("%s, a 200: %d %s", how, code, out)
		}
		taken++
	}
	if taken != 5 {
		t.Error("a form was not tried")
	}
}

// cli-contract.md 2: another scheme than http and https is refused before anything is asked.
func TestTheNodeURLIsHTTPOrHTTPSAndNothingElse(t *testing.T) {
	clearEnv(t)
	folder := t.TempDir() // a folder that answers like a node, for a library that opens files
	if err := os.MkdirAll(filepath.Join(folder, "api", "v1", "node"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folder, "api", "v1", "node", "info"), []byte(`{"signing_version": 2, "genesis_hash": "`+genesis+`"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, _ := run(t, "", "send-zbc", seed1, toAddr, "5", "--fee", "1000", "--api", "file://"+folder)
	j := answer(t, out)
	said, _ := j["error"].(string)
	if code != 2 || j["error_class"] != "usage" || !strings.Contains(said, "is neither http:// nor https://") {
		t.Errorf("file://: %d %s", code, out)
	}
}

// A batch: 25 lines at the ceiling are sent; the 6 lines after them (2 + 6 * 45 bytes) cost more than the ceiling, so
// the run stops there with the first transaction's row in the answer.
func TestAPriceAboveTheCeilingInTheMiddleOfABatch(t *testing.T) {
	clearEnv(t)
	posted := &standin.Posted{}
	ask := "type=257&body_length=%d&message_length=0&actions=%d"
	node := standin.PricedNode(map[string]uint64{fmt.Sprintf(ask, 1127, 25): 500000000, fmt.Sprintf(ask, 272, 6): 500000001}, posted)
	defer node.Close()
	path := filepath.Join(t.TempDir(), "p")
	if err := os.WriteFile(path, []byte(strings.Repeat(toAddr+",1\n", 31)), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errs := run(t, "", "send-zbc-batch", seed1, path, "--genesis", genesis, "--api", node.URL)
	var j struct {
		LinesSent    int `json:"lines_sent"`
		Transactions []struct {
			Status, Error   string
			TransactionHash string `json:"transaction_hash"`
			Fee             int64
		}
	}
	if err := json.Unmarshal([]byte(out), &j); err != nil {
		t.Fatalf("%v: %s%s", err, out, errs)
	}
	if code != 2 || j.LinesSent != 25 || len(j.Transactions) != 2 || j.Transactions[0].Status != "submitted" || j.Transactions[1].Status != "not sent" {
		t.Fatalf("the batch: %d %s%s", code, out, errs)
	}
	all := posted.All()
	if len(all) != 1 || answer(t, string(all[0]))["fee"] != float64(500000000) || j.Transactions[0].Fee != 500000000 {
		t.Errorf("what was posted: %d transactions", len(all))
	}
	if j.Transactions[0].TransactionHash == "" || j.Transactions[0].TransactionHash != standin.HashOfPosted(all[0]) {
		t.Errorf("the row names %s, the node took %s", j.Transactions[0].TransactionHash, standin.HashOfPosted(all[0]))
	}
	if !strings.Contains(j.Transactions[1].Error, "of 272 bytes, above the 5 ZBC") {
		t.Errorf("the second row's error: %s", j.Transactions[1].Error)
	}
}

func TestThePriceBySizeLeavesTheChainsOwnFigures(t *testing.T) {
	sender, _ := zbc.KeyPairFromHex(seed1)
	var errs bytes.Buffer
	r := &runner{o: &options{offline: true}, e: newEnv(strings.NewReader(""), io.Discard, &errs)}
	ask := func(fee int64) int64 {
		return r.feeOfSize(sender, zbc.Built{Type: 1, Body: bytes.Repeat([]byte("x"), 300)}, nil, 0, fee, 0)
	}
	if ask(0) != 0 || ask(7) != 7 { // a duty's 0 stays; offline the default stays
		t.Errorf("the fee was changed: %d %d", ask(0), ask(7))
	}
	if !strings.Contains(errs.String(), "fee: no node is asked (--offline), so the default of 7 atomic units is assumed") {
		t.Errorf("standard error: %q", errs.String())
	}
	r.o.feeGiven = true
	if ask(7) != 7 {
		t.Error("a fee that was given was changed")
	}
}

func TestTheNewNodeKeyIsNamed(t *testing.T) {
	clearEnv(t)
	words := "ZBC_NEW_NODE_KEY is set, but the command names no new key: give @env to change the node's key, or unset the variable to change the stake only"
	var d struct{ Transactions []vec }
	load(t, "node-keys.json", &d)
	var v *vec
	for i, x := range d.Transactions {
		if x.Command == "update-node" && strings.HasPrefix(x.Params["new_node_privkey"], "ZBCNODE1:") {
			v = &d.Transactions[i]
		}
	}
	if v == nil {
		t.Fatal("no update-node vector with a key change")
	}
	args := func(more ...string) []string {
		a := append([]string{"update-node", v.Key, v.Params["node_privkey"], v.Params["locked_balance"]}, more...)
		return append(a, "--fee", strconv.FormatInt(v.Fee, 10), "--timestamp", strconv.FormatInt(v.Timestamp, 10), "--genesis", v.Genesis, "--offline")
	}
	t.Setenv("ZBC_NEW_NODE_KEY", v.Params["new_node_privkey"])
	for _, a := range [][]string{args(), args("")} {
		if code, out, _ := run(t, "", a...); code != 2 || answer(t, out)["error"] != words {
			t.Errorf("the new key was not named: %d %s", code, out)
		}
	}
	if code, out, _ := run(t, "", args("@env")...); code != 0 || answer(t, out)["transaction_hash"] != v.Expected.TransactionHash { // named: the key change of the vector
		t.Errorf("the key change: %d %s", code, out)
	}
	t.Setenv("ZBC_NODE_KEY", "ed25519:"+strings.Repeat("22", 32))
	values := map[string]string{}
	required := []zbc.ParamDef{{Name: "node_privkey", Kind: "privkey", Env: "ZBC_NODE_KEY", Required: true}}
	readSecrets(required, values, newEnv(strings.NewReader(""), io.Discard, io.Discard)) // a required key still reads its variable when its place is empty
	if values["node_privkey"] != "ed25519:"+strings.Repeat("22", 32) {
		t.Error("a required key did not read its variable")
	}
	values = map[string]string{"node_privkey": "-", "other_privkey": "-"}
	two := []zbc.ParamDef{{Name: "node_privkey", Kind: "privkey"}, {Name: "other_privkey", Kind: "privkey"}}
	readSecrets(two, values, newEnv(strings.NewReader("first\nsecond\n"), io.Discard, io.Discard)) // '-': one line of standard input each
	if values["node_privkey"] != "first" || values["other_privkey"] != "second" {
		t.Errorf("two keys from standard input: %v", len(values))
	}
}

// The list names 86 commands, the 10 that send nothing and the 3 message commands, and neither of the two names that
// 0.7.2 dropped.
func TestTheListNamesEveryCommand(t *testing.T) {
	clearEnv(t)
	code, out, _ := run(t, "", "list")
	if code != 0 || !strings.Contains(out, "— 99 commands.") {
		t.Fatalf("list: %d %s", code, strings.SplitN(out, "\n", 2)[0])
	}
	named := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "  ") && !strings.HasPrefix(line, "   ") {
			if f := strings.Fields(line); len(f) > 1 && strings.ToLower(f[0]) == f[0] && !strings.Contains(f[0], "'") && f[0] != "echo" {
				named[f[0]] = true
			}
		}
	}
	if len(zbc.Commands) != 86 || len(zbc.Helpers) != 10 || len(messageCommands) != 3 {
		t.Errorf("%d commands, %d helpers, %d message commands", len(zbc.Commands), len(zbc.Helpers), len(messageCommands))
	}
	for _, c := range zbc.Commands {
		if !named[c.Command] {
			t.Errorf("the list does not name %s", c.Command)
		}
	}
	for _, h := range zbc.Helpers {
		if !named[h.Command] {
			t.Errorf("the list does not name %s", h.Command)
		}
		if code, out, _ := run(t, "", "help", h.Command); code != 0 || !strings.Contains(out, h.Command+" — ") {
			t.Errorf("help %s: %d", h.Command, code)
		}
	}
	for k := range messageCommands {
		if !named[k] {
			t.Errorf("the list does not name %s", k)
		}
	}
	for _, gone := range []string{"relay-register", "cancel-longevity"} {
		if named[gone] || strings.Contains(out, gone) {
			t.Errorf("the list names %s", gone)
		}
		if code, _, _ := run(t, "", gone, "--help"); code != 2 {
			t.Errorf("%s is a command: exit %d", gone, code)
		}
	}
}

// commands.md 4.1: the file of QR texts is new, owner-only, and never replaces a file that is there.
func TestTheVoucherFileIsNeverOverwritten(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "v.txt")
	f := newVoucherFile(path, "ZBCV1:X\n")
	st, err := os.Stat(path + ".unconfirmed")
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("the file: %v %v", err, st)
	}
	if got := f.settle("accepted"); got["qr_file"] != path || got["qr_file_state"] != "accepted" {
		t.Errorf("accepted: %v", got)
	}
	if err := try(func() { newVoucherFile(path, "other\n") }); err == nil || !strings.Contains(err.Error(), "is there already (never overwritten)") {
		t.Errorf("a second file under the same name: %v", err)
	}
	if b, _ := os.ReadFile(path); string(b) != "ZBCV1:X\n" {
		t.Errorf("the file was changed: %q", b)
	}
	second := filepath.Join(dir, "w.txt")
	g := newVoucherFile(second, "a\n")
	if got := g.settle("refused"); got["qr_file"] != second+".refused" || !strings.HasPrefix(got["qr_file_state"].(string), "refused: not created") {
		t.Errorf("refused: %v", got)
	}
	h := newVoucherFile(filepath.Join(dir, "x.txt"), "a\n")
	if got := h.settle("unknown"); got["qr_file"] != filepath.Join(dir, "x.txt.unconfirmed") || got["qr_file_state"] != "unconfirmed" {
		t.Errorf("unknown: %v", got)
	}
}
