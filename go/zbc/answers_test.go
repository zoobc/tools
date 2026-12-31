// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

package zbc

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// answers is a stand-in node of this test: every GET is answered 200 with the text that was set.
type answers struct {
	mu   sync.Mutex
	text string
}

func (a *answers) set(text string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.text = text
}

func (a *answers) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	io.WriteString(w, a.text)
}

// commands.md, the preface: what a command signs from a node's answer is of the kind the page names, or nothing is
// signed: exit 1, never a usage error, never a value cut to fit. Through the library, without the command line.
func TestAnAnswerOfAnotherKindIsNotSigned(t *testing.T) {
	node := &answers{}
	server := httptest.NewServer(node)
	defer server.Close()
	client := NewClient(server.URL, 5)
	sender, _ := KeyPairFromHex(strings.Repeat("11", 32))
	other, _ := KeyPairFromHex(strings.Repeat("22", 32))
	giver := hex.EncodeToString(other.AccountBytes())
	internal := func(what string, err error, words string) {
		t.Helper()
		if err == nil {
			t.Errorf("%s: taken", what)
		} else if te := AsToolError(err); te.Code != ExitInternal || te.Message != words {
			t.Errorf("%s: exit %d, %s", what, te.Code, te.Message)
		}
	}
	odd := []string{`"5"`, `1.5`, `5.0`, `1e3`, `true`, `false`, `null`, `[5]`, `{"a": 5}`, `9223372036854775808`, `-9223372036854775809`}

	// a voucher: every member the claim reads
	const noVoucher = "the node's answer about the voucher is not the expected JSON"
	voucher := map[string]string{"create_tx_id": `"7"`, "status": `"open"`, "why_not": `""`, "claimable": `true`, "blocks_left": `10`, "amount": `100`, "claim_yield": `0`, "claim_declare_fee": `0`}
	list := func(changed, value string) string {
		var parts []string
		for k, v := range voucher {
			if k == changed {
				v = value
			}
			if v != "" {
				parts = append(parts, `"`+k+`": `+v)
			}
		}
		return `{"vouchers": [{` + strings.Join(parts, ", ") + `}]}`
	}
	node.set(list("", ""))
	if found, err := OpenVouchers(client, other.PublicKey, ""); err != nil || len(found) != 1 {
		t.Fatalf("a good voucher: %v %v", found, err)
	}
	runs := 0
	for _, c := range []struct {
		member string
		values []string
	}{
		{"create_tx_id", []string{`7`, `"abc"`, `""`, `"7.0"`, `" 7"`, `"9223372036854775808"`, `null`, `true`, `["7"]`, ""}}, // "" = not there
		{"status", []string{`5`, `true`, `null`, `["open"]`}}, {"why_not", []string{`5`, `false`, `null`}},
		{"claimable", []string{`"true"`, `1`, `0`, `null`, `"yes"`}}, {"blocks_left", odd}, {"amount", odd}, {"claim_yield", append([]string{`0.5`}, odd...)},
	} {
		for _, value := range c.values {
			node.set(list(c.member, value))
			found, err := OpenVouchers(client, other.PublicKey, "")
			internal(fmt.Sprintf("a voucher's %s as %s (%d found)", c.member, value, len(found)), err, noVoucher)
			runs++
		}
	}
	for _, text := range []string{`{"vouchers": [5]}`, `{"vouchers": ["x"]}`, `{"vouchers": {}}`, `{"vouchers": [null]}`, `[]`, `{}`} {
		node.set(text)
		_, err := OpenVouchers(client, other.PublicKey, "")
		internal("the list "+text, err, noVoucher)
		runs++
	}
	// the fee a node names: a whole number a fee can be, the first member that is there, no ceiling of 5 ZBC
	for _, value := range append([]string{`-1`, `18446744073709551615`, `18446744073709551616`}, odd...) {
		_, err := NamedFee(map[string]any{"claim_declare_fee": parseOne(t, value), "claim_allowance": json.Number("5")}, []string{"claim_declare_fee", "claim_allowance"}, "voucher")
		internal("a claim's fee as "+value, err, noVoucher)
		runs++
	}
	_, err := NamedFee(map[string]any{}, []string{"claim_declare_fee", "claim_allowance"}, "voucher")
	internal("no fee named", err, noVoucher)
	for value, want := range map[string]int64{`0`: 0, `-0`: 0, `500000001`: 500000001, `9223372036854775807`: 1<<63 - 1} {
		if fee, err := NamedFee(map[string]any{"claim_allowance": parseOne(t, value)}, []string{"claim_declare_fee", "claim_allowance"}, "voucher"); err != nil || fee != want {
			t.Errorf("the fee %s: %d %v", value, fee, err)
		}
	}

	// an allowance
	const noAllowance = "the node's answer about the allowance is not the expected JSON"
	allowance := func(changed, value string) string {
		parts := map[string]string{"giver": `"` + giver + `"`, "can_reply": `true`, "why_not": `""`, "left": `9`, "replies_left": `3`, "reply_minimum_fee": `1000`}
		if changed != "" {
			parts[changed] = value
		}
		var out []string
		for k, v := range parts {
			if v != "" {
				out = append(out, `"`+k+`": `+v)
			}
		}
		return "{" + strings.Join(out, ", ") + "}"
	}
	def := CommandByName["allowance-reply"]
	reply := func(feeGiven bool) (Built, error) {
		return Build(def, map[string]string{"offer_tx_id": "42"}, BuildInput{Sender: sender, Client: client, FeeGiven: feeGiven})
	}
	node.set(allowance("", ""))
	if b, err := reply(false); err != nil || b.Fee == nil || *b.Fee != 1000 || !bytes.Equal(b.Recipient, other.AccountBytes()) {
		t.Fatalf("a good allowance: %v %v", b, err)
	}
	for _, c := range []struct {
		member string
		values []string
	}{
		{"giver", []string{`5`, `null`, `"xyz"`, `"abc"`, `""`, ""}}, {"can_reply", []string{`"true"`, `1`, `null`}}, {"why_not", []string{`5`, `null`}},
		{"left", odd}, {"replies_left", odd}, {"reply_minimum_fee", append([]string{`-1`, `18446744073709551615`, ""}, odd...)},
	} {
		for _, value := range c.values {
			node.set(allowance(c.member, value))
			_, err := reply(false)
			internal(fmt.Sprintf("an allowance's %s as %s", c.member, value), err, noAllowance)
			runs++
		}
	}
	node.set(allowance("reply_minimum_fee", `"5"`)) // not looked at when a fee was given
	if b, err := reply(true); err != nil || b.Fee != nil {
		t.Errorf("a fee was given, and the node's was looked at: %v %v", b.Fee, err)
	}
	node.set(allowance("can_reply", ``)) // not there: the allowance cannot pay, exit 6
	if _, err := reply(false); err == nil || AsToolError(err).Code != ExitRejected {
		t.Errorf("can_reply not there: %v", err)
	}

	// an escrow request
	const incomplete = "the node's escrow request 42 is incomplete"
	request := func(changed, value string) string {
		parts := map[string]string{"id_str": `"42"`, "status_name": `"pending"`, "requester_address": `"` + giver + `"`, "approver_address": `"` + giver + `"`,
			"proposed_amount": `500`, "commission": `1`, "timeout": `1800000000`, "instruction_hex": `"6869"`, "instruction": `"hi"`}
		if changed != "" {
			parts[changed] = value
		}
		var out []string
		for k, v := range parts {
			if v != "" {
				out = append(out, `"`+k+`": `+v)
			}
		}
		return `{"escrow_requests": [{` + strings.Join(out, ", ") + `}]}`
	}
	fund := func() (Built, error) {
		return Build(CommandByName["fund-escrow-request"], map[string]string{"request_id": "42"}, BuildInput{Sender: sender, Client: client})
	}
	node.set(request("", ""))
	if b, err := fund(); err != nil || b.Escrow == nil || b.Escrow.Commission != 1 || b.Escrow.Instruction != "hi" || !bytes.Equal(b.Body, u64(500)) {
		t.Fatalf("a good request: %v %v", b, err)
	}
	for _, c := range []struct {
		member string
		values []string
	}{
		{"status_name", []string{`5`, `null`}}, {"requester_address", []string{`5`, `"xyz"`, `"abc"`, `""`, ""}}, {"approver_address", []string{`null`, `"xyz"`, `""`, ""}},
		{"proposed_amount", append([]string{`0`, `-5`, ""}, odd...)}, {"commission", append([]string{`-1`}, odd...)}, {"timeout", append([]string{`-1`}, odd...)},
		{"instruction_hex", []string{`5`, `"6"`, `"zz"`, `"ff"`, `null`}}, {"instruction", []string{`5`, `null`, `["hi"]`}},
	} {
		for _, value := range c.values {
			node.set(request(c.member, value))
			_, err := fund()
			internal(fmt.Sprintf("a request's %s as %s", c.member, value), err, incomplete)
			runs++
		}
	}
	// half of a surrogate pair, and a byte that is no UTF-8, is no character: the answer or the file is no JSON, also when
	// it stands in a member nobody reads
	const noRequests = "unexpected escrow_requests answer from the node"
	saved := func(text string) (Built, error) {
		file := filepath.Join(t.TempDir(), "request.json")
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return Build(CommandByName["fund-escrow-request"], map[string]string{"request_id": "42", "--request": file}, BuildInput{Sender: sender})
	}
	const unsealed = `"instruction_hex": "6869"`
	for _, half := range []string{`pay \ud800`, `\udc00`, `\ud83d\u0041`, `\udc00\ud800`, "pay \xff", "\xed\xa0\x80"} {
		for _, text := range []string{strings.Replace(request("instruction", `"`+half+`"`), unsealed, `"instruction_hex": ""`, 1),
			request("instruction", `"`+half+`"`), request("nobody_reads_it", `"`+half+`"`)} {
			row := strings.TrimSuffix(strings.TrimPrefix(text, `{"escrow_requests": [`), `]}`)
			node.set(text)
			_, err := fund()
			internal("no character in a node's answer, "+text, err, noRequests)
			for _, form := range []string{text, row, "[5, " + row + "]"} {
				_, err := saved(form)
				if err == nil || AsToolError(err).Code != ExitUsage || !strings.Contains(err.Error(), "holds no escrow request") {
					t.Errorf("no character in a file, %s: %v", form, err)
				}
			}
		}
		runs++
	}
	for _, instruction := range []string{`"pay \ud83d\ude00"`, `"\\ud800"`, `"\ufffd"`} { // whole ones
		text := strings.Replace(request("instruction", instruction), unsealed, `"instruction_hex": ""`, 1)
		var want string
		json.Unmarshal([]byte(instruction), &want)
		node.set(text)
		if b, err := fund(); err != nil || b.Escrow.Instruction != want {
			t.Errorf("the instruction %s from a node: %v", instruction, err)
		}
		if b, err := saved(text); err != nil || b.Escrow.Instruction != want {
			t.Errorf("the instruction %s from a file: %v", instruction, err)
		}
	}
	node.set(request("commission", ``)) // not there: 0
	if b, err := fund(); err != nil || b.Escrow.Commission != 0 {
		t.Errorf("no commission named: %v", err)
	}

	// whose list
	const noList = "the node's answer about the list is not the expected JSON"
	listed := func() (Built, error) {
		return Build(CommandByName["sender-list-add"], map[string]string{"list": "accept", "sender": other.Address()},
			BuildInput{Sender: sender, Client: client, Ctx: SigningContext{Version: 2, GenesisHash: bytes.Repeat([]byte{0xab}, 32)}})
	}
	for _, value := range []string{`5`, `""`, `"xyz"`, `"abc"`, `null`, `true`, `["` + giver + `"]`, `"` + strings.Repeat("ab", 256) + `"`} {
		node.set(`{"list_holder": ` + value + `}`)
		_, err := listed()
		internal("list_holder as "+value, err, noList)
		runs++
	}
	node.set(`{}`) // a node without the member: the sender's own list
	own, err := listed()
	node.set(`{"list_holder": "` + giver + `"}`)
	group, err2 := listed()
	if err != nil || err2 != nil || bytes.Equal(own.Body, group.Body) || own.Extra["holder"] != hex.EncodeToString(sender.AccountBytes()) || group.Extra["holder"] != giver {
		t.Errorf("the holder of the list: %v %v", err, err2)
	}
	if _, err := AnsweredHolder(map[string]any{"holder": json.Number("5")}, "holder"); err == nil || AsToolError(err).Message != noList {
		t.Errorf("--test with a holder that is a number: %v", err)
	}
	if b, err := AnsweredHolder(map[string]any{"holder": strings.Repeat("ab", 255)}, "holder"); err != nil || len(b) != 255 {
		t.Errorf("a holder of 255 bytes: %v", err)
	}
	if runs < 150 {
		t.Errorf("%d runs", runs)
	}
}

func parseOne(t *testing.T, text string) any {
	t.Helper()
	v, ok := ParseJSON([]byte(text))
	if !ok {
		t.Fatalf("no JSON: %s", text)
	}
	return v
}
