// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

package zbc_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zoobc/tools/go/internal/standin"
	"github.com/zoobc/tools/go/zbc"
)

// node is a stand-in for the routes of the three tests below: what it answers depends on the first part of the path.
func answerLimitNode(t *testing.T, info []byte) *httptest.Server {
	sizes := map[string][2]int{"/exact/api/v1/node/info": {200, zbc.AnswerLimit}, "/long/api/v1/node/info": {200, zbc.AnswerLimit + 1}, "/refusal/api/v1/node/info": {500, zbc.AnswerLimit + 1},
		"/long/api/v1/blockchain/estimate-fee": {200, zbc.AnswerLimit + 1}}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, ok := sizes[r.URL.Path]
		if !ok {
			c = [2]int{404, 2}
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", fmt.Sprint(c[1]))
		w.WriteHeader(c[0])
		if c[1] > len(info) {
			w.Write(append(append([]byte{}, info...), bytes.Repeat([]byte(" "), c[1]-len(info))...))
		} else {
			w.Write([]byte("{}"))
		}
	}))
}

// api.md: an answer is read up to 4 MiB; a longer one is an error of its own, exit 3, whatever the route and the status.
func TestAnAnswerOfANodeIsReadUpTo4MiB(t *testing.T) {
	if zbc.AnswerLimit != 4*1024*1024 {
		t.Fatal("the limit is 4 MiB")
	}
	g := strings.Repeat("ab", 32)
	server := answerLimitNode(t, []byte(`{"signing_version": 2, "genesis_hash": "`+g+`"}`))
	defer server.Close()
	ctx, err := zbc.NewClient(server.URL+"/exact", 20).SigningRule()
	if err != nil || hex.EncodeToString(ctx.GenesisHash) != g {
		t.Errorf("an answer of exactly 4 MiB: %v", err)
	}
	for _, prefix := range []string{"/long", "/refusal"} {
		_, err := zbc.NewClient(server.URL+prefix, 20).SigningRule()
		te, _ := err.(*zbc.ToolError)
		if te == nil || te.Code != zbc.ExitNodeUnreachable || te.Kind != zbc.AnswerTooLong || !strings.Contains(te.Message, "longer than 4 MiB") {
			t.Errorf("%s: %v", prefix, err)
		}
	}
	if fee, ok := zbc.NewClient(server.URL+"/long", 20).EstimateFee("type=1&body_length=8&message_length=0"); ok { // no answer: the default fee
		t.Errorf("a price was read from an answer that is too long: %d", fee)
	}
}

// api.md: an answer that ends before the length its header names was not received: exit 3, whatever part of it arrived
// and whether that part can be read as JSON. For the chain: nothing is signed. For the price: no answer. For a
// submission: unknown.
func TestAnAnswerCutShortIsNoAnswer(t *testing.T) {
	g := strings.Repeat("ab", 32)
	server := standin.CutShortNode(`{"signing_version": 2, "genesis_hash": "`+g+`"}`, nil)
	defer server.Close()
	ctx, err := zbc.NewClient(server.URL+"/whole", 5).SigningRule()
	if err != nil || hex.EncodeToString(ctx.GenesisHash) != g {
		t.Errorf("a whole answer: %v", err)
	}
	if fee, ok := zbc.NewClient(server.URL+"/whole", 5).EstimateFee("type=1&body_length=8&message_length=0"); !ok || fee != 5200000 {
		t.Errorf("a whole price: %d %v", fee, ok)
	}
	_, err = zbc.NewClient(server.URL+"/cutinfo", 5).SigningRule()
	if te, _ := err.(*zbc.ToolError); te == nil || te.Code != zbc.ExitNodeUnreachable {
		t.Errorf("node/info cut short: %v", err)
	}
	if fee, ok := zbc.NewClient(server.URL+"/cutprice", 5).EstimateFee("type=1&body_length=8&message_length=0"); ok { // no answer: the default fee
		t.Errorf("a price cut short was read: %d", fee)
	}
	for _, cut := range []string{"cutpost", "cut500"} {
		_, err := zbc.NewClient(server.URL+"/"+cut, 5).Submit(zbc.Payload{})
		te, _ := err.(*zbc.ToolError)
		if te == nil || te.Code != zbc.ExitNodeUnreachable || (te.Extra["outcome"] != nil && te.Extra["outcome"] != "unknown") {
			t.Errorf("%s: %v", cut, err)
		}
	}
	r, err := zbc.NewClient(server.URL+"/empty204", 5).Submit(zbc.Payload{})
	if err != nil || r.Status != 204 || r.Text != "" {
		t.Errorf("a 204 owes nothing: %v %d %q", err, r.Status, r.Text)
	}
}

// api.md: NaN, Infinity and -Infinity are no JSON, and neither are bytes that are no UTF-8 or half of a surrogate pair. A body that holds one is
// read as a body that is no JSON at all, whatever else stands in it.
func TestAnAnswerThatIsNoJSONIsNoAnswerOfANode(t *testing.T) {
	g := strings.Repeat("ab", 32)
	server := standin.OddJSONNode(g, nil)
	defer server.Close()
	ctx, err := zbc.NewClient(server.URL+"/info/whole", 5).SigningRule()
	if err != nil || hex.EncodeToString(ctx.GenesisHash) != g {
		t.Errorf("a whole answer: %v", err)
	}
	if fee, ok := zbc.NewClient(server.URL+"/price/whole", 5).EstimateFee("type=1&body_length=8&message_length=0"); !ok || fee != 5200000 {
		t.Errorf("a whole price: %d %v", fee, ok)
	}
	for _, how := range []string{"nan", "inf", "ninf", "utf8", "half"} {
		_, err := zbc.NewClient(server.URL+"/info/"+how, 5).SigningRule() // the chain: nothing is signed for it
		if te, _ := err.(*zbc.ToolError); te == nil || te.Code != zbc.ExitNodeUnreachable {
			t.Errorf("%s: node/info named a chain: %v", how, err)
		}
		if fee, ok := zbc.NewClient(server.URL+"/price/"+how, 5).EstimateFee("type=1&body_length=8&message_length=0"); ok { // the price: no answer
			t.Errorf("%s: a price was read: %d", how, fee)
		}
	}
	for _, text := range []string{`{"a": NaN}`, `{"a": Infinity}`, `{"a": -Infinity}`, "{\"a\": \"\xff\xfe\"}", `{"a": 1} x`, `{"a": "\ud800"}`, `{"\udc00": 1}`, `["\ud83d\u0041"]`, `"\udc00\ud800"`, "\"\xed\xa0\x80\"", `{"a": 1}{"b": 2}`, ``} {
		if v, ok := zbc.ParseJSON([]byte(text)); ok {
			t.Errorf("%q was read as JSON: %v", text, v)
		}
	}
	if v, ok := zbc.ParseJSON([]byte(` {"a": 2.0, "b": 18446744073709551615} `)); !ok || v.(map[string]any)["a"] != json.Number("2.0") || v.(map[string]any)["b"] != json.Number("18446744073709551615") {
		t.Errorf("a number does not stay as it is written: %v", v)
	}
}
