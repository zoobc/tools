// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

package zbc

import (
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

// notice is an answer that lists one wallet.release of the publisher.
func notice(publisher, value, height string) string {
	text, _ := json.Marshal(value)
	return `{"datasets": [{"property": "wallet.release", "setter": "` + publisher + `", "value": ` + string(text) + `, "height": ` + height + `}]}`
}

// api.md 1: the notice inside the answer is JSON by the same rule.
func TestANoticeWithHalfAPairIsNoJSON(t *testing.T) {
	publisher := strings.Repeat("ab", 32)
	for value, words := range map[string]string{`{"version": "V1", "x": "\ud83d\ude00"}`: "the notice's sha256 is not 64 hex",
		`{"version": "V1", "x": "\ud800"}`: "the notice is not a JSON object", `{"version": "V1", "\udc00": 1}`: "the notice is not a JSON object"} {
		verdict, fields := CheckWalletNotice(parseOne(t, notice(publisher, value, "9")), publisher, 1700000000)
		if verdict != "refused" || fields["reason"] != words {
			t.Errorf("the notice %s: %s, %v", value, verdict, fields["reason"])
		}
	}
}

// api.md 3: the hash and the height of the latest block are signed: each is of its kind, or it is no answer.
func TestTheLatestBlockIsOfItsKind(t *testing.T) {
	node := &answers{}
	server := httptest.NewServer(node)
	defer server.Close()
	client := NewClient(server.URL, 5)
	a, b := strings.Repeat("ab", 32), strings.Repeat("cd", 32)
	for text, want := range map[string]ReferenceBlock{
		`{"block_hash": "` + a + `", "hash": "` + b + `", "height": 7}`: {Height: 7}, `{"hash": "` + a + `", "height": 0}`: {},
		`{"block_hash": "", "hash": "` + a + `", "height": 4294967295}`: {Height: 1<<32 - 1}, `{"block_hash": null, "hash": "` + a + `", "height": 1}`: {Height: 1},
	} {
		node.set(text)
		if got, err := client.LatestBlock(); err != nil || got.Height != want.Height || hex.EncodeToString(got.Hash) != a {
			t.Errorf("%s: %v %v", text, got, err)
		}
	}
	bad := []string{`[]`, `null`, `5`, `"x"`, ``, `{}`, `{"height": 7}`, `{"block_hash": "` + a + `"}`, `{"block_hash": 5, "hash": "` + a + `", "height": 7}`,
		`{"block_hash": "` + a[2:] + `", "hash": "` + a + `", "height": 7}`, `{"Block_Hash": "` + a + `", "height": 7}`, `{"block_hash": "` + a + `", "Height": 7}`,
		`{"block_hash": "` + a + `", "height": 7, "x": "\ud800"}`, `{"block_hash": "` + a + `", "height": 7, "x": "` + "\xff" + `"}`}
	for _, height := range []string{`4294967296`, `4294967303`, `9223372036854775808`, `18446744073709551616`, `-1`, `1.5`, `7.0`, `1e2`, `true`, `false`, `null`, `"7"`, `""`, `[7]`, `{}`} {
		bad = append(bad, `{"block_hash": "`+a+`", "height": `+height+`}`)
	}
	for _, text := range bad {
		node.set(text)
		got, err := client.LatestBlock()
		if err == nil {
			t.Errorf("%s: taken as %v", text, got)
		} else if te := AsToolError(err); te.Code != ExitInternal || te.Message != "Failed to fetch latest block from "+server.URL {
			t.Errorf("%s: exit %d, %s", text, te.Code, te.Message)
		}
	}
}

// commands.md 12.4: the rows of a list are objects, and what a row names is a text, or it is no answer.
func TestTheRowsOfAListAreOfTheirKind(t *testing.T) {
	node := &answers{}
	server := httptest.NewServer(node)
	defer server.Close()
	kp, _ := KeyPairFromHex(strings.Repeat("22", 32))
	account := kp.Address()
	for command, c := range map[string]struct {
		member string
		names  []string
	}{"sender-list-show": {"entries", []string{"list", "entry"}}, "block-show": {"lines", []string{"action", "kind", "who"}}} {
		show := func(rows string) (HelperAnswer, error) {
			node.set(`{"holder": "` + hex.EncodeToString(kp.AccountBytes()) + `"` + rows + `}`)
			return RunHelper(command, map[string]string{"account": account}, HelperInput{Client: NewClient(server.URL, 5), Timestamp: 1700000000})
		}
		with := func(value string) string { return `, "` + c.member + `": ` + value }
		for rows, want := range map[string]int{"": 0, with(`null`): 0, with(`[]`): 0, with(`[{}]`): 1, with(`[{"x": 5}, {"` + c.names[0] + `": "a"}]`): 2} {
			a, err := show(rows)
			if list, _ := a.Out[c.member].([]any); err != nil || len(list) != want {
				t.Errorf("%s, %s: %v %v", command, rows, a.Out, err)
			}
		}
		bad := []string{`5`, `0`, `false`, `""`, `"x"`, `{}`, `[5]`, `["x"]`, `[null]`, `[[]]`, `[{}, true]`}
		for _, name := range c.names {
			for _, value := range []string{`5`, `null`, `true`, `["a"]`, `{}`} {
				bad = append(bad, `[{"`+name+`": `+value+`}]`)
			}
		}
		for _, value := range bad {
			a, err := show(with(value))
			if te := AsToolError(err); err == nil || te.Code != ExitInternal || te.Message != "the node's answer about the list is not the expected JSON" {
				t.Errorf("%s, the rows %s: %v %v", command, value, a.Out, err)
			}
		}
	}
}

// commands.md 12.7: a row whose height is no whole number from 0 to 2^63 - 1 does not count.
func TestARowWithoutAHeightDoesNotCount(t *testing.T) {
	publisher := strings.Repeat("ab", 32)
	for height, want := range map[string]string{`0`: "refused", `9223372036854775807`: "refused", `9223372036854775808`: "none", `18446744073709551621`: "none", `-1`: "none",
		`5.0`: "none", `1e3`: "none", `"5"`: "none", `true`: "none", `null`: "none"} {
		if verdict, fields := CheckWalletNotice(parseOne(t, notice(publisher, `{}`, height)), publisher, 1700000000); verdict != want {
			t.Errorf("a row with the height %s: %s, %v", height, verdict, fields["reason"])
		}
	}
}
