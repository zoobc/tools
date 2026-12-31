// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

package zbc

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// signing.md 1a: the comparison leaves the top bit of the last byte out, so the list has ten encodings, two of them
// with x = 0 and the sign bit set. A forged signature (R of small order, S = 0) under each is refused for two messages.
func TestAPointOfSmallOrderIsRefusedWhateverItsSignBit(t *testing.T) {
	var d struct {
		SmallOrder []string `json:"small_order_points"`
	}
	loadVectors(t, "node-keys.json", &d)
	set := map[string]bool{}
	var listed []string
	for _, h := range d.SmallOrder {
		p := unhex(t, h)
		listed = append(listed, h)
		for _, bit := range []byte{0, 0x80} {
			q := append([]byte{}, p...)
			q[31] = q[31]&0x7f | bit
			set[hex.EncodeToString(q)] = true
		}
	}
	var ten []string
	for h := range set {
		ten = append(ten, h)
	}
	sort.Strings(ten)
	sort.Strings(listed)
	if len(ten) != 10 || strings.Join(listed, ",") != strings.Join(ten, ",") {
		t.Fatalf("the list is not the ten encodings: %v", listed)
	}
	if !set["01"+strings.Repeat("00", 30)+"80"] || !set["ec"+strings.Repeat("ff", 31)] {
		t.Fatal("the two encodings with x = 0 and the sign bit set are missing")
	}
	forged := 0
	for _, key := range ten {
		for _, r := range ten {
			for _, message := range []string{"pay me everything", "pay me nothing"} {
				forged++
				if Ed25519Verify([]byte(message), append(unhex(t, r), make([]byte, 32)...), unhex(t, key)) {
					t.Errorf("taken: key %s, R %s, %q", key, r, message)
				}
			}
		}
	}
	if forged != 200 {
		t.Errorf("%d forgeries tried, want 200", forged)
	}
	// a good key: an R of small order under it is refused too, and x = 0 with the sign bit set is no point at all
	good, _ := KeyPairFromHex(strings.Repeat("11", 32))
	for _, r := range ten {
		if Ed25519Verify([]byte("pay me everything"), append(unhex(t, r), make([]byte, 32)...), good.PublicKey) {
			t.Errorf("an R of small order under a good key was taken: %s", r)
		}
	}
	for _, h := range []string{"01" + strings.Repeat("00", 30) + "80", "ec" + strings.Repeat("ff", 31)} {
		if !HasSmallOrder(unhex(t, h)) || Ed25519Verify([]byte("x"), good.Sign([]byte("x")), unhex(t, h)) {
			t.Errorf("%s is taken for a point", h)
		}
	}
	// and a true signature still verifies
	if !Ed25519Verify([]byte("x"), good.Sign([]byte("x")), good.PublicKey) {
		t.Error("a true signature is refused")
	}
}

func TestANodeAccountReceivesAndApprovesNothing(t *testing.T) {
	sender, _ := KeyPairFromHex(strings.Repeat("11", 32))
	other, _ := KeyPairFromHex(strings.Repeat("22", 32))
	ctx, _ := SigningContextOf(strings.Repeat("ab", 32))
	node := append([]byte{0x11, 0, 0, 0}, bytes.Repeat([]byte{1}, 32)...)
	tx := Unsigned{Type: TypeSendZBC, Timestamp: 1, Sender: sender.AccountBytes(), Recipient: node, Fee: 1, Body: SendZBCBody(1)}
	if _, err := SignTransaction(tx, sender, ctx); err == nil || err.Error() != "a node's own account (type 17) receives nothing: name its owner's account" || !IsNodeAccountError(err) {
		t.Errorf("a payment to a node's account: %v", err)
	}
	tx.Recipient, tx.Escrow = other.AccountBytes(), &Escrow{Timeout: 1, ApproverBytes: node}
	if _, err := SignTransaction(tx, sender, ctx); err == nil || err.Error() != "a node's own account (type 17) approves no escrow" || !IsNodeAccountError(err) {
		t.Errorf("a node's account as the approver: %v", err)
	}
	tx.Escrow = nil
	if _, err := SignTransaction(tx, sender, ctx); err != nil {
		t.Errorf("a payment to an account: %v", err)
	}
	nodePair, _ := NodeKeyPairFromText("ed25519:" + strings.Repeat("22", 32))
	_, err := ReadBatch("send-zbc-batch", "f", []byte("# x\n"+nodePair.Address()+",5\n"), "")
	if err == nil || !strings.Contains(err.Error(), "f line 2: a node's own account (type 17) receives nothing") {
		t.Errorf("a node's name in a batch: %v", err)
	}
}

// api.md 1: a whole number of 2 or more that fits 64 bits. A number that is 2 only when cut to 32 bits is no 2, none
// below 0 is one, and one that fits no 64 bits is no whole number of a node.
func TestTheSigningVersionIsReadAtItsFullWidth(t *testing.T) {
	g := strings.Repeat("ab", 32)
	answer := func(version string) any {
		j, ok := ParseJSON([]byte(fmt.Sprintf(`{"signing_version": %s, "genesis_hash": "%s"}`, version, g)))
		if !ok {
			t.Fatalf("no JSON: %s", version)
		}
		return j
	}
	for _, version := range []string{"2", "3", "4294967297", "4294967298", "9223372036854775808", "18446744073709551615"} {
		ctx, err := SigningRuleOf(answer(version), "http://127.0.0.1:9")
		if err != nil || hex.EncodeToString(ctx.GenesisHash) != g || ctx.Version != 2 {
			t.Errorf("signing_version %s: %v", version, err)
		}
	}
	for _, version := range []string{"-1", "-4294967294", "0", "1", "18446744073709551616", "1180591620717411303424", "2.0", "1e1", "2.5", `"2"`, "true", "null", "[2]", "-0", "-2"} {
		_, err := SigningRuleOf(answer(version), "http://127.0.0.1:9")
		te, _ := err.(*ToolError)
		if te == nil || te.Code != ExitNodeUnreachable || te.Kind != NoChainNamed || !strings.Contains(te.Message, "does not name a chain to sign for") {
			t.Errorf("signing_version %s: %v", version, err)
		}
	}
	if _, err := SigningRuleOf(map[string]any{"signing_version": json.Number("2"), "genesis_hash": g[:62]}, "x"); err == nil {
		t.Error("a genesis hash of 62 characters named a chain")
	}
}

// A price is a whole number from 0 up that fits 64 bits without a sign: anything else is no answer, never a low price.
func TestAPriceIsAWholeNumber(t *testing.T) {
	read := func(text string) (uint64, bool) {
		j, _ := ParseJSON([]byte(`{"minimum_fee": ` + text + `}`))
		m, _ := j.(map[string]any)
		return WholeNumber(m["minimum_fee"])
	}
	for text, want := range map[string]uint64{"0": 0, "5200000": 5200000, "18446744073709551615": 1<<64 - 1, "9223372036854775808": 1 << 63} {
		if n, ok := read(text); !ok || n != want {
			t.Errorf("%s: %d %v", text, n, ok)
		}
	}
	for _, text := range []string{"-1", "18446744073709551616", `"5"`, "1e30", "5.5", "5.0", "true", "null", "[5]", "{}"} {
		if n, ok := read(text); ok {
			t.Errorf("%s was read as the price %d", text, n)
		}
	}
}

// cli-contract.md 2: 48 or more hex characters as the host, with or without a scheme, 0x, a port or a path, are a key
// in the wrong place. The URL is refused before anything is looked up, and the refusal does not repeat it.
func TestAURLThatIsNothingButHexNamesNoMachine(t *testing.T) {
	key := strings.Repeat("3a7c", 16)
	for url, n := range map[string]int{key: 64, "http://" + key + ":8080/api": 64, "HTTPS://0X" + strings.ToUpper(key): 66, key[:48]: 48, "http://[" + key[:48] + "]:80": 48, "0x" + key[:48]: 50} {
		asked, why := NodeURL(url)
		want := fmt.Sprintf("the node URL is refused: it is nothing but %d hex characters, which names no machine. They are not repeated: they may be "+
			"a key given in the wrong place. Nothing was asked of it", n)
		if asked != "" || why != want || !URLMayBeAKey(url) {
			t.Errorf("%s: %q %q", url, asked, why)
		}
		_, err := NewClient(url, 2).NodeInfo()
		te, _ := err.(*ToolError)
		if te == nil || te.Code != ExitUsage || strings.Contains(strings.ToLower(te.Message), key[:40]) {
			t.Errorf("%s: the library answered %v", url, err)
		}
	}
	// a host like another, or refused for another reason
	for _, url := range []string{key[:47], "0x" + key[:47], key + ".example.org", "http://node-" + key + ":8080", "ftp://" + key, key + "g"} {
		if URLMayBeAKey(url) {
			t.Errorf("%s is taken for a key", url)
		}
	}
	if asked, _ := NodeURL(key[:47]); asked != "http://"+key[:47] {
		t.Errorf("47 hex characters are a host: %q", asked)
	}
	// the place of the hex test: after the scheme's and the characters', before the port's
	if !URLMayBeAKey(key + ":99999") {
		t.Error("a key with a port that is none is not taken for a key")
	}
	for url, words := range map[string]string{"ftp://" + key: "is neither http:// nor https://", key + "/a b": "its path holds", "u@" + key: "its host part holds", "[" + key: "does not close it"} {
		if _, why := NodeURL(url); !strings.Contains(why, words) || URLMayBeAKey(url) {
			t.Errorf("%s: %q", url, why)
		}
	}
}

// cli-contract.md 2: the node's URL is read by one rule, the C++ tools' own. Another scheme is refused before anything
// is asked: a URL library might open a file for file:// and read it as a node's answer.
func TestTheNodeURLIsHTTPOrHTTPSAndNothingElse(t *testing.T) {
	for _, c := range [][2]string{{"http://localhost:8080", "http://localhost:8080"}, {"https://Node.Example.org/", "https://node.example.org"}, {"HTTP://h:80/prefix/", "http://h:80/prefix"},
		{"node.example.org:8080", "http://node.example.org:8080"}, {"nonsense", "http://nonsense"}, {"http://[::1]:8080/a", "http://[::1]:8080/a"},
		{"http://h:00080", "http://h:80"}, {"http://h/a/b//", "http://h/a/b"}} {
		if asked, refused := NodeURL(c[0]); asked != c[1] || refused != "" {
			t.Errorf("%s: %q %q", c[0], asked, refused)
		}
	}
	refusals := [][2]string{{"ftp://h", "is neither http:// nor https://"}, {"file:///var/lib/node", "is neither http:// nor https://"}, {"http://", "names no host"}, {"", "names no host"},
		{"//h", "names no host"}, {"http://:80", "names no host"}, {"http://h:0", "a port that is not a number"}, {"http://h:65536", "a port that is not a number"},
		{"http://h:", "a port that is not a number"}, {"http://h:8o", "a port that is not a number"}, {"http://h:\u0668\u0660", "a port that is not a number"},
		{"http://u:p@h", "its host part holds"}, {"http://h/a?b", "its path holds"}, {"http://h/a#b", "its path holds"}, {"http://h/a b", "its path holds"},
		{"http://h\\x", "its host part holds"}, {"http://h/a\n", "its path holds"}, {"http://[::1", "does not close it"}, {"http://[::1]x", "that is not a port"},
		{"http://[::g]", "a malformed IPv6 address"}, {"http://a:1:2", "more than one ':'"}}
	for _, c := range refusals {
		asked, refused := NodeURL(c[0])
		if asked != "" || !strings.HasPrefix(refused, "the node URL "+c[0]+" ") || !strings.Contains(refused, c[1]) {
			t.Errorf("%q: %q %q", c[0], asked, refused)
		}
		_, err := NewClient(c[0], 2).NodeInfo() // the library makes no request for it
		if te, _ := err.(*ToolError); te == nil || te.Code != ExitUsage {
			t.Errorf("%q: the library answered %v", c[0], err)
		}
	}
	if len(refusals) != 21 {
		t.Error("a refusal is missing")
	}
	info := `{"signing_version": 2, "genesis_hash": "` + strings.Repeat("ab", 32) + `"}`
	folder := t.TempDir() // a folder that answers like a node, for a library that opens files
	if err := os.MkdirAll(filepath.Join(folder, "api", "v1", "node"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folder, "api", "v1", "node", "info"), []byte(info), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := NewClient("file://"+folder, 2).SigningRule()
	if te, _ := err.(*ToolError); te == nil || te.Code != ExitUsage {
		t.Errorf("file://: %v", err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/prefix/api/v1/node/info" {
			fmt.Fprint(w, info)
			return
		}
		fmt.Fprint(w, "{}")
	}))
	defer server.Close()
	hostPort := strings.TrimPrefix(server.URL, "http://")
	// a text without a scheme is a host, asked over http; the path is the API's prefix
	for _, url := range []string{hostPort + "/prefix", "HTTP://" + hostPort + "/prefix/", "http://" + hostPort + "/prefix"} {
		ctx, err := NewClient(url, 5).SigningRule()
		if err != nil || hex.EncodeToString(ctx.GenesisHash) != strings.Repeat("ab", 32) {
			t.Errorf("%s: %v", url, err)
		}
	}
}

// A redirect is an answer, not a place to go: the chain is never learned from the address a Location names.
func TestNoRedirectIsFollowed(t *testing.T) {
	asked := 0
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		fmt.Fprint(w, `{"signing_version": 2, "genesis_hash": "`+strings.Repeat("ab", 32)+`"}`)
	}))
	defer other.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer server.Close()
	c := NewClient(server.URL, 5)
	if _, err := c.SigningRule(); err == nil || asked != 0 {
		t.Errorf("the redirect was followed (%d requests): %v", asked, err)
	}
	r, err := c.Submit(Payload{})
	outcome, code, words := JudgePost(r, "", server.URL, c.Location)
	if err != nil || asked != 0 || outcome != "not_sent" || code != ExitNodeUnreachable || !strings.Contains(words, "answered a redirect (HTTP 307 to "+other.URL) {
		t.Errorf("a submission was sent on (%d requests): %v %s %d %s", asked, err, outcome, code, words)
	}
}

// cli-contract.md 4, the two limits: 48 hex characters in a row, and a whole value of 60 to 130 characters that is hex
// but for one or two of them.
func TestWhatMayBeAKey(t *testing.T) {
	named, whole := "<%d hex characters, not repeated: they may be a key>", "<%d characters, not repeated: they may be a key>"
	run := strings.Repeat("3a7c", 12)
	slip := strings.Repeat("11", 15) + "1O" + strings.Repeat("11", 16) // a key with 'O' for a digit in its middle: no 48 hex characters in a row
	defer ForgetTyped()
	ForgetTyped()
	short := strings.ReplaceAll(run[:47], "3", "5")
	NoteTyped(run, short)
	if got := WithoutTypedKeys("got: " + strings.ToUpper(run)); got != "got: "+fmt.Sprintf(named, 48) {
		t.Errorf("48 hex characters: %s", got)
	}
	if got := WithoutTypedKeys("got: " + short); got != "got: "+short { // 47: shown
		t.Errorf("47 hex characters: %s", got)
	}
	ForgetTyped()
	for _, c := range [][2]string{{slip, slip}, {"0x" + slip, "0x" + slip}, {"--fee=" + slip, slip}, {`{"amount": "` + slip + `"}`, slip}, {slip[:30] + "\n" + slip[30:], slip[:30] + "\n" + slip[30:]},
		{"--" + slip, slip}, {slip[:60], slip[:60]}, {slip + strings.Repeat("ab", 33), slip + strings.Repeat("ab", 33)}} {
		NoteTyped(c[0])
		if got, want := WithoutTypedKeys("got: "+strings.ToUpper(c[1])+"."), "got: "+fmt.Sprintf(whole, len(c[1]))+"."; got != want {
			t.Errorf("typed %q: %s", c[0], got)
		}
		ForgetTyped()
	}
	// no key with a slip: too short, too long, three characters that are no hex, or all of it hex (the run's limit then)
	for _, typed := range []string{slip[:59], strings.Join([]string{strings.Repeat("1", 43), strings.Repeat("1", 43), strings.Repeat("1", 43)}, "O"), slip[:20] + "xyz" + slip[23:], strings.Repeat("11", 23) + "1"} {
		NoteTyped(typed)
		if got := WithoutTypedKeys("got: " + typed + "."); got != "got: "+typed+"." {
			t.Errorf("typed %q: %s", typed, got)
		}
		ForgetTyped()
	}
	// a hash nobody typed stays, whatever was typed beside it
	NoteTyped(slip)
	if got := WithoutTypedKeys("hash " + strings.Repeat("cd", 32)); got != "hash "+strings.Repeat("cd", 32) {
		t.Errorf("a hash nobody typed: %s", got)
	}
	// the rule itself: what was typed, what holds it and what it holds
	key := strings.Repeat("3a7c", 16)
	ForgetTyped()
	NoteTyped("send-zbc", "0x"+strings.ToUpper(key), strings.Repeat("ab", 23))
	for text, want := range map[string]string{"got: " + key + ".": "got: <64 hex characters, not repeated: they may be a key>.",
		"got: 00" + key + "ff": "got: <68 hex characters, not repeated: they may be a key>",
		"hash " + strings.Repeat("cd", 32) + " and " + strings.Repeat("ab", 23): "hash " + strings.Repeat("cd", 32) + " and " + strings.Repeat("ab", 23)} {
		if got := WithoutTypedKeys(text); got != want {
			t.Errorf("%s: %s", text, got)
		}
	}
	NoteTyped(strings.Repeat("ef", 40))
	if got := WithoutTypedKeys("part " + strings.Repeat("ef", 32)); got != "part <64 hex characters, not repeated: they may be a key>" {
		t.Errorf("a part of what was typed: %s", got)
	}
}

// commands.md 3: a line of the file counts as typed. A key in any column, whole, cut short or with a wrong character,
// is named by its line and not shown by the library's reader on its own.
func TestALineOfABatchFileRepeatsNoKey(t *testing.T) {
	other, _ := KeyPairFromHex(strings.Repeat("22", 32))
	to, key := other.Address(), strings.Repeat("3a7c", 16)
	slip := strings.Repeat("11", 15) + "1O" + strings.Repeat("11", 16)
	good := map[string]string{"send-zbc-batch": to + ",1\n", "transfer-token-batch": "42," + to + ",1\n"}
	runs := 0
	defer ForgetTyped()
	for _, bad := range []string{key, key[:48], slip, strings.ToUpper(key)} {
		for _, c := range [][2]string{{"send-zbc-batch", bad + ",2"}, {"send-zbc-batch", to + "," + bad}, {"transfer-token-batch", "42," + bad + ",2"},
			{"transfer-token-batch", bad + "," + to + ",2"}, {"transfer-token-batch", "42," + to + "," + bad}} {
			ForgetTyped()
			_, err := ReadBatch(c[0], "pay.csv", []byte(good[c[0]]+c[1]+"\n"), "")
			if err == nil || !strings.Contains(err.Error(), "pay.csv line 2: ") || strings.Contains(strings.ToLower(err.Error()), strings.ToLower(bad)) {
				t.Errorf("%s, %q: %v", c[0], c[1], err)
			}
			runs++
		}
	}
	if runs != 20 {
		t.Errorf("%d runs, want 20", runs)
	}
	for _, form := range []string{"\u0661\u0662", "\uff11\uff12"} { // the digits are 0 to 9
		if _, err := ReadBatch("send-zbc-batch", "pay.csv", []byte(to+","+form+"\n"), ""); err == nil {
			t.Errorf("the amount %q was taken", form)
		}
	}
	acts, err := ReadBatch("send-zbc-batch", "pay.csv", []byte("# paid\n\n"+to+",7\r\n"+to+"\t9\n"), "")
	if err != nil || len(acts) != 2 || acts[0].Line != 3 || acts[0].Amount != 7 || acts[1].Amount != 9 {
		t.Errorf("a good file: %v %v", acts, err)
	}
}

// commands.md 3: a file as a spreadsheet saves it is read as it is, and a key that a blank broke in two is not repeated.
func TestABatchFileOfASpreadsheet(t *testing.T) {
	other, _ := KeyPairFromHex(strings.Repeat("22", 32))
	to, key := other.Address(), strings.Repeat("3a7c", 16)
	defer ForgetTyped()
	mark := "\xef\xbb\xbf"
	for name, c := range map[string]struct {
		file  string
		lines int
	}{
		"a mark and quotes":                         {mark + `"` + to + `","250"` + "\r\n" + `"` + to + `",7` + "\r\n", 2},
		"a comment after the mark":                  {mark + "# paid\n" + to + ",7\n", 1},
		"blanks after the mark":                     {mark + "  " + to + " 7\n", 1},
		"an Ethereum address, a blank, nine digits": {"0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045 123456789\n", 1},
	} {
		acts, err := ReadBatch("send-zbc-batch", "pay.csv", []byte(c.file), "")
		if err != nil || len(acts) != c.lines {
			t.Errorf("%s: %d lines, %v", name, len(acts), err)
		}
	}
	if acts, err := ReadBatch("transfer-token-batch", "pay.csv", []byte(mark+`"42","`+to+`","250"`+"\n"), ""); err != nil || len(acts) != 1 || acts[0].Token != 42 || acts[0].Amount != 250 {
		t.Errorf("a token list of a spreadsheet: %v %v", acts, err)
	}
	for name, file := range map[string]string{
		"a mark on the second line":  to + ",7\n" + mark + to + ",7\n",
		"two marks":                  mark + mark + to + ",7\n",
		"a quote that is not closed": `"` + to + ",7\n",
		"a quote alone":              to + `,"` + "\n",
		"an empty field in quotes":   to + `,""` + "\n",
		"an amount with a comma":     to + `,"1,000"` + "\n",
	} {
		if acts, err := ReadBatch("send-zbc-batch", "pay.csv", []byte(file), ""); err == nil || AsToolError(err).Code != ExitUsage {
			t.Errorf("%s: taken, %v %v", name, acts, err)
		}
	}
	const send, token = "pay.csv line 2: expected recipient,amount; nothing of the line is repeated: without its blanks it holds 48 or more hex characters in a row, which may be a private key",
		"pay.csv line 2: expected token_id,recipient,amount; nothing of the line is repeated: without its blanks it holds 48 or more hex characters in a row, which may be a private key"
	runs := 0
	for _, broken := range []string{key[:32] + " " + key[32:], key[:20] + "\t" + key[20:], key[:10] + " " + key[10:30] + " \t" + key[30:], `"` + key[:40] + " " + key[40:] + `"`} {
		for _, c := range [][3]string{{"send-zbc-batch", broken + ",2", send}, {"send-zbc-batch", to + "," + broken, send}, {"send-zbc-batch", broken, send},
			{"transfer-token-batch", "42," + broken + ",2", token}, {"transfer-token-batch", "42," + to + "," + broken, token}} {
			ForgetTyped()
			first := to + ",1\n"
			if c[0] == "transfer-token-batch" {
				first = "42," + first
			}
			_, err := ReadBatch(c[0], "pay.csv", []byte(first+c[1]+"\n"), "")
			if err == nil || err.Error() != c[2] || AsToolError(err).Code != ExitUsage {
				t.Errorf("%s, a key with a blank in it: %v", c[0], err)
			}
			runs++
		}
	}
	if runs != 20 {
		t.Errorf("%d runs, want 20", runs)
	}
	if LongestHexRun(key[:47]) != 0 || LongestHexRun("x"+key[:48]+"-"+key) != 64 {
		t.Error("the longest run of hex characters")
	}
}
