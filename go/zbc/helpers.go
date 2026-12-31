// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

package zbc

import (
	"crypto/sha3"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// The commands that send no transaction (spec/helpers.json; what each does: spec/commands.md 12).

// HelperAnswer is what a helper says: the exit code, the JSON answer, the text of --verbose.
type HelperAnswer struct {
	Code int
	Out  map[string]any
	Text string
}

// HelperInput is what RunHelper needs besides the parameters.
type HelperInput struct {
	Client    *Client
	Context   func() (SigningContext, error) // the chain: asked only by the helpers that need it
	Offline   bool
	Chain     string // --chain: how an address is read
	Timestamp int64
}

func indented(v any) string {
	var sb strings.Builder
	enc := json.NewEncoder(&sb)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
	return sb.String()
}

func two(v map[string]string, a, b, chain string) ([]byte, []byte) {
	return account(v[a], chain, "not an address: "+v[a], ""), account(v[b], chain, "not an address: "+v[b], "")
}

func entryHelper(command string, ctx SigningContext, holder, sender []byte) HelperAnswer {
	genesis := needGenesis(ctx, entryNeedsChain)
	entry := hex.EncodeToString(SenderEntry(genesis, holder, sender))
	out := map[string]any{"holder": hex.EncodeToString(holder), "sender": hex.EncodeToString(sender), "genesis_hash": hex.EncodeToString(genesis), "entry": entry}
	if command == "block-entry" {
		out["property"] = "block:funds:" + entry
		return HelperAnswer{ExitOK, out, fmt.Sprintf("Entry:    %s\nProperty: block:<kind>:%s\n", entry, entry)}
	}
	out["accept_property"], out["refuse_property"] = "senders:accept:"+entry, "senders:refuse:"+entry
	return HelperAnswer{ExitOK, out, fmt.Sprintf("Entry:   %s\nAccept:  %s\nRefuse:  %s\n", entry, out["accept_property"], out["refuse_property"])}
}

func checkHelper(command string, v map[string]string, client *Client, chain string) HelperAnswer {
	recipient, sender := two(v, "recipient", "sender", chain)
	r, s := hex.EncodeToString(recipient), hex.EncodeToString(sender)
	if command == "sender-list-check" {
		j := must(client.GetObject("/api/v1/accounts/" + r + "/sender-list/check?sender=" + s))
		code, word := ExitRejected, "REFUSED"
		if j["accepted"] == true {
			code, word = ExitOK, "ACCEPTED"
		}
		return HelperAnswer{code, j, fmt.Sprintf("%s (%s): %s\n", word, jsonText(j["mode"]), jsonText(j["reason"]))}
	}
	kind := orDefault(v["type"], "1")
	if !DigitsOnly(kind, false) {
		failUsage("the type is a transaction type number")
	}
	j := must(client.GetObject("/api/v1/accounts/" + r + "/block-lines/check?sender=" + s + "&type=" + kind))
	if j["blocked"] == true {
		return HelperAnswer{ExitRejected, j, "BLOCKED: " + jsonText(j["reason"]) + "\n"}
	}
	return HelperAnswer{ExitOK, j, "ARRIVES: " + jsonText(j["reason"]) + "\n"}
}

func showHelper(command string, v map[string]string, in HelperInput) HelperAnswer {
	lists := command == "sender-list-show"
	acct := hex.EncodeToString(account(v["account"], in.Chain, "not an address: "+v["account"], ""))
	route, member, kinds := "block-lines?limit=2000", "lines", map[string]byte{"action": 's', "kind": 's', "who": 's'}
	if lists {
		route, member, kinds = "sender-list?limit=2001", "entries", map[string]byte{"list": 's', "entry": 's'}
	}
	rows := []any{}
	var out map[string]any
	after := ""
	for i := 0; i < 10; i++ {
		path := "/api/v1/accounts/" + acct + "/" + route
		if after != "" {
			path += "&after=" + after
		}
		page := must(in.Client.GetObject(path))
		rows = append(rows, must(AnsweredRows(page, member, kinds))...)
		if len(out) == 0 {
			out = map[string]any{}
			for k, x := range page {
				out[k] = x
			}
		}
		next, isText := page["next"].(string)
		if !isText {
			break
		}
		after = next
	}
	out[member] = rows
	delete(out, "next")
	if name, given := v["--test"]; given {
		genesis := needGenesis(must(in.Context()), entryNeedsChain)
		raw, err := os.ReadFile(name)
		if err != nil {
			failUsage("--test: cannot read %s", name)
		}
		holder := must(AnsweredHolder(out, "holder"))
		tested := []any{}
		for _, line := range strings.Split(string(raw), "\n") {
			text := strings.Trim(line, " \t\r")
			if text == "" || text[0] == '#' {
				continue
			}
			p, err := ParseAccount(text, in.Chain, "")
			if err != nil {
				tested = append(tested, map[string]any{"address": text, "error": "not an address"})
				continue
			}
			entry := hex.EncodeToString(SenderEntry(genesis, holder, p.Bytes()))
			row := map[string]any{"address": text, "entry": entry}
			if lists {
				accept, refuse := false, false
				for _, item := range rows {
					if r, _ := item.(map[string]any); r["entry"] == entry {
						if r["list"] == "accept" {
							accept = true
						} else {
							refuse = true
						}
					}
				}
				row["on_accept_list"], row["on_refuse_list"] = accept, refuse
			} else {
				matching := []string{}
				for _, item := range rows {
					if r, _ := item.(map[string]any); r["who"] == entry {
						matching = append(matching, jsonText(r["action"])+" "+jsonText(r["kind"]))
					}
				}
				row["lines"] = matching
			}
			tested = append(tested, row)
		}
		out["tested"] = tested
	}
	return HelperAnswer{ExitOK, out, indented(out)}
}

func storageDuty(v map[string]string, client *Client) HelperAnswer {
	node := v["node"]
	if named, given := v["--node"]; given {
		if node != "" && node != named {
			failUsage("the node is named twice (an argument and --node)")
		}
		node = named
	}
	if strings.HasPrefix(node, "ZNK_") {
		key, err := ParseKey32(node)
		if err != nil {
			failUsage("--node: %v", err)
		}
		node = hex.EncodeToString(key)
	}
	if node != "" && !DigitsOnly(node, false) && !IsHex(node, 64) {
		failUsage("--node must be a node id, its ZNK_ name or its key hash (64 hex): %s", node)
	}
	path := "/api/v1/storage/duty"
	if node != "" {
		path += "?node=" + node
	}
	j := must(client.GetObject(path))
	return HelperAnswer{ExitOK, j, indented(j)}
}

// CancelAtAGateway is the hint of a cancel answered 405.
const CancelAtAGateway = "this address takes no cancel (a gateway passes only GET and POST): give the API of the node that holds the transaction, --api http://<node>:8080"

// CancelPendingDigest is what the sender of a pending transaction signs to have one node drop it.
func CancelPendingDigest(genesisHash, transactionHash []byte, timestamp int64) []byte {
	sum := sha3.Sum256(NewWriter().Bytes([]byte("ZBC-CANCEL-v2")).Bytes(genesisHash).Bytes(transactionHash).I64(timestamp).Finish())
	return sum[:]
}

func cancelPending(v map[string]string, in HelperInput) HelperAnswer {
	if !IsHex(v["sender_privkey"], 64) {
		failUsage("sender_privkey must be 64 hex characters (a 32-byte private key)")
	}
	kp := must(KeyPairFromHex(v["sender_privkey"]))
	if !IsHex(v["transaction_hash"], 64) {
		failUsage("transaction hash must be 64 hex characters")
	}
	if in.Offline {
		failUsage("cancel-pending asks a node to drop a transaction it holds, so it does not run --offline: run it without --offline, against the node that holds the transaction")
	}
	genesis := needGenesis(must(in.Context()), "the cancel request is bound to one chain: it needs the chain's genesis (a node, or --genesis <hex>)")
	txHash := strings.ToLower(v["transaction_hash"])
	hashBytes, _ := hex.DecodeString(txHash)
	digest := CancelPendingDigest(genesis, hashBytes, in.Timestamp)
	signature := kp.Sign(digest)
	r := must(in.Client.CancelPending(txHash, signature, in.Timestamp))
	code := ExitRejected
	switch {
	case r.Status == 200:
		code = ExitOK
	case r.Status == 404:
		code = ExitNotFound
	case r.Status == 403:
		code = ExitVerifyFailed
	case r.Status >= 500:
		code = ExitNodeBusy
	}
	out := map[string]any{}
	if m, ok := r.JSON.(map[string]any); ok {
		for k, x := range m {
			out[k] = x
		}
	} else {
		out["raw"] = r.Answer()
	}
	out["http_code"], out["timestamp"], out["digest"], out["signature"] = r.Status, in.Timestamp, hex.EncodeToString(digest), hex.EncodeToString(signature)
	if r.Status == 405 { // a gateway: the way out is named, in the answer and for a person on standard error
		out["hint"] = CancelAtAGateway
	}
	answer, _ := json.Marshal(r.Answer())
	return HelperAnswer{code, out, fmt.Sprintf("Signed at: %d\nDigest:    %s\n%s\n", in.Timestamp, hex.EncodeToString(digest), answer)}
}

func registrationProof(v map[string]string, in HelperInput) HelperAnswer {
	kind := v["kind"]
	if kind != "gateway" && kind != "relay" {
		failUsage(`kind must be gateway or relay, got "%s"`, kind)
	}
	owner, err := ParseAccount(v["owner"], "", "")
	if err != nil {
		failUsage("owner: %v", err)
	}
	domain, url, gateway := v["domain"], v["url"], v["gateway_key"]
	if len(domain) < 1 || len(domain) > 256 {
		failUsage("domain length must be 1-256")
	}
	if len(url) < 1 || len(url) > 1024 {
		failUsage("url length must be 1-1024")
	}
	if kind == "gateway" && gateway != "" {
		failUsage("a gateway's registration names no gateway key: leave gateway_key empty")
	}
	if kind == "relay" && gateway == "" {
		failUsage("a relay's registration names the gateway it serves: give gateway_key")
	}
	if kind == "relay" {
		key, err := ParseKey32(gateway)
		if err != nil {
			failUsage("gateway_key: %v", err)
		}
		gateway = hex.EncodeToString(key)
	}
	if v["registered_privkey"] == "" {
		failUsage("the %s key's private key signs the proof: set ZBC_REGISTERED_KEY or pass - to read it from stdin", kind)
	}
	kp, err := KeyPairFromHex(v["registered_privkey"])
	if err != nil || !IsHex(v["registered_privkey"], 64) {
		failUsage("registered_privkey: Private key must be 64 hex characters (32 bytes)")
	}
	genesis := needGenesis(must(in.Context()), "the key proof binds the chain's genesis hash: name the chain (--genesis <hex>, or a node), not v1")
	registration := map[string]string{kind + "_key": hex.EncodeToString(kp.PublicKey)}
	if kind == "relay" {
		registration["gateway_key"] = gateway
	}
	registration["domain"], registration["url"] = domain, url
	def := CommandByName["register-"+kind]
	tag := RegistryKeyProof[def.Command].Tag
	w := NewWriter()
	for _, f := range def.Body {
		if f.Name != "key_proof" {
			w.Bytes(must(EncodeField(f, registration, &BodyContext{Sender: kp})))
		}
	}
	message := RegistryKeyProofMessage(tag, genesis, owner.Bytes(), w.Finish())
	proof := hex.EncodeToString(kp.Sign(message))
	registration["key_proof"] = proof
	out := map[string]any{"success": true, "kind": kind, "tag": tag, "genesis_hash": hex.EncodeToString(genesis), "owner": owner.Display,
		"owner_account_hex": hex.EncodeToString(owner.Bytes()), "registered_key": hex.EncodeToString(kp.PublicKey), "signed_message_bytes": len(message),
		"proof": proof, "registration": registration}
	text, _ := json.Marshal(registration)
	return HelperAnswer{ExitOK, out, fmt.Sprintf("Key proof:    %s\nRegistration: %s\n(the owner adds sender_privkey and sends it: zbc-cli register-%s --json-input)\n", proof, text, kind)}
}

// ---- the wallet's update notice ----------------------------------------------------------------------

const noticeFutureSlack, millisecondsFrom = 600, 100000000000

// publisherKey is an account as its 64-hex key, from ZBC_..., 64 hex or 72 hex; "" when it is none of those.
func publisherKey(v any) string {
	text, ok := v.(string)
	if !ok {
		return ""
	}
	if strings.HasPrefix(text, "ZBC_") {
		return hex.EncodeToString(PublicKeyOfAddress(text))
	}
	h := strings.ToLower(text)
	if len(h) == 72 && strings.HasPrefix(h, "00000000") {
		h = h[8:]
	}
	if !IsHex(h, 64) {
		return ""
	}
	return h
}

func httpsAddress(u string) bool {
	if len([]rune(u)) > 512 || !strings.HasPrefix(u, "https://") {
		return false
	}
	for _, c := range u {
		if c <= 0x20 || c >= 0x7f || strings.ContainsRune("\"'\\<>`", c) {
			return false
		}
	}
	rest := u[8:]
	host := rest
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		host = rest[:i]
	}
	return rest != "" && !strings.ContainsAny(rest[:1], "/:@") && host != "" && !strings.Contains(host, "@")
}

// wholeJSON reads a JSON integer of any size; false for anything else (a fraction, an exponent, a text, true).
func wholeJSON(v any) (*big.Int, bool) {
	n, ok := v.(json.Number)
	if !ok || !DigitsOnly(string(n), true) {
		return nil, false
	}
	return new(big.Int).SetString(string(n), 10)
}

var versionRe = regexp.MustCompile(`\A[A-Za-z0-9][A-Za-z0-9._-]{0,31}\z`)

// CheckWalletNotice reads the wallet's update notice out of a node's answer (commands.md 12.7): "ok" and the notice's
// fields, "none" and why, or "refused" and why: the newest wallet.release the publisher set on itself. answer is the
// JSON as ParseJSON gives it; publisher is pinned by the caller, never taken from the answer; now is Unix seconds.
func CheckWalletNotice(answer any, publisher string, now int64) (verdict string, fields map[string]any) {
	refused := func(why string) (string, map[string]any) { return "refused", map[string]any{"reason": why} }
	key := publisherKey(publisher)
	if key == "" {
		return refused("the publisher is not an account address")
	}
	m, isObject := answer.(map[string]any)
	if _, hasFound := m["found"]; isObject && hasFound {
		if _, hasList := m["datasets"]; !hasList {
			found, isBool := m["found"].(bool)
			if !isBool {
				return refused("the node's answer is not one row")
			}
			if found && !(publisherKey(m["setter"]) == key && key == publisherKey(m["recipient"])) {
				return refused(fmt.Sprintf("the node answered a row the publisher did not set on itself (setter %s…): not the publisher's notice", first(truthyText(m["setter"]), 16)))
			}
			list := []any{}
			if found {
				list = append(list, answer)
			}
			m = map[string]any{"datasets": list}
		}
	}
	rows, isList := m["datasets"].([]any)
	if !isList {
		return refused("the node's answer holds no datasets list")
	}
	var newest map[string]any
	var newestHeight *big.Int
	tie, others := false, 0
	for _, item := range rows {
		row, ok := item.(map[string]any)
		if !ok || row["property"] != "wallet.release" {
			continue
		}
		if publisherKey(row["setter"]) != key {
			others++
			continue
		}
		height, ok := wholeJSON(row["height"])
		if !ok || height.Sign() < 0 || height.BitLen() > 63 { // as if the row were not there
			continue
		}
		value := func(r map[string]any) any {
			if x, has := r["value"]; has {
				return x
			}
			return ""
		}
		if newest == nil || height.Cmp(newestHeight) > 0 {
			newest, newestHeight, tie = row, height, false
		} else if height.Cmp(newestHeight) == 0 && !reflect.DeepEqual(value(row), value(newest)) {
			tie = true
		}
	}
	if newest == nil {
		why := "no wallet.release set by the publisher"
		if others > 0 {
			why += fmt.Sprintf(" (%d row(s) set by other accounts ignored)", others)
		}
		return "none", map[string]any{"reason": why}
	}
	if tie {
		return refused("two different notices set at one height")
	}
	var n map[string]any
	if text, ok := newest["value"].(string); ok {
		if parsed, ok := ParseJSON([]byte(text)); ok {
			n, _ = parsed.(map[string]any)
		}
	}
	if n == nil {
		return refused("the notice is not a JSON object")
	}
	text := func(k string) string {
		if s, ok := n[k].(string); ok {
			return s
		}
		return "\x01"
	}
	version, sha256, url, sig := text("version"), text("sha256"), text("url"), text("sig")
	if !versionRe.MatchString(version) {
		return refused("the notice's version is not a version")
	}
	if !IsHex(sha256, 64) {
		return refused("the notice's sha256 is not 64 hex")
	}
	if !httpsAddress(url) {
		return refused("the notice's url is not an https address")
	}
	published, ok := wholeJSON(n["published"])
	if !ok || published.Sign() <= 0 {
		return refused("the notice's published is not a time")
	}
	if published.Cmp(big.NewInt(millisecondsFrom)) >= 0 {
		return refused("the notice's published time reads as milliseconds, not seconds")
	}
	if published.Int64() > now+noticeFutureSlack {
		return refused(fmt.Sprintf("the notice is published %d s after this box's clock (more than 10 minutes ahead)", published.Int64()-now))
	}
	if !IsHex(sig, 128) {
		return refused("the notice carries no signature")
	}
	signed := fmt.Sprintf("ZBC-UPDATE-NOTICE-v1|%s|%s|%s|%d", version, strings.ToLower(sha256), url, published.Int64())
	sigBytes, _ := hex.DecodeString(sig)
	keyBytes, _ := hex.DecodeString(key)
	if !Ed25519Verify([]byte(signed), sigBytes, keyBytes) {
		return refused("the notice's signature is not the publisher's")
	}
	return "ok", map[string]any{"version": version, "sha256": strings.ToLower(sha256), "url": url, "published": published.Int64(), "height": json.Number(newestHeight.String())}
}

func verifyWalletNotice(v map[string]string) HelperAnswer {
	name := v["answer_file"]
	raw, err := os.ReadFile(name)
	if err != nil {
		failUsage("cannot read the answer file %s", name)
	}
	if len(raw) > 16*1024*1024 {
		failUsage("the answer file is larger than 16 MiB")
	}
	answer, _ := ParseJSON(raw)
	verdict, fields := CheckWalletNotice(answer, v["publisher"], time.Now().Unix())
	code := map[string]int{"ok": ExitOK, "none": ExitNotFound, "refused": ExitVerifyFailed}[verdict]
	out := map[string]any{"success": verdict == "ok", "verdict": verdict, "exit_code": code, "error_class": ErrorClass(code)}
	for k, x := range fields {
		out[k] = x
	}
	line := verdict + " " + jsonText(fields["reason"])
	if verdict == "ok" {
		line = fmt.Sprintf("ok %s %s %s %s %s", fields["version"], fields["sha256"], strconv.FormatInt(fields["published"].(int64), 10), jsonText(fields["height"]), fields["url"])
	}
	return HelperAnswer{code, out, line + "\n"}
}

// RunHelper runs one command of spec/helpers.json. params holds the command's own options too, under their names with
// the two dashes (--test, --node).
func RunHelper(command string, params map[string]string, in HelperInput) (a HelperAnswer, err error) {
	defer caught(&err)
	switch command {
	case "sender-list-entry", "block-entry":
		holder, sender := two(params, "holder", "sender", in.Chain)
		return entryHelper(command, must(in.Context()), holder, sender), nil
	case "registration-proof":
		return registrationProof(params, in), nil
	case "verify-wallet-notice":
		return verifyWalletNotice(params), nil
	case "cancel-pending":
		return cancelPending(params, in), nil
	}
	if in.Offline {
		failUsage("%s reads the node; it does not run --offline", command)
	}
	switch command {
	case "sender-list-check", "block-check":
		return checkHelper(command, params, in.Client, in.Chain), nil
	case "sender-list-show", "block-show":
		return showHelper(command, params, in), nil
	case "storage-duty":
		return storageDuty(params, in.Client), nil
	}
	return HelperAnswer{}, Internal("no such helper: %s", command)
}
