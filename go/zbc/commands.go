// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

package zbc

import (
	"bytes"
	"crypto/sha3"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// The commands of spec/commands.md whose body, recipient or answer a table row cannot say. Build makes one
// transaction's parts; what a node has to say first is asked through the Client given, and offline (no Client) nothing
// is asked. The refusals are those of the C++ tools, with their words.

// Transaction types the builders name.
const (
	TypeSetupAccountDataset  = 3
	TypeRemoveAccountDataset = 259
	TypeVoucherCreate        = 63
	TypeVoucherClaim         = 64
	TypeSetBlockLines        = 66
)

// Built is one transaction's parts.
type Built struct {
	Type      uint32
	Recipient []byte
	Body      []byte
	Extra     map[string]any
	Escrow    *Escrow
	Fee       *int64 // what is paid when the caller gave no fee; nil = the default fee
	FeeTimes  int64  // the default fee is paid so many times (one per line, payment or voucher); 0 = once
}

// ---- what several commands share ---------------------------------------------------------------------

// stop carries an error out of the builders of this file and of helpers.go; caught turns it back into a return value.
type stop struct{ err error }

func fail(err error) { panic(stop{err}) }

func failUsage(format string, a ...any) { panic(stop{Usage(format, a...)}) }

func caught(err *error) {
	if r := recover(); r != nil {
		s, ok := r.(stop)
		if !ok {
			panic(r)
		}
		*err = s.err
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		fail(err)
	}
	return v
}

// account is the typed account of an address in any form; a node's name and anything else are a usage error.
func account(text, chain, refusal, role string) []byte {
	p, err := ParseAccount(text, chain, role)
	if err != nil {
		if IsNodeAccountError(err) {
			failUsage("%s", err.Error())
		}
		failUsage("%s", refusal)
	}
	return p.Bytes()
}

func wholeBetween(text, name string, least, most int64) int64 {
	n := must(ParseInteger(text, "int64", name))
	if strings.HasPrefix(text, "-") && least >= 0 { // the minus, not the value: -0 too (cli-contract.md 7)
		failUsage("%s must not be negative, got: %s", name, text)
	}
	if n < least || n > most {
		failUsage("%s must be between %d and %d", name, least, most)
	}
	return n
}

func whole(text, name string) int64 { return wholeBetween(text, name, 0, 1<<63-1) }

func str8(b []byte) []byte  { return append([]byte{byte(len(b))}, b...) }
func str16(b []byte) []byte { return NewWriter().U16(uint16(len(b))).Bytes(b).Finish() }
func str32(b []byte) []byte { return NewWriter().U32(uint32(len(b))).Bytes(b).Finish() }
func u64(n int64) []byte    { return NewWriter().I64(n).Finish() }
func u32(n int64) []byte    { return NewWriter().U32(uint32(n)).Finish() }

func printable(s string) bool {
	for _, c := range s {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

func needGenesis(ctx SigningContext, words string) []byte {
	if ctx.Version != 2 || len(ctx.GenesisHash) != 32 {
		failUsage("%s", words)
	}
	return ctx.GenesisHash
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

// jsonInt reads a JSON number, or a text of digits, as a whole number; 0 for anything else.
func jsonInt(v any) int64 {
	switch t := v.(type) {
	case json.Number:
		n, _ := strconv.ParseInt(string(t), 10, 64)
		return n
	case string:
		n, _ := strconv.ParseInt(t, 10, 64)
		return n
	}
	return 0
}

func jsonText(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case json.Number:
		return string(t)
	}
	return pyJSON(v)
}

// ---- what a node's answer holds (the preface of spec/commands.md) ------------------------------------

// Int64OfJSON is a JSON value as a whole number of 64 bits with a sign, written as a JSON integer: no text, no fraction,
// no exponent, no true.
func Int64OfJSON(v any) (int64, bool) {
	t, isNumber := v.(json.Number)
	if !isNumber || !DigitsOnly(string(t), true) {
		return 0, false
	}
	n, err := strconv.ParseInt(string(t), 10, 64)
	return n, err == nil
}

// OfKinds says whether the members of a node's answer are of the kinds the node writes: 's' a text, 'i' a whole number
// of 64 bits, 'b' true or false. A member that is not there says nothing. What a command signs is read from an answer
// only when this holds: nothing is cut to fit.
func OfKinds(row any, kinds map[string]byte) bool {
	m, isObject := row.(map[string]any)
	if !isObject {
		return false
	}
	for name, kind := range kinds {
		v, has := m[name]
		if !has {
			continue
		}
		ok := false
		switch kind {
		case 's':
			_, ok = v.(string)
		case 'b':
			_, ok = v.(bool)
		case 'i':
			_, ok = Int64OfJSON(v)
		}
		if !ok {
			return false
		}
	}
	return true
}

func noAnswer(about string) *ToolError {
	return Internal("the node's answer about the %s is not the expected JSON", about)
}

// NamedFee is the fee a node names for a claim (4.2) or a reply (5): the first of members its answer holds, a whole
// number a fee can be, 0 to 2^63 - 1. Anything else is no answer, and nothing is signed with it. It has no ceiling as a
// price by size has: it is only the most a block may take.
func NamedFee(answer map[string]any, members []string, about string) (int64, error) {
	for _, m := range members {
		if v, has := answer[m]; has {
			if fee, ok := Int64OfJSON(v); ok && fee >= 0 {
				return fee, nil
			}
			break
		}
	}
	return 0, noAnswer(about)
}

// intOr is a member that OfKinds has seen as a whole number, or 0 when it is not there.
func intOr(m map[string]any, name string) int64 {
	n, _ := Int64OfJSON(m[name])
	return n
}

func textOr(m map[string]any, name string) string {
	s, _ := m[name].(string)
	return s
}

// ---- small checks of generic commands (spec/commands.md 1) -------------------------------------------

// CheckValues holds what a row does not say: an order's expiry lies ahead, an on-chain path begins with /, a spending
// limit has its window.
func CheckValues(command string, params map[string]string, timestamp int64) error {
	switch command {
	case "swap-create", "order-place", "place-stop-order":
		expiry, _ := strconv.ParseInt(orDefault(params["expiry"], "0"), 10, 64)
		flags, _ := strconv.ParseInt(orDefault(params["flags"], "0"), 10, 64)
		market := command == "order-place" && flags&1 == 1 // a market order never rests: its expiry does nothing
		if expiry != 0 && expiry <= timestamp && !market {
			return Usage("expiry %d is not after the transaction's time %d: it is a Unix time in seconds (for example now + 3600), 0 = until cancelled", expiry, timestamp)
		}
	case "dfs-create-file", "dfs-update-file", "dfs-delete-file":
		if !strings.HasPrefix(params["path"], "/") {
			return Usage("path must start with /")
		}
	case "set-member-permissions": // with a limit of 0 the period is not looked at
		limit, _ := strconv.ParseInt(orDefault(params["spend_limit"], "0"), 10, 64)
		period, _ := strconv.ParseInt(orDefault(params["period_blocks"], "0"), 10, 64)
		if limit > 0 && period == 0 {
			return Usage("period_blocks is required with a spend_limit")
		}
	}
	return nil
}

// ---- batches from a file (3) -------------------------------------------------------------------------

// BatchMax is how many lines of a batch go into one transaction.
var BatchMax = map[string]int{"send-zbc-batch": 25, "transfer-token-batch": 32}

// BatchMaxLines is how many lines a batch file may hold.
const BatchMaxLines = 10000

// BatchAction is one line of a batch file.
type BatchAction struct {
	Line      int
	Token     int64
	Recipient []byte
	Amount    int64
}

// unquoted is a field without the pair of double quotes a spreadsheet puts around it.
func unquoted(field string) string {
	if len(field) > 1 && field[0] == '"' && field[len(field)-1] == '"' {
		return field[1 : len(field)-1]
	}
	return field
}

// blankBreaksAKey: a blank parts two fields, so a private key with a blank in it (pasted from a wrapped line) is two of
// them, each too short to be known as one. True when the line holds a run of 48 or more hex characters that only its
// blanks and tabs break.
func blankBreaksAKey(line string) bool {
	joined := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, line)
	return LongestHexRun(joined) > LongestHexRun(line)
}

// ReadBatch reads every line of the file, checked: a bad line is a usage error that names it, and nothing is sent. A
// line counts as typed: what may be a key in it, in whatever column, is not repeated. A file as a spreadsheet saves it
// is read as it is: a byte-order mark at its start, and quotes around a field. name is the file's name, for the words;
// chain the --chain a recipient is read with.
func ReadBatch(command, name string, content []byte, chain string) (acts []BatchAction, err error) {
	defer caught(&err)
	tokens := command == "transfer-token-batch"
	want, form := 2, "expected recipient,amount"
	if tokens {
		want, form = 3, "expected token_id,recipient,amount"
	}
	content = bytes.TrimPrefix(content, []byte{0xEF, 0xBB, 0xBF}) // once, and only at the very start of the file
	for i, raw := range strings.Split(string(content), "\n") {
		n := i + 1
		line := strings.TrimLeft(strings.TrimSuffix(raw, "\r"), " \t")
		if line == "" || line[0] == '#' {
			continue
		}
		NoteTyped(line)
		f := strings.FieldsFunc(line, func(r rune) bool { return r == ',' || r == '\t' || r == ' ' })
		for k := range f {
			f[k] = unquoted(f[k])
		}
		act, lineErr := batchLine(tokens, want, form, f, chain)
		if lineErr != nil {
			why := WithoutTypedKeys(AsToolError(lineErr).Message)
			if blankBreaksAKey(line) { // asked only where a line is refused: a good line is never refused for its run
				why = form + "; nothing of the line is repeated: without its blanks it holds 48 or more hex characters in a row, which may be a private key"
			}
			return nil, Usage("%s line %d: %s", name, n, why)
		}
		act.Line = n
		acts = append(acts, act)
		if len(acts) > BatchMaxLines {
			failUsage("%s: more than %d lines; split the file", name, BatchMaxLines)
		}
	}
	if len(acts) == 0 {
		what := "payments"
		if tokens {
			what = "transfers"
		}
		failUsage("%s: no %s in the file", name, what)
	}
	return acts, nil
}

func batchLine(tokens bool, want int, form string, f []string, chain string) (act BatchAction, err error) {
	defer caught(&err)
	if len(f) != want {
		failUsage("%s (%d fields given)", form, len(f))
	}
	to := f[0]
	if tokens {
		act.Token = must(ParseInteger(f[0], "int64", "token_id"))
		if act.Token == 0 {
			failUsage("token_id 0 is ZBC: use send-zbc-batch")
		}
		to = f[1]
	}
	act.Recipient = account(to, chain, "invalid recipient "+to, "recipient")
	act.Amount = whole(f[len(f)-1], "amount")
	if act.Amount <= 0 {
		failUsage("amount must be > 0")
	}
	return act, nil
}

// BatchBody is the body of one transaction of a batch.
func BatchBody(command string, acts []BatchAction) []byte {
	w := NewWriter().U16(uint16(len(acts)))
	for _, a := range acts {
		if command == "transfer-token-batch" {
			w.I64(a.Token)
		}
		w.Bytes(str8(a.Recipient)).I64(a.Amount)
	}
	return w.Finish()
}

// ---- vouchers (4) ------------------------------------------------------------------------------------

// VoucherMinAmount is the least a ZBC voucher holds.
const VoucherMinAmount = 10000000

// VoucherQR is a voucher's QR text. Whoever holds it can claim the voucher: it is a private key.
func VoucherQR(genesisHash, seed []byte) string {
	return strings.ToUpper("ZBCV1:" + hex.EncodeToString(genesisHash[:4]) + ":" + hex.EncodeToString(seed))
}

var voucherRe = regexp.MustCompile(`\Azbcv1:([0-9a-f]{8}):([0-9a-f]{64})\z`)

// ParseVoucherQR is the first 8 hex digits of the voucher's chain and the claim key's seed; a usage error that repeats
// nothing of the text.
func ParseVoucherQR(text string) (prefix string, seed []byte, err error) {
	m := voucherRe.FindStringSubmatch(asciiLower(text))
	if m == nil {
		return "", nil, Usage("not a voucher's QR text (ZBCV1:<8 hex>:<64 hex>)")
	}
	seed, _ = hex.DecodeString(m[2])
	return m[1], seed, nil
}

// VoucherEntry is one voucher of a creation: its claim key (32 bytes, public) and amount.
type VoucherEntry struct {
	ClaimKey []byte
	Amount   int64
}

// VoucherCreateBody is the body of a voucher creation.
func VoucherCreateBody(lifetimeBlocks uint32, tokenID int64, entries []VoucherEntry) []byte {
	w := NewWriter().U32(lifetimeBlocks).U16(uint16(len(entries)))
	if tokenID != 0 {
		w.I64(tokenID)
	}
	for _, e := range entries {
		w.Bytes(e.ClaimKey).I64(e.Amount)
	}
	return w.Finish()
}

// CheckVoucherAmount refuses an amount no voucher holds.
func CheckVoucherAmount(amount, tokenID int64) error {
	if tokenID != 0 && amount <= 0 {
		return Usage("amount: a token voucher holds at least one step of its token")
	}
	if tokenID == 0 && amount < VoucherMinAmount {
		return Usage("amount: a voucher holds at least %d units (0.1 ZBC)", VoucherMinAmount)
	}
	return nil
}

var cursorRe = regexp.MustCompile(`\A[0-9a-f.\-]*\z`)

// OpenVouchers lists the vouchers under a claim key a claim can be sent for now, in the node's order (open ones come
// first). createTxID, when not empty, names the one creation that is meant.
func OpenVouchers(client *Client, claimKey []byte, createTxID string) (found []map[string]any, err error) {
	defer caught(&err)
	why, listed, cursor := "", 0, ""
	for page := 0; page < 100; page++ {
		route := "/api/v1/vouchers/" + hex.EncodeToString(claimKey) + "?limit=1000"
		if cursor != "" {
			route += "&cursor=" + cursor
		}
		status, j, err := client.GetJSON(route, false)
		if err != nil {
			fail(err)
		}
		if status == 404 {
			fail(&ToolError{Code: ExitNotFound, Message: "no voucher is held under this claim key (never made, or finished and forgotten)"})
		}
		if status != 200 {
			code := ExitRejected
			if status >= 500 {
				code = ExitNodeBusy
			}
			fail(&ToolError{Code: code, Message: fmt.Sprintf("the node answered HTTP %d for the voucher", status)})
		}
		m, _ := j.(map[string]any)
		list, ok := m["vouchers"].([]any)
		if !ok {
			fail(noAnswer("voucher"))
		}
		pastOpen := false
		for _, item := range list {
			if !OfKinds(item, map[string]byte{"create_tx_id": 's', "status": 's', "why_not": 's', "claimable": 'b', "blocks_left": 'i', "amount": 'i', "claim_yield": 'i'}) {
				fail(noAnswer("voucher"))
			}
			c := item.(map[string]any)
			if _, err := ParseInteger(textOr(c, "create_tx_id"), "int64", "create_tx_id"); err != nil { // never the voucher of transaction 0
				fail(noAnswer("voucher"))
			}
			listed++
			if !(c["status"] == "open" && intOr(c, "blocks_left") > 0) {
				pastOpen = true
			}
			if createTxID != "" && textOr(c, "create_tx_id") != createTxID {
				continue
			}
			if c["claimable"] == true {
				found = append(found, c)
			} else if why == "" {
				why = orDefault(orDefault(textOr(c, "why_not"), textOr(c, "status")), "not claimable")
			}
		}
		next, isText := m["next_cursor"].(string)
		if !isText || (createTxID != "" && len(found) > 0) || (createTxID == "" && pastOpen) {
			break
		}
		cursor = next
		if !cursorRe.MatchString(cursor) {
			fail(Internal("the node's page cursor is not the expected text"))
		}
	}
	if len(found) == 0 {
		if createTxID != "" {
			fail(&ToolError{Code: ExitRejected, Message: "the voucher cannot be claimed now: " + orDefault(why, "no voucher of that creation under this key")})
		}
		first := ""
		if why != "" {
			first = "; the first: " + why
		}
		fail(&ToolError{Code: ExitRejected, Message: fmt.Sprintf("no voucher under this claim key can be claimed now (%d listed%s)", listed, first)})
	}
	return found, nil
}

// truthyText is a JSON value as a text, "" for what counts as nothing (null, false, 0, an empty text).
func truthyText(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case bool:
		if !t {
			return ""
		}
		return "True"
	case json.Number:
		if f, err := t.Float64(); err == nil && f == 0 {
			return ""
		}
		return string(t)
	}
	return jsonText(v)
}

// ---- sender lists and blocking lines (10, 11) --------------------------------------------------------

// SenderEntry is the hash that stands for sender on the lists of holder, on one chain only.
func SenderEntry(genesisHash, holder, sender []byte) []byte {
	sum := sha3.Sum256(NewWriter().Bytes([]byte("ZBC-SENDERS-1")).Bytes(genesisHash).Bytes(str8(holder)).Bytes(str8(sender)).Finish())
	return sum[:]
}

const entryNeedsChain = "an entry is bound to one chain: it needs its genesis (a node, or --genesis <hex>)"

var entryRe = regexp.MustCompile(`\A[0-9a-f]{64}\z`)

// listHolder is whose list the key writes: --holder, else the node's answer for the key's account (its group for a
// member), else its own.
func listHolder(v map[string]string, sender KeyPair, chain string, client *Client) []byte {
	if h, given := v["--holder"]; given {
		return account(h, chain, "--holder is not an address", "")
	}
	if client == nil {
		return sender.AccountBytes()
	}
	me := hex.EncodeToString(sender.AccountBytes())
	answer := must(client.GetObject("/api/v1/sender-list/entry?holder=" + me + "&sender=" + me))
	if _, named := answer["list_holder"]; named {
		return must(AnsweredHolder(answer, "list_holder"))
	}
	return sender.AccountBytes() // a node without the member
}

// AnsweredRows are the rows of one page of a list: objects whose members are of these kinds (null, or not there: no
// rows).
func AnsweredRows(page map[string]any, name string, kinds map[string]byte) ([]any, error) {
	rows, isList := page[name].([]any)
	if !isList && page[name] != nil {
		return nil, noAnswer("list")
	}
	for _, row := range rows {
		if !OfKinds(row, kinds) {
			return nil, noAnswer("list")
		}
	}
	return rows, nil
}

// AnsweredHolder is the account a node's answer names as the holder of a list, in hex. An entry made for another holder
// does nothing and looks as if it did, so an answer of another kind stops the command.
func AnsweredHolder(answer map[string]any, name string) ([]byte, error) {
	holder, isText := answer[name].(string)
	if !isText || holder == "" || !IsHex(holder, 0) || len(holder) > 510 { // its length is one byte in the entry's hash
		return nil, noAnswer("list")
	}
	b, _ := hex.DecodeString(holder)
	return b, nil
}

func senderList(command string, v map[string]string, sender KeyPair, ctx SigningContext, chain string, client *Client) Built {
	if command == "sender-list-mode" {
		mode := v["mode"]
		if mode != "accept" && mode != "refuse" && mode != "off" {
			failUsage("the mode is accept, refuse or off")
		}
		value, txType := []byte(mode), uint32(TypeSetupAccountDataset)
		if mode == "off" {
			value, txType = nil, TypeRemoveAccountDataset
		}
		return Built{Type: txType, Body: append(str32([]byte("senders:mode")), str32(value)...), Extra: map[string]any{"property": "senders:mode", "mode": mode}}
	}
	which, who := v["list"], v["sender"]
	if which != "accept" && which != "refuse" {
		failUsage("the list is accept or refuse")
	}
	extra := map[string]any{"list": which}
	entry := who
	if !(command == "sender-list-remove" && entryRe.MatchString(who)) {
		acct := account(who, chain, "not an address (any format the chain holds), nor a 64-hex entry: "+who, "")
		holder := listHolder(v, sender, chain, client)
		entry = hex.EncodeToString(SenderEntry(needGenesis(ctx, entryNeedsChain), holder, acct))
		extra["holder"] = hex.EncodeToString(holder)
	}
	prop := "senders:" + which + ":" + entry
	extra["entry"], extra["property"] = entry, prop
	txType := uint32(TypeRemoveAccountDataset)
	if command == "sender-list-add" {
		txType = TypeSetupAccountDataset
	}
	return Built{Type: txType, Body: append(str32([]byte(prop)), str32(nil)...), Extra: extra}
}

// BlockKinds are the kinds of a blocking line, from 0.
var BlockKinds = []string{"everything", "funds", "tokens", "messages", "games", "trading", "records", "escrows", "requests", "nodes", "bridge", "governance"}

// BlockMaxLines is how many lines one body carries.
const BlockMaxLines = 32

func blockLines(command string, v map[string]string, sender KeyPair, ctx SigningContext, chain string, client *Client) Built {
	type line struct {
		op, kind, who byte
		entry         string
	}
	setting := command == "block-set"
	var holder []byte
	var lines []line
	about := []map[string]any{}
	for _, part := range strings.Split(v["lines"], ",") {
		w := strings.Fields(part)
		if len(w) == 0 {
			continue
		}
		op, opName := byte(0), "remove"
		if setting {
			if len(w) != 3 || (w[0] != "block" && w[0] != "allow") {
				failUsage(`a line is "block|allow <kind|everything> <everybody|me|address>": %s`, part)
			}
			op, opName = 1, w[0]
			if w[0] == "allow" {
				op = 2
			}
			w = w[1:]
		} else if len(w) != 2 {
			failUsage(`a removal is "<kind|everything> <everybody|me|address|64-hex entry>": %s`, part)
		}
		kindName, who := w[0], w[1]
		kind := slices.Index(BlockKinds, kindName)
		if kind < 0 {
			failUsage("the kind is everything, funds, tokens, messages, games, trading, records, escrows, requests, nodes, bridge or governance: %s", kindName)
		}
		code, entry, text := byte(2), "", ""
		switch {
		case who == "everybody":
			code, text = 0, "*"
		case who == "me":
			code, text = 1, "me"
		case !setting && entryRe.MatchString(who):
			b, _ := hex.DecodeString(who)
			entry = string(b)
		default:
			also := ""
			if !setting {
				also = " nor a 64-hex entry"
			}
			acct := account(who, chain, "not everybody, me, an address (any format the chain holds)"+also+": "+who, "")
			if holder == nil {
				holder = listHolder(v, sender, chain, client)
			}
			entry = string(SenderEntry(needGenesis(ctx, entryNeedsChain), holder, acct))
		}
		if text == "" {
			text = hex.EncodeToString([]byte(entry))
		}
		about = append(about, map[string]any{"op": opName, "kind": kindName, "property": "block:" + kindName + ":" + text})
		lines = append(lines, line{op, byte(kind), code, entry})
	}
	refuse := func(format string, a ...any) {
		failUsage("SetBlockLines: %s (rule block_lines)", fmt.Sprintf(format, a...))
	}
	if len(lines) < 1 || len(lines) > BlockMaxLines {
		refuse("a body carries 1 to %d lines, not %d", BlockMaxLines, len(lines))
	}
	body := []byte{byte(len(lines))}
	for i, l := range lines {
		if l.who == 1 && l.kind == 0 {
			refuse("line %d: an account cannot block itself from sending everything", i)
		}
		if l.who == 1 && l.op == 2 {
			refuse("line %d: a line about the account's own sending only blocks", i)
		}
		for _, x := range lines[:i] {
			if x.kind == l.kind && x.who == l.who && x.entry == l.entry {
				refuse("line %d: the body already names this line", i)
			}
		}
		body = append(append(body, l.op, l.kind, l.who), l.entry...)
	}
	return Built{Type: TypeSetBlockLines, Body: body, Extra: map[string]any{"lines": about}, FeeTimes: int64(len(lines))}
}

// ---- escrow requests (6) -----------------------------------------------------------------------------

// DeclineReasonMax is how many bytes the reason of a decline may have.
const DeclineReasonMax = 512

// typedKey: a bare legacy key is the ZBC account with that key.
func typedKey(who []byte) []byte {
	if len(who) == 32 {
		return append(make([]byte, 4), who...)
	}
	return who
}

func hexOf(v any) []byte {
	s, ok := v.(string)
	if !ok || !IsHex(s, 0) {
		return nil
	}
	b, _ := hex.DecodeString(s)
	return b
}

// counterparty is the other side of a decline, read from the node: an open request's row, else the sender of the
// transaction named.
func counterparty(client *Client, targetID int64, target string, me []byte) []byte {
	ask := "name the counterparty as the 5th argument: the address of the escrowed transaction's sender (or '-' to leave it empty: it is then not told)"
	if target != "escrow" {
		ask = fmt.Sprintf("name the counterparty as the 5th argument: the requester's address, the account that sent escrow request %d (its requester_address on "+
			"/api/v1/escrow_requests?address=<you>), or '-' to leave it empty: it is then not told", targetID)
	}
	id := strconv.FormatInt(targetID, 10)
	if target == "request" {
		status, j, _ := client.GetJSON("/api/v1/escrow_requests?address="+hex.EncodeToString(me), true)
		m, _ := j.(map[string]any)
		rows, _ := m["escrow_requests"].([]any)
		if status == 200 {
			for _, item := range rows {
				row, _ := item.(map[string]any)
				if row["id_str"] == id && len(typedKey(hexOf(row["requester_address"]))) == 36 {
					return typedKey(hexOf(row["requester_address"]))
				}
			}
		}
	}
	status, j, _ := client.GetJSON("/api/v1/transactions/"+id, true)
	if status == 0 {
		failUsage("cannot reach the node at %s to read %s %d (who to tell): %s", client.API, target, targetID, ask)
	}
	if status != 200 {
		failUsage("the node lists no open escrow request %d of yours and answered HTTP %d for its transaction (a node keeps a transaction for about a day): %s", targetID, status, ask)
	}
	m, isObject := j.(map[string]any)
	_, hasSender := m["sender_account_address"]
	txType, _ := WholeNumber(m["transaction_type"])
	if !isObject || !hasSender || (target == "request" && txType != 260) {
		what := "an escrow request"
		if target == "escrow" {
			what = "an escrowed transaction"
		}
		failUsage("transaction %d on the node is not %s: %s", targetID, what, ask)
	}
	who := typedKey(hexOf(m["sender_account_address"]))
	if len(who) != 36 {
		failUsage("the node's transaction %d names no sender: %s", targetID, ask)
	}
	return who
}

func refusesEscrow(client *Client, who []byte) bool {
	status, j, _ := client.GetJSON("/api/v1/accounts/"+hex.EncodeToString(who), true)
	m, _ := j.(map[string]any)
	policy, ok := WholeNumber(m["transact_policy"])
	return status == 200 && ok && policy>>5&1 == 1
}

func decline(v map[string]string, sender KeyPair, chain string, client *Client) Built {
	targetID := must(ParseInteger(v["target_id"], "int64", "target_id"))
	reason, target, who := []byte(v["reason"]), orDefault(v["target"], "request"), v["counterparty"]
	if target != "request" && target != "escrow" {
		failUsage("target must be 'request' or 'escrow'")
	}
	if len(reason) > DeclineReasonMax {
		failUsage("reason is longer than %d bytes", DeclineReasonMax)
	}
	body := append(u64(targetID), str16(reason)...)
	if target == "escrow" {
		body = append(body, 1)
	}
	var recipient []byte
	note := ""
	switch {
	case who == "-":
		note = "left empty on purpose: the other side is not told"
	case who != "":
		recipient = account(who, chain, "invalid counterparty address", "recipient")
	case client == nil:
		note = "--offline: the other side is not told; name it as the counterparty to tell it"
	default:
		recipient = counterparty(client, targetID, target, sender.AccountBytes())
		if refusesEscrow(client, recipient) {
			note = fmt.Sprintf("left empty: %s refuses escrow transactions (its transact policy, bit 5), and a decline naming it would be refused", hex.EncodeToString(recipient))
			recipient = nil
		}
	}
	extra := map[string]any{"target_id": strconv.FormatInt(targetID, 10), "target": target, "recipient": hex.EncodeToString(recipient)}
	if note != "" {
		extra["recipient_note"] = note
	}
	return Built{Type: 516, Recipient: recipient, Body: body, Extra: extra}
}

func fundRequest(v map[string]string, sender KeyPair, client *Client, escrowGiven bool) Built {
	requestID, me := must(ParseInteger(v["request_id"], "int64", "request_id")), sender.Address()
	if escrowGiven {
		failUsage("--escrow-* options are not used: the request fixes the escrow terms")
	}
	route := "/api/v1/escrow_requests?address=" + me
	var rows []any
	if name, given := v["--request"]; given { // the node's answer, or one row of it, saved to a file
		raw, err := os.ReadFile(name)
		if err != nil {
			failUsage("--request: cannot read %s", name)
		}
		j, _ := ParseJSON(raw)
		ok := false
		switch t := j.(type) {
		case []any:
			rows, ok = t, true
		case map[string]any:
			if list, has := t["escrow_requests"]; has {
				rows, ok = list.([]any)
			} else {
				rows, ok = []any{t}, true
			}
		}
		if !ok {
			failUsage("--request: %s holds no escrow request (GET %s)", name, route)
		}
	} else if client == nil {
		failUsage("fund-escrow-request --offline: the request's terms come from a node; pass --request <file> holding its answer to GET %s (or run it without --offline)", route)
	} else {
		reply, err := client.call("GET", route, nil)
		if err != nil {
			fail(err)
		}
		if reply.Status != 200 {
			code := ExitRejected
			if reply.Status >= 500 {
				code = ExitNodeBusy
			}
			fail(&ToolError{Code: code, Message: fmt.Sprintf("the node answered HTTP %d for the escrow requests", reply.Status)})
		}
		m, _ := reply.JSON.(map[string]any)
		list, ok := m["escrow_requests"].([]any)
		if !ok {
			fail(Internal("unexpected escrow_requests answer from the node"))
		}
		rows = list
	}
	id := strconv.FormatInt(requestID, 10)
	var row map[string]any
	for _, item := range rows {
		if r, ok := item.(map[string]any); ok && r["id_str"] == id {
			row = r
			break
		}
	}
	if row == nil {
		fail(&ToolError{Code: ExitNotFound, Message: fmt.Sprintf("no escrow request %d names %s as the payer", requestID, me)})
	}
	incomplete := Internal("the node's escrow request %d is incomplete", requestID)
	if !OfKinds(row, map[string]byte{"status_name": 's', "requester_address": 's', "approver_address": 's', "proposed_amount": 'i', "commission": 'i', "timeout": 'i',
		"instruction_hex": 's', "instruction": 's'}) {
		fail(incomplete)
	}
	if row["status_name"] != "pending" {
		fail(&ToolError{Code: ExitRejected, Message: fmt.Sprintf("escrow request %d is %s, not pending", requestID, textOr(row, "status_name"))})
	}
	requester, approver := typedKey(hexOf(row["requester_address"])), hexOf(row["approver_address"])
	amount, commission, timeout, sealed := intOr(row, "proposed_amount"), intOr(row, "commission"), intOr(row, "timeout"), textOr(row, "instruction_hex")
	if len(requester) == 0 || len(approver) == 0 || amount <= 0 || commission < 0 || timeout < 0 || !IsHex(sealed, 0) {
		fail(incomplete)
	}
	instruction := textOr(row, "instruction")
	if sealed != "" {
		instruction = string(hexOf(sealed))
		if !utf8.ValidString(instruction) { // a payload cannot carry it
			fail(incomplete)
		}
	}
	escrow := &Escrow{Commission: commission, Timeout: timeout, Instruction: instruction, ApproverBytes: approver, EscrowRequestID: requestID}
	return Built{Type: TypeSendZBC, Recipient: requester, Body: u64(amount),
		Extra: map[string]any{"escrow_request_id": id, "amount": row["proposed_amount"], "requester": row["requester_address"]}, Escrow: escrow}
}

// ---- an escrow approved by a fact (7) ----------------------------------------------------------------

func escrowFact(v map[string]string, chain string) Built {
	refuse := func(why string) { failUsage("ApproveEscrowWhen: %s", why) }
	escrowHash, _ := hex.DecodeString(v["escrow_hash"])
	until := must(ParseInteger(v["until_height"], "uint32", "until_height"))
	fact, a, b, c, d := v["fact"], v["a"], v["b"], v["c"], v["d"]
	var code byte
	var fields []byte
	var height, least int64
	switch fact {
	case "height":
		code, height = 1, wholeBetween(a, "height", 0, 1<<32-1)
		fields = u32(height)
	case "event":
		code = 2
	case "app":
		code = 3
		fields = u64(must(ParseInteger(a, "int64", "app_id")))
		if b != "" {
			fields = append(fields, str8(account(b, chain, "invalid winner", ""))...)
		} else {
			fields = append(fields, 0)
		}
	case "payment":
		code = 4
		token := must(ParseInteger(a, "int64", "token_id")) // of two parts that are wrong the earlier one is named
		least = whole(b, "b")
		fields = append(u64(token), u64(least)...)
		fields = append(fields, str8(account(c, chain, "invalid payer", ""))...)
		fields = append(fields, str8(account(d, chain, "invalid payee", ""))...)
	case "escrow":
		code = 5
		if !IsHex(a, 64) {
			failUsage("the other escrow's hash must be 64 hex characters")
		}
		fields, _ = hex.DecodeString(a)
	default:
		failUsage("fact must be height, event, app, payment or escrow")
	}
	if until == 0 {
		refuse("until_height is the last block the trigger waits in, above 0")
	}
	if fact == "height" && height == 0 {
		refuse("fact 1 names a height above 0")
	}
	if fact == "event" {
		if len(a) < 1 || len(a) > 128 {
			refuse("fact 2: the event id is 1 to 128 bytes")
		}
		if len(b) > 128 {
			refuse("fact 2: the value is at most 128 bytes")
		}
		if !(printable(a) && printable(b)) {
			refuse("fact 2: the event id and the value are printable ASCII (0x20-0x7e)")
		}
		fields = append(str8([]byte(a)), str8([]byte(b))...)
	}
	if fact == "payment" && least == 0 {
		refuse("fact 4: the payment's least amount is above 0")
	}
	if fact == "escrow" && string(fields) == string(escrowHash) {
		refuse("fact 5 names another escrow, not this one")
	}
	body := NewWriter().Bytes(escrowHash).U32(uint32(until)).U8(code).Bytes(fields).Finish()
	return Built{Type: 68, Body: body, Extra: map[string]any{"escrow_hash": v["escrow_hash"], "until_height": until, "fact": fact, "body_hex": hex.EncodeToString(body)}}
}

// ---- an outside source (8) ---------------------------------------------------------------------------

var labelRe = regexp.MustCompile(`\A[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\z`)
var allDigitsRe = regexp.MustCompile(`\A[0-9]+\z`)

// SourceHost is the host a source's URL names, or "" when the URL is not one the chain takes.
func SourceHost(u string) string {
	if !strings.HasPrefix(u, "https://") {
		return ""
	}
	host, path := u[8:], ""
	if i := strings.IndexByte(host, '/'); i >= 0 {
		host, path = host[:i], host[i+1:]
	}
	labels := strings.Split(host, ".")
	if len(host) > 253 || len(labels) < 2 || allDigitsRe.MatchString(labels[len(labels)-1]) {
		return ""
	}
	for _, l := range labels {
		if !labelRe.MatchString(l) {
			return ""
		}
	}
	for _, c := range path {
		if c <= 0x20 || c > 0x7e || c == '#' || c == '\\' {
			return ""
		}
	}
	return host
}

func outsideSource(v map[string]string) Built {
	refuse := func(why string) { failUsage("DeclareSource: %s", why) }
	u, pointer := v["url"], v["pointer"]
	first := must(ParseInteger(v["first_height"], "uint32", "first_height"))
	interval := must(ParseInteger(v["interval"], "uint32", "interval"))
	rounds := must(ParseInteger(v["rounds"], "uint32", "rounds"))
	if rounds > 65535 {
		failUsage("rounds must be between 1 and 1000")
	}
	decimals := must(ParseInteger(orDefault(v["decimals"], "0"), "uint8", "decimals"))
	form := v["form"]
	if form != "number" && form != "text" {
		failUsage("form must be number or text")
	}
	if len(u) < 1 || len(u) > 256 {
		refuse("the URL is 1 to 256 bytes")
	}
	if SourceHost(u) == "" {
		refuse("the URL is https:// and a host name (lower-case letters, digits, '-', '.'; two labels or more, the last not all digits; no IP address, " +
			"no port, no user part), then nothing or a path from '/' of printable ASCII without space or '#'")
	}
	if len(pointer) > 128 {
		refuse("the JSON pointer is at most 128 bytes")
	}
	if !printable(pointer) || (pointer != "" && pointer[0] != '/') {
		refuse("the JSON pointer is empty (the whole document) or begins with '/', in printable ASCII")
	}
	if rounds < 1 || rounds > 1000 {
		refuse("rounds is 1 to 1000")
	}
	if first == 0 {
		refuse("the first round's height is above 0")
	}
	if rounds == 1 && interval != 0 {
		refuse("one round has interval 0")
	}
	if rounds > 1 && interval < 4 {
		refuse("the rounds are at least 4 blocks apart")
	}
	if first+interval*(rounds-1) > 0xFFFFFFFF {
		refuse("the last round's height does not fit 4 bytes")
	}
	if form == "number" && decimals > 18 {
		refuse("a number is rounded to 0 to 18 decimals")
	}
	if form == "text" && decimals != 0 {
		refuse("a text source has decimals 0")
	}
	kind := byte(0)
	if form == "text" {
		kind = 1
	}
	body := NewWriter().Bytes(str16([]byte(u))).Bytes(str8([]byte(pointer))).U32(uint32(first)).U32(uint32(interval)).U16(uint16(rounds)).U8(kind).U8(byte(decimals)).Finish()
	return Built{Type: 69, Body: body, Extra: map[string]any{"url": u, "pointer": pointer, "first_height": first, "interval": interval, "rounds": rounds, "form": form,
		"decimals": decimals, "body_hex": hex.EncodeToString(body)}}
}

// ---- account groups (9) ------------------------------------------------------------------------------

var groupConsent = map[string]struct {
	who, tag string
	txType   uint32
}{"link-account": {"member", "ZBC-GROUP-LINK", 55}, "transfer-group-control": {"new_controller", "ZBC-GROUP-CONTROL", 58}}

// GroupConsentDigest is what the address that joins a group, or takes its control, signs. tag is ZBC-GROUP-LINK or
// ZBC-GROUP-CONTROL.
func GroupConsentDigest(tag string, genesisHash, controller, second []byte, validUntilHeight, linkSeq uint32) []byte {
	sum := sha3.Sum256(NewWriter().Bytes([]byte(tag)).Bytes(genesisHash).Bytes(str8(controller)).Bytes(str8(second)).U32(validUntilHeight).U32(linkSeq).Finish())
	return sum[:]
}

func groupConsentBuilt(command string, v map[string]string, sender KeyPair, ctx SigningContext) Built {
	g := groupConsent[command]
	other, err := KeyPairFromHex(v[g.who+"_privkey"])
	if err != nil {
		failUsage("%s_privkey must be 64 hex characters (a 32-byte private key)", g.who)
	}
	until := must(ParseInteger(v["valid_until_height"], "uint32", "valid_until_height"))
	seq := must(ParseInteger(orDefault(v["link_seq"], "0"), "uint32", "link_seq"))
	genesis := needGenesis(ctx, "a group consent is bound to one chain: it needs the chain's genesis (a node, or --genesis <hex>)")
	signature := other.Sign(GroupConsentDigest(g.tag, genesis, sender.AccountBytes(), other.AccountBytes(), uint32(until), uint32(seq)))
	body := NewWriter().U8(1).Bytes(str8(other.AccountBytes())).U32(uint32(until)).U32(uint32(seq)).U8(0).Bytes(str16(signature)).Finish()
	return Built{Type: g.txType, Body: body, Extra: map[string]any{g.who: other.Address(), "valid_until_height": until, "link_seq": seq}}
}

// ---- the rest ----------------------------------------------------------------------------------------

// PolicyCategories are the words of set-transact-policy, from bit 0 up.
var PolicyCategories = []string{"payments", "apps", "tokens", "exchange", "data", "escrow", "node", "bridge", "governance"}

func transactPolicy(v map[string]string) Built {
	mask, refused := 0, []string{}
	for _, x := range strings.Split(v["categories"], ",") {
		c := strings.Trim(x, " \t")
		if c == "" || c == "none" || c == "0" {
			continue
		}
		i := slices.Index(PolicyCategories, c)
		if i < 0 {
			failUsage("unknown category '%s' (%s)", c, strings.Join(PolicyCategories, ","))
		}
		mask |= 1 << i
		refused = append(refused, c)
	}
	return Built{Type: 50, Body: NewWriter().U16(uint16(mask)).Finish(), Extra: map[string]any{"mask": mask, "refused": refused}}
}

func allowanceReply(v map[string]string, client *Client, messageBytes int, feeGiven bool) Built {
	offer := must(ParseInteger(v["offer_tx_id"], "int64", "offer_tx_id"))
	if client == nil {
		failUsage("allowance-reply asks the node for the allowance; it does not run --offline")
	}
	status, j, err := client.GetJSON(fmt.Sprintf("/api/v1/allowances/%d?message_bytes=%d", offer, messageBytes), false)
	if err != nil {
		fail(err)
	}
	if status == 404 {
		fail(&ToolError{Code: ExitNotFound, Message: "no reply allowance of this offer (never offered, or finished and forgotten)"})
	}
	if status != 200 {
		code := ExitRejected
		if status >= 500 {
			code = ExitNodeBusy
		}
		fail(&ToolError{Code: code, Message: fmt.Sprintf("the node answered HTTP %d for the allowance", status)})
	}
	if !OfKinds(j, map[string]byte{"giver": 's', "can_reply": 'b', "why_not": 's', "left": 'i', "replies_left": 'i'}) {
		fail(noAnswer("allowance"))
	}
	a := j.(map[string]any)
	giver := hexOf(a["giver"])
	if len(giver) == 0 {
		fail(noAnswer("allowance"))
	}
	if a["can_reply"] != true {
		fail(&ToolError{Code: ExitRejected, Message: "the allowance cannot pay a reply now: " + orDefault(textOr(a, "why_not"), "unknown")})
	}
	var fee *int64
	if !feeGiven { // a fee the caller gave stands: the node's is not looked at
		named := must(NamedFee(a, []string{"reply_minimum_fee"}, "allowance"))
		fee = &named
	}
	extra := map[string]any{"offer_tx_id": strconv.FormatInt(offer, 10), "left": json.Number("0"), "replies_left": json.Number("0")}
	for _, k := range []string{"left", "replies_left"} {
		if x, has := a[k]; has {
			extra[k] = x
		}
	}
	return Built{Type: 71, Recipient: giver, Body: u64(offer), Extra: extra, Fee: fee}
}

// CustomBuilders are the labels of `custom` that Build makes. batch, voucher_create and voucher_claim have their own
// run in the command line.
var CustomBuilders = []string{"send_message", "sender_list", "block_lines", "transact_policy", "decline", "fund_escrow_request", "escrow_fact",
	"outside_source", "group_consent", "allowance_reply"}

// BuildInput is what Build needs besides the description and the parameters.
type BuildInput struct {
	Sender       KeyPair
	Ctx          SigningContext
	Chain        string  // --chain: how an address is read
	Client       *Client // nil: nothing is asked of a node
	MessageBytes int     // the bytes of the message as sent (sealed: 52 more)
	EscrowGiven  bool    // --escrow-* options were given
	FeeGiven     bool    // the caller gave a fee: a node's figure for it is not looked at
}

// Build makes the parts of one transaction whose description has a `custom` label of CustomBuilders. params holds the
// command's own options too, under their names with the two dashes (--holder, --request).
func Build(def *TxDef, params map[string]string, in BuildInput) (b Built, err error) {
	defer caught(&err)
	switch def.Custom {
	case "send_message":
		if in.MessageBytes == 0 {
			failUsage("send-message carries only its message: give --message <text> (--encrypt seals it to the recipient)")
		}
		return Built{Type: 0, Recipient: account(params["recipient"], in.Chain, "invalid recipient address: "+Shown(params["recipient"]), "recipient")}, nil
	case "sender_list":
		return senderList(def.Command, params, in.Sender, in.Ctx, in.Chain, in.Client), nil
	case "block_lines":
		return blockLines(def.Command, params, in.Sender, in.Ctx, in.Chain, in.Client), nil
	case "transact_policy":
		return transactPolicy(params), nil
	case "decline":
		return decline(params, in.Sender, in.Chain, in.Client), nil
	case "fund_escrow_request":
		return fundRequest(params, in.Sender, in.Client, in.EscrowGiven), nil
	case "escrow_fact":
		return escrowFact(params, in.Chain), nil
	case "outside_source":
		return outsideSource(params), nil
	case "group_consent":
		return groupConsentBuilt(def.Command, params, in.Sender, in.Ctx), nil
	case "allowance_reply":
		return allowanceReply(params, in.Client, in.MessageBytes, in.FeeGiven), nil
	}
	return Built{}, Internal("no builder for %s", def.Command)
}
