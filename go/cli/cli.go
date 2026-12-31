// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

// Package cli is zbc-cli: every transaction as a subcommand, the commands that send nothing, and sign-message,
// verify-message and decrypt-message (spec/cli-contract.md).
package cli

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/zoobc/tools/go/zbc"
)

const defaultFee = 5000000

var category = map[string]string{
	"send-zbc": "value", "liquid-payment": "value", "liquid-payment-stop": "value",
	"transfer-token": "tokens", "issue-token": "tokens", "mint-token": "tokens", "burn-token": "tokens", "finance-token": "tokens",
	"swap-create": "exchange", "swap-accept": "exchange", "swap-cancel": "exchange", "market-create": "exchange", "order-place": "exchange", "order-cancel": "exchange",
	"app-create": "apps", "app-join": "apps", "app-move": "apps", "app-resign": "apps", "app-claim": "apps", "app-settle": "apps",
	"store-file": "storage", "add-prepaid-storage": "storage", "dfs-create-file": "storage",
	"register-node": "node", "update-node": "node", "remove-node": "node", "claim-node": "node", "governance-vote": "node",
	"register-gateway": "gateway", "unregister-gateway": "gateway", "gateway-heartbeat": "gateway", "archival-register": "gateway",
	"archival-unregister": "gateway", "register-relay": "gateway", "relay-unregister": "gateway",
	"register-release": "governance", "revoke-release": "governance", "release-authority-propose": "governance", "release-authority-accept": "governance",
	"sign-message": "keys", "verify-message": "keys", "decrypt-message": "keys",
	"send-zbc-batch": "value", "send-message": "value", "voucher-create": "value", "voucher-claim": "value", "voucher-extend": "value",
	"allowance-offer": "value", "allowance-reply": "value", "transfer-token-batch": "tokens", "place-stop-order": "exchange",
	"dfs-update-file": "storage", "dfs-delete-file": "storage", "fund-stored-file": "storage", "queue-attendance": "node", "storage-duty": "node",
	"registration-proof": "gateway", "link-account": "account", "unlink-account": "account", "transfer-group-control": "account",
	"set-member-permissions": "account", "set-transact-policy": "account", "set-split-policy": "account",
	"sender-list-mode": "account", "sender-list-add": "account", "sender-list-remove": "account", "sender-list-show": "account",
	"sender-list-check": "account", "sender-list-entry": "account", "block-set": "account", "block-remove": "account", "block-show": "account",
	"block-check": "account", "block-entry": "account",
}

var messageCommands = map[string]struct {
	desc   string
	params []zbc.ParamDef
}{
	"sign-message": {"Sign a message with a private key (ZBC-MSG-v2: bound to one chain, needs --genesis <hex> or a node)", []zbc.ParamDef{
		{Name: "sender_privkey", Kind: "privkey", Required: true, Help: "Sender private key (64 hex)"},
		{Name: "message", Kind: "string", Required: true, Help: "text to sign (hex bytes with --hex)"}}},
	"verify-message": {"Verify a message signature against a ZBC_ address (ZBC-MSG-v2 with the chain genesis; v1 accepted until 2026-12-01)", []zbc.ParamDef{
		{Name: "address", Kind: "string", Required: true, Help: "signer's ZBC_ address (or 64-hex public key)"},
		{Name: "message", Kind: "string", Required: true, Help: "the signed text (hex bytes with --hex)"},
		{Name: "signature", Kind: "string", Required: true, Help: "64-byte Ed25519 signature, 128 hex"}}},
	"decrypt-message": {"Decrypt a transaction message sealed with --encrypt, with the recipient's private key (off-chain)", []zbc.ParamDef{
		{Name: "sender_privkey", Kind: "privkey", Required: true, Help: "the recipient's private key (64 hex); '-' or omitted = ZBC_KEY"},
		{Name: "message_hex", Kind: "string", Required: true, Help: "the transaction's message field as hex: ZBE1 then the sealed box"}}},
}

// keyGivenTwice: ZBC_KEY with one positional short and a 64-hex first positional. A typed key with a later argument
// missing would shift into the recipient (or the body) and be published on chain, so the tool refuses
// (cli-contract.md section 1).
const keyGivenTwice = "ZBC_KEY is set and the first argument looks like a private key: give the key one way"

// Options that belong to single commands: a description lists the ones it takes in `options`, any other command
// refuses them.
var commandFlags = []string{"--private"}
var commandOptions = []string{"--allow", "--holder", "--request", "--qr-file", "--create-tx-id", "--test", "--node"}

const voucherOnTheCommandLine = "voucher_qr is a private key: it is never given on the command line, where the process list and the shell history show it; set " +
	"ZBC_VOUCHER (and give @env, or nothing, in its place), pass - to read it from stdin, or give it in --json-input"

// The environment's values this tool reads count as typed (cli-contract.md 4). ZBC_KEY and the other variables that are
// the place FOR a secret are not among them: nothing prints those.
var typedVariables = []string{"ZBC_API", "ZBC_TIMEOUT", "ZOOBC_GENESIS_HASH"}

const timeoutMost = 86400 // --timeout bounds each wait on the node, and no wait is longer than a day (cli-contract.md 2)
const proofNotChecked = "the proof's ML-DSA-44 signature was not checked here: check the line with the C++ zbc-cli before sending"
const ruleOff = "this tool builds the form of rule %s in force (the chains of 0.7.2): --rule %s=off asks for the form before it, " +
	"which it does not build; nothing was signed"
const offlineNeedsGenesis = "--offline needs --genesis <hex|v1> (or ZOOBC_GENESIS_HASH): nothing is asked of a node"

type escrowTerms struct {
	approver, instruction string
	commission, timeout   int64
	hasApprover           bool
}

type options struct {
	api       string
	apiGiven  bool
	fee       *int64 // not given: defaultFee, or 0 when a node's own account sends
	feeGiven  bool
	timeout   int
	genesis   string
	jsonInput bool
	verbose   bool
	message   *string
	encrypt   bool
	chain     string
	escrow    *escrowTerms
	hex       bool
	offline   bool
	timestamp *int64
	token     *string
	tokenToo  bool // the parameter token_id was given as well, and is not empty
	help      bool
	rules     map[string]bool   // --rule <name>=on|off, as given
	opts      map[string]string // a command's own options (--private, --allow ...): the description names them
}

type env struct {
	stdin  io.Reader
	in     *bufio.Reader
	stdout io.Writer
	stderr io.Writer
	getenv func(string) string
	isTTY  bool
}

func newEnv(stdin io.Reader, stdout, stderr io.Writer) *env {
	e := &env{stdin: stdin, in: bufio.NewReader(stdin), stdout: stdout, stderr: stderr, getenv: os.Getenv}
	if f, ok := stdin.(*os.File); ok {
		if st, err := f.Stat(); err == nil {
			e.isTTY = st.Mode()&os.ModeCharDevice != 0
		}
	}
	return e
}

func (e *env) out(v any) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		fmt.Fprintf(e.stdout, "{\n  \"success\": false,\n  \"error\": \"cannot write the answer as JSON\",\n  \"exit_code\": 1,\n  \"error_class\": \"internal\"\n}\n")
		return
	}
	e.stdout.Write(buf.Bytes())
}

// emitError: every error leaves through here, so no sentence that quotes what it refuses need know of typed keys.
func (e *env) emitError(err *zbc.ToolError, verbose bool) int {
	if verbose {
		fmt.Fprintln(e.stderr, "Error: "+zbc.WithoutTypedKeys(err.Message))
		return err.Code
	}
	j := err.JSON()
	for _, k := range []string{"error", "hint"} {
		if s, ok := j[k].(string); ok {
			j[k] = zbc.WithoutTypedKeys(s)
		}
	}
	e.out(j)
	return err.Code
}

// stop carries an error out of the run; RunTool turns it into the error's answer.
type stop struct{ err error }

func check(err error) {
	if err != nil {
		panic(stop{err})
	}
}

func usagef(format string, a ...any) { panic(stop{zbc.Usage(format, a...)}) }

func must[T any](v T, err error) T {
	check(err)
	return v
}

// try runs f and gives back the error that stopped it.
func try(f func()) (err error) {
	defer func() {
		if r := recover(); r != nil {
			s, ok := r.(stop)
			if !ok {
				panic(r)
			}
			err = s.err
		}
	}()
	f()
	return nil
}

// int64Of reads a whole number that fits 64 bits with a sign; digits only, with a minus when minus is set.
func int64Of(s string, minus bool) (int64, bool) {
	if !zbc.DigitsOnly(s, minus) {
		return 0, false
	}
	n, err := strconv.ParseInt(s, 10, 64)
	return n, err == nil
}

func parseArgs(argv []string, e *env) ([]string, *options) {
	o := &options{api: "http://localhost:8080", timeout: 20, rules: map[string]bool{}, opts: map[string]string{}}
	if v := e.getenv("ZBC_API"); v != "" {
		o.api = v
	}
	if n, ok := int64Of(e.getenv("ZBC_TIMEOUT"), false); ok && n > 0 && n <= timeoutMost { // anything else is not used, without a word
		o.timeout = int(n)
	}
	var positional []string
	var escrow *escrowTerms
	terms := func() *escrowTerms {
		if escrow == nil {
			escrow = &escrowTerms{}
		}
		return escrow
	}
	for i := 0; i < len(argv); i++ {
		a := argv[i]
		need := func(what string) string {
			if i+1 >= len(argv) {
				usagef("%s requires a value%s", a, what)
			}
			i++
			return argv[i]
		}
		integer := func(s, what, name string) int64 {
			n, ok := int64Of(s, true)
			if !ok {
				usagef("%s", what)
			}
			if strings.HasPrefix(s, "-") { // no number is negative (cli-contract.md 1)
				if name == "" {
					name = a
				}
				usagef("%s must not be negative, got: %s", name, s)
			}
			return n
		}
		switch {
		case a == "-v" || a == "--verbose":
			o.verbose = true
		case a == "--json":
			o.verbose = false
		case a == "--json-input":
			o.jsonInput = true
		case a == "--encrypt":
			o.encrypt = true
		case a == "--hex":
			o.hex = true
		case a == "--offline":
			o.offline = true
		case a == "-h" || a == "--help":
			o.help = true
		case a == "--message":
			v := need("")
			o.message = &v
		case a == "--fee":
			n := integer(need(""), "--fee must be a whole number of atomic units", "")
			o.fee = &n
		case a == "--api":
			o.api, o.apiGiven = need(""), true
		case a == "--timeout" || a == "--timeout-seconds":
			v := need(" (seconds)")
			if !zbc.DigitsOnly(v, false) {
				usagef("%s must be a whole number of seconds", a)
			}
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n > timeoutMost {
				usagef("%s (seconds) is out of range (at most %d), got: %s", a, timeoutMost, v)
			}
			if n <= 0 {
				usagef("%s must be > 0", a)
			}
			o.timeout = int(n)
		case a == "--genesis":
			o.genesis = need("")
		case a == "--chain":
			o.chain = need("")
		case a == "--token":
			v := need("")
			o.token = &v
		case a == "--rule":
			name, state, _ := strings.Cut(need(" (<name>=on|off)"), "=")
			if name == "" || (state != "on" && state != "off") {
				usagef("--rule takes <name>=on or <name>=off")
			}
			if _, twice := o.rules[name]; twice {
				usagef("--rule %s is given twice", name)
			}
			o.rules[name] = state == "on"
		case slices.Contains(commandFlags, a):
			o.opts[a] = ""
		case slices.Contains(commandOptions, a):
			o.opts[a] = need("")
		case a == "--timestamp":
			n := integer(need(" (Unix seconds)"), "--timestamp must be a whole number of Unix seconds", "--timestamp (Unix seconds)")
			if n <= 0 {
				usagef("--timestamp must be > 0")
			}
			o.timestamp = &n
		case a == "--escrow-approver":
			v := need("")
			terms().approver, terms().hasApprover = v, true
		case a == "--escrow-commission":
			terms().commission = integer(need(""), "--escrow-commission must be a whole number of atomic units", "")
		case a == "--escrow-timeout":
			terms().timeout = integer(need(""), "--escrow-timeout must be a Unix timestamp in seconds", "--escrow-timeout (a Unix timestamp in seconds)")
		case a == "--escrow-instruction":
			terms().instruction = need("")
		case len(a) > 1 && a[0] == '-' && !(a[1] >= '0' && a[1] <= '9') && a[1] != '.':
			usagef("Unknown option: %s", a)
		default:
			positional = append(positional, a)
		}
	}
	if o.offline && o.genesis == "" && e.getenv("ZOOBC_GENESIS_HASH") == "" {
		usagef(offlineNeedsGenesis)
	}
	if escrow != nil {
		checkEscrow(escrow)
		o.escrow = escrow
	}
	return positional, o
}

func checkEscrow(t *escrowTerms) {
	if t.approver == "" {
		usagef("Escrow requires --escrow-approver")
	}
	if _, err := zbc.ParseAccount(t.approver, "", "approver"); err != nil {
		if zbc.IsNodeAccountError(err) {
			usagef("%s", err.Error())
		}
		usagef("invalid escrow approver: %v", err)
	}
	if t.timeout <= 0 {
		usagef("Escrow requires --escrow-timeout > 0")
	}
	if t.commission < 0 {
		usagef("Escrow commission cannot be negative")
	}
}

// whole is a whole number of --json-input: a JSON integer, or a text of digits only. Never negative (cli-contract.md 7);
// no sign, no space, no fraction, no exponent, and no true or null read as a number.
func whole(value any, field string) int64 {
	var s string
	switch t := value.(type) {
	case json.Number:
		if !zbc.DigitsOnly(string(t), true) { // a fraction or an exponent
			usagef("%s must be a whole number (a JSON integer or a text of digits), got: %s", field, string(t))
		}
		s = string(t)
		if s == "-0" {
			s = "0"
		}
	case string:
		s = t
	default:
		usagef("%s must be a whole number (a JSON integer or a text of digits), got: %s", field, said(value))
	}
	if strings.HasPrefix(s, "-") && zbc.DigitsOnly(s[1:], false) {
		usagef("%s must not be negative, got: %s", field, s)
	}
	n, ok := int64Of(s, false)
	if !ok {
		usagef("%s must be a whole number (a JSON integer or a text of digits), got: %s", field, zbc.Shown(s))
	}
	return n
}

// members are the names of a JSON object in the order they are written (each once), and what stands behind each (of
// two of a name the last, as the reader of the whole text has it).
func members(raw []byte) (names []string, values map[string]json.RawMessage) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	values = map[string]json.RawMessage{}
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, values
	}
	for dec.More() {
		t, err := dec.Token()
		name, isName := t.(string)
		var value json.RawMessage
		if err != nil || !isName || dec.Decode(&value) != nil {
			break
		}
		if _, twice := values[name]; !twice {
			names = append(names, name)
		}
		values[name] = value
	}
	return names, values
}

// said is a JSON value as a refusal names it: its kind, or the JSON of a number, true, false or null.
func said(v any) string {
	switch t := v.(type) {
	case map[string]any:
		return "an object"
	case []any:
		return "a list"
	case string:
		return "a text"
	case json.Number:
		return string(t)
	}
	return zbc.JSONText(v)
}

// wholeOf64 is a JSON number that is a whole number from -2^63 to 2^64 - 1, with every digit: no fraction, no exponent.
func wholeOf64(v any) (*big.Int, bool) {
	t, isNumber := v.(json.Number)
	if !isNumber || !zbc.DigitsOnly(string(t), true) {
		return nil, false
	}
	n, ok := new(big.Int).SetString(string(t), 10)
	if !ok || n.Cmp(new(big.Int).Lsh(big.NewInt(-1), 63)) < 0 || n.BitLen() > 64 {
		return nil, false
	}
	return n, true
}

// paramText is a parameter of --json-input as the text the command line would give: a text, or the digits of a number.
func paramText(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	if n, ok := wholeOf64(v); ok {
		return n.String()
	}
	return zbc.JSONText(v)
}

// checkJSON: every member of the object of --json-input is read or refused, never passed over (cli-contract.md 1). A
// payment whose "escrow" is a text must not go out without its escrow, nor what says "offline": "true" to a node. The
// kinds are looked at on the parsed JSON itself, in the order the members are written, before anything becomes a text.
func checkJSON(raw []byte, j map[string]any, params []zbc.ParamDef) {
	fault := func(name, what string, v any) {
		usagef("%s must be %s, got: %s", name, what, said(v))
	}
	names, written := members(raw)
	for _, name := range names {
		v := j[name]
		_, isText := v.(string)
		_, isBool := v.(bool)
		switch {
		case slices.ContainsFunc(params, func(p zbc.ParamDef) bool { return p.Name == name }):
			if _, isWhole := wholeOf64(v); !isText && !isWhole {
				fault(name, "a whole number or a text (in quotes)", v)
			}
		case name == "offline" || name == "hex" || name == "verbose":
			if !isBool {
				fault(name, "true or false", v)
			}
		case name == "api_url" || name == "message":
			if !isText {
				fault(name, "a text (in quotes)", v)
			}
		case name == "escrow":
			terms, isObject := v.(map[string]any)
			if !isObject {
				fault(name, "an object with approver, commission, timeout and instruction", v)
			}
			parts, _ := members(written[name])
			for _, part := range parts {
				if !slices.Contains([]string{"approver", "commission", "timeout", "instruction"}, part) {
					usagef("unknown field in the JSON: escrow.%s", part)
				}
				if _, isText := terms[part].(string); !isText && (part == "approver" || part == "instruction") {
					fault("escrow."+part, "a text (in quotes)", terms[part])
				}
			}
		case name != "fee" && name != "timeout_seconds" && name != "timestamp":
			usagef("unknown field in the JSON: %s (an option such as --encrypt, --chain or --genesis is typed on the command line)", name)
		}
	}
}

// noteSaid: what the JSON says counts as typed, not only how it is written: "\u0063" in the middle of a key is the
// character c (cli-contract.md 4). Every name and every text of it.
func noteSaid(v any) {
	switch t := v.(type) {
	case string:
		zbc.NoteTyped(t)
	case map[string]any:
		for name, x := range t {
			zbc.NoteTyped(name)
			noteSaid(x)
		}
	case []any:
		for _, x := range t {
			noteSaid(x)
		}
	}
}

// orDefault: an empty text in the place of a parameter that has a default is the default (cli-contract.md 1). One with
// min_bytes is never read so: a multisig's empty nonce would be the nonce 0, another account's.
func orDefault(p zbc.ParamDef, value string) string {
	if value == "" && p.Default != "" && p.MinBytes == nil {
		return p.Default
	}
	return value
}

func isPlaceholder(s string) bool { return s == "-" || s == "@env" || s == "env:ZBC_KEY" }

const newKeyNotNamed = "ZBC_NEW_NODE_KEY is set, but the command names no new key: give @env to change the node's key, " +
	"or unset the variable to change the stake only"

const shownIfTyped = "a key typed at this terminal would be shown on the screen (this program cannot hide it on this system), " +
	"so none is read from it: give the key through its variable or a pipe"

// readLine is one line of standard input, without its end; a secret typed at a terminal is not shown, and where that
// cannot be had it is not read from a terminal.
func (e *env) readLine(prompt string, secret bool) string {
	if e.isTTY {
		if secret && !canHideTyping {
			usagef(shownIfTyped)
		}
		fmt.Fprint(e.stderr, prompt)
		if secret {
			if f, ok := e.stdin.(*os.File); ok {
				// An interrupt at the prompt must not leave the user's terminal showing nothing of what is typed: the watch
				// begins before the echo goes off and ends after it is back.
				var mu sync.Mutex
				restore, back := func() {}, false
				shown := func() {
					if !back {
						back = true
						restore()
						fmt.Fprintln(e.stderr)
					}
				}
				over := untilInterrupted(func() {
					mu.Lock() // and kept: the run ends here, and the echo must not go off again
					shown()
				})
				mu.Lock()
				restore = echoOff(f)
				mu.Unlock()
				defer func() {
					mu.Lock()
					shown()
					mu.Unlock()
					over()
				}()
			}
		}
	}
	line, _ := e.in.ReadString('\n')
	return strings.TrimSpace(line)
}

// readSecrets reads the private keys besides the sender's: '-' is one line of standard input, '@env' or nothing the
// variable the description names (cli-contract.md 1), but for update-node's new key, which has to be named. So no key
// has to stand on the command line, where every user of the machine can read it.
func readSecrets(params []zbc.ParamDef, values map[string]string, e *env) {
	for _, p := range params {
		if p.Name == "sender_privkey" || (p.Kind != "privkey" && p.Env == "") {
			continue
		}
		name, v := p.Name, values[p.Name]
		switch {
		case v == "-":
			if v = e.readLine(p.Help+": ", true); v == "" {
				usagef("%s is '-' but nothing was read from standard input", name)
			}
		case v == "@env":
			v = ""
			if p.Env != "" {
				v = e.getenv(p.Env)
			}
			if v == "" {
				if p.Env != "" {
					usagef("%s is @env but %s is not set", name, p.Env)
				}
				usagef("%s is @env but no variable holds it: pass - and give it on standard input", name)
			}
		case v == "" && name == "new_node_privkey": // a variable left in the environment must not make a stake update a key change
			if p.Env != "" && e.getenv(p.Env) != "" {
				usagef(newKeyNotNamed)
			}
		case v == "" && p.Env != "":
			if v = e.getenv(p.Env); v == "" && p.Required {
				usagef("%s is required: set %s, pass - to give it on standard input, or use --json-input", name, p.Env)
			}
		}
		values[name] = v
	}
}

func resolveParams(params []zbc.ParamDef, positional []string, o *options, e *env) map[string]string {
	values := map[string]string{}
	keyIsFirst := len(params) > 0 && params[0].Name == "sender_privkey"
	envKey := ""
	if keyIsFirst {
		envKey = e.getenv("ZBC_KEY")
	}
	if o.jsonInput {
		raw, _ := io.ReadAll(e.in)
		text := strings.TrimSpace(string(raw))
		zbc.NoteTyped(text)
		if text == "" {
			usagef("No JSON input received on stdin")
		}
		parsed, ok := zbc.ParseJSON([]byte(text))
		j, isObject := parsed.(map[string]any)
		if !ok || !isObject {
			usagef("Invalid JSON input")
		}
		noteSaid(parsed)
		checkJSON([]byte(text), j, params)
		named := func(name string) bool {
			return slices.ContainsFunc(params, func(p zbc.ParamDef) bool { return p.Name == name })
		}
		for _, p := range params {
			if v, ok := j[p.Name]; ok {
				values[p.Name] = orDefault(p, paramText(v))
				o.tokenToo = o.tokenToo || (p.Name == "token_id" && v != "")
			} else if p.Default != "" {
				values[p.Name] = p.Default
			} else if p.Name == "sender_privkey" && envKey != "" {
				values[p.Name] = envKey
			} else if p.Required && !(p.Env != "" && e.getenv(p.Env) != "") {
				usagef("Missing required field: %s", p.Name)
			} else {
				values[p.Name] = ""
			}
			if keyIsFirst && p.Name == "sender_privkey" && isPlaceholder(values[p.Name]) {
				if envKey == "" {
					usagef("sender_privkey is '-' but ZBC_KEY is not set")
				}
				values[p.Name] = envKey
			}
		}
		if v, ok := j["fee"]; ok && !named("fee") {
			n := whole(v, "fee")
			o.fee = &n
		}
		if v, ok := j["timeout_seconds"]; ok && !named("timeout_seconds") {
			n := whole(v, "timeout_seconds")
			if n <= 0 || n > timeoutMost {
				usagef("timeout_seconds must be 1 .. %d", timeoutMost)
			}
			o.timeout = int(n)
		}
		if v, ok := j["timestamp"]; ok && !named("timestamp") {
			n := whole(v, "timestamp")
			if n <= 0 {
				usagef("timestamp must be > 0")
			}
			o.timestamp = &n
		}
		// a parameter of the same name is that parameter (sign-message's message); what was typed is never taken back
		if !named("offline") && j["offline"] == true {
			o.offline = true
		}
		if !named("hex") && j["hex"] == true {
			o.hex = true
		}
		if !named("verbose") && j["verbose"] == true {
			o.verbose = true
		}
		if s, ok := j["api_url"].(string); ok && !named("api_url") {
			o.api = s
		}
		if s, ok := j["message"].(string); ok && !named("message") {
			o.message = &s
		}
		if em, ok := j["escrow"].(map[string]any); ok && !named("escrow") {
			t := &escrowTerms{}
			if v, has := em["commission"]; has {
				t.commission = whole(v, "escrow.commission")
			}
			if v, has := em["timeout"]; has {
				t.timeout = whole(v, "escrow.timeout")
			}
			t.approver, _ = em["approver"].(string)
			t.instruction, _ = em["instruction"].(string)
			checkEscrow(t)
			o.escrow = t
		}
		if o.offline && o.genesis == "" && e.getenv("ZOOBC_GENESIS_HASH") == "" {
			usagef(offlineNeedsGenesis)
		}
		readSecrets(params, values, e)
		return values
	}
	if len(positional) == 0 && e.isTTY && o.verbose {
		for _, p := range params {
			def := ""
			if p.Default != "" {
				def = " [" + p.Default + "]"
			}
			v := e.readLine(fmt.Sprintf("  %s%s: ", p.Help, def), p.Kind == "privkey" || p.Kind == "voucher")
			if v == "" {
				v = p.Default
			}
			if p.Name == "sender_privkey" && (v == "" || isPlaceholder(v)) {
				v = envKey
			}
			if p.Required && v == "" {
				usagef("Missing required argument: %s", p.Name)
			}
			values[p.Name] = v
		}
		return values
	}
	pos := append([]string{}, positional...)
	if keyIsFirst {
		required := 0
		for _, p := range params {
			if p.Required && p.Default == "" {
				required++
			}
		}
		if len(pos) > 0 && isPlaceholder(pos[0]) {
			if envKey == "" {
				usagef("key argument is '-' but ZBC_KEY is not set")
			}
			pos[0] = envKey
		} else if envKey != "" && len(pos)+1 == required {
			if len(pos) > 0 && (zbc.IsHex(pos[0], 64) || zbc.IsNodeKeyText(pos[0])) {
				usagef(keyGivenTwice)
			}
			pos = append([]string{envKey}, pos...)
		}
	}
	for i, p := range params {
		switch {
		case i < len(pos):
			values[p.Name] = orDefault(p, pos[i])
			o.tokenToo = o.tokenToo || (p.Name == "token_id" && pos[i] != "")
			if p.Kind == "voucher" && pos[i] != "" && pos[i] != "-" && pos[i] != "@env" {
				usagef(voucherOnTheCommandLine)
			}
		case p.Default != "":
			values[p.Name] = p.Default
		case p.Required:
			hint := ""
			if i == 0 && keyIsFirst {
				hint = " (pass it, or set ZBC_KEY)"
			}
			usagef("Missing required argument: %s%s", p.Name, hint)
		default:
			values[p.Name] = ""
		}
	}
	var extra []string
	if len(pos) > len(params) {
		extra = pos[len(params):]
	}
	if len(extra) > 2 {
		usagef("Unexpected extra argument %s: this command takes %d arguments, then optionally [fee] [api_url]", zbc.Shown(extra[2]), len(params))
	}
	if len(extra) > 0 && o.fee != nil {
		usagef("The fee is given twice (--fee and the positional %s); give it once. If that value was meant as another field, this command "+
			"does not take it.", zbc.Shown(extra[0]))
	}
	if len(extra) > 1 && o.apiGiven {
		usagef("The node URL is given twice (--api and the positional %s); give it once.", zbc.Shown(extra[1]))
	}
	if len(extra) > 0 {
		n, ok := int64Of(extra[0], false) // a negative one too
		if !ok {
			usagef("Fee must be a whole number of atomic units, got %s. The API endpoint is passed with --api URL, not as a positional argument.", zbc.Shown(extra[0]))
		}
		o.fee = &n
	}
	if len(extra) > 1 {
		o.api = extra[1]
	}
	readSecrets(params, values, e)
	return values
}

func commandOf(cmd string) (desc string, params []zbc.ParamDef, txType uint32, ok bool) {
	if m, ok := messageCommands[cmd]; ok {
		return m.desc, m.params, 0, true
	}
	if h, ok := zbc.HelperByName[cmd]; ok {
		return h.Description, h.Params, 0, true
	}
	if d, ok := zbc.CommandByName[cmd]; ok {
		return d.Description, d.Params, d.Type, true
	}
	return "", nil, 0, false
}

func printList(e *env) {
	type entry struct{ cmd, desc string }
	var all []entry
	for _, c := range zbc.Commands {
		all = append(all, entry{c.Command, c.Description})
	}
	for k, v := range messageCommands {
		all = append(all, entry{k, v.desc})
	}
	for _, h := range zbc.Helpers {
		all = append(all, entry{h.Command, h.Description})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].cmd < all[j].cmd })
	groups := map[string][]string{}
	for _, x := range all {
		g := category[x.cmd]
		if g == "" {
			g = "other"
		}
		groups[g] = append(groups[g], fmt.Sprintf("  %-26s%s", x.cmd, x.desc))
	}
	fmt.Fprintf(e.stdout, "ZooBC unified transaction CLI — %d commands.\n  Default: JSON in, JSON out.   --verbose: prompt each field + text output.\n"+
		"  echo '{...}' | zbc-cli <cmd> --json-input     zbc-cli help <cmd>  (fields for one tx)\n\n", len(all))
	for _, g := range []string{"value", "tokens", "exchange", "apps", "storage", "account", "node", "gateway", "governance", "keys", "other"} {
		if lines, ok := groups[g]; ok {
			fmt.Fprintf(e.stdout, "[%s]\n%s\n\n", g, strings.Join(lines, "\n"))
		}
	}
	fmt.Fprint(e.stdout, "First param is the sender private key (or set ZBC_KEY and omit it / pass '-'); verify-message takes an address.\n"+
		"`zbc-cli help <cmd>` shows a command's JSON fields; `zbc-cli <cmd> --help` the options, env vars and exit codes.\n")
}

func printHelp(cmd string, e *env) int {
	desc, params, txType, ok := commandOf(cmd)
	if !ok {
		fmt.Fprintf(e.stderr, "Unknown command: %s (try `zbc-cli list`)\n", zbc.WithoutTypedKeys(cmd))
		return zbc.ExitUsage
	}
	fmt.Fprintf(e.stdout, "%s — %s  (tx type %d)\nJSON fields (default: JSON in/out; --json-input reads them on stdin; positional order matches):\n", cmd, desc, txType)
	var sample []string
	for _, p := range params {
		req := "(optional) "
		if p.Required {
			req = "(required) "
		}
		def, value := "", "..."
		if p.Default != "" {
			def, value = "  [default: "+p.Default+"]", p.Default
		}
		fmt.Fprintf(e.stdout, "  %-18s%s%s%s\n", p.Name, req, p.Help, def)
		sample = append(sample, zbc.JSONText(p.Name)+": "+zbc.JSONText(value))
	}
	fmt.Fprintf(e.stdout, "Sample: {%s}\nRun with --verbose to be prompted for each field and get human-readable output.\n", strings.Join(sample, ", "))
	return 0
}

const usageText = `Options:
  -v, --verbose         Verbose output (default is JSON)
  --json-input          Read parameters from JSON on stdin
  --chain <name>        Read the recipient as this chain: zbc, btc, eth, sol, dot, ada, xrp, trx, xtz
  --message <text>      Optional transaction message
  --encrypt             Encrypt --message to the recipient (ZBC only)
  --genesis <hex|v1>    Sign for this chain (its genesis block hash) without asking the node; 'v1' = legacy unbound digest (transactions only: sign-message needs the hash). Default: ask --api.
  --escrow-approver <addr>   Escrow approver address
  --escrow-commission <n>    Escrow commission (atomic units)
  --escrow-timeout <n>       Escrow timeout as a FUTURE Unix timestamp (seconds)
  --escrow-instruction <s>   Escrow instruction
  --fee <n>             Transaction fee (default: 5000000 = 0.05 ZBC, or what the node says a long transaction costs; 0 for a node's typed key)
  --api <url>           API endpoint (default: $ZBC_API, else http://localhost:8080)
  --timeout <s>         Bound for each wait on the node, seconds: to connect, to send, for the next part of
                        its answer, 1 to 86400 (default: $ZBC_TIMEOUT, else 20; also --timeout-seconds). It is no bound for
                        the whole command, which makes several calls: the chain's identity, the price when no
                        --fee is given, the transaction itself. An answer is read up to 4 MiB.
  --hex                 sign-message/verify-message: the message is hex bytes, not text
  --offline             Build, sign and hash, print unsigned_bytes, digest, signature, transaction_bytes and transaction_hash, exit 0 without submitting. Needs --genesis.
  --timestamp <n>       Transaction timestamp, Unix seconds (default: now)

Environment:
  ZBC_KEY               Sender private key (64 hex), used when the key argument is omitted or '-'
  ZBC_NODE_KEY          A node's private key, for a node_privkey given as '@env' (ZBC_NEW_NODE_KEY: new_node_privkey, only as '@env')
  ZBC_REGISTERED_KEY    The gateway's or relay's private key, for a gateway_privkey or relay_privkey given as '@env' or left out
                        ('-' reads any private key but the sender's from standard input, one line each)
  ZBC_API, ZBC_TIMEOUT  Defaults for --api and --timeout
  ZOOBC_GENESIS_HASH    Default for --genesis

Exit codes:
  0 ok  1 internal  2 usage  3 node unreachable  4 insufficient balance  5 fee too low
  6 rejected by node  7 not found  8 timeout  9 node busy (5xx)  10 signature invalid
  JSON errors carry the same code as "exit_code" and its name as "error_class".
`

func printUsage(cmd string, params []zbc.ParamDef, e *env) {
	var args strings.Builder
	var list []string
	for _, p := range params {
		if p.Required {
			args.WriteString(" <" + p.Name + ">")
		} else {
			args.WriteString(" [" + p.Name + "]")
		}
		list = append(list, fmt.Sprintf("  %-22s%s", p.Name, p.Help))
	}
	fmt.Fprintf(e.stdout, "zbc-cli %s\n\nUsage:\n  zbc-cli %s [options]%s [fee] [api_url]\n\n%s\nParameters:\n%s\n", cmd, cmd, args.String(), usageText, strings.Join(list, "\n"))
}

func messageBytes(text string, hexIn bool) []byte {
	if !hexIn {
		return []byte(text)
	}
	if !zbc.IsHex(text, 0) {
		usagef("--hex message is not valid hex")
	}
	b, _ := hex.DecodeString(text)
	return b
}

func runSignMessage(v map[string]string, o *options, e *env) int {
	kp, err := zbc.KeyPairFromHex(v["sender_privkey"])
	if err != nil || !zbc.IsHex(v["sender_privkey"], 64) {
		usagef("Private key must be 64 hex characters (32 bytes)")
	}
	msg := messageBytes(v["message"], o.hex)
	// ZBC-MSG-v2 binds the signature to one chain: the genesis comes from a node or --genesis, as for transactions.
	ctx := signingContext(o, zbc.NewClient(o.api, o.timeout), e)
	if len(ctx.GenesisHash) != 32 {
		usagef("ZBC-MSG-v2 binds the signature to one chain: it needs the chain's genesis (a node, or --genesis <hex>)")
	}
	s := must(zbc.SignMessage(kp, msg, ctx.GenesisHash))
	if o.verbose {
		fmt.Fprintf(e.stdout, "Address:   %s\nDigest:    %s\nSignature: %s\n", s.Address, s.Digest, s.Signature)
		return 0
	}
	out := map[string]any{"success": true, "scheme": s.Scheme, "genesis_hash": s.GenesisHash, "address": s.Address, "public_key": s.PublicKey, "message_hex": s.MessageHex, "digest": s.Digest, "signature": s.Signature}
	if !o.hex {
		out["message"] = v["message"]
	}
	e.out(out)
	return 0
}

func runDecryptMessage(v map[string]string, o *options, e *env) int {
	kp, err := zbc.KeyPairFromHex(v["sender_privkey"])
	if err != nil || !zbc.IsHex(v["sender_privkey"], 64) {
		usagef("Private key must be 64 hex characters (32 bytes)")
	}
	if !zbc.IsHex(v["message_hex"], 0) {
		usagef("message_hex must be hex")
	}
	field, _ := hex.DecodeString(v["message_hex"])
	if !zbc.IsSealed(field) {
		usagef("message is not encrypted (no ZBE1 prefix)")
	}
	plaintext, ok := zbc.OpenSealed(field, kp.Seed)
	if !ok {
		check(&zbc.ToolError{Code: zbc.ExitVerifyFailed, Message: "decryption failed: the key does not open this message, or it is corrupted"})
	}
	text := strings.ToValidUTF8(string(plaintext), "\uFFFD")
	if o.verbose {
		fmt.Fprintf(e.stdout, "%s\n", text)
		return 0
	}
	e.out(map[string]any{"success": true, "recipient": kp.Address(), "message": text, "message_hex": hex.EncodeToString(plaintext)})
	return 0
}

func runVerifyMessage(v map[string]string, o *options, e *env) int {
	pub := zbc.PublicKeyOfAddress(v["address"])
	if pub == nil {
		usagef("address must be a ZBC_ account (Ed25519) address")
	}
	msg := messageBytes(v["message"], o.hex)
	if !zbc.IsHex(v["signature"], 0) {
		usagef("signature must be hex")
	}
	if len(v["signature"]) != 128 {
		usagef("signature must be 64 bytes (128 hex characters)")
	}
	sig, _ := hex.DecodeString(v["signature"])
	// v2 first (needs the chain genesis: a node, or --genesis <hex>); v1 only until its sunset.
	var genesis []byte
	_ = try(func() { genesis = signingContext(o, zbc.NewClient(o.api, o.timeout), e).GenesisHash }) // no genesis known: only the v1 fallback can verify
	r := zbc.VerifyMessageAny(v["address"], msg, sig, genesis, time.Now().Unix())
	address := zbc.MustEncodeZbcAddress(pub, "ZBC")
	code, word := zbc.ExitOK, "VALID"
	if !r.Valid {
		code, word = zbc.ExitVerifyFailed, "INVALID"
	}
	if o.verbose {
		fmt.Fprintf(e.stdout, "%s signature for %s\n", word, address)
		return code
	}
	e.out(map[string]any{"success": true, "valid": r.Valid, "scheme": r.Scheme, "address": address,
		"digest": hex.EncodeToString(r.Digest), "exit_code": code, "error_class": zbc.ErrorClass(code)})
	return code
}

func signingContext(o *options, c *zbc.Client, e *env) zbc.SigningContext {
	g := o.genesis
	if g == "" {
		g = e.getenv("ZOOBC_GENESIS_HASH")
	}
	if g != "" {
		ctx, err := zbc.SigningContextOf(g)
		if err != nil {
			usagef("%v", err)
		}
		return ctx
	}
	ctx, err := c.SigningRule()
	if err != nil {
		te := zbc.AsToolError(err)
		_, answered := te.Extra["http_code"]
		// it answered, and is no node of a chain: the words are its own; an answer's status is named in its own words
		if te.Kind == "" && (te.Code == zbc.ExitNodeUnreachable || te.Code == zbc.ExitTimeout) && !answered {
			verb := "cannot read"
			if te.Code == zbc.ExitTimeout {
				verb = "timed out reading"
			}
			check(&zbc.ToolError{Code: te.Code, Message: fmt.Sprintf("%s /api/v1/node/info from %s to learn which chain to sign for; pass --genesis <hex> to sign for a known chain", verb, o.api)})
		}
		check(te)
	}
	return ctx
}

// checkCommandOptions refuses a command option the command does not take, and a rule stated as off (cli-contract.md 9).
func checkCommandOptions(def *zbc.TxDef, o *options) {
	for _, name := range sortedKeys(o.opts) {
		if !slices.Contains(def.Options, name[2:]) {
			usagef("%s does not apply to %s", name, def.Command)
		}
	}
	if o.message != nil && *o.message != "" && !slices.Contains(def.Options, "message") {
		usagef("%s carries no message", def.Command)
	}
	for _, name := range def.Rules {
		if on, given := o.rules[name]; given && !on {
			usagef(ruleOff, name, name)
		}
	}
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// checkChain refuses what is wrong for the kind of node keys the chain has; a command that signs for a node asks, unless
// --genesis or --offline says not to. ZOOBC_GENESIS_HASH alone names the chain to sign for and does not stop the
// question (node-keys.md 7).
func checkChain(def *zbc.TxDef, v map[string]string, o *options, c *zbc.Client, ctx zbc.SigningContext, e *env) {
	if o.genesis != "" || o.offline || !zbc.IsNodeCommand(def.Command) {
		return
	}
	known := ctx.TypedNodeKeys
	if e.getenv("ZOOBC_GENESIS_HASH") != "" { // the chain to sign for came from the environment: node/info was not read yet
		known = zbc.TypedNodeKeys(must(c.NodeInfo()), nil)
	}
	if known == nil {
		if fp := c.FeeParams(); fp != nil {
			known = zbc.TypedNodeKeys(nil, fp)
		}
	}
	if known == nil {
		check(&zbc.ToolError{Code: zbc.ExitNodeUnreachable, Message: fmt.Sprintf("cannot read /api/v1/blockchain/fee-params from %s to learn how this chain names a node's key; pass --genesis <hex> to sign for a known chain", o.api)})
	}
	check(zbc.CheckLayout(def, v, known))
}

// senderOf is the signing key pair; a typed node key makes it the node's own account, which pays no fee and takes no
// escrow. It settles o.fee.
func senderOf(def *zbc.TxDef, v map[string]string, o *options) (zbc.KeyPair, int64) {
	text := v[def.SenderKey]
	o.feeGiven = o.fee != nil
	fee := int64(defaultFee)
	if o.fee != nil {
		fee = *o.fee
	}
	if !zbc.IsDutyCommand(def.Command) || !zbc.IsNodeKeyText(text) {
		kp, err := zbc.KeyPairFromHex(text)
		if err != nil {
			usagef("%v", err)
		}
		return kp, fee
	}
	kp, err := zbc.NodeKeyPairFromText(text)
	if err != nil {
		usagef("%s: %v", def.SenderKey, err)
	}
	if o.escrow != nil {
		usagef("a node's own account cannot send an escrow")
	}
	if zbc.IsPaidByTheNode(def.Command) {
		return kp, fee
	}
	if o.fee != nil && *o.fee != 0 {
		usagef("a node's own account pays nothing: leave the fee out (0)")
	}
	return kp, 0
}

// The question what a transaction costs (api.md 3c).
const (
	feeDoubtBytes                = 256       // body, message and escrow part above this may well cost more than the default fee
	feeCeiling                   = 500000000 // 5 ZBC: the most that is paid because a node says so
	typeSendZBC                  = 1
	typeAttestEvent              = 17
	typeScheduledTransfer        = 29
	transactionExpirationSeconds = 3600     // a block can carry a transaction for an hour after its timestamp
	innerFee                     = 10000000 // 0.1 ZBC: the least a multisig's inner payment is signed with when its fee is left empty
)

const lastCalendarSecond = 253402300799 // 9999-12-31 23:59:59 UTC, the last time this tool writes as a date

// runner is what one command works with.
type runner struct {
	o      *options
	e      *env
	client *zbc.Client
	ctx    zbc.SigningContext
	fee    int64 // the fee given, or the default (0 for a node's duty)
	// beforeSigning, when set, is called once, after the last question to the node and before the signature is made
	beforeSigning func()
}

// feeOfSize is the default fee, raised to what the node says the transaction costs at least (api.md 3c). A fee the
// caller gave, and a duty's 0, are never changed. Without an answer the default stays, and standard error says so where
// it may well be too little: a long transaction, a schedule of several fires, a node's own that pays. An error above
// the ceiling, before anything is signed.
func (r *runner) feeOfSize(sender zbc.KeyPair, built zbc.Built, message []byte, timestamp, fee int64, actions int) int64 {
	o := r.o
	if o.feeGiven || fee <= 0 {
		return fee
	}
	_, ofNode := sender.NodeKey()
	body := built.Body
	fires := uint32(0)
	if built.Type == typeScheduledTransfer && len(body) >= 28 { // after three 8-byte fields
		fires = binary.LittleEndian.Uint32(body[24:28])
	}
	size := len(body) + len(message)
	var escrowBytes, approver []byte
	if built.Escrow != nil {
		escrowBytes = escrowPart(built.Escrow)
		approver, _ = built.Escrow.ApproverAccount()
		size += len(escrowBytes)
	}
	doubtful := size > feeDoubtBytes || fires > 1 || ofNode
	query := fmt.Sprintf("type=%d&body_length=%d&message_length=%d", built.Type, len(body), len(message))
	if built.Type == typeAttestEvent || ofNode {
		query += "&sender=" + hex.EncodeToString(sender.AccountBytes()) // who sends decides whether it pays
	}
	if built.Type == typeScheduledTransfer {
		if fires != 0 {
			query += fmt.Sprintf("&fires=%d", fires) // the node prices a schedule once per fire
		}
	}
	if built.Type == zbc.TypeSetBlockLines {
		query += "&body=" + hex.EncodeToString(body) // its price is that of its lines
	}
	if actions != 0 {
		query += fmt.Sprintf("&actions=%d", actions)
	}
	if built.Escrow != nil {
		kind := "single"
		if built.Escrow.EscrowRequestID != 0 {
			kind = "request"
		}
		query += fmt.Sprintf("&escrow=1&escrow_instruction_length=%d&escrow_lock_seconds=%d&escrow_approver_length=%d&escrow_kind=%s",
			len(built.Escrow.Instruction), max(0, built.Escrow.Timeout-timestamp), len(approver), kind)
	}
	var asked uint64
	answered := false
	if !o.offline {
		asked, answered = r.client.EstimateFee(query)
	}
	if !answered {
		if doubtful {
			why := "the node did not name one"
			if o.offline {
				why = "no node is asked (--offline)"
			}
			fmt.Fprintf(r.e.stderr, "fee: %s, so the default of %d atomic units is assumed; this transaction can cost more: give --fee <n>\n", why, fee)
		}
		return fee
	}
	if asked <= uint64(fee) {
		return fee
	}
	if asked > feeCeiling {
		usagef("the node at %s names a fee of %d atomic units for this transaction of %d bytes, above the 5 ZBC this tool pays without being told: "+
			"ask another node, or give --fee if it is meant; nothing was signed", o.api, asked, size)
	}
	fmt.Fprintf(r.e.stderr, "fee: %d atomic units, the minimum the node names for this transaction (the default, %d, is below it)\n", asked, fee)
	return int64(asked)
}

// escrowPart is the escrow block of the envelope; a node's account as the approver, and an approver that is no address,
// are usage errors.
func escrowPart(escrow *zbc.Escrow) []byte {
	b, err := escrow.Bytes()
	if err != nil {
		if zbc.IsNodeAccountError(err) {
			usagef("%s", err.Error())
		}
		usagef("Invalid escrow approver: %v", err)
	}
	return b
}

// innerFeeOf is the fee of the SendZBC inside a multisig when none was typed (api.md 3c): the node's price for it, at
// least innerFee. Every participant signs it, so nobody can raise it afterwards: too little where the voted fee scale
// is high, and the inner payment stays pending for ever. --offline, or no answer: innerFee, and standard error says
// that it is assumed. An error above the ceiling, before anything is signed.
func (r *runner) innerFeeOf() int64 {
	o := r.o
	query := fmt.Sprintf("type=%d&body_length=8&message_length=0", typeSendZBC) // the outer escrow is not its
	var asked uint64
	answered := false
	if !o.offline {
		asked, answered = r.client.EstimateFee(query)
	}
	if !answered {
		why := "no node is asked (--offline)"
		if !o.offline {
			why = "the node at " + zbc.WithoutTypedKeys(o.api) + " did not name one"
		}
		fmt.Fprintf(r.e.stderr, "inner fee: none was given and %s, so %d atomic units (0.1 ZBC) is assumed. This inner transaction can cost more: ask a node "+
			"GET /api/v1/blockchain/estimate-fee?%s and give it as inner_fee.\n", why, innerFee, query)
		return innerFee
	}
	if asked <= innerFee {
		return innerFee
	}
	if asked > feeCeiling {
		usagef("the node at %s names a fee of %d atomic units for this transaction of 8 bytes, above the 5 ZBC this tool pays without being told: "+
			"ask another node, or give the inner fee if it is meant; nothing was signed", o.api, asked)
	}
	fmt.Fprintf(r.e.stderr, "the inner fee: %d atomic units, the minimum the node names for this transaction (the default, %d, is below it)\n", asked, innerFee)
	return int64(asked)
}

// escrowOf is the --escrow-* options as the envelope's escrow block, for whatever command they were given.
func escrowOf(o *options) *zbc.Escrow {
	if o.escrow == nil {
		return nil
	}
	return &zbc.Escrow{Approver: o.escrow.approver, Commission: o.escrow.commission, Timeout: o.escrow.timeout, Instruction: o.escrow.instruction}
}

// messageOf is the bytes of --message; with --encrypt sealed to the recipient's key (signing.md 8).
func messageOf(o *options, recipient []byte) []byte {
	if o.message == nil || *o.message == "" {
		return nil
	}
	message := []byte(*o.message)
	if o.encrypt {
		if len(recipient) != 36 || !bytes.Equal(recipient[:4], []byte{0, 0, 0, 0}) {
			usagef("--encrypt is only supported for ZBC recipients")
		}
		message = must(zbc.Seal(message, recipient[4:], nil))
	}
	return message
}

func merge(into map[string]any, more ...map[string]any) map[string]any {
	for _, m := range more {
		for k, v := range m {
			into[k] = v
		}
	}
	return into
}

// send signs one transaction and, unless --offline, sends it: the exit code and the answer. held is told the outcome
// first (offline, accepted, refused, not_sent, unknown) and may add fields to the answer. ownFee: the fee is the chain's
// own figure for this command (a voucher's, an allowance's) and no price by size replaces it. What stops it before
// anything is signed leaves as an error (check).
func (r *runner) send(sender zbc.KeyPair, built zbc.Built, timestamp int64, common map[string]any, fee int64, actions int, held func(outcome string) map[string]any, ownFee bool) (int, map[string]any) {
	o := r.o
	message := messageOf(o, built.Recipient)
	if built.Escrow != nil {
		escrowPart(built.Escrow)
	}
	if !ownFee {
		fee = r.feeOfSize(sender, built, message, timestamp, fee, actions)
	}
	if r.beforeSigning != nil {
		r.beforeSigning()
		r.beforeSigning = nil
	}
	signed, err := zbc.SignTransaction(zbc.Unsigned{Type: built.Type, Timestamp: timestamp, Sender: sender.AccountBytes(), Recipient: built.Recipient,
		Fee: fee, Body: built.Body, Escrow: built.Escrow, Message: message}, sender, r.ctx)
	if err != nil {
		if zbc.IsNodeAccountError(err) { // a node's account that came from a node's answer or a file
			usagef("%s", err.Error())
		}
		usagef("Invalid escrow approver: %v", err)
	}
	hash, txBytes := hex.EncodeToString(signed.Hash), hex.EncodeToString(signed.Bytes)
	fields := map[string]any{"transaction_hash": hash, "transaction_type": built.Type, "sender_account_address": signed.Payload.SenderAccountAddress,
		"recipient_account_address": signed.Payload.RecipientAccountAddress, "fee": fee, "timestamp": timestamp}
	more := map[string]any{}
	if o.message != nil && *o.message != "" {
		more["message"] = *o.message
	}
	if signed.Payload.Escrow != nil {
		more["escrow"] = signed.Payload.Escrow
	}
	merge(more, common)
	tell := func(outcome string) map[string]any {
		if held == nil {
			return nil
		}
		return held(outcome)
	}
	if o.offline {
		out := merge(map[string]any{"success": true, "offline": true}, fields)
		out["signing_version"] = signed.SigningVersion
		if len(signed.GenesisHash) > 0 {
			out["genesis_hash"] = hex.EncodeToString(signed.GenesisHash)
		}
		merge(out, map[string]any{"unsigned_bytes": hex.EncodeToString(signed.Unsigned), "digest": hex.EncodeToString(signed.Digest),
			"signature": hex.EncodeToString(signed.Signature), "transaction_bytes": txBytes, "payload": signed.Payload}, more, tell("offline"))
		return zbc.ExitOK, out
	}
	reply, err := r.client.Submit(signed.Payload)
	if err != nil {
		te := zbc.AsToolError(err)
		outcome, _ := te.Extra["outcome"].(string)
		if outcome == "" {
			outcome = "unknown"
		}
		// this error leaves in the answer, not through emitError: it names --api, which was typed
		out := (&zbc.ToolError{Code: te.Code, Message: zbc.WithoutTypedKeys(te.Message), Extra: te.Extra}).JSON()
		merge(out, map[string]any{"outcome": outcome, "transaction_hash": hash, "transaction_bytes": txBytes}, common, tell(outcome))
		return te.Code, out
	}
	outcome, code, words := zbc.JudgePost(reply, hash, o.api, r.client.Location)
	if outcome != "accepted" {
		out := (&zbc.ToolError{Code: code, Message: zbc.WithoutTypedKeys(words)}).JSON()
		merge(out, map[string]any{"http_code": reply.Status, "api_response": reply.Answer(), "outcome": outcome, "transaction_hash": hash,
			"transaction_bytes": txBytes}, common, tell(outcome))
		return code, out
	}
	out := merge(map[string]any{"success": true}, fields)
	out["api_response"] = reply.Answer()
	return zbc.ExitOK, merge(out, more, tell("accepted"))
}

func text(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	}
	return fmt.Sprint(v)
}

func (r *runner) printAnswer(command string, code int, out map[string]any) int {
	o, e := r.o, r.e
	switch {
	case !o.verbose:
		e.out(out)
	case code != zbc.ExitOK:
		status := ""
		if n, ok := out["http_code"].(int); ok && n != 0 {
			status = fmt.Sprintf("HTTP %d\n", n)
		}
		fmt.Fprintf(e.stderr, "FAILED: %s (%s)\n%sTransaction hash:  %s\nTransaction bytes: %s\n", text(out["error"]), zbc.ErrorClass(code), status,
			text(out["transaction_hash"]), text(out["transaction_bytes"]))
	case out["offline"] == true:
		g := ""
		if h, ok := out["genesis_hash"].(string); ok && h != "" {
			g = " (genesis " + h + ")"
		}
		payload, _ := json.Marshal(out["payload"])
		fmt.Fprintf(e.stdout, "OFFLINE: transaction built and signed, not submitted\n\nTransaction hash:  %s\nSigning version:   %v%s\nTimestamp:         %v\n"+
			"Unsigned bytes:    %s\nDigest:            %s\nSignature:         %s\nTransaction bytes: %s\nPayload:           %s\n",
			out["transaction_hash"], out["signing_version"], g, out["timestamp"], out["unsigned_bytes"], out["digest"], out["signature"],
			out["transaction_bytes"], payload)
	default:
		fmt.Fprintf(e.stdout, "SUCCESS: %s submitted!\n\nTransaction Hash: %s\n", command, out["transaction_hash"])
	}
	return code
}

var numberKinds = []string{"int64", "uint64", "uint32", "uint8"}

func runTransaction(def *zbc.TxDef, v map[string]string, o *options, e *env) int {
	var typedKeys []string
	if zbc.IsDutyCommand(def.Command) && zbc.IsNodeKeyText(v[def.SenderKey]) {
		typedKeys = append(typedKeys, def.SenderKey)
	}
	if zbc.TypedNodeLayout(def.Command, v) {
		typedKeys = append(typedKeys, "node_privkey", "new_node_privkey") // read as a node's key, proof line or name below
	}
	if def.Command == "queue-attendance" && len(typedKeys) == 0 {
		usagef("node_privkey: a queue attendance is signed by the node's typed key: ed25519:<64 hex characters>")
	}
	for _, p := range def.Params {
		if (p.Name == "recipient" && def.Recipient == "required") || p.Name == "receiver" {
			continue // the envelope's recipient is read below, with --chain
		}
		if slices.Contains(typedKeys, p.Name) {
			continue // read as a node's typed key below
		}
		if v[p.Name] != "" || p.Required || p.MinBytes != nil {
			v[p.Name] = must(zbc.ValidateParam(p, v[p.Name]))
		}
	}
	checkCommandOptions(def, o)
	for k, x := range o.opts { // a command's own options, under their names with the two dashes
		v[k] = x
	}
	timestamp := time.Now().Unix()
	if o.timestamp != nil {
		timestamp = *o.timestamp
	}
	check(zbc.CheckValues(def.Command, v, timestamp))
	r := &runner{o: o, e: e}
	if def.Custom == "voucher_claim" {
		return r.voucherClaim(def, v, timestamp)
	}
	sender, fee := senderOf(def, v, o)
	r.fee = fee
	check(zbc.CheckNodeArgs(def, v, sender))
	var recipient []byte
	extra := map[string]any{}
	if def.Recipient == "required" || strings.HasPrefix(def.Recipient, "from:") { // before anything is asked of the node
		// the envelope's recipient: the parameter `recipient`, read with --chain; or another parameter, read without it
		named, chain := "recipient", o.chain
		if strings.HasPrefix(def.Recipient, "from:") {
			named, chain = def.Recipient[5:], ""
		}
		a, err := zbc.ParseAccount(v[named], chain, named)
		if err != nil {
			if zbc.IsNodeAccountError(err) {
				usagef("%s", err.Error())
			}
			usagef("invalid %s address: %v", named, err)
		}
		recipient = a.Bytes()
		if named == "recipient" {
			extra["recipient"], extra["recipient_type"] = a.Display, a.TypeName()
		}
	}
	files := map[string][]byte{}
	for _, p := range def.Params {
		if p.Kind == "file" {
			b, err := os.ReadFile(v[p.Name])
			if err != nil {
				usagef("cannot read the file %s", v[p.Name])
			}
			files[p.Name] = b
		}
	}
	var actions []zbc.BatchAction
	if def.Custom == "batch" {
		actions = must(zbc.ReadBatch(def.Command, v["file"], files["file"], o.chain))
	}
	if def.Custom == "batch" { // the fee is paid per line, and what is signed is their sum
		most := min(len(actions), zbc.BatchMax[def.Command])
		if fee > 0 && int64(most) > math.MaxInt64/fee {
			usagef("--fee %d for each of the %d lines of a transaction is more than %d, the most a fee can be: nothing was signed", fee, most, int64(math.MaxInt64))
		}
	}
	if o.token != nil {
		if def.Command != "liquid-payment" {
			usagef("--token applies to liquid-payment only")
		}
		token := must(zbc.ParseInteger(*o.token, "int64", "--token"))
		if o.tokenToo && must(zbc.ParseInteger(v["token_id"], "int64", "token_id")) != token {
			usagef("token_id and --token disagree; give it once")
		}
		v["token_id"] = strconv.FormatInt(token, 10)
	}
	client := zbc.NewClient(o.api, o.timeout)
	r.client = client
	if def.Custom == "allowance_reply" && o.offline {
		usagef("allowance-reply asks the node for the allowance; it does not run --offline")
	}
	ctx := signingContext(o, client, e)
	r.ctx = ctx
	checkChain(def, v, o, client, ctx, e)
	if def.Custom == "batch" {
		return r.batch(def, actions, sender, timestamp)
	}
	if def.Custom == "voucher_create" {
		return r.voucherCreate(def, v, sender, timestamp)
	}
	escrow := escrowOf(o)
	built := zbc.Built{Type: def.Type, Recipient: recipient, Escrow: escrow}
	in := zbc.CustomInput{Def: def, Params: v, Sender: sender, Ctx: ctx, Timestamp: timestamp}
	switch {
	case slices.Contains(zbc.CustomBuilders, def.Custom):
		size := 0
		if o.message != nil {
			size = len(*o.message)
		}
		if o.encrypt && size > 0 {
			size += zbc.SealedOverhead
		}
		asked := client
		if o.offline {
			asked = nil
		}
		built = must(zbc.Build(def, v, zbc.BuildInput{Sender: sender, Ctx: ctx, Chain: o.chain, Client: asked, MessageBytes: size, EscrowGiven: o.escrow != nil, FeeGiven: o.feeGiven}))
		if built.Escrow == nil {
			built.Escrow = escrow
		}
		merge(extra, built.Extra)
	case def.Custom == "multisig" || def.Custom == "settle":
		if def.Custom == "multisig" && v["inner_fee"] == "" {
			v["inner_fee"] = strconv.FormatInt(r.innerFeeOf(), 10) // after the chain is known: nothing is asked for a chain that is not signed for
		}
		body, more, err := zbc.CustomBody(in)
		check(err)
		built.Body = body
		merge(extra, more)
	default:
		// a proof line names its own block: offline nothing is asked then; online the latest block says whether the line is too old
		if zbc.NeedsReferenceBlock(def, v) || (def.NeedsNode && !o.offline) {
			block := must(client.LatestBlock())
			in.Block = &block
		}
		bc := &zbc.BodyContext{Sender: sender, Files: files, Computed: map[string][]byte{}}
		merge(extra, must(zbc.ComputeFields(in, bc)))
		built.Body = must(zbc.BuildBody(def, v, bc))
	}
	if def.Command == "claim-node" {
		var name []byte
		if slices.Contains(typedKeys, "node_privkey") {
			name = must(zbc.ReadNodeArg(v["node_privkey"], false)).Hash
		} else {
			name = must(zbc.KeyPairFromHex(v["node_privkey"])).PublicKey
		}
		// the node's owner is the recipient; another claimer's claim carries the notice as its message (it replaces --message)
		registry := must(client.Nodes())
		owner, notice, err := zbc.ClaimNotice(registry, name, sender.AccountBytes(), zbc.NodeClaimDelayBlocks)
		check(err)
		if notice != "" { // someone else's claim: the notice states the chain's own wait, asked of the node only now
			if delay, ok := zbc.WholeNumber(client.FeeParams()["node_claim_delay_blocks"]); ok && delay > 0 && delay <= 1<<62 {
				owner, notice, err = zbc.ClaimNotice(registry, name, sender.AccountBytes(), int64(delay))
				check(err)
			}
		}
		built.Recipient, o.message = owner, nil
		if notice != "" {
			o.message = &notice
		}
	}
	for _, p := range def.Params {
		// never a private key: kind privkey, and by name too, should a description ever mis-declare one
		if p.Kind == "privkey" || p.Kind == "voucher" || p.Kind == "file" || strings.HasSuffix(p.Name, "privkey") || strings.HasSuffix(p.Name, "privkeys") || p.Name == "recipient" {
			continue
		}
		if _, done := extra[p.Name]; done {
			continue
		}
		if def.Custom == "escrow_fact" && slices.Contains([]string{"a", "b", "c", "d"}, p.Name) {
			continue // what the fact is made of is in body_hex (commands.md 7)
		}
		val := v[p.Name]
		extra[p.Name] = val
		if slices.Contains(numberKinds, p.Kind) && zbc.DigitsOnly(val, true) {
			if n, ok := new(big.Int).SetString(val, 10); ok {
				extra[p.Name] = json.Number(n.String())
			}
		}
	}
	if def.Command == "block-set" || def.Command == "block-remove" {
		extra["lines"] = built.Extra["lines"]
	}
	if def.Command == "approve-escrow" {
		h, _ := hex.DecodeString(v["transaction_hash"])
		extra["escrowed_transaction_hash"] = v["transaction_hash"]
		extra["transaction_id"] = zbc.TransactionID(h)
		delete(extra, "transaction_hash")
	}
	extra["sender"] = sender.Address()
	if def.Custom == "sender_list" {
		extra["sender"] = v["sender"]
	}
	if extra["proof_verified"] == false {
		fmt.Fprintln(e.stderr, proofNotChecked)
	}
	if !o.feeGiven && built.Fee != nil {
		fee = *built.Fee
	}
	if !o.feeGiven && built.FeeTimes != 0 {
		fee *= built.FeeTimes
	}
	code, out := r.send(sender, built, timestamp, extra, fee, 0, nil, built.Fee != nil)
	return r.printAnswer(def.Command, code, out)
}

// batch (commands.md 3): one transaction after the other; the first that is not taken stops the run. One answer for all
// of them.
func (r *runner) batch(def *zbc.TxDef, actions []zbc.BatchAction, sender zbc.KeyPair, timestamp int64) int {
	o, e := r.o, r.e
	command, per := def.Command, zbc.BatchMax[def.Command]
	var rows []map[string]any
	code, sent := zbc.ExitOK, 0
	for start := 0; start < len(actions); start += per {
		part := actions[start:min(start+per, len(actions))]
		total := new(big.Int)
		for _, a := range part {
			total.Add(total, big.NewInt(a.Amount))
		}
		row := map[string]any{"index": len(rows) + 1, "first_line": part[0].Line, "last_line": part[len(part)-1].Line, "actions": len(part)}
		if total.IsInt64() { // a greater sum is said by its absence: each line pays what it says, only the sum has no place
			row["total_amount"] = json.Number(total.String())
		}
		rows = append(rows, row)
		if code != zbc.ExitOK {
			row["status"] = "not sent"
			continue
		}
		built := zbc.Built{Type: def.Type, Body: zbc.BatchBody(command, part), Escrow: escrowOf(o)}
		var rc int
		var out map[string]any
		// stopped before anything was signed: the rows before it stand, so the answer is still the summary
		if err := try(func() {
			rc, out = r.send(sender, built, timestamp, map[string]any{}, r.fee*int64(len(part)), len(part), nil, false)
		}); err != nil {
			te := zbc.AsToolError(err)
			rc, out = te.Code, merge(te.JSON(), map[string]any{"outcome": "not_sent"})
			out["error"] = zbc.WithoutTypedKeys(te.Message)
		}
		row["fee"] = r.fee * int64(len(part))
		if f, ok := out["fee"]; ok {
			row["fee"] = f
		}
		if h, ok := out["transaction_hash"]; ok {
			row["transaction_hash"] = h
		}
		if rc == zbc.ExitOK {
			row["status"] = "submitted"
			sent += len(part)
			if o.offline {
				row["status"], row["transaction_bytes"] = "signed (offline)", out["transaction_bytes"]
			}
			continue
		}
		code = rc
		outcome, _ := out["outcome"].(string)
		row["status"] = "not sent"
		switch outcome {
		case "unknown":
			row["status"], row["transaction_bytes"] = "unknown (check /status)", out["transaction_bytes"]
		case "refused":
			row["status"] = "refused"
		}
		row["exit_code"], row["error_class"], row["error"] = rc, zbc.ErrorClass(rc), out["error"]
	}
	if !o.verbose {
		out := map[string]any{"success": code == zbc.ExitOK, "command": command, "lines": len(actions), "lines_sent": sent, "transactions": rows}
		if code != zbc.ExitOK {
			out["exit_code"], out["error_class"] = code, zbc.ErrorClass(code)
		}
		e.out(out)
		return code
	}
	fmt.Fprintf(e.stdout, "%s: %d lines, %d transaction(s)\n\n  #  lines        actions  total amount        fee         status            transaction hash\n", command, len(actions), len(rows))
	for _, row := range rows {
		fee, hash, total := any(0), any("-"), any("-")
		if t, ok := row["total_amount"]; ok {
			total = t
		}
		if f, ok := row["fee"]; ok {
			fee = f
		}
		if h, ok := row["transaction_hash"]; ok {
			hash = h
		}
		fmt.Fprintf(e.stdout, "%3d  %-11s  %7d  %18s  %10d  %-16s  %s\n", row["index"], fmt.Sprintf("%d-%d", row["first_line"], row["last_line"]), row["actions"],
			total, fee, row["status"], hash)
		if msg, ok := row["error"]; ok {
			fmt.Fprintf(e.stdout, "     %s\n", msg)
		}
	}
	word, stopped := "submitted", ""
	if o.offline {
		word = "signed"
	}
	if code != zbc.ExitOK {
		stopped = "; stopped: " + zbc.ErrorClass(code)
	}
	fmt.Fprintf(e.stdout, "\n%d of %d lines %s%s\n", sent, len(actions), word, stopped)
	return code
}

// voucherFile (commands.md 4.1): the QR texts, written before anything is signed, owner-only, as <path>.unconfirmed;
// the node's answer names it.
type voucherFile struct{ final, path string }

func newVoucherFile(path, lines string) *voucherFile {
	f := &voucherFile{final: path, path: path + ".unconfirmed"}
	if _, err := os.Lstat(path); err == nil {
		usagef("cannot write the vouchers' QR texts: %s is there already (never overwritten): nothing was signed; name another place with --qr-file", path)
	}
	made := false
	err := func() error {
		fh, err := os.OpenFile(f.path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		made = true
		if _, err = fh.WriteString(lines); err == nil {
			err = fh.Sync()
		}
		if closeErr := fh.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			return err
		}
		return f.syncFolder()
	}()
	if err != nil {
		if made {
			os.Remove(f.path)
		}
		usagef("cannot write the vouchers' QR texts to %s (a new file, owner-only): nothing was signed; name another place with --qr-file", f.path)
	}
	return f
}

// syncFolder: the name too, not only the bytes, has to be on the disk.
func (f *voucherFile) syncFolder() error {
	if runtime.GOOS == "windows" {
		return nil
	}
	dir, err := os.Open(filepath.Dir(f.final))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

// name: link and unlink, never rename: a rename would replace a file that is there.
func (f *voucherFile) name(to string) bool {
	if err := os.Link(f.path, to); err != nil {
		return false
	}
	if err := os.Remove(f.path); err != nil {
		return false
	}
	if err := f.syncFolder(); err != nil {
		return false
	}
	f.path = to
	return true
}

func (f *voucherFile) settle(outcome string) map[string]any {
	state := "unconfirmed"
	switch outcome {
	case "accepted":
		state = "accepted, not renamed"
		if f.name(f.final) {
			state = "accepted"
		}
	case "refused":
		f.name(f.final + ".refused")
		state = "refused: not created; the keys of this refused attempt are kept in case the same signed transaction is sent again"
	}
	return map[string]any{"qr_file": f.path, "qr_file_state": state}
}

func (r *runner) voucherCreate(def *zbc.TxDef, v map[string]string, sender zbc.KeyPair, timestamp int64) int {
	o, e, ctx := r.o, r.e, r.ctx
	number := func(name string) int64 {
		n, _ := strconv.ParseInt(v[name], 10, 64)
		return n
	}
	count, amount, life, tokenID := number("count"), number("amount"), number("lifetime_blocks"), number("token_id")
	check(zbc.CheckVoucherAmount(amount, tokenID))
	if ctx.Version != 2 || len(ctx.GenesisHash) != 32 {
		usagef("a voucher's QR text names its chain: it needs the chain's genesis (a node, or --genesis <hex>)")
	}
	pairs := make([]zbc.KeyPair, count)
	var lines strings.Builder
	entries := make([]zbc.VoucherEntry, count)
	listed := make([]map[string]any, count)
	for i := range pairs {
		pairs[i] = must(zbc.KeyPairFromSeed(zbc.RandomSeed()))
		key := hex.EncodeToString(pairs[i].PublicKey)
		fmt.Fprintf(&lines, "%s\t%d\t%s\n", zbc.VoucherQR(ctx.GenesisHash, pairs[i].Seed), amount, key)
		entries[i] = zbc.VoucherEntry{ClaimKey: pairs[i].PublicKey, Amount: amount}
		listed[i] = map[string]any{"claim_key": key, "amount": amount}
	}
	path := v["--qr-file"]
	if path == "" {
		path = fmt.Sprintf("vouchers-%s-%s.txt", time.Now().UTC().Format("20060102-150405"), hex.EncodeToString(pairs[0].PublicKey)[:8])
	}
	// Before anything is signed: a creation never reaches a chain under keys nobody holds.
	kept := newVoucherFile(path, lines.String())
	held := func(outcome string) map[string]any {
		fields := kept.settle(outcome)
		if outcome == "refused" {
			// left out when no calendar holds the time (a --timestamp far ahead)
			if timestamp <= lastCalendarSecond-transactionExpirationSeconds {
				fields["qr_file_expires"] = time.Unix(timestamp+transactionExpirationSeconds, 0).UTC().Format("2006-01-02 15:04:05 UTC")
			}
		}
		fmt.Fprintf(e.stderr, "%s: the QR texts are in %s (readable by you only). Each is its voucher's money: keep the file secret.\n", fields["qr_file_state"], fields["qr_file"])
		return fields
	}
	// An interrupt while the price is asked is a stop before signing too: the file goes. The watch ends before the
	// signature is made, and from then on nothing removes the file.
	unsigned := untilInterrupted(func() { os.Remove(kept.path) })
	defer unsigned()
	r.beforeSigning = unsigned
	var code int
	var out map[string]any
	err := try(func() {
		body := zbc.VoucherCreateBody(uint32(life), tokenID, entries)
		extra := map[string]any{"lifetime_blocks": life, "token_id": strconv.FormatInt(tokenID, 10), "vouchers": listed}
		built := zbc.Built{Type: def.Type, Body: body, Escrow: escrowOf(o)}
		fee := r.fee
		if !o.feeGiven {
			fee *= count
		}
		code, out = r.send(sender, built, timestamp, extra, fee, 0, held, false)
	})
	if err != nil { // stopped before anything was signed (a failed submission is an answer): no creation can use these keys
		unsigned()
		os.Remove(kept.path)
		check(err)
	}
	// an interrupt while the node is asked to take the transaction leaves the file: the creation may be on its way
	return r.printAnswer(def.Command, code, out)
}

func orZero(m map[string]any, keys ...string) any {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			return v
		}
	}
	return 0
}

func (r *runner) voucherClaim(def *zbc.TxDef, v map[string]string, timestamp int64) int {
	o, e := r.o, r.e
	prefix, seed, err := zbc.ParseVoucherQR(v["voucher_qr"])
	check(err)
	sender := must(zbc.KeyPairFromSeed(seed))
	if o.offline {
		usagef("voucher-claim asks the node for the voucher; it does not run --offline")
	}
	account, err := zbc.ParseAccount(v["receiver"], o.chain, "receiver")
	if err != nil {
		if zbc.IsNodeAccountError(err) {
			usagef("%s", err.Error())
		}
		usagef("invalid receiver address: %v", err)
	}
	receiver := account.Bytes()
	r.client = zbc.NewClient(o.api, o.timeout)
	r.ctx = signingContext(o, r.client, e)
	if len(r.ctx.GenesisHash) != 32 || hex.EncodeToString(r.ctx.GenesisHash[:4]) != prefix {
		usagef("this voucher is for another network (its chain's genesis begins %s)", prefix)
	}
	found := must(zbc.OpenVouchers(r.client, sender.PublicKey, v["--create-tx-id"]))
	tried := []map[string]any{}
	o.feeGiven = o.fee != nil
	var code int
	var out map[string]any
	i := 0
	for ; i < len(found); i++ {
		voucher := found[i]
		createTxID, _ := strconv.ParseInt(text(voucher["create_tx_id"]), 10, 64) // a whole number of 64 bits: OpenVouchers has seen to it
		var fee int64
		if o.feeGiven {
			fee = *o.fee // the node's figure is not looked at
		} else {
			fee = must(zbc.NamedFee(voucher, []string{"claim_declare_fee", "claim_allowance"}, "voucher"))
		}
		extra := map[string]any{"claim_key": hex.EncodeToString(sender.PublicKey), "create_tx_id": strconv.FormatInt(createTxID, 10), "amount": orZero(voucher, "amount"),
			"yield": orZero(voucher, "claim_yield"), "receiver": v["receiver"], "open_vouchers": len(found), "tried": slices.Clone(tried)}
		built := zbc.Built{Type: def.Type, Recipient: receiver, Body: binary.LittleEndian.AppendUint64(nil, uint64(createTxID)), Escrow: escrowOf(o)}
		code, out = r.send(sender, built, timestamp, extra, fee, 0, nil, true)
		if code == zbc.ExitOK || out["outcome"] != "refused" || i+1 == len(found) { // only a refusal moves on to the next open voucher
			break
		}
		tried = append(tried, map[string]any{"create_tx_id": strconv.FormatInt(createTxID, 10), "transaction_hash": out["transaction_hash"], "refused": out["error"]})
	}
	if code == zbc.ExitOK && i+1 < len(found) {
		fmt.Fprintf(e.stderr, "%d more open voucher(s) under this key, yours too: run voucher-claim again for the next\n", len(found)-i-1)
	}
	return r.printAnswer(def.Command, code, out)
}

// runHelper runs a command of spec/helpers.json: nothing is sent to the chain (cancel-pending asks one node to forget a
// transaction).
func runHelper(def *zbc.HelperDef, v map[string]string, o *options, e *env) int {
	for _, name := range sortedKeys(o.opts) {
		if !slices.Contains(def.Options, name[2:]) {
			usagef("%s does not apply to %s", name, def.Command)
		}
	}
	for k, x := range o.opts {
		v[k] = x
	}
	client := zbc.NewClient(o.api, o.timeout)
	timestamp := time.Now().Unix()
	if o.timestamp != nil {
		timestamp = *o.timestamp
	}
	context := func() (ctx zbc.SigningContext, err error) {
		err = try(func() { ctx = signingContext(o, client, e) })
		return ctx, err
	}
	a := must(zbc.RunHelper(def.Command, v, zbc.HelperInput{Client: client, Context: context, Offline: o.offline, Chain: o.chain, Timestamp: timestamp}))
	if o.verbose {
		fmt.Fprint(e.stdout, a.Text)
		if hint, ok := a.Out["hint"].(string); ok {
			fmt.Fprintf(e.stderr, "Hint: %s\n", hint)
		}
	} else {
		e.out(a.Out)
	}
	return a.Code
}

// Run is zbc-cli: args without the program name. Returns the exit code.
func Run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	e := newEnv(stdin, stdout, stderr)
	noteTyped(args, e)
	if len(args) == 0 {
		fmt.Fprint(stdout, "ZooBC unified transaction CLI\nUsage: zbc-cli <command> <params...> [--api URL] [--fee N] [--timeout S] [--verbose] [--json-input]\n"+
			"       zbc-cli list   (show all commands)      zbc-cli <command> --help  (options, env vars, exit codes)\n")
		return zbc.ExitUsage
	}
	cmd := args[0]
	if cmd == "help" && len(args) >= 2 {
		return printHelp(args[1], e)
	}
	if cmd == "list" || cmd == "--help" || cmd == "-h" || cmd == "help" {
		printList(e)
		return 0
	}
	return runTool(cmd, args[1:], e)
}

// noteTyped: what was typed for this run, on the command line and in the environment's values the tool reads.
func noteTyped(args []string, e *env) {
	zbc.ForgetTyped()
	zbc.NoteTyped(args...)
	for _, name := range typedVariables {
		zbc.NoteTyped(e.getenv(name))
	}
}

// RunTool runs one command with its own arguments (the per-tool programs and Run share it).
func RunTool(cmd string, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	e := newEnv(stdin, stdout, stderr)
	noteTyped(args, e)
	return runTool(cmd, args, e)
}

func runTool(cmd string, args []string, e *env) (code int) {
	_, params, _, ok := commandOf(cmd)
	if !ok {
		fmt.Fprintf(e.stderr, "Unknown command: %s (try `zbc-cli list`)\n", zbc.WithoutTypedKeys(cmd))
		return zbc.ExitUsage
	}
	verbose := false
	defer func() {
		if r := recover(); r != nil {
			s, isStop := r.(stop)
			if !isStop { // anything else is an internal error, reported as such
				code = e.emitError(zbc.Internal("%v", r), verbose)
				return
			}
			code = e.emitError(zbc.AsToolError(s.err), verbose)
		}
	}()
	for i, a := range args { // an answer in JSON could only name it with other characters in it (cli-contract.md 1)
		if !utf8.ValidString(a) {
			usagef("argument %d is no UTF-8 text", i+1)
		}
	}
	positional, o := parseArgs(args, e)
	verbose = o.verbose
	if o.help {
		printUsage(cmd, params, e)
		return 0
	}
	values := resolveParams(params, positional, o, e)
	verbose = o.verbose
	// The node's URL is read once, before anything is asked (cli-contract.md 2). With --offline it is not looked at, but
	// for the one refusal that holds there too: a URL that is nothing but hex characters is a key in the wrong place.
	if _, refused := zbc.NodeURL(o.api); refused != "" && (!o.offline || zbc.URLMayBeAKey(o.api)) {
		usagef("--api: %s", refused)
	}
	switch cmd {
	case "sign-message":
		return runSignMessage(values, o, e)
	case "verify-message":
		return runVerifyMessage(values, o, e)
	case "decrypt-message":
		return runDecryptMessage(values, o, e)
	}
	if h, ok := zbc.HelperByName[cmd]; ok {
		return runHelper(h, values, o, e)
	}
	return runTransaction(zbc.CommandByName[cmd], values, o, e)
}
