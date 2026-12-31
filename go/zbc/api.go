// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

package zbc

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// AnswerLimit: an answer of a node is read up to 4 MiB; a longer one is no answer of a node (api.md).
const AnswerLimit = 4 * 1024 * 1024

// A host that is nothing but hex characters, 48 or more, with or without 0x before them, names no machine: it is a
// value from another place, and asking it would carry it to a name server (cli-contract.md 2).
var hexHostRe = regexp.MustCompile(`\A(?:0[xX])?[0-9a-fA-F]{48,}\z`)
var ipv6Re = regexp.MustCompile(`\A[0-9a-fA-F:.]*\z`)
var portRe = regexp.MustCompile(`\A[0-9]{1,5}\z`)

const noMachineHead = "the node URL is refused: it is nothing but "
const noMachine = noMachineHead + "%d hex characters, which names no machine. They are not repeated: they may be a key " +
	"given in the wrong place. Nothing was asked of it"

// URLMayBeAKey says whether the URL is refused because its host is nothing but hex characters: so also when nothing
// would be asked of it (--offline).
func URLMayBeAKey(u string) bool {
	_, refused := NodeURL(u)
	return strings.HasPrefix(refused, noMachineHead)
}

// NodeURL reads a node's URL as every tool does (cli-contract.md 2): the URL that is asked and "", or "" and why it is
// refused, in the C++ tools' words. http or https, and http when the text has no scheme; a host; a port from 1 to 65535
// in digits, else the scheme's; a path, kept as the API's prefix. Refused: another scheme, no host, '@', '?', '#', a
// backslash, a space or a control character, a port that is no number, an IPv6 address without its closing bracket, and
// a host that is nothing but 48 or more hex characters (a key in the place of the address: it is never looked up, and
// the refusal does not repeat it). The text never reaches the URL library unchecked.
func NodeURL(u string) (asked, refused string) {
	if !utf8.ValidString(u) { // what would be asked is not what was given
		return "", "the node URL is no UTF-8"
	}
	no := func(why string) (string, string) { return "", "the node URL " + u + " " + why }
	scheme, rest := "http", u
	switch {
	case len(u) >= 8 && strings.EqualFold(u[:8], "https://"):
		scheme, rest = "https", u[8:]
	case len(u) >= 7 && strings.EqualFold(u[:7], "http://"):
		rest = u[7:]
	case strings.Contains(u, "://"):
		return no("is neither http:// nor https://")
	}
	authority, path := rest, ""
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		authority, path = rest[:i], rest[i:]
	}
	bad := func(s, also string) bool {
		for i := 0; i < len(s); i++ {
			if c := s[i]; c < 0x21 || c == 0x7f || c == '\\' || strings.IndexByte(also, c) >= 0 {
				return true
			}
		}
		return false
	}
	if bad(authority, "@?#") {
		return no("is refused: its host part holds '@', '?', '#', a backslash, a space or a control character")
	}
	if bad(path, "?#") {
		return no("is refused: its path holds '?', '#', a backslash, a space or a control character")
	}
	host, named, port, hasPort := "", "", "", false
	if strings.HasPrefix(authority, "[") {
		end := strings.IndexByte(authority, ']')
		if end < 0 {
			return no("opens an IPv6 address with '[' and does not close it")
		}
		var after string
		host, after = authority[1:end], authority[end+1:]
		if after != "" {
			if after[0] != ':' {
				return no("has something after its IPv6 address that is not a port")
			}
			port, hasPort = after[1:], true
		}
		if !ipv6Re.MatchString(host) {
			return no("has a malformed IPv6 address")
		}
		named = "[" + asciiLower(host) + "]"
	} else {
		host = authority
		if i := strings.IndexByte(authority, ':'); i >= 0 {
			host, port, hasPort = authority[:i], authority[i+1:], true
			if strings.Contains(port, ":") {
				return no("has more than one ':' (an IPv6 address goes in brackets)")
			}
		}
		named = strings.ToLower(host)
	}
	if host == "" {
		return no("names no host")
	}
	if hexHostRe.MatchString(host) {
		return "", fmt.Sprintf(noMachine, len(host))
	}
	if hasPort {
		n, _ := strconv.Atoi(port)
		if !portRe.MatchString(port) || n < 1 || n > 65535 {
			return no("has a port that is not a number from 1 to 65535")
		}
		named += ":" + strconv.Itoa(n)
	}
	return scheme + "://" + named + strings.TrimRight(path, "/"), ""
}

// Client talks to one node or gateway over its HTTP API (spec/api.md). No redirect is followed, whatever the method;
// an answer is read up to AnswerLimit; Timeout bounds each wait on the node, not the whole call.
type Client struct {
	GivenAPI string // as it was given: the words of an error name it so
	API      string // the URL that is asked
	Refused  string // why the URL is refused: no request is ever made
	Location string // the header Location of the last answer: where a redirect points, which is reported and never followed
	Timeout  time.Duration
	HTTP     *http.Client
}

// waitConn bounds each wait on the connection: every read and every write has the time-out for itself.
type waitConn struct {
	net.Conn
	wait time.Duration
}

func (c *waitConn) Read(b []byte) (int, error) {
	_ = c.Conn.SetReadDeadline(time.Now().Add(c.wait))
	return c.Conn.Read(b)
}

func (c *waitConn) Write(b []byte) (int, error) {
	_ = c.Conn.SetWriteDeadline(time.Now().Add(c.wait))
	return c.Conn.Write(b)
}

// NewClient makes a client for a node's URL; timeoutSeconds bounds each wait on the node: to connect, to send, for the
// next part of its answer.
func NewClient(api string, timeoutSeconds int) *Client {
	wait := time.Duration(timeoutSeconds) * time.Second
	c := &Client{GivenAPI: api, Timeout: wait}
	c.API, c.Refused = NodeURL(api)
	dialer := &net.Dialer{Timeout: wait}
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := dialer.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			return &waitConn{conn, wait}, nil
		},
		TLSHandshakeTimeout: wait,
		DisableKeepAlives:   true, // a connection of its own for every request: none is made a second time on one that broke
		DisableCompression:  true, // the body is asked for as it is: its length is then the Content-Length (api.md)
	}
	// A redirect is an answer, not a place to go, whatever the method (api.md): the chain to sign for and the price are
	// learned from the address that was given, never from one a Location names, and a submission is not sent on.
	c.HTTP = &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return c
}

// Reply is one HTTP answer.
type Reply struct {
	Status int
	Text   string
	JSON   any // the parsed body (numbers as json.Number), or nil when it is no JSON
}

// Answer is the JSON of the reply, or its text when it is none: what `api_response` shows.
func (r Reply) Answer() any {
	if r.JSON != nil {
		return r.JSON
	}
	return r.Text
}

// ParseJSON reads every JSON a tool takes: a node's answer, --json-input, a --request file, the wallet's notice. Numbers
// stay as they are written (json.Number). JSON is UTF-8, has no NaN and no Infinity, and every text in it is whole
// Unicode (api.md 1): a body with one that is not is no JSON, all of it.
func ParseJSON(raw []byte) (any, bool) {
	if !utf8.Valid(raw) || halfAPair(raw) {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	return v, true
}

// halfAPair says whether a JSON text holds, in a name or a text, an escape that is half of a surrogate pair without its
// other half: encoding/json puts U+FFFD in its place without a word.
func halfAPair(text []byte) bool {
	unit := func(i int) int { // the code unit of the escape \uXXXX at i, or -1
		if i+6 > len(text) || text[i] != '\\' || text[i+1] != 'u' {
			return -1
		}
		n, err := strconv.ParseUint(string(text[i+2:i+6]), 16, 16)
		if err != nil {
			return -1
		}
		return int(n)
	}
	inText := false
	for i := 0; i < len(text); i++ {
		switch {
		case !inText:
			inText = text[i] == '"'
		case text[i] == '"':
			inText = false
		case text[i] == '\\':
			u := unit(i)
			if u < 0 {
				i++ // another escape, of two characters
				continue
			}
			i += 5
			if u >= 0xDC00 && u <= 0xDFFF {
				return true
			}
			if u >= 0xD800 && u <= 0xDBFF {
				if low := unit(i + 1); low < 0xDC00 || low > 0xDFFF {
					return true
				}
				i += 6
			}
		}
	}
	return false
}

func neverConnected(err error) bool {
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "dial" {
		return true
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return true
	}
	text := err.Error()
	return strings.Contains(text, "tls: ") || strings.Contains(text, "x509: ")
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func (c *Client) call(method, path string, body []byte) (Reply, error) {
	if c.Refused != "" {
		return Reply{}, &ToolError{Code: ExitUsage, Message: "--api: " + c.Refused, Extra: map[string]any{"outcome": "not_sent"}}
	}
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, c.API+path, rd)
	if err != nil { // no address after all
		return Reply{}, &ToolError{Code: ExitNodeUnreachable, Message: fmt.Sprintf("Connection failed: %s on %s: no such address", path, c.GivenAPI), Extra: map[string]any{"outcome": "not_sent"}}
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "zbc-cli/1.0")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := c.HTTP.Do(req)
	if err != nil {
		if isTimeout(err) {
			return Reply{}, &ToolError{Code: ExitTimeout, Message: fmt.Sprintf("Timed out: %s on %s", path, c.API)}
		}
		outcome := "unknown"
		if neverConnected(err) {
			outcome = "not_sent"
		}
		why := err
		var ue *url.Error
		if errors.As(err, &ue) {
			why = ue.Err // without the URL, which the words name already
		}
		return Reply{}, &ToolError{Code: ExitNodeUnreachable, Message: fmt.Sprintf("Connection failed: %s on %s: %v", path, c.API, why), Extra: map[string]any{"outcome": outcome}}
	}
	defer res.Body.Close()
	c.Location = res.Header.Get("Location")
	// At most AnswerLimit and one byte of it. An answer that ends before the length its header names was not received,
	// whatever part arrived: the reader says so (an unexpected end), and that is an error here, never a shorter answer.
	raw, err := io.ReadAll(io.LimitReader(res.Body, AnswerLimit+1))
	if len(raw) > AnswerLimit { // whether a node took what was sent is not known
		route := path
		if i := strings.IndexByte(route, '?'); i >= 0 {
			route = route[:i]
		}
		return Reply{}, &ToolError{Code: ExitNodeUnreachable, Kind: AnswerTooLong, Message: fmt.Sprintf("the answer of %s to %s is longer than 4 MiB (%d bytes) and was not read to its end: "+
			"that is no answer of a ZooBC node", c.GivenAPI, route, AnswerLimit)}
	}
	if err != nil {
		if isTimeout(err) {
			return Reply{}, &ToolError{Code: ExitTimeout, Message: fmt.Sprintf("Timed out: %s on %s", path, c.API)}
		}
		return Reply{}, &ToolError{Code: ExitNodeUnreachable, Message: fmt.Sprintf("Connection failed: %s on %s: %v", path, c.API, err)}
	}
	r := Reply{Status: res.StatusCode, Text: strings.ToValidUTF8(string(raw), "\uFFFD")}
	if parsed, ok := ParseJSON(raw); ok {
		r.JSON = parsed
	}
	return r, nil
}

// JSONText writes a JSON value on one line as the reference tools do, in a sentence and as the text of a parameter
// given as a JSON value: ", " and ": " between the parts, a text in quotes, what is not ASCII escaped.
func JSONText(v any) string {
	switch t := v.(type) {
	case nil:
		return "null"
	case string:
		return strconv.QuoteToASCII(t)
	case json.Number:
		return string(t)
	case []any:
		parts := make([]string, len(t))
		for i, x := range t {
			parts[i] = JSONText(x)
		}
		return "[" + strings.Join(parts, ", ") + "]"
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, len(keys))
		for i, k := range keys {
			parts[i] = strconv.QuoteToASCII(k) + ": " + JSONText(t[k])
		}
		return "{" + strings.Join(parts, ", ") + "}"
	}
	b, _ := json.Marshal(v)
	return string(b)
}

func pyJSON(v any) string { return JSONText(v) }

func first(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}

// gatewayCode is the upper-case code of a gateway's own refusal, made before it forwards anything; "" for anything else.
func gatewayCode(answer any) string {
	m, ok := answer.(map[string]any)
	if !ok {
		return ""
	}
	if _, has := m["success"]; has {
		return ""
	}
	if _, has := m["code"]; has {
		return ""
	}
	code, _ := m["error"].(string)
	if code == "" || len(code) > 64 || code[0] < 'A' || code[0] > 'Z' {
		return ""
	}
	for i := 1; i < len(code); i++ {
		if c := code[i]; !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
			return ""
		}
	}
	return code
}

// JudgePost says what the answer to a submission means (api.md 2a): the outcome (accepted, refused, not_sent, unknown),
// the exit code and the words. txHash is the transaction's own hash in lower-case hex ("" = not compared); api the
// address the submission went to and location the header of a redirect, for the words.
func JudgePost(r Reply, txHash, api, location string) (outcome string, code int, words string) {
	m, _ := r.JSON.(map[string]any)
	said, _ := m["error"].(string)
	gateway := gatewayCode(r.JSON)
	status := r.Status
	if status >= 200 && status < 300 {
		if named, _ := m["transaction_hash"].(string); txHash == "" || (m != nil && strings.ToLower(named) == txHash && named != "") {
			return "accepted", ExitOK, ""
		}
		return "unknown", ExitRejected, fmt.Sprintf("the API answered HTTP %d without naming this transaction (no matching transaction_hash): it may not be a ZooBC node", status)
	}
	text := said
	if text == "" {
		text = r.Text
	}
	switch {
	case status >= 300 && status < 400:
		if location == "" {
			location = "no Location"
		}
		return "not_sent", ExitNodeUnreachable, fmt.Sprintf("the API at %s answered a redirect (HTTP %d to %s) and took nothing; give the address it names as --api", api, status, location)
	case status >= 500:
		if status == 503 && said != "" && gateway == "" {
			return "not_sent", ExitNodeBusy, text
		}
		return "unknown", ExitNodeBusy, text
	case status == 429:
		return "not_sent", ExitNodeBusy, text
	case gateway != "":
		message := ""
		if v, ok := m["message"]; ok {
			if s, ok := v.(string); ok {
				message = s
			} else {
				message = pyJSON(v)
			}
		}
		return "not_sent", ExitNodeUnreachable, fmt.Sprintf("the gateway did not forward it (HTTP %d %s: %s): no node received it from this request", status, gateway, message)
	case said != "":
		return "refused", ClassifyNodeError(status, said), said
	}
	return "unknown", ExitNodeUnreachable, fmt.Sprintf("the API answered HTTP %d in no node's words (%s): whether a node received it is unknown", status, first(text, 200))
}

// GetJSON is GET of a route: the HTTP status and the JSON (nil when it is none). quiet: no answer at all is status 0
// instead of an error.
func (c *Client) GetJSON(path string, quiet bool) (int, any, error) {
	r, err := c.call("GET", path, nil)
	if err != nil {
		if quiet {
			return 0, nil, nil
		}
		return 0, nil, err
	}
	return r.Status, r.JSON, nil
}

func statusCode(status int) int {
	switch {
	case status >= 500:
		return ExitNodeBusy
	case status == 404:
		return ExitNotFound
	}
	return ExitRejected
}

// GetObject is GET of a route whose answer is a JSON object; any other answer is an error with the contract's exit code.
func (c *Client) GetObject(path string) (map[string]any, error) {
	r, err := c.call("GET", path, nil)
	if err != nil {
		return nil, err
	}
	m, ok := r.JSON.(map[string]any)
	if r.Status != 200 || !ok {
		why := first(r.Text, 200)
		if e, has := m["error"]; has {
			why = pyJSON(e)
		}
		return nil, &ToolError{Code: statusCode(r.Status), Message: fmt.Sprintf("the node answered HTTP %d: %s", r.Status, why), Extra: map[string]any{"http_code": r.Status}}
	}
	return m, nil
}

// CancelPending is DELETE /api/v1/transactions/pending/<hash> (commands.md 12.6).
func (c *Client) CancelPending(txHash string, signature []byte, timestamp int64) (Reply, error) {
	body, _ := json.Marshal(map[string]any{"signature": hex.EncodeToString(signature), "timestamp": timestamp})
	return c.call("DELETE", "/api/v1/transactions/pending/"+txHash, body)
}

// NodeInfo is GET /api/v1/node/info: the JSON as the node gave it (an empty object when it is none).
func (c *Client) NodeInfo() (any, error) {
	r, err := c.call("GET", "/api/v1/node/info", nil)
	if err != nil {
		return nil, err
	}
	if r.Status != 200 {
		code := ExitNodeUnreachable
		if r.Status >= 500 {
			code = ExitNodeBusy
		}
		return nil, &ToolError{Code: code, Message: fmt.Sprintf("cannot read /api/v1/node/info from %s (HTTP %d) to learn which chain to sign for; pass --genesis <hex> to sign for a known chain", c.GivenAPI, r.Status),
			Extra: map[string]any{"http_code": r.Status}}
	}
	if r.JSON == nil {
		return map[string]any{}, nil
	}
	return r.JSON, nil
}

// FeeParams is GET /api/v1/blockchain/fee-params: which node keys the chain has (TypedNodeKeys); nil when it cannot
// be read.
func (c *Client) FeeParams() map[string]any {
	r, err := c.call("GET", "/api/v1/blockchain/fee-params", nil)
	if err != nil || r.Status != 200 {
		return nil
	}
	m, _ := r.JSON.(map[string]any)
	return m
}

// WholeNumber reads a JSON value as a whole number from 0 up that fits 64 bits without a sign, written as a JSON
// integer: no fraction, no exponent, no text, no true. 2^64 - 1 is one; -1 and 2^64 are none.
func WholeNumber(v any) (uint64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	text := string(n)
	if text == "-0" {
		return 0, true
	}
	if !DigitsOnly(text, false) {
		return 0, false
	}
	u, err := strconv.ParseUint(text, 10, 64)
	return u, err == nil
}

// EstimateFee is GET /api/v1/blockchain/estimate-fee with this query: the least fee of a transaction of these sizes
// (api.md 3c); false when it cannot be read. A price is a whole number from 0 up that fits 64 bits: -1, "5", 1e30, 5.5
// and true are no answer, never a low price.
func (c *Client) EstimateFee(query string) (uint64, bool) {
	r, err := c.call("GET", "/api/v1/blockchain/estimate-fee?"+query, nil)
	if err != nil || r.Status != 200 {
		return 0, false
	}
	m, _ := r.JSON.(map[string]any)
	return WholeNumber(m["minimum_fee"])
}

// SigningRule is the chain to sign for, as the node names it (api.md 1): signing_version, a JSON integer of 2 or more
// that fits 64 bits (read at its full width, never cut to 32 bits), and a genesis hash of 64 hex characters. Any other
// answer names no chain: a ToolError of Kind NoChainNamed, exit 3. Never the legacy digest: a signature over it is valid
// on no chain of today (`--genesis v1` asks for it by name).
func (c *Client) SigningRule() (SigningContext, error) {
	info, err := c.NodeInfo()
	if err != nil {
		return SigningContext{}, err
	}
	return SigningRuleOf(info, c.GivenAPI)
}

// SigningRuleOf is SigningRule for a node/info answer already read; api is the address, for the words.
func SigningRuleOf(info any, api string) (SigningContext, error) {
	m, _ := info.(map[string]any)
	version, ok := WholeNumber(m["signing_version"])
	if n, isNumber := m["signing_version"].(json.Number); isNumber && string(n) == "-0" {
		ok = false
	}
	g, _ := m["genesis_hash"].(string)
	if !ok || version < 2 || !IsHex(g, 64) {
		return SigningContext{}, &ToolError{Code: ExitNodeUnreachable, Kind: NoChainNamed, Message: fmt.Sprintf("the API at %s does not name a chain to sign for (no signing_version 2 and genesis hash in "+
			"/api/v1/node/info); pass --genesis <hex> to sign for a known chain", api)}
	}
	hash, _ := hex.DecodeString(g)
	return SigningContext{Version: 2, GenesisHash: hash, TypedNodeKeys: TypedNodeKeys(info, nil)}, nil
}

// Submit is POST /api/v1/transactions: the answer, which JudgePost reads. An error without an answer.
func (c *Client) Submit(p Payload) (Reply, error) {
	body, _ := json.Marshal(p)
	return c.call("POST", "/api/v1/transactions", body)
}

// SubmitOrFail is the node's answer to an accepted transaction. Give its hash (hex): an answer that does not name it is
// no acceptance.
func (c *Client) SubmitOrFail(p Payload, txHash string) (Reply, error) {
	r, err := c.Submit(p)
	if err != nil {
		return r, err
	}
	outcome, code, words := JudgePost(r, txHash, c.GivenAPI, c.Location)
	if outcome != "accepted" {
		return r, &ToolError{Code: code, Message: words, Extra: map[string]any{"http_code": r.Status, "api_response": r.Answer(), "outcome": outcome}}
	}
	return r, nil
}

func rejection(r Reply) *ToolError {
	return &ToolError{Code: ClassifyNodeError(r.Status, r.Text), Message: r.Text, Extra: map[string]any{"http_code": r.Status, "api_response": r.Answer()}}
}

// Status is GET /api/v1/transactions/<hash>/status; a 404 answers status not_found rather than failing.
func (c *Client) Status(hash string) (map[string]any, error) {
	r, err := c.call("GET", "/api/v1/transactions/"+hash+"/status", nil)
	if err != nil {
		return nil, err
	}
	if r.Status != 200 && r.Status != 404 {
		return nil, rejection(r)
	}
	out := map[string]any{"transaction_hash": hash, "status": "unknown"}
	if r.Status == 404 {
		out["status"] = "not_found"
	}
	if m, ok := r.JSON.(map[string]any); ok {
		for k, v := range m {
			out[k] = v
		}
	}
	out["http_code"] = r.Status
	return out, nil
}

// Transaction is GET /api/v1/transactions/<hash>; exit 7 when unknown.
func (c *Client) Transaction(hash string) (map[string]any, error) {
	r, err := c.call("GET", "/api/v1/transactions/"+hash, nil)
	if err != nil {
		return nil, err
	}
	if r.Status != 200 {
		e := rejection(r)
		if r.Status == 404 {
			e.Code, e.Message = ExitNotFound, "Transaction not found"
		}
		return nil, e
	}
	m, _ := r.JSON.(map[string]any)
	return m, nil
}

// Account is GET /api/v1/accounts/<address>; exit 7 when unknown.
func (c *Client) Account(address string) (map[string]any, error) {
	r, err := c.call("GET", "/api/v1/accounts/"+url.PathEscape(address), nil)
	if err != nil {
		return nil, err
	}
	if r.Status != 200 {
		e := rejection(r)
		if r.Status == 404 {
			e.Code, e.Message = ExitNotFound, "Account not found"
		}
		return nil, e
	}
	m, _ := r.JSON.(map[string]any)
	return m, nil
}

// Nodes is GET /api/v1/nodes: the node registry, each node with its node_public_key (the key hash on a chain with typed
// node keys) and owner account_address (hex).
func (c *Client) Nodes() (any, error) {
	r, err := c.call("GET", "/api/v1/nodes", nil)
	if err != nil {
		return nil, err
	}
	if r.Status != 200 {
		return nil, &ToolError{Code: ExitInternal, Message: "Failed to fetch the registered node owner from " + c.API, Extra: map[string]any{"http_code": r.Status}}
	}
	if r.JSON == nil {
		return nil, &ToolError{Code: ExitInternal, Message: "Cannot read the registered node owner: the reply is not JSON"}
	}
	return r.JSON, nil
}

// LatestBlock is GET /api/v1/blocks/latest: the reference block for a proof of ownership (`block_hash` or a gateway's
// `hash`). Both are signed: a text of 64 hex and a whole number of 32 bits, or it is no answer (api.md 3).
func (c *Client) LatestBlock() (ReferenceBlock, error) {
	r, err := c.call("GET", "/api/v1/blocks/latest", nil)
	if err != nil {
		return ReferenceBlock{}, err
	}
	m, _ := r.JSON.(map[string]any)
	named := m["block_hash"]
	if named == nil || named == "" {
		named = m["hash"]
	}
	h, _ := named.(string)
	height, isWhole := WholeNumber(m["height"])
	if r.Status != 200 || !IsHex(h, 64) || !isWhole || height > math.MaxUint32 {
		return ReferenceBlock{}, &ToolError{Code: ExitInternal, Message: "Failed to fetch latest block from " + c.API, Extra: map[string]any{"http_code": r.Status}}
	}
	hb, _ := hex.DecodeString(h)
	return ReferenceBlock{Hash: hb, Height: uint32(height)}, nil
}
