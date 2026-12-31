// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

// Package standin holds stand-ins for a node that answers wrongly, for this port's own tests (package zbc and package
// cli): an answer cut short of the length its header names, and an answer that is no JSON. They listen on 127.0.0.1 only.
package standin

import (
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"

	"github.com/zoobc/tools/go/zbc"
)

// Posted collects what the stand-ins were sent with POST.
type Posted struct {
	mu     sync.Mutex
	Bodies [][]byte
}

func (p *Posted) add(body []byte) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.Bodies = append(p.Bodies, body)
}

// All is what was posted so far; Reset forgets it.
func (p *Posted) All() [][]byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([][]byte{}, p.Bodies...)
}

// Reset forgets what was posted.
func (p *Posted) Reset() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.Bodies = nil
}

// raw writes an answer on the bare connection, with any length in its header, and closes it.
func raw(w http.ResponseWriter, status int, length int, data []byte) {
	conn, buf, err := w.(http.Hijacker).Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	buf.WriteString("HTTP/1.1 " + strconv.Itoa(status) + " X\r\nContent-Type: application/json\r\nContent-Length: " + strconv.Itoa(length) + "\r\nConnection: close\r\n\r\n")
	buf.Write(data)
	buf.Flush()
	if tcp, ok := conn.(*net.TCPConn); ok {
		tcp.CloseWrite()
	}
}

// CutShortNode answers /<cut>/api/v1/...: node/info with info, estimate-fee with a price of 5200000, a submission with
// {"status": "staging"}. The first part of the path says which answer ends 40 bytes before the length its header names:
// cutinfo, cutprice, cutpost, cut500 (a submission, status 500); empty204 answers 204 without a body and with a length.
func CutShortNode(info string, posted *Posted) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.SplitN(r.URL.Path, "/", 3)
		cut, route := parts[1], ""
		if len(parts) > 2 {
			route = parts[2]
		}
		if r.Method == "POST" {
			body, _ := io.ReadAll(r.Body)
			posted.add(body)
		}
		status, data, short := 404, []byte("{}"), false
		switch route {
		case "api/v1/node/info":
			status, data, short = 200, []byte(info), cut == "cutinfo"
		case "api/v1/blockchain/estimate-fee":
			status, data, short = 200, []byte(`{"minimum_fee": 5200000}`), cut == "cutprice"
		case "api/v1/transactions":
			status, data, short = 200, []byte(`{"status": "staging"}`), cut == "cutpost" || cut == "cut500"
			if cut == "cut500" {
				status = 500
			}
		}
		if cut == "empty204" { // an answer that has no body by its status: a length in its header names nothing that is owed
			status, data, short = 204, nil, true
		}
		length := len(data)
		if short {
			length += 40
		}
		raw(w, status, length, data) // then the connection closes: 40 bytes never come
	}))
}

// OddJSONNode answers /<where>/<how>/api/v1/...: `how` (nan, inf, ninf, utf8, half) puts into the answer of the route `where`
// names (info, price, post200, post400) a member that makes it no JSON; whole leaves it JSON. A submission to post200
// is answered 200 with the transaction's hash, to post400 with 400 "insufficient balance".
func OddJSONNode(genesis string, posted *Posted) *httptest.Server {
	odd := map[string]string{"nan": `"x": NaN`, "inf": `"x": Infinity`, "ninf": `"x": -Infinity`, "utf8": "\"x\": \"\xff\xfe\"", "half": `"x": "\ud800"`, "whole": `"x": 1`}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.SplitN(r.URL.Path, "/", 4)
		if len(parts) < 4 {
			raw(w, 404, 2, []byte("{}"))
			return
		}
		where, how, route := parts[1], parts[2], parts[3]
		status, text, mine := 404, `{"error": "not found"`, false
		switch route {
		case "api/v1/node/info":
			status, text, mine = 200, `{"signing_version": 2, "genesis_hash": "`+genesis+`"`, where == "info"
		case "api/v1/blockchain/estimate-fee":
			status, text, mine = 200, `{"minimum_fee": 5200000`, where == "price"
		case "api/v1/transactions":
			status, text = 400, `{"error": "insufficient balance"`
		}
		if r.Method == "POST" {
			body, _ := io.ReadAll(r.Body)
			posted.add(body)
			mine = true
			if where == "post200" {
				status, text = 200, `{"status": "staging", "transaction_hash": "`+HashOfPosted(body)+`"`
			}
		}
		if !mine {
			how = "whole"
		}
		data := []byte(text + ", " + odd[how] + "}")
		raw(w, status, len(data), data)
	}))
}

// HashOfPosted is the hash of the transaction a submission's JSON carries (without an escrow and a message): what a
// node names in its answer when it takes it.
func HashOfPosted(body []byte) string {
	var p zbc.Payload
	if json.Unmarshal(body, &p) != nil {
		return ""
	}
	sender, _ := hex.DecodeString(p.SenderAccountAddress)
	recipient, _ := hex.DecodeString(p.RecipientAccountAddress)
	txBody, _ := hex.DecodeString(p.TransactionBodyBytes)
	signature, _ := hex.DecodeString(p.Signature)
	unsigned, err := zbc.UnsignedBytes(zbc.Unsigned{Type: p.TransactionType, Timestamp: p.Timestamp, Sender: sender, Recipient: recipient, Fee: p.Fee, Body: txBody, Version: byte(p.Version)})
	if err != nil {
		return ""
	}
	return hex.EncodeToString(zbc.TransactionHash(unsigned, signature))
}

// PricedNode answers GET /api/v1/blockchain/estimate-fee?<query> with the price prices names for exactly that query
// (404 for another), and takes every submission: 200 with the transaction's hash.
func PricedNode(prices map[string]uint64, posted *Posted) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == "GET" && r.URL.Path == "/api/v1/blockchain/estimate-fee":
			price, ok := prices[r.URL.RawQuery]
			if !ok {
				w.WriteHeader(404)
				io.WriteString(w, `{"error": "not found"}`)
				return
			}
			io.WriteString(w, `{"minimum_fee": `+strconv.FormatUint(price, 10)+`}`)
		case r.Method == "POST" && r.URL.Path == "/api/v1/transactions":
			body, _ := io.ReadAll(r.Body)
			posted.add(body)
			io.WriteString(w, `{"status": "staging", "transaction_hash": "`+HashOfPosted(body)+`"}`)
		default:
			w.WriteHeader(404)
			io.WriteString(w, `{"error": "not found"}`)
		}
	}))
}
