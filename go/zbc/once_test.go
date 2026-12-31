// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

package zbc

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// api.md: the body is asked for as it is, so that its length is the Content-Length; and a request that got no answer
// is not made a second time, by the tool or by its library.
func TestARequestIsMadeOnceAndAsksForTheBodyAsItIs(t *testing.T) {
	var mu sync.Mutex
	var encodings []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		encodings = append(encodings, strings.Join(r.Header.Values("Accept-Encoding"), ","))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"signing_version": 2, "genesis_hash": "`+strings.Repeat("ab", 32)+`"}`)
	}))
	defer server.Close()
	client := NewClient(server.URL, 5)
	if _, err := client.SigningRule(); err != nil {
		t.Fatal(err)
	}
	client.EstimateFee("type=1&body_length=8&message_length=0")
	if _, err := client.call("POST", "/api/v1/transactions", []byte("{}")); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	for _, e := range encodings {
		if e != "" && e != "identity" {
			t.Errorf("the request asks for a packed body: Accept-Encoding: %s", e)
		}
	}
	if len(encodings) != 3 {
		t.Errorf("%d requests, want 3", len(encodings))
	}
	mu.Unlock()

	// a node that takes the request and closes without an answer, also after an answer on the same address
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	var taken atomic.Int64
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			n := taken.Add(1)
			buf := make([]byte, 4096)
			conn.Read(buf)
			if n == 1 { // one good answer first, that leaves the connection open if the client keeps it
				body := `{"signing_version": 2, "genesis_hash": "` + strings.Repeat("ab", 32) + `"}`
				fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
				time.Sleep(100 * time.Millisecond)
			}
			conn.Close()
		}
	}()
	broken := NewClient("http://"+listener.Addr().String(), 5)
	if _, err := broken.SigningRule(); err != nil {
		t.Fatal(err)
	}
	for i, ask := range []func() error{
		func() error { _, err := broken.NodeInfo(); return err },
		func() error { _, _, err := broken.GetJSON("/api/v1/vouchers/ab", false); return err },
		func() error { _, err := broken.call("POST", "/api/v1/transactions", []byte("{}")); return err },
	} {
		before := taken.Load()
		if err := ask(); err == nil || AsToolError(err).Code != ExitNodeUnreachable {
			t.Errorf("request %d, closed without an answer: %v", i, err)
		}
		if made := taken.Load() - before; made != 1 {
			t.Errorf("request %d was made %d times", i, made)
		}
	}
}
