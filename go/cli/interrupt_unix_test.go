// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

//go:build unix

package cli

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// commands.md 4.1: a run that is stopped before signing removes the file of QR texts, and once the transaction is
// signed the file is never removed. Ctrl-C is such a stop: while the price is asked nothing is signed yet, and no
// file of keys that pay for nothing is left; while the node is asked to take the transaction the file stays.
func TestAVoucherRunInterruptedLeavesTheFileOnlyOnceItHasSigned(t *testing.T) {
	for _, when := range []string{"while the price is asked", "while the transaction is sent"} {
		reached, release := make(chan string, 8), make(chan struct{})
		wait := func(r *http.Request) {
			reached <- r.Method + " " + r.URL.Path
			select {
			case <-r.Context().Done():
			case <-release:
			}
		}
		node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == "GET" && r.URL.Path == "/api/v1/node/info":
				io.WriteString(w, `{"signing_version": 2, "genesis_hash": "`+genesis+`"}`)
			case r.Method == "GET" && r.URL.Path == "/api/v1/blockchain/estimate-fee" && when == "while the price is asked":
				wait(r) // never answered
			case r.Method == "POST":
				io.Copy(io.Discard, r.Body)
				wait(r) // never answered
			default:
				w.WriteHeader(404)
				io.WriteString(w, `{"error": "not found"}`)
			}
		}))
		file := filepath.Join(t.TempDir(), "qr.txt")
		cmd := theProgram(t, []string{"ZBC_KEY=" + seed1}, "voucher-create", "-", "2", "10000000", "172800", "--qr-file", file, "--api", node.URL)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		var at string
		select {
		case at = <-reached:
		case <-time.After(20 * time.Second):
			cmd.Process.Kill()
			t.Fatalf("%s: the node was not asked", when)
		}
		st, err := os.Stat(file + ".unconfirmed")
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Errorf("%s: the file of QR texts is written before the node is asked: %v", when, err)
		}
		cmd.Process.Signal(syscall.SIGINT)
		err = cmd.Wait()
		if status := cmd.ProcessState.Sys().(syscall.WaitStatus); !status.Signaled() || status.Signal() != syscall.SIGINT {
			t.Errorf("%s: the run ended with %v, not by the interrupt", when, err)
		}
		close(release)
		node.Close()
		left, _ := filepath.Glob(file + "*")
		if when == "while the price is asked" {
			if at != "GET /api/v1/blockchain/estimate-fee" || len(reached) != 0 {
				t.Errorf("%s: the node was asked %s and %d more", when, at, len(reached))
			}
			if len(left) != 0 {
				t.Errorf("%s: nothing was signed, and the keys are left in %v", when, left)
			}
			continue
		}
		b, _ := os.ReadFile(file + ".unconfirmed")
		if at != "POST /api/v1/transactions" || len(left) != 1 || strings.Count(string(b), "\n") != 2 {
			t.Errorf("%s: asked %s; a creation may be on its way and its keys are not all in %s.unconfirmed: %v", when, at, file, left)
		}
	}
}
