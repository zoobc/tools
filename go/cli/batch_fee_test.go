// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// commands.md 3: the fee is paid per line, and what is signed is their sum: a fee that times the lines of a transaction
// is more than a fee can be is refused before a node is asked. A row whose amounts add up to more has no total.
func TestABatchsFeeAndTotalFit64Bits(t *testing.T) {
	clearEnv(t)
	url, asked := askedNode(t)
	t.Setenv("ZBC_API", url)
	file := func(lines int, line string) string {
		path := filepath.Join(t.TempDir(), "pay.csv")
		if err := os.WriteFile(path, []byte(strings.Repeat(line+"\n", lines)), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	const most = "9223372036854775807"
	for _, c := range []struct {
		command string
		lines   int
		fee     string
		in      int
		refused bool
	}{
		{"send-zbc-batch", 2, "4611686018427387904", 2, true}, {"send-zbc-batch", 2, "4611686018427387903", 2, false}, {"send-zbc-batch", 2, most, 2, true},
		{"send-zbc-batch", 1, most, 1, false}, {"send-zbc-batch", 26, "368934881474191033", 25, true}, {"send-zbc-batch", 26, "368934881474191032", 25, false},
		{"send-zbc-batch", 60, "368934881474191033", 25, true}, {"transfer-token-batch", 33, "288230376151711744", 32, true}, {"transfer-token-batch", 33, "288230376151711743", 32, false},
		{"transfer-token-batch", 3, "3074457345618258603", 3, true}, {"transfer-token-batch", 3, "3074457345618258602", 3, false},
	} {
		line := toAddr + ",5"
		if c.command == "transfer-token-batch" {
			line = "42," + line
		}
		path := file(c.lines, line)
		words := fmt.Sprintf("--fee %s for each of the %d lines of a transaction is more than %s, the most a fee can be: nothing was signed", c.fee, c.in, most)
		for _, more := range [][]string{{"--fee", c.fee}, {"--fee", c.fee, "--offline", "--genesis", genesis}, {"--offline", "--genesis", genesis, "positional"}} {
			args := with([]string{c.command, seed1, path}, more...)
			if more[len(more)-1] == "positional" {
				args = append(args[:len(args)-1], c.fee)
			}
			code, out, _ := run(t, "", args...)
			j := answer(t, out)
			if c.refused && (code != 2 || j["error"] != words || j["transactions"] != nil) {
				t.Errorf("%s, %d lines, fee %s %v: exit %d %v", c.command, c.lines, c.fee, more, code, j["error"])
			}
			if !c.refused && len(more) > 2 && (code != 0 || j["lines"] != float64(c.lines)) {
				t.Errorf("%s, %d lines, fee %s %v: exit %d %v", c.command, c.lines, c.fee, more, code, j)
			}
			if !c.refused && len(more) == 2 && code == 2 { // online: the stand-in names no chain, which is no usage error
				t.Errorf("%s, %d lines, fee %s: refused, %v", c.command, c.lines, c.fee, j["error"])
			}
		}
	}
	refusedRuns := asked.Load()
	// the sum of a row
	path := filepath.Join(t.TempDir(), "pay.csv")
	text := strings.Repeat(toAddr+","+most+"\n", 2) + strings.Repeat(toAddr+",1\n", 23) + toAddr + "," + most + "\n"
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, _ := run(t, "", "send-zbc-batch", seed1, path, "--offline", "--genesis", genesis, "--fee", "1")
	var j struct {
		Transactions []map[string]any `json:"transactions"`
	}
	if err := json.Unmarshal([]byte(out), &j); err != nil || code != 0 || len(j.Transactions) != 2 {
		t.Fatalf("a batch of 26 lines: exit %d %v %s", code, err, out)
	}
	if _, has := j.Transactions[0]["total_amount"]; has || j.Transactions[0]["transaction_hash"] == nil || strings.Count(out, `"total_amount": `) != 1 || !strings.Contains(out, `"total_amount": `+most) {
		t.Errorf("the rows' totals: %v", j.Transactions)
	}
	code, out, _ = run(t, "", "send-zbc-batch", seed1, path, "--offline", "--genesis", genesis, "--fee", "1", "--verbose")
	if code != 0 || !strings.Contains(out, "       25                   -          25  signed (offline)") || !strings.Contains(out, "        1  "+most+"           1  signed (offline)") {
		t.Errorf("the table of --verbose: exit %d\n%s", code, out)
	}
	if asked.Load() != refusedRuns {
		t.Error("a node was asked by an offline run")
	}
}
