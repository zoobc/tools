// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

package cli

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/zoobc/tools/go/zbc"
)

// cli-contract.md 1: no echo at a terminal. On a system where this program cannot switch the echo off, a key is not
// read from a terminal at all: refused before the prompt, and nothing of standard input is taken.
func TestWhereTypingCannotBeHiddenNoKeyIsReadFromATerminal(t *testing.T) {
	defer func(was bool) { canHideTyping = was }(canHideTyping)
	var errs bytes.Buffer
	e := newEnv(strings.NewReader("first\nsecond\n"), io.Discard, &errs)
	e.isTTY = true

	canHideTyping = false
	err := try(func() { e.readLine("the key: ", true) })
	if err == nil {
		t.Fatal("a key was read from a terminal that shows it")
	}
	if te := zbc.AsToolError(err); te.Code != zbc.ExitUsage || !strings.Contains(te.Message, "its variable or a pipe") {
		t.Errorf("the refusal: exit %d, %s", te.Code, te.Message)
	}
	if errs.Len() != 0 {
		t.Errorf("a prompt before the refusal: %q", errs.String())
	}
	if got := e.readLine("a name: ", false); got != "first" {
		t.Errorf("what is no secret is read as before, and the refusal took nothing: %q", got)
	}

	canHideTyping = true
	if got := e.readLine("the key: ", true); got != "second" {
		t.Errorf("where typing is hidden the key is read: %q", got)
	}
}
