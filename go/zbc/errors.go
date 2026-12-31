// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

package zbc

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"unicode/utf8"
)

// Exit codes of spec/cli-contract.md section 5.
const (
	ExitOK                  = 0
	ExitInternal            = 1
	ExitUsage               = 2
	ExitNodeUnreachable     = 3
	ExitInsufficientBalance = 4
	ExitFeeTooLow           = 5
	ExitRejected            = 6
	ExitNotFound            = 7
	ExitTimeout             = 8
	ExitNodeBusy            = 9
	ExitVerifyFailed        = 10
)

var exitNames = map[int]string{0: "ok", 1: "internal", 2: "usage", 3: "node_unreachable", 4: "insufficient_balance",
	5: "fee_too_low", 6: "rejected", 7: "not_found", 8: "timeout", 9: "node_busy", 10: "verify_failed"}

// ErrorClass is the contract's name of an exit code.
func ErrorClass(code int) string {
	if n, ok := exitNames[code]; ok {
		return n
	}
	return "internal"
}

// ToolError carries its exit code; Extra is merged into the JSON error object.
type ToolError struct {
	Code    int
	Message string
	Extra   map[string]any
	// Kind tells apart two answers of an API that is no node of a chain: NoChainNamed and AnswerTooLong. Not printed.
	Kind string
}

// Kinds of a ToolError.
const (
	NoChainNamed  = "no chain named"  // the API answered node/info and named no chain to sign for
	AnswerTooLong = "answer too long" // the API's answer is longer than AnswerLimit: it was not read to its end
)

// AsToolError is err as a ToolError: itself, a usage error for a node's account where another is asked, else an
// internal error.
func AsToolError(err error) *ToolError {
	var te *ToolError
	if errors.As(err, &te) {
		return te
	}
	if IsNodeAccountError(err) {
		return Usage("%s", err.Error())
	}
	return Internal("%v", err)
}

func (e *ToolError) extra(k string) any {
	if e.Extra == nil {
		return nil
	}
	return e.Extra[k]
}

func (e *ToolError) Error() string { return e.Message }

// JSON is the error object of the contract (section 4).
func (e *ToolError) JSON() map[string]any {
	out := map[string]any{"success": false, "error": e.Message, "exit_code": e.Code, "error_class": ErrorClass(e.Code)}
	for k, v := range e.Extra {
		out[k] = v
	}
	return out
}

// Usage is a usage error (exit 2).
func Usage(format string, a ...any) *ToolError {
	return &ToolError{Code: ExitUsage, Message: fmt.Sprintf(format, a...)}
}

// Internal is an internal error (exit 1).
func Internal(format string, a ...any) *ToolError {
	return &ToolError{Code: ExitInternal, Message: fmt.Sprintf(format, a...)}
}

// ClassifyNodeError maps a node's rejection to an exit code (spec/api.md section 2).
func ClassifyNodeError(httpCode int, text string) int {
	if httpCode == 0 {
		return ExitNodeUnreachable
	}
	if httpCode >= 500 {
		return ExitNodeBusy
	}
	t := strings.ToLower(text)
	switch {
	case strings.Contains(t, "fee too low"):
		return ExitFeeTooLow
	case strings.Contains(t, "insufficient balance"), strings.Contains(t, "insufficient spendable"), strings.Contains(t, "account does not exist"):
		return ExitInsufficientBalance
	case strings.Contains(t, "not found"), strings.Contains(t, "unknown token"), strings.Contains(t, "unknown or expired token"), strings.Contains(t, "unknown app"):
		return ExitNotFound
	}
	return ExitRejected
}

// What was typed for this run (the command line, the text of --json-input, a line of a batch file, the values of the
// environment the tool reads) and may be a key (cli-contract.md 4): 48 or more hex characters in a row, wherever they
// stand; or a whole value of 60 to 130 bytes that is hex but for one or two of them, a key with a slip or with its 0x.
// No error and no progress line repeats such a value: it may be a key given one place too far, and whoever runs a tool
// as a child process logs its error. A hash the tool or a node names stays as it is.

// HexRun is how many hex characters in a row may be a key.
const HexRun = 48

const typedMarks = "\"'=:,;/@?&()[]{}<>|" // what an option or a JSON text puts around a value

var (
	typedMu    sync.Mutex
	typedRuns  []string // runs of hex characters, lower case
	typedWhole []string // whole values that are hex but for one or two bytes, lower case
)

func isHexChar(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

// hexRuns are the [start, end) places of every run of HexRun or more hex characters.
func hexRuns(text string) [][2]int {
	var out [][2]int
	start := -1
	for i := 0; i <= len(text); i++ {
		if i < len(text) && isHexChar(text[i]) {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 && i-start >= HexRun {
			out = append(out, [2]int{start, i})
		}
		start = -1
	}
	return out
}

// LongestHexRun is the length of the longest run of HexRun or more hex characters in text; 0 when it holds none.
func LongestHexRun(text string) int {
	longest := 0
	for _, r := range hexRuns(text) {
		longest = max(longest, r[1]-r[0])
	}
	return longest
}

// HexButForTwo says whether a whole value of 60 to 130 bytes is hex but for one or two of them.
func HexButForTwo(value string) bool {
	if len(value) < 60 || len(value) > 130 {
		return false
	}
	other := 0
	for i := 0; i < len(value); i++ {
		if !isHexChar(value[i]) {
			other++
		}
	}
	return other >= 1 && other <= 2
}

// MayBeAKey says whether one of the two limits holds for this value.
func MayBeAKey(value string) bool { return len(hexRuns(value)) > 0 || HexButForTwo(value) }

func noteWhole(part string) {
	if HexButForTwo(part) {
		typedWhole = append(typedWhole, asciiLower(part))
	}
}

// NoteTyped remembers what was typed, so that WithoutTypedKeys names it and does not show it.
func NoteTyped(texts ...string) {
	typedMu.Lock()
	defer typedMu.Unlock()
	for _, text := range texts {
		for _, r := range hexRuns(text) {
			typedRuns = append(typedRuns, asciiLower(text[r[0]:r[1]]))
		}
		// the value as a whole, without the dashes of an option's name, and each part of it between the marks: once with
		// white space as a mark too, once without (a key pasted as a wrapped line is one part)
		noteWhole(text)
		if strings.HasPrefix(text, "-") && strings.TrimLeft(text, "-") != "" {
			noteWhole(strings.TrimLeft(text, "-"))
		}
		for _, marks := range []string{typedMarks + " \t\r\n", typedMarks} {
			parts := strings.FieldsFunc(text, func(r rune) bool { return strings.ContainsRune(marks, r) })
			if strings.ContainsAny(text, marks) {
				for _, part := range parts {
					noteWhole(part)
				}
			}
		}
	}
}

// ForgetTyped forgets what NoteTyped remembered (a new run).
func ForgetTyped() {
	typedMu.Lock()
	defer typedMu.Unlock()
	typedRuns, typedWhole = nil, nil
}

// WithoutTypedKeys is text with every typed value that may be a key named, not shown: a whole value that is hex but for
// one or two characters, and every run of 48 or more hex characters that was typed (or holds, or is held by, one that was).
func WithoutTypedKeys(text string) string {
	typedMu.Lock()
	defer typedMu.Unlock()
	if len(typedRuns) == 0 && len(typedWhole) == 0 {
		return text
	}
	for _, whole := range typedWhole {
		name := fmt.Sprintf("<%d characters, not repeated: they may be a key>", utf8.RuneCountInString(whole))
		for from := 0; ; {
			i := strings.Index(asciiLower(text[from:]), whole)
			if i < 0 {
				break
			}
			text = text[:from+i] + name + text[from+i+len(whole):]
			from += i + len(name)
		}
	}
	var sb strings.Builder
	last := 0
	for _, r := range hexRuns(text) {
		run := asciiLower(text[r[0]:r[1]])
		for _, typed := range typedRuns {
			if strings.Contains(typed, run) || strings.Contains(run, typed) {
				sb.WriteString(text[last:r[0]])
				fmt.Fprintf(&sb, "<%d hex characters, not repeated: they may be a key>", len(run))
				last = r[1]
				break
			}
		}
	}
	sb.WriteString(text[last:])
	return sb.String()
}
