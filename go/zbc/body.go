// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

package zbc

import (
	"encoding/hex"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Shown is a refused value as an error text repeats it: never one that may be a private key given in the wrong place.
func Shown(value string) string {
	if MayBeAKey(value) {
		return "a text that may be a private key (not repeated here)"
	}
	return `"` + value + `"`
}

// DigitsOnly says whether text is a whole number as it is written (cli-contract.md 7): the digits 0 to 9 and nothing
// else; minus: with a minus in front or without. No plus sign, no space or line end before or after, no digit of
// another script.
func DigitsOnly(text string, minus bool) bool {
	if minus && strings.HasPrefix(text, "-") {
		text = text[1:]
	}
	if text == "" {
		return false
	}
	for i := 0; i < len(text); i++ {
		if text[i] < '0' || text[i] > '9' {
			return false
		}
	}
	return true
}

// ParseInteger reads a decimal parameter of the given kind (int64, uint64, uint32, uint8).
func ParseInteger(value, kind, name string) (int64, error) {
	if !DigitsOnly(value, true) {
		return 0, Usage("%s must be a whole number, got %s", name, Shown(value))
	}
	unsigned := kind == "uint64" || kind == "uint32" || kind == "uint8"
	if strings.HasPrefix(value, "-") && unsigned { // the minus, not the value: -0 too; before the range, which would say less
		return 0, Usage("%s must not be negative, got: %s", name, value)
	}
	switch kind {
	case "uint64":
		u, err := strconv.ParseUint(value, 10, 64)
		if err != nil {
			return 0, Usage("%s is out of range for %s", name, kind)
		}
		return int64(u), nil
	case "uint32", "uint8":
		u, err := strconv.ParseUint(value, 10, map[string]int{"uint32": 32, "uint8": 8}[kind])
		if err != nil {
			return 0, Usage("%s is out of range for %s", name, kind)
		}
		return int64(u), nil
	default:
		n, err := strconv.ParseInt(value, 10, 64)
		if err != nil {
			return 0, Usage("%s is out of range for %s", name, "int64")
		}
		return n, nil
	}
}

// SplitList splits a comma-separated parameter, dropping blanks. A line end is no space of a list: the entry is refused
// with it.
func SplitList(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		if t := strings.Trim(x, " \t"); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// Split policy (type 54): shares are basis points, 1 = 0.01%. A percentage is converted with
// integer arithmetic — never a float — so 29.5 is exactly 2950 in every port and in the C++
// reference. At most two decimals; the value must be at least one basis point.
const (
	SplitPolicyMaxRecipients = 10
	SplitPolicyScale         = 10000
)

func PercentToBasisPoints(pct string) (uint16, error) {
	intPart, fracPart := pct, ""
	if dot := strings.IndexByte(pct, '.'); dot >= 0 {
		intPart, fracPart = pct[:dot], pct[dot+1:]
	}
	if len(fracPart) > 2 {
		return 0, fmt.Errorf("share %s takes at most two decimals", Shown(pct))
	}
	for len(fracPart) < 2 {
		fracPart += "0"
	}
	if intPart == "" {
		intPart = "0"
	}
	digits := intPart + fracPart
	if !DigitsOnly(digits, false) {
		return 0, fmt.Errorf("share %s is not a number", Shown(pct))
	}
	n := 0
	for _, c := range digits {
		n = n*10 + int(c-'0')
		if n > SplitPolicyScale {
			return 0, fmt.Errorf("share %s must be between 0.01 and 100", Shown(pct))
		}
	}
	if n == 0 {
		return 0, fmt.Errorf("share %s must be between 0.01 and 100", Shown(pct))
	}
	return uint16(n), nil
}

// accountError is the usage error of a text that is no account: a node's name in its own words, anything else behind
// what was asked for.
func accountError(err error, format string, a ...any) *ToolError {
	if IsNodeAccountError(err) {
		return Usage("%s", err.Error())
	}
	return Usage(format+": %v", append(a, err)...)
}

// ValidateParam checks one value against its parameter kind; returns the value to keep.
func ValidateParam(p ParamDef, value string) (string, error) {
	// the bounds of the description, in one place and before anything is asked (transactions/README.md)
	if p.MinBytes != nil && len(value) < *p.MinBytes {
		if value == "" {
			return "", Usage("%s must not be empty", p.Name)
		}
		return "", Usage("%s must be at least %d bytes long", p.Name, *p.MinBytes)
	}
	if p.MaxBytes != nil && len(value) > *p.MaxBytes {
		return "", Usage("%s must be at most %d bytes long, got %d", p.Name, *p.MaxBytes, len(value))
	}
	switch p.Kind {
	case "privkey":
		keys := []string{value}
		if p.List {
			keys = SplitList(value)
		}
		ok := len(keys) > 0
		for _, k := range keys {
			ok = ok && IsHex(k, 64)
		}
		if !ok && p.List {
			return "", Usage("%s must be private keys of 64 hex characters, comma separated", p.Name)
		}
		if !ok {
			return "", Usage("%s must be 64 hex characters (a 32-byte private key)", p.Name)
		}
	case "address":
		account, err := ParseAccount(value, "", p.Name)
		if err != nil {
			return "", accountError(err, "invalid %s", p.Name)
		}
		if p.ZbcOnly && account.Type != 0 {
			return "", Usage("invalid %s: a ZooBC account (ZBC_...) is needed here", p.Name)
		}
	case "address_list":
		for _, a := range SplitList(value) {
			if _, err := ParseAccount(a, "", ""); err != nil {
				return "", Usage("invalid %s entry %s: %v", p.Name, a, err)
			}
		}
	case "split_list": // the shares are read when the body is built; a node's name is refused here
		for _, it := range SplitList(value) {
			if isNodeName(it) {
				return "", Usage("invalid %s entry %s: %s", p.Name, it, NodeName)
			}
		}
	case "key":
		if _, err := ParseKey32(value); err != nil {
			return "", Usage("invalid %s: %v", p.Name, err)
		}
	case "int64", "uint64", "uint32", "uint8":
		n, err := ParseInteger(value, p.Kind, p.Name)
		if err != nil {
			return "", err
		}
		// No number is negative (cli-contract.md 7): the minus is refused, so -0 too. An id may have one: 8 bytes of a
		// hash read with a sign, kind int64 and no min.
		if strings.HasPrefix(value, "-") && (p.Kind != "int64" || (p.Min != nil && *p.Min >= 0)) {
			return "", Usage("%s must not be negative, got: %s", p.Name, value)
		}
		if (p.Min != nil && n < *p.Min) || (p.Max != nil && n > *p.Max) {
			if p.Max == nil {
				return "", Usage("%s must be at least %d", p.Name, *p.Min)
			}
			lo := int64(0)
			if p.Min != nil {
				lo = *p.Min
			}
			return "", Usage("%s must be between %d and %d", p.Name, lo, *p.Max)
		}
		if p.NotZero && n == 0 {
			return "", Usage("%s must not be 0", p.Name)
		}
		return value, nil
	case "hex32":
		if !IsHex(value, 64) {
			return "", Usage("%s must be 64 hex characters (32 bytes)", p.Name)
		}
	case "hexbytes":
		if !IsHex(value, 0) {
			return "", Usage("%s must be hex", p.Name)
		}
	}
	return value, nil
}

// BodyContext carries what the generic serialiser cannot read from the parameters.
type BodyContext struct {
	Sender   KeyPair
	Files    map[string][]byte // bytes of `file` parameters, by parameter name
	Computed map[string][]byte // values produced by custom hooks, by field name
}

var whenRe = regexp.MustCompile(`^(\w+) != (0|'')$`)

func conditionHolds(when string, params map[string]string) (bool, error) {
	m := whenRe.FindStringSubmatch(when)
	if m == nil {
		return false, fmt.Errorf("unsupported condition %s", when)
	}
	v := params[m[1]]
	if m[2] == "0" {
		if v == "" {
			return false, nil
		}
		n, err := strconv.ParseInt(v, 10, 64)
		return err == nil && n != 0, nil
	}
	return v != "", nil
}

// EncodeField serialises one body field.
func EncodeField(f FieldDef, params map[string]string, ctx *BodyContext) ([]byte, error) {
	if ctx.Computed != nil {
		if v, ok := ctx.Computed[f.Name]; ok {
			return v, nil
		}
	}
	value := params[f.From]
	if f.WhenZero != "" {
		if n, err := strconv.ParseInt(value, 10, 64); value == "" || (err == nil && n <= 0) {
			value = params[f.WhenZero]
			if value == "" {
				value = "0"
			}
		}
	}
	w := NewWriter()
	switch f.Encoding {
	case "u8":
		n, err := ParseInteger(value, "uint8", f.Name)
		if err != nil {
			return nil, err
		}
		return w.U8(byte(n)).Finish(), nil
	case "u16le":
		n, err := ParseInteger(value, "uint32", f.Name)
		if err != nil {
			return nil, err
		}
		if n > 65535 { // refused, never cut to its last two bytes
			return nil, Usage("%s is out of range for two bytes (at most 65535)", f.Name)
		}
		return w.U16(uint16(n)).Finish(), nil
	case "u32le":
		n, err := ParseInteger(value, "uint32", f.Name)
		if err != nil {
			return nil, err
		}
		return w.U32(uint32(n)).Finish(), nil
	case "u64le":
		n, err := ParseInteger(value, "int64", f.Name)
		if err != nil {
			return nil, err
		}
		return w.I64(n).Finish(), nil
	case "hex":
		b, err := hex.DecodeString(value)
		if err != nil {
			return nil, Usage("%s must be hex", f.From)
		}
		if f.Size > 0 && len(b) != f.Size {
			return nil, Usage("%s must be %d bytes (%d hex)", f.From, f.Size, 2*f.Size)
		}
		return b, nil
	case "hex16":
		b, err := hex.DecodeString(value)
		if err != nil {
			return nil, Usage("%s must be hex", f.From)
		}
		if len(b) > 65535 { // refused, never cut: 65536 bytes would be signed as none, with the bytes behind the body
			return nil, Usage("%s is longer than 65535 bytes", f.From)
		}
		return w.U16(uint16(len(b))).Bytes(b).Finish(), nil
	case "bytes32":
		b, ok := ctx.Files[f.From]
		if !ok {
			var err error
			if b, err = hex.DecodeString(value); err != nil {
				return nil, Usage("%s must be hex", f.From)
			}
		}
		return w.U32(uint32(len(b))).Bytes(b).Finish(), nil
	case "str8":
		if len(value) > 255 {
			return nil, Usage("%s is longer than 255 bytes", f.From)
		}
		return w.U8(byte(len(value))).Bytes([]byte(value)).Finish(), nil
	case "str16":
		if len(value) > 65535 {
			return nil, Usage("%s is longer than 65535 bytes", f.From)
		}
		return w.U16(uint16(len(value))).Bytes([]byte(value)).Finish(), nil
	case "str32":
		if uint64(len(value)) > 0xFFFFFFFF {
			return nil, Usage("%s is longer than 4294967295 bytes", f.From)
		}
		return w.U32(uint32(len(value))).Bytes([]byte(value)).Finish(), nil
	case "address":
		a, err := ParseAccount(value, "", f.From)
		if err != nil {
			return nil, accountError(err, "invalid %s", f.From)
		}
		return a.Bytes(), nil
	case "address32":
		a, err := ParseAccount(value, "", f.From)
		if err != nil {
			return nil, accountError(err, "invalid %s", f.From)
		}
		b := a.Bytes()
		n := uint32(len(b))
		return append([]byte{byte(n), byte(n >> 8), byte(n >> 16), byte(n >> 24)}, b...), nil
	case "address8":
		a, err := ParseAccount(value, "", f.From)
		if err != nil {
			return nil, accountError(err, "invalid %s", f.From)
		}
		b := a.Bytes()
		return append([]byte{byte(len(b))}, b...), nil
	case "address_list", "address_list8":
		items := SplitList(value)
		if f.Encoding == "address_list8" {
			if len(items) > 255 {
				return nil, Usage("%s: at most 255 entries", f.From)
			}
			w.U8(byte(len(items)))
		}
		for _, x := range items {
			a, err := ParseAccount(x, "", "")
			if err != nil {
				return nil, Usage("invalid %s entry %s: %v", f.From, x, err)
			}
			w.Bytes(a.Bytes())
		}
		return w.Finish(), nil
	case "split_list8":
		items := SplitList(value)
		if len(items) == 1 && (items[0] == "clear" || items[0] == "none") {
			items = nil
		}
		if len(items) > SplitPolicyMaxRecipients {
			return nil, Usage("%s: at most %d recipients", f.From, SplitPolicyMaxRecipients)
		}
		w.U8(byte(len(items)))
		total := 0
		for _, it := range items {
			eq := strings.IndexByte(it, '=')
			if eq < 0 {
				return nil, Usage("%s: %s is not ADDRESS=PERCENT", f.From, Shown(it))
			}
			bp, err := PercentToBasisPoints(strings.Trim(it[eq+1:], " \t"))
			if err != nil {
				return nil, Usage("%s: %v", f.From, err)
			}
			a, err := ParseAccount(strings.Trim(it[:eq], " \t"), "", "")
			if err != nil {
				return nil, Usage("invalid %s entry %s: %v", f.From, Shown(it[:eq]), err)
			}
			total += int(bp)
			b := a.Bytes()
			w.U8(byte(len(b))).Bytes(b).U16(bp)
		}
		if total > SplitPolicyScale {
			return nil, Usage("%s: shares add up to more than 100%%", f.From)
		}
		return w.Finish(), nil
	case "sender_address":
		return ctx.Sender.AccountBytes(), nil
	case "pubkey_of_key":
		kp, err := KeyPairFromHex(value)
		if err != nil {
			return nil, Usage("%s must be 64 hex characters (a 32-byte private key)", f.From)
		}
		return kp.PublicKey, nil
	case "key32":
		b, err := ParseKey32(value)
		if err != nil {
			return nil, Usage("invalid %s: %v", f.From, err)
		}
		return b, nil
	case "literal":
		b, err := hex.DecodeString(f.Value)
		return b, err
	case "custom":
		return nil, fmt.Errorf("field %s needs a custom hook", f.Name)
	}
	return nil, fmt.Errorf("unknown encoding %s", f.Encoding)
}

// BuildBody serialises the whole body of a non-custom transaction.
func BuildBody(def *TxDef, params map[string]string, ctx *BodyContext) ([]byte, error) {
	w := NewWriter()
	for _, f := range def.Body {
		if f.When != "" {
			ok, err := conditionHolds(f.When, params)
			if err != nil {
				return nil, err
			}
			if !ok {
				continue
			}
		}
		b, err := EncodeField(f, params, ctx)
		if err != nil {
			return nil, err
		}
		w.Bytes(b)
	}
	return w.Finish(), nil
}
