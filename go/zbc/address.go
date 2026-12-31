// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

package zbc

import (
	"crypto/sha3"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode"
)

// Account types (spec/addresses.md section 1).
const (
	TypeZooBC          = 0
	TypeBitcoin        = 1
	TypeEmpty          = 2
	TypeEstoniaEID     = 3
	TypeEthereum       = 4
	TypeBitcoinP2PKH   = 5
	TypeBitcoinP2SH    = 6
	TypeBitcoinP2WPKH  = 7
	TypeBitcoinP2WSH   = 8
	TypeBitcoinTaproot = 9
	TypeDataSet        = 10
	TypeSolana         = 11
	TypePolkadot       = 12
	TypeCardano        = 13
	TypeRipple         = 14
	TypeTron           = 15
	TypeTezos          = 16
	TypeNode           = 17 // a node's own account on a chain with typed node keys (node_key.go)
	TypeQuantum        = 18 // an account that signs with Ed25519 and ML-DSA-44 (addresses.md 2a); these tools pay it, and do not sign for it
)

var typeNames = map[int]string{0: "ZooBC", 1: "Bitcoin", 3: "Estonia eID", 4: "Ethereum", 5: "Bitcoin P2PKH", 6: "Bitcoin P2SH",
	7: "Bitcoin P2WPKH", 8: "Bitcoin P2WSH", 9: "Bitcoin Taproot", 10: "DataSet", 11: "Solana", 12: "Polkadot", 13: "Cardano",
	14: "Ripple", 15: "Tron", 16: "Tezos", 17: "Node", 18: "Quantum"}

// chainOfType: the chain each account type is written in; a --chain btc/ada/xrp/trx/xtz reading must agree with it.
var chainOfType = map[int]string{0: "zbc", 18: "zbc", 10: "zbs", 1: "btc", 5: "btc", 6: "btc", 7: "btc", 8: "btc", 9: "btc", 4: "eth", 11: "sol",
	12: "dot", 13: "ada", 14: "xrp", 15: "trx", 16: "xtz"}

var chainNames = map[string]string{"btc": "Bitcoin", "ada": "Cardano", "xrp": "Ripple", "trx": "Tron", "xtz": "Tezos"}

var chains = map[string]string{"zbc": "zbc", "zoobc": "zbc", "btc": "btc", "bitcoin": "btc", "eth": "eth", "ethereum": "eth", "evm": "eth",
	"sol": "sol", "solana": "sol", "dot": "dot", "polkadot": "dot", "substrate": "dot", "ada": "ada", "cardano": "ada", "xrp": "xrp",
	"ripple": "xrp", "trx": "trx", "tron": "trx", "xtz": "xtz", "tezos": "xtz", "zbs": "zbs", "dataset": "zbs"}

// \z, the end of the text: 63 characters and a line end are no 64 hex.
var hexRe = regexp.MustCompile(`\A[0-9a-fA-F]*\z`)

// IsHex reports whether s is even-length hex, of exactly n characters when n > 0.
func IsHex(s string, n int) bool {
	return hexRe.MatchString(s) && len(s)%2 == 0 && (n <= 0 || len(s) == n)
}

// AccountTypeName names an account type.
func AccountTypeName(t int) string {
	if n, ok := typeNames[t]; ok {
		return n
	}
	return fmt.Sprintf("type %d", t)
}

// TypedAddress is the 4-byte little-endian type followed by the payload.
func TypedAddress(t int, payload []byte) []byte {
	out := make([]byte, 4+len(payload))
	binary.LittleEndian.PutUint32(out, uint32(int32(t)))
	copy(out[4:], payload)
	return out
}

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// zbcChecksum is SHA3-256(payload || prefix)[:3]; of a ZBQ_ text the four type bytes 12000000 come first (addresses.md 2a).
func zbcChecksum(payload []byte, prefix string) []byte {
	checked := append([]byte{}, payload...)
	if prefix == "ZBQ" {
		checked = TypedAddress(TypeQuantum, payload)
	}
	sum := sha3.Sum256(append(checked, prefix...))
	return sum[:3]
}

// EncodeZbcAddress is PREFIX_ + base32(payload || checksum) in seven groups of eight.
func EncodeZbcAddress(payload []byte, prefix string) (string, error) {
	if len(payload) != 32 || len(prefix) != 3 {
		return "", errors.New("address payload must be 32 bytes and the prefix 3 characters")
	}
	s := b32.EncodeToString(append(append([]byte{}, payload...), zbcChecksum(payload, prefix)...))
	var sb strings.Builder
	sb.WriteString(prefix)
	for i := 0; i < 7; i++ {
		sb.WriteString("_" + s[8*i:8*i+8])
	}
	return sb.String(), nil
}

// MustEncodeZbcAddress is EncodeZbcAddress for a 32-byte payload known to be valid.
func MustEncodeZbcAddress(payload []byte, prefix string) string {
	s, err := EncodeZbcAddress(payload, prefix)
	if err != nil {
		panic(err)
	}
	return s
}

// ZbcSignificant is the 59 significant characters of a ZooBC address: separators (_ -) and whitespace dropped, upper case (addresses.md 2).
func ZbcSignificant(text string) string {
	var b strings.Builder
	for _, r := range text {
		if r == '_' || r == '-' || unicode.IsSpace(r) {
			continue
		}
		b.WriteRune(r)
	}
	return strings.ToUpper(b.String())
}

// DecodeZbcAddress reads a ZooBC address in any spelling; returns the upper-case prefix and the 32-byte payload.
func DecodeZbcAddress(text string) (prefix string, payload []byte, ok bool) {
	norm := ZbcSignificant(text)
	if len(norm) < 3 {
		return "", nil, false
	}
	prefix = norm[:3]
	body := norm[3:]
	if len(body) != 56 {
		return "", nil, false
	}
	raw, err := b32.DecodeString(body)
	if err != nil || len(raw) != 35 {
		return "", nil, false
	}
	sum := zbcChecksum(raw[:32], prefix)
	if sum[0] != raw[32] || sum[1] != raw[33] || sum[2] != raw[34] {
		return "", nil, false
	}
	return prefix, raw[:32], true
}

// ParsedAddress is an address as the envelope carries it.
type ParsedAddress struct {
	Type    int
	Payload []byte
	Display string
	Note    string // how the text was read, when that is not obvious (a Cardano base address)
}

// Bytes is the typed address: 4-byte type LE then the payload (36 bytes for a ZooBC account).
func (p ParsedAddress) Bytes() []byte { return TypedAddress(p.Type, p.Payload) }

// TypeName is the recipient_type the tools print: the account type's name.
func (p ParsedAddress) TypeName() string { return AccountTypeName(p.Type) }

func zbcForm(a string) (ParsedAddress, error) {
	prefix, payload, ok := DecodeZbcAddress(a)
	if !ok {
		return ParsedAddress{}, errors.New("invalid ZooBC address checksum")
	}
	if prefix == "ZBS" {
		return ParsedAddress{Type: TypeDataSet, Payload: payload, Display: a}, nil
	}
	if prefix == "ZBQ" {
		return ParsedAddress{Type: TypeQuantum, Payload: payload, Display: a}, nil
	}
	return ParsedAddress{Type: TypeZooBC, Payload: payload, Display: a}, nil
}

func hexN(s string, n int) bool { return len(s) == n && hexRe.MatchString(s) }

func has0x(a string) bool { return strings.HasPrefix(a, "0x") || strings.HasPrefix(a, "0X") }

// parseHinted is addresses.md 3, step 6: the reading the chain named asks for, or detection.
func parseHinted(a, hint string) (ParsedAddress, error) {
	if a == "" {
		return ParsedAddress{}, errors.New("empty address")
	}
	switch hint {
	case "eth":
		h := a
		if len(a) > 2 && has0x(a) {
			h = a[2:]
		}
		if !hexN(h, 40) {
			return ParsedAddress{}, errors.New("not a 20-byte Ethereum address")
		}
		b, _ := hex.DecodeString(h)
		return ParsedAddress{Type: TypeEthereum, Payload: b, Display: a}, nil
	case "sol":
		d, ok := Base58Decode(a, BitcoinAlphabet)
		if !ok || len(d) != 32 {
			return ParsedAddress{}, errors.New("not a 32-byte Solana address")
		}
		return ParsedAddress{Type: TypeSolana, Payload: d, Display: a}, nil
	case "dot":
		_, id, ok := SS58Decode(a)
		if !ok {
			return ParsedAddress{}, errors.New("not a valid SS58 address")
		}
		return ParsedAddress{Type: TypePolkadot, Payload: id, Display: a}, nil
	case "zbc", "zbs":
		return zbcForm(a)
	}
	// btc, ada, xrp, trx, xtz: detection reads the address; the hint is a check, never a reading
	p, err := parseAuto(a)
	if err != nil {
		return p, err
	}
	if hint != "" && chainOfType[p.Type] != hint {
		return ParsedAddress{}, fmt.Errorf("not a %s address: it reads as %s", chainNames[hint], AccountTypeName(p.Type))
	}
	return p, nil
}

// looksZbc is shape only: PREFIX then a separator, or the bare form: 59 significant characters, ZBC/ZBQ/ZBS prefix, base32 body.
func looksZbc(a string) bool {
	if len(a) > 4 && (a[3] == '_' || a[3] == '-') {
		return true
	}
	n := ZbcSignificant(a)
	if len(n) != 59 || !(strings.HasPrefix(n, "ZBC") || strings.HasPrefix(n, "ZBQ") || strings.HasPrefix(n, "ZBS")) {
		return false
	}
	for _, c := range n[3:] {
		if !strings.ContainsRune("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", c) {
			return false
		}
	}
	return true
}

func bech32Prefixed(a string) bool {
	low5 := a
	if len(low5) > 5 {
		low5 = low5[:5]
	}
	low5 = strings.ToLower(low5)
	return strings.HasPrefix(low5, "bc1") || strings.HasPrefix(low5, "tb1") || strings.HasPrefix(low5, "bcrt1")
}

func bech32Bitcoin(a string) (ParsedAddress, error) {
	_, version, prog, ok := SegwitDecode(a)
	if !ok {
		return ParsedAddress{}, errors.New("invalid Bitcoin bech32 address")
	}
	switch {
	case version == 0 && len(prog) == 20:
		return ParsedAddress{Type: TypeBitcoinP2WPKH, Payload: prog, Display: a}, nil
	case version == 0 && len(prog) == 32:
		return ParsedAddress{Type: TypeBitcoinP2WSH, Payload: prog, Display: a}, nil
	case version == 1 && len(prog) == 32:
		return ParsedAddress{Type: TypeBitcoinTaproot, Payload: prog, Display: a}, nil
	}
	return ParsedAddress{}, errors.New("unsupported Bitcoin witness program")
}

func base58Bitcoin(a string) (ParsedAddress, bool) {
	if raw, ok := Base58Decode(a, BitcoinAlphabet); ok && len(raw) == 25 {
		if body := Base58CheckDecode(a, BitcoinAlphabet); len(body) == 21 {
			if body[0] == 0x00 {
				return ParsedAddress{Type: TypeBitcoinP2PKH, Payload: body[1:], Display: a}, true
			}
			if body[0] == 0x05 {
				return ParsedAddress{Type: TypeBitcoinP2SH, Payload: body[1:], Display: a}, true
			}
		}
	}
	return ParsedAddress{}, false
}

// CardanoEnterprise is the main network's enterprise address (addr1v...) of a 28-byte payment key hash.
func CardanoEnterprise(keyHash []byte) string {
	return Bech32EncodePlain("addr", append([]byte{0x61}, keyHash...))
}

func cardano(a string) (ParsedAddress, error) {
	hrp, raw, ok := Bech32DecodePlain(a)
	if !ok || hrp != "addr" || len(raw) == 0 {
		return ParsedAddress{}, errors.New("invalid Cardano address (a typo or a wrong checksum)")
	}
	kind, network := raw[0]>>4, raw[0]&0x0F
	if network != 1 {
		return ParsedAddress{}, fmt.Errorf("a Cardano address of another network than the main network (network id %d)", network)
	}
	switch {
	case kind == 6 && len(raw) == 29:
		return ParsedAddress{Type: TypeCardano, Payload: raw[1:29], Display: a}, nil
	case (kind == 0 || kind == 2) && len(raw) == 57:
		// a base address (payment key + stake part) is the account of its payment key, written as its enterprise address
		shown := CardanoEnterprise(raw[1:29])
		return ParsedAddress{Type: TypeCardano, Payload: raw[1:29], Display: shown,
			Note: fmt.Sprintf("%s is read as the account %s (the enterprise address of its payment key)", a, shown)}, nil
	case kind == 1 || kind == 3:
		return ParsedAddress{}, errors.New("a Cardano base address whose payment part is a script: no key signs for it")
	case kind == 4:
		return ParsedAddress{}, errors.New("a Cardano pointer address: give the base (addr1q…) or enterprise (addr1v…) address of the payment key")
	case kind == 5:
		return ParsedAddress{}, errors.New("a Cardano pointer address of a script: no key signs for it")
	case kind == 7:
		return ParsedAddress{}, errors.New("a Cardano enterprise address of a script: no key signs for it")
	case kind == 14 || kind == 15:
		return ParsedAddress{}, errors.New("a Cardano reward (stake) address: it holds no payment key, so it names no account")
	}
	return ParsedAddress{}, errors.New("invalid Cardano address (a header or a length no Cardano address has)")
}

const oneCase = "read as a Solana key only with the chain named (--chain solana): a Solana key is written in upper and lower case letters, " +
	"and this text is in one case (but for at most one letter), as a mistyped Bitcoin bech32 address is"

// parseAuto is detection (addresses.md 3, step 7). A text that begins like one form's address and is refused as it goes
// on to the forms below that carry a checksum; the forms without one (Solana, 64 hex) are never tried for such a text.
func parseAuto(a string) (ParsedAddress, error) {
	var refusal []string
	if len(a) == 42 && has0x(a) && hexN(a[2:], 40) {
		b, _ := hex.DecodeString(a[2:])
		return ParsedAddress{Type: TypeEthereum, Payload: b, Display: a}, nil
	}
	if looksZbc(a) {
		return zbcForm(a)
	}
	if bech32Prefixed(a) {
		p, err := bech32Bitcoin(a)
		if err == nil {
			return p, nil
		}
		refusal = append(refusal, err.Error())
	}
	if (a[0] == '1' || a[0] == '3') && len(a) >= 26 && len(a) <= 35 {
		if p, ok := base58Bitcoin(a); ok {
			return p, nil
		}
	}
	low := a
	if len(low) > 11 {
		low = low[:11]
	}
	low = strings.ToLower(low)
	decided := len(a) > 5 && (a[:5] == "addr1" || a[:5] == "ADDR1")
	cardanoNote := ""
	switch {
	case strings.HasPrefix(low, "addr_test1"):
		cardanoNote = "a Cardano testnet address: the account is the main network's addr1… address of the same key"
	case strings.HasPrefix(low, "stake1"), strings.HasPrefix(low, "stake_test1"):
		cardanoNote = "a Cardano reward (stake) address: it holds no payment key, so it names no account"
	case !decided && len(a) > 5 && strings.HasPrefix(low, "addr1"):
		cardanoNote = "invalid Cardano address (a typo or a wrong checksum)"
	}
	if decided {
		p, err := cardano(a)
		if err == nil {
			return p, nil
		}
		refusal = append(refusal, err.Error())
	}
	if a[0] == 'T' && len(a) == 34 {
		if body := Base58CheckDecode(a, BitcoinAlphabet); len(body) == 21 && body[0] == 0x41 {
			return ParsedAddress{Type: TypeTron, Payload: body[1:], Display: a}, nil
		}
		refusal = append(refusal, "invalid Tron address")
	}
	if a[0] == 'r' && len(a) >= 25 && len(a) <= 35 {
		if body := Base58CheckDecode(a, RippleAlphabet); len(body) == 21 && body[0] == 0x00 {
			return ParsedAddress{Type: TypeRipple, Payload: body[1:], Display: a}, nil
		}
		refusal = append(refusal, "invalid Ripple address")
	}
	if strings.HasPrefix(a, "tz1") {
		if body := Base58CheckDecode(a, BitcoinAlphabet); len(body) == 23 && body[0] == 0x06 && body[1] == 0xa1 && body[2] == 0x9f {
			return ParsedAddress{Type: TypeTezos, Payload: body[3:], Display: a}, nil
		}
		refusal = append(refusal, "invalid Tezos address")
	}
	if _, id, ok := SS58Decode(a); ok && len(id) == 32 {
		return ParsedAddress{Type: TypePolkadot, Payload: id, Display: a}, nil
	}
	if len(refusal) == 0 && len(a) >= 32 && len(a) <= 44 {
		if d, ok := Base58Decode(a, BitcoinAlphabet); ok && len(d) == 32 {
			lower, upper := 0, 0
			for i := 0; i < len(a); i++ {
				if a[i] >= 'a' && a[i] <= 'z' {
					lower++
				} else if a[i] >= 'A' && a[i] <= 'Z' {
					upper++
				}
			}
			if min(lower, upper) > 1 {
				return ParsedAddress{Type: TypeSolana, Payload: d, Display: a}, nil
			}
			refusal = append(refusal, oneCase)
		}
	}
	if len(refusal) == 0 && hexN(a, 64) {
		key, _ := hex.DecodeString(a)
		return ParsedAddress{Type: TypeZooBC, Payload: key, Display: a}, nil
	}
	if len(refusal) > 0 {
		return ParsedAddress{}, errors.New(strings.Join(refusal, "; "))
	}
	if raw, ok := Base58Decode(a, BitcoinAlphabet); ok && len(raw) > 40 && raw[0] == 0x82 && raw[1] == 0xd8 && raw[2] == 0x18 {
		return ParsedAddress{}, errors.New("a Cardano Byron (legacy) address: give the Shelley address (addr1…) of the account")
	}
	if cardanoNote != "" {
		return ParsedAddress{}, errors.New(cardanoNote)
	}
	return ParsedAddress{}, errors.New("unrecognised address. Supported: ZooBC (ZBC_/ZBQ_/ZBS_), Bitcoin, Ethereum, Solana, Polkadot, Cardano, Ripple, Tron, Tezos. " +
		"Use --chain to force one.")
}

// EIP55Fails says whether 40 hex digits are in mixed case and their EIP-55 checksum does not match. One case only
// carries no checksum.
func EIP55Fails(digits string) bool {
	lower, upper := false, false
	for i := 0; i < len(digits); i++ {
		lower = lower || (digits[i] >= 'a' && digits[i] <= 'f')
		upper = upper || (digits[i] >= 'A' && digits[i] <= 'F')
	}
	if !lower || !upper {
		return false
	}
	h := hex.EncodeToString(Keccak256([]byte(strings.ToLower(digits))))
	for i := 0; i < len(digits); i++ {
		c := digits[i]
		isUpper, isLower := c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z'
		if (isUpper || isLower) && (h[i] >= '8') != isUpper {
			return true
		}
	}
	return false
}

// ParseAddress reads an address as spec/addresses.md section 3 says; chain names the chain (--chain), and a name that is
// no chain's is no hint. A node's name (ZNK_) reads as the node's own account, type 17: ParseAccount refuses it. What is
// refused is refused: there is no second reading.
func ParseAddress(text, chain string) (ParsedAddress, error) {
	a := strings.Trim(text, " \t\r\n")
	hint := ""
	if chain != "" {
		hint = chains[strings.ToLower(chain)]
	}
	zoobcHint := hint == "zbc" || hint == "zbs"
	if (hint == "" || zoobcHint) && looksZbc(a) {
		prefix := ZbcSignificant(a)
		if len(prefix) > 3 {
			prefix = prefix[:3]
		}
		switch prefix {
		case "ZTX":
			return ParsedAddress{}, errors.New("ZTX_ is a transaction id, not an account")
		case "ZBG":
			return ParsedAddress{}, errors.New("ZBG_ is a gateway's machine key, not an account: pay its owner's ZBC_ address")
		case "ZBR":
			return ParsedAddress{}, errors.New("ZBR_ is a relay's machine key, not an account: pay its owner's ZBC_ address")
		case "ZBC", "ZBQ", "ZBS":
		case "ZNK":
			p, err := parseHinted(a, hint)
			if err == nil && p.Type == TypeZooBC {
				p = ParsedAddress{Type: TypeNode, Payload: p.Payload, Display: a}
			}
			return p, err
		default:
			return ParsedAddress{}, fmt.Errorf("the prefix %s_ names no account (accounts are ZBC_ and ZBQ_, datasets ZBS_, node keys ZNK_)", prefix)
		}
	}
	if hexN(a, 64) {
		if hint == "zbc" {
			key, _ := hex.DecodeString(a)
			return ParsedAddress{Type: TypeZooBC, Payload: key, Display: a}, nil
		}
		if hint == "" {
			return ParsedAddress{}, errors.New("64 hex characters are a key or a hash, not an address: write the ZBC_ form, or say the chain is ZooBC " +
				"to pay the account of that key")
		}
	}
	if (hint == "" || hint == "eth") && len(a) == 42 && has0x(a) && hexN(a[2:], 40) && EIP55Fails(a[2:]) {
		return ParsedAddress{}, errors.New("the Ethereum address is in mixed case, so it carries an EIP-55 checksum, and the checksum does not match: " +
			"a character is wrong")
	}
	return parseHinted(a, hint)
}

// The node's own words for the places where a node's account may not stand (addresses.md 3).
const (
	NodeName             = "this is a node's name, not an account: name its owner's ZBC_ account"
	NodeReceivesNothing  = "a node's own account (type 17) receives nothing: name its owner's account"
	NodeApprovesNoEscrow = "a node's own account (type 17) approves no escrow"
)

var nodeRoles = map[string]string{"recipient": NodeReceivesNothing, "new_recipient": NodeReceivesNothing, "receiver": NodeReceivesNothing,
	"proposed_sender": NodeReceivesNothing, "approver": NodeApprovesNoEscrow}

// NodeAccountError is a node's name, or its account, where another account is asked. The text is shown as it is,
// without anything before it.
type NodeAccountError struct{ Message string }

func (e *NodeAccountError) Error() string { return e.Message }

func nodeAccountError(role string) *NodeAccountError {
	if m, ok := nodeRoles[role]; ok {
		return &NodeAccountError{m}
	}
	return &NodeAccountError{NodeName}
}

// IsNodeAccountError says whether err is a NodeAccountError.
func IsNodeAccountError(err error) bool {
	var n *NodeAccountError
	return errors.As(err, &n)
}

// IsNodeAccount says whether typed account bytes are a node's own account (type 17).
func IsNodeAccount(account []byte) bool {
	return len(account) >= 4 && account[0] == TypeNode && account[1] == 0 && account[2] == 0 && account[3] == 0
}

func isNodeName(text string) bool { return strings.HasPrefix(ZbcSignificant(text), "ZNK") }

// ParseAccount is ParseAddress for text that names an account to pay, to approve or to write into a body: it refuses a
// node's name (ZNK_). ParseAddress reads such a name as the node's own account (type 17), which receives nothing: the
// chain refuses a transfer to it (spec/node-keys.md 5, addresses.md 3). role is the parameter it is for; a recipient and
// an escrow approver are refused in the node's own words. A NodeAccountError for a node, another error for any other text
// that is no account.
func ParseAccount(text, chain, role string) (ParsedAddress, error) {
	if isNodeName(text) {
		return ParsedAddress{}, nodeAccountError(role)
	}
	p, err := ParseAddress(text, chain)
	if err != nil {
		return p, err
	}
	if p.Type == TypeNode {
		return ParsedAddress{}, nodeAccountError(role)
	}
	return p, nil
}

// ParseKey32 reads a registry key parameter: 64 hex (optionally 0x) or a ZNK_/ZBG_/ZBR_ text address. An account's
// address is none.
func ParseKey32(text string) ([]byte, error) {
	if len(text) == 66 && text[3] == '_' {
		if prefix := strings.ToUpper(text[:3]); prefix != "ZNK" && prefix != "ZBG" && prefix != "ZBR" {
			return nil, fmt.Errorf("a registry key is a ZNK_, ZBG_ or ZBR_ address or 64 hex characters, not a %s_ address", prefix)
		}
		_, payload, ok := DecodeZbcAddress(text)
		if !ok {
			return nil, errors.New("invalid address checksum")
		}
		return payload, nil
	}
	h := strings.TrimPrefix(strings.TrimPrefix(text, "0x"), "0X")
	if !IsHex(h, 64) {
		return nil, errors.New("key must be a 64-hex string or a ZNK_/ZBG_/ZBR_ address")
	}
	b, _ := hex.DecodeString(h)
	return b, nil
}
