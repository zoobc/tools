// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

package zbc

import (
	"bytes"
	"crypto/sha3"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Typed node keys: the layout of a chain that has them (spec/node-keys.md). A chain with bare node keys
// names a node by its Ed25519 public key; everything outside this file keeps that layout. ML-DSA-44 keys are data here:
// their type, length, hash, name and account, and the bodies built from a typed key and a proof made elsewhere. This
// package does not sign with them.

// Node key types.
const (
	NodeKeyEd25519 = 1
	NodeKeyMLDSA44 = 2
)

// Domains of a node's typed signatures.
const (
	NodeOwnerDomain = "ZBC-NODE-OWNER-V1"
	NodeDutyDomain  = "ZBC-DUTY-V1"
)

const nodeKeyHashTag = "ZBC-NODE-KEY-V1"

// signature: the typed signature's length, its type byte included.
var nodeKeyKinds = map[byte]struct {
	word      string
	length    int
	signature int
}{NodeKeyEd25519: {"ed25519", 32, 65}, NodeKeyMLDSA44: {"ml-dsa-44", 1312, 2421}}

// NodeProofWord begins a proof line (spec/node-keys.md 8).
const NodeProofWord = "ZBCNODE1:"

// NodeProofLifeBlocks is how many blocks a proof of ownership stays good after the block it names.
const NodeProofLifeBlocks = 720

// KeyChangeNote is what the output of a key change says.
const KeyChangeNote = "The change takes effect node_key_change_delay_blocks after its block (GET /api/v1/blockchain/fee-params); until then the node " +
	"works with its old key. The replaced key can never be used again."

// The commands a node's own account may send; the first four only a node may send on a chain with typed node keys.
var dutyCommands = []string{"fee-vote-commit", "fee-vote-reveal", "governance-vote", "queue-attendance", "attest-event"}
var nodeOnlyCommands = dutyCommands[:4]

// paidByTheNode: the one duty a node's own account pays a fee for (a queued node's comes from its stake).
var paidByTheNode = []string{"queue-attendance"}

// IsPaidByTheNode says whether a node's own account pays a fee for the command.
func IsPaidByTheNode(command string) bool { return slices.Contains(paidByTheNode, command) }

var nodeKeyCommands = []string{"register-node", "update-node", "remove-node", "claim-node"}

// IsDutyCommand says whether a node's own account may send the command.
func IsDutyCommand(command string) bool { return slices.Contains(dutyCommands, command) }

// IsNodeKeyCommand says whether the command takes the node's key as node_privkey and names the node in its body.
func IsNodeKeyCommand(command string) bool { return slices.Contains(nodeKeyCommands, command) }

// NodeKey is a node's public key with its type. Make one with NodeKeyFromTyped, which checks it.
type NodeKey struct {
	Type byte
	Key  []byte
}

// NodeKeyFromTyped reads type byte || key.
func NodeKeyFromTyped(typed []byte) (NodeKey, error) {
	if len(typed) == 0 {
		return NodeKey{}, errors.New("empty node key")
	}
	kind, ok := nodeKeyKinds[typed[0]]
	if !ok {
		return NodeKey{}, fmt.Errorf("unknown node key type %d", typed[0])
	}
	if len(typed) != 1+kind.length {
		return NodeKey{}, fmt.Errorf("a node key of type %s has %d bytes, got %d", kind.word, kind.length, len(typed)-1)
	}
	return NodeKey{typed[0], append([]byte{}, typed[1:]...)}, nil
}

// TypeName is ed25519 or ml-dsa-44.
func (k NodeKey) TypeName() string { return nodeKeyKinds[k.Type].word }

// Typed is type byte || key: what a registration carries.
func (k NodeKey) Typed() []byte { return append([]byte{k.Type}, k.Key...) }

// Hash is SHA3-256("ZBC-NODE-KEY-V1" || typed key): what names the node on the chain.
func (k NodeKey) Hash() []byte {
	sum := sha3.Sum256(append([]byte(nodeKeyHashTag), k.Typed()...))
	return sum[:]
}

// Name is the node's ZNK_ text, over the key hash.
func (k NodeKey) Name() string { return MustEncodeZbcAddress(k.Hash(), "ZNK") }

// AccountBytes is the node's own account: type 17 || key hash (36 bytes). It sends duties and receives nothing.
func (k NodeKey) AccountBytes() []byte { return TypedAddress(TypeNode, k.Hash()) }

// ID is the first 8 bytes of the key hash, little-endian, with the top bit cleared.
func (k NodeKey) ID() int64 {
	return int64(binary.LittleEndian.Uint64(k.Hash()[:8]) & 0x7FFFFFFFFFFFFFFF)
}

// NodeSign is a typed Ed25519 signature: 01 || Ed25519(seed, domain || 00 || message).
func NodeSign(domain string, message []byte, kp KeyPair) []byte {
	return append([]byte{NodeKeyEd25519}, kp.Sign(append(append([]byte(domain), 0), message...))...)
}

// IsNodeKeyText says whether a key text is meant as a typed node key, well written or not: it begins with a type word
// and a colon.
func IsNodeKeyText(text string) bool {
	t := strings.ToLower(text)
	return strings.HasPrefix(t, "ed25519:") || strings.HasPrefix(t, "ml-dsa-44:")
}

// NodeKeyPairFromText reads ed25519:<64 hex>. The key pair is the node on a chain with typed node keys: as the sender of a transaction
// it is the node's own account. The text is a secret: no error repeats it.
func NodeKeyPairFromText(text string) (KeyPair, error) {
	if strings.HasPrefix(text, "ml-dsa-44:") {
		return KeyPair{}, errors.New("ML-DSA-44 node keys are data only here: this tool does not sign with them")
	}
	secret, ok := strings.CutPrefix(text, "ed25519:")
	if !ok || !IsHex(secret, 64) {
		return KeyPair{}, errors.New("a node's key must be written ed25519:<64 hex characters>")
	}
	if strings.Trim(secret, "0") == "" {
		return KeyPair{}, errors.New("a node's key cannot be zero")
	}
	kp, err := KeyPairFromHex(secret)
	if err != nil {
		return KeyPair{}, err
	}
	kp.node = &NodeKey{NodeKeyEd25519, kp.PublicKey}
	return kp, nil
}

// NodeKey is the typed key of a pair made by NodeKeyPairFromText; false for an ordinary key pair.
func (k KeyPair) NodeKey() (NodeKey, bool) {
	if k.node == nil {
		return NodeKey{}, false
	}
	return *k.node, true
}

// OwnershipMessage is what a node's key signs, under ZBC-NODE-OWNER-V1, to be owned by an account.
func OwnershipMessage(ownerAccount []byte, block ReferenceBlock) []byte {
	return NewWriter().Bytes(ownerAccount).Bytes(block.Hash).U32(block.Height).Finish()
}

// TypedProofOfOwnership is the ownership message and the node's typed signature of it.
func TypedProofOfOwnership(ownerAccount []byte, node KeyPair, block ReferenceBlock) []byte {
	msg := OwnershipMessage(ownerAccount, block)
	return append(msg, NodeSign(NodeOwnerDomain, msg, node)...)
}

// RegisterNodeBody is the body of a NodeRegistration.
func RegisterNodeBody(node NodeKey, ownerAccount []byte, lockedBalance int64, proof []byte) []byte {
	return NewWriter().Bytes(node.Typed()).Bytes(ownerAccount).I64(lockedBalance).Bytes(proof).Finish()
}

// UpdateNodeBody is the body of a NodeRegistrationUpdate. A newKey, when not nil, changes the node's key; the proof is
// then the new key's.
func UpdateNodeBody(currentKeyHash [32]byte, lockedBalance int64, proof []byte, newKey *NodeKey) []byte {
	change := []byte{0}
	if newKey != nil {
		change = newKey.Typed()
	}
	return NewWriter().Bytes(currentKeyHash[:]).I64(lockedBalance).Bytes(change).Bytes(proof).Finish()
}

// RemoveNodeBody is the body of a NodeRegistrationRemove.
func RemoveNodeBody(keyHash [32]byte) []byte { return append([]byte{}, keyHash[:]...) }

// ClaimNodeBody is the body of a ClaimNodeRegistration.
func ClaimNodeBody(keyHash [32]byte, proof []byte) []byte {
	return append(append([]byte{}, keyHash[:]...), proof...)
}

// NodeProof is a proof line read: the node's typed key and the proof of ownership it made. Nothing secret.
type NodeProof struct {
	Key         NodeKey
	Message     []byte
	Signature   []byte // typed: its type byte first
	BlockHeight uint32
}

// Proof is what a body carries: message || typed signature.
func (p NodeProof) Proof() []byte { return append(append([]byte{}, p.Message...), p.Signature...) }

// VerifiedHere says whether CheckNodeProof verifies the signature: an Ed25519 one. An ML-DSA-44 one is for the C++ tools
// and the chain.
func (p NodeProof) VerifiedHere() bool { return p.Key.Type == NodeKeyEd25519 }

// IsNodeProofText says whether a text is meant as a proof line, well written or not.
func IsNodeProofText(text string) bool {
	return strings.HasPrefix(strings.TrimSpace(text), NodeProofWord)
}

// WriteNodeProof is the proof line of a typed key and its proof of ownership (message || typed signature).
func WriteNodeProof(key NodeKey, proof []byte) string {
	b := append(key.Typed(), proof...)
	sum := sha3.Sum256(b)
	return NodeProofWord + base64.StdEncoding.EncodeToString(append(b, sum[:4]...))
}

// ReadNodeProof reads a proof line. The signature inside is not checked here: CheckNodeProof does that.
func ReadNodeProof(line string) (NodeProof, error) {
	damaged := errors.New("the node's proof is damaged: copy the whole line again")
	text, ok := strings.CutPrefix(strings.TrimSpace(line), NodeProofWord)
	if !ok {
		return NodeProof{}, errors.New("this is not a node's proof: it begins with " + NodeProofWord)
	}
	all, err := base64.StdEncoding.Strict().DecodeString(text)
	if err != nil || len(all) < 5 || strings.ContainsAny(text, "\r\n") {
		return NodeProof{}, damaged
	}
	b := all[:len(all)-4]
	if sum := sha3.Sum256(b); !bytes.Equal(sum[:4], all[len(all)-4:]) {
		return NodeProof{}, damaged
	}
	kind, ok := nodeKeyKinds[b[0]]
	if !ok {
		return NodeProof{}, errors.New("the node's proof names a key type this program does not know")
	}
	keySize := 1 + kind.length
	if len(b) <= keySize+kind.signature {
		return NodeProof{}, errors.New("the node's proof is too short for its key type")
	}
	key, err := NodeKeyFromTyped(b[:keySize])
	if err != nil {
		return NodeProof{}, err
	}
	message, signature := b[keySize:len(b)-kind.signature], b[len(b)-kind.signature:]
	var height uint32
	if len(message) >= 4 {
		height = binary.LittleEndian.Uint32(message[len(message)-4:])
	}
	return NodeProof{key, message, signature, height}, nil
}

// CheckNodeProof refuses a proof that is not good for account, the typed account that signs the transaction. Usage
// error: made for another account, or too old for a chain at tipHeight (nil = not asked). Exit 10: the signature is not
// the key's. An ML-DSA-44 signature is not verified here (this package does not hold that algorithm: p.VerifiedHere is
// false): the caller says so, and the chain judges it.
func CheckNodeProof(p NodeProof, account []byte, tipHeight *uint32) error {
	if len(p.Message) != len(account)+36 || !bytes.Equal(p.Message[:len(account)], account) {
		return Usage("this proof was made for another account than the one that signs here: make it again on the node for this account")
	}
	good := p.Signature[0] == p.Key.Type
	if good && p.Key.Type == NodeKeyEd25519 {
		good = Ed25519Verify(append(append([]byte(NodeOwnerDomain), 0), p.Message...), p.Signature[1:], p.Key.Key)
	}
	if !good {
		return &ToolError{Code: ExitVerifyFailed, Message: "the proof's signature is not the node key's: make it again on the node"}
	}
	if tipHeight != nil && uint64(*tipHeight)+1 > uint64(p.BlockHeight)+NodeProofLifeBlocks {
		return Usage("this proof names block %d and the chain is at %d: it is too old (%d blocks at most); make it again on the node", p.BlockHeight, *tipHeight, NodeProofLifeBlocks)
	}
	return nil
}

// NodeArg is what stands in a node's place on the command line: its key (Pair), its proof line (Proof) or its name alone.
type NodeArg struct {
	Hash  []byte
	Name  string
	Key   *NodeKey
	Pair  *KeyPair
	Proof *NodeProof
}

// ReadNodeArg reads ed25519:<64 hex>, a proof line, or (where nothing has to be proven) a ZNK_ name. No error repeats
// the text.
func ReadNodeArg(text string, nameWillDo bool) (NodeArg, error) {
	if IsNodeProofText(text) {
		p, err := ReadNodeProof(text)
		if err != nil {
			return NodeArg{}, err
		}
		return NodeArg{Hash: p.Key.Hash(), Name: p.Key.Name(), Key: &p.Key, Proof: &p}, nil
	}
	if isNodeName(text) {
		if !nameWillDo {
			return NodeArg{}, errors.New("a node's name proves nothing: give the node's proof line or its key")
		}
		hash, err := ParseKey32(text)
		if err != nil {
			return NodeArg{}, errors.New("not a valid ZNK_ name")
		}
		return NodeArg{Hash: hash, Name: MustEncodeZbcAddress(hash, "ZNK")}, nil
	}
	pair, err := NodeKeyPairFromText(text)
	if err != nil {
		return NodeArg{}, err
	}
	return NodeArg{Hash: pair.node.Hash(), Name: pair.node.Name(), Key: pair.node, Pair: &pair}, nil
}

// IsTypedNodeText says whether a node argument asks for the layout with typed node keys: a typed key or a proof line.
func IsTypedNodeText(text string) bool { return IsNodeKeyText(text) || IsNodeProofText(text) }

// TypedNodeLayout says whether the parameters of a registration command ask for the layout with typed node keys
// (spec/node-keys.md 7).
func TypedNodeLayout(command string, params map[string]string) bool {
	if !IsNodeKeyCommand(command) {
		return false
	}
	node := params["node_privkey"]
	return IsTypedNodeText(node) || isNodeName(node) || (command == "update-node" && params["new_node_privkey"] != "")
}

// NeedsReferenceBlock says whether a proof of ownership is made here, from the latest block. A proof line names its own
// block.
func NeedsReferenceBlock(def *TxDef, params map[string]string) bool {
	if !def.NeedsNode || !TypedNodeLayout(def.Command, params) {
		return def.NeedsNode
	}
	if def.Command == "claim-node" {
		return true // the proof of ownership is made at the latest block
	}
	proving := params["node_privkey"]
	if def.Command == "update-node" && params["new_node_privkey"] != "" {
		proving = params["new_node_privkey"]
	}
	return !IsNodeProofText(proving)
}

// nodeArgs reads the node a registration command names and, in a key change, its new key.
func nodeArgs(command string, params map[string]string) (node NodeArg, next *NodeArg, err error) {
	newText := ""
	if command == "update-node" {
		newText = params["new_node_privkey"]
	}
	if node, err = ReadNodeArg(params["node_privkey"], command == "remove-node" || newText != ""); err != nil {
		return node, nil, Usage("node_privkey: %v", err)
	}
	if newText == "" {
		return node, nil, nil
	}
	n, err := ReadNodeArg(newText, false)
	if err != nil {
		return node, nil, Usage("new_node_privkey: %v", err)
	}
	if bytes.Equal(n.Hash, node.Hash) {
		return node, nil, Usage("new_node_privkey is the node's present key: nothing to change")
	}
	return node, &n, nil
}

// CheckNodeArgs refuses, before anything is asked of a node, node arguments that cannot be right, and a proof line that
// is not this sender's.
func CheckNodeArgs(def *TxDef, params map[string]string, sender KeyPair) error {
	if !TypedNodeLayout(def.Command, params) {
		return nil
	}
	node, next, err := nodeArgs(def.Command, params)
	if err != nil {
		return err
	}
	proving := node
	if next != nil {
		proving = *next
	}
	if def.Command != "remove-node" && proving.Proof != nil {
		return CheckNodeProof(*proving.Proof, sender.AccountBytes(), nil)
	}
	return nil
}

// TypedNodeKeys is which node keys a chain has (spec/node-keys.md 6): true = typed, false = bare, nil = not known. info
// is the node/info reply, feeParams the fee-params reply (nil = not read), both as JSON values. No version number decides.
func TypedNodeKeys(info any, feeParams any) *bool {
	typed := true
	if m, ok := info.(map[string]any); ok {
		if v, isText := m["node_key_type"].(string); isText && v != "" {
			return &typed
		}
	}
	reply, ok := feeParams.(map[string]any)
	if !ok {
		return nil
	}
	_, typed = reply["node_key_change_delay_blocks"]
	return &typed
}

// IsNodeCommand reports whether a command signs for a node or names it in its body, so that it has to learn which node
// keys the chain has.
func IsNodeCommand(command string) bool { return IsNodeKeyCommand(command) || IsDutyCommand(command) }

// CheckLayout refuses (usage error) parameters that cannot be right for a chain whose layout is known
// (spec/node-keys.md 7); typed nil = not known, nothing is refused.
func CheckLayout(def *TxDef, params map[string]string, typed *bool) error {
	if typed == nil {
		return nil
	}
	if !*typed {
		for _, p := range def.Params {
			if p.Kind == "privkey" && !p.List && IsTypedNodeText(params[p.Name]) {
				return Usage("this chain has bare node keys: give the node's key as 64 hex characters, without a type word")
			}
		}
		if def.Command == "update-node" && params["new_node_privkey"] != "" {
			return Usage("this chain has bare node keys: a node's key cannot be changed there")
		}
		return nil
	}
	node := params["node_privkey"]
	if (IsNodeKeyCommand(def.Command) && !(IsTypedNodeText(node) || isNodeName(node))) ||
		(slices.Contains(nodeOnlyCommands, def.Command) && !IsNodeKeyText(params[def.SenderKey])) {
		return Usage("this chain has typed node keys: give the node's key as ed25519:<64 hex characters>")
	}
	return nil
}

// ownershipProof is message || typed signature: made here with the node's key at the latest block, or the one of its
// proof line, checked.
func ownershipProof(a NodeArg, in CustomInput) ([]byte, error) {
	if a.Proof != nil {
		var tip *uint32
		if in.Block != nil {
			tip = &in.Block.Height
		}
		if err := CheckNodeProof(*a.Proof, in.Sender.AccountBytes(), tip); err != nil {
			return nil, err
		}
		return a.Proof.Proof(), nil
	}
	if in.Block == nil {
		return nil, Internal("proof of ownership needs the latest block")
	}
	return TypedProofOfOwnership(in.Sender.AccountBytes(), *a.Pair, *in.Block), nil
}

// typedNodeFields fills the fields of the registration bodies on a chain with typed node keys (spec/node-keys.md 4, 8
// and 9).
func typedNodeFields(in CustomInput, computed map[string][]byte) (map[string]any, error) {
	command := in.Def.Command
	node, next, err := nodeArgs(command, in.Params)
	if err != nil {
		return nil, err
	}
	computed["node_public_key"] = node.Hash
	if command == "register-node" {
		computed["node_public_key"] = node.Key.Typed()
	}
	extra := map[string]any{"node_znk": node.Name}
	if node.Key != nil {
		extra["node_key_type"], extra["node_key_hash"] = node.Key.TypeName(), hex.EncodeToString(node.Hash)
	}
	if command == "remove-node" {
		return extra, nil
	}
	extra["owner_zbc"] = in.Sender.Address()
	if next != nil { // a key change: the new key proves itself, the present one is only named
		proof, err := ownershipProof(*next, in)
		if err != nil {
			return nil, err
		}
		computed["proof_of_ownership"] = append(next.Key.Typed(), proof...)
		extra["new_node_znk"], extra["new_node_key_type"], extra["new_node_key_hash"] = next.Name, next.Key.TypeName(), hex.EncodeToString(next.Hash)
		extra["key_change"] = KeyChangeNote
		if next.Proof != nil {
			extra["proof_verified"] = next.Proof.VerifiedHere()
		}
		return extra, nil
	}
	proof, err := ownershipProof(node, in)
	if err != nil {
		return nil, err
	}
	if command == "update-node" {
		proof = append([]byte{0}, proof...) // an update says before the proof whether it changes the key: 00 = it does not
	}
	computed["proof_of_ownership"] = proof
	if node.Proof != nil {
		extra["proof_verified"] = node.Proof.VerifiedHere()
	}
	return extra, nil
}
