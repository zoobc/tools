// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

package zbc

import (
	"bytes"
	"crypto/sha3"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ReferenceBlock is the block a proof of ownership refers to.
type ReferenceBlock struct {
	Hash   []byte
	Height uint32
}

// ProofOfOwnership is owner (36) || block hash (32) || height u32le, then the NODE key's signature over it
// (signing.md 6: the node consents to being owned; the chain verifies with the node's public key, rule poown_required).
func ProofOfOwnership(owner, node KeyPair, block ReferenceBlock) []byte {
	msg := NewWriter().Bytes(owner.AccountBytes()).Bytes(block.Hash).U32(block.Height).Finish()
	return append(msg, node.Sign(msg)...)
}

// CustomInput is what the hand-written parts need.
type CustomInput struct {
	Def       *TxDef
	Params    map[string]string
	Sender    KeyPair
	Ctx       SigningContext
	Timestamp int64
	Block     *ReferenceBlock
}

// NodeClaimDelayBlocks is how long another account's claim on a node waits for the owner when the node does not say
// (node_claim_delay_blocks of GET /api/v1/blockchain/fee-params).
const NodeClaimDelayBlocks = 40320

// withCommas writes a number with a comma between its thousands: 40,320.
func withCommas(n int64) string {
	s := strconv.FormatInt(n, 10)
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(s, "-")
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	if neg {
		return "-" + s
	}
	return s
}

// ClaimNotice is the recipient and message of a claim-node transaction: the node's registered owner and the notice it is
// sent. registry is the reply of GET /api/v1/nodes, claimer the claiming account (36 typed bytes), delayBlocks the
// chain's wait (NodeClaimDelayBlocks when the node does not say). The recipient is the owner account the registry lists
// for the node key. When the claimer is someone else, the message is "Claim on your node <node key hex>. It executes D
// blocks after the block that carries this claim, unless you remove the node with your owner key." with D written
// 40,320; the owner's own claim carries none. An error when the node key is not in the registry, has no owner, or the
// reply cannot be read. On a chain with typed node keys pass the node's key hash as nodePublicKey.
func ClaimNotice(registry any, nodePublicKey, claimer []byte, delayBlocks int64) (recipient []byte, message string, err error) {
	reply, ok := registry.(map[string]any)
	if !ok {
		return nil, "", errors.New("Cannot read the registered node owner: the reply is not a JSON object")
	}
	var nodes []any
	if n, present := reply["nodes"]; present && n != nil {
		if nodes, ok = n.([]any); !ok {
			return nil, "", errors.New("Cannot read the registered node owner: nodes is not a list")
		}
	}
	wanted := hex.EncodeToString(nodePublicKey)
	for _, item := range nodes {
		node, ok := item.(map[string]any)
		if !ok {
			return nil, "", errors.New("Cannot read the registered node owner: a node is not a JSON object")
		}
		if key, _ := node["node_public_key"].(string); key != wanted {
			continue
		}
		owner := ""
		if a, present := node["account_address"]; present {
			owner, ok = a.(string)
			if !ok {
				return nil, "", errors.New("Cannot read the registered node owner: account_address is not hex")
			}
		}
		if !IsHex(owner, 0) {
			return nil, "", errors.New("Cannot read the registered node owner: account_address is not hex")
		}
		recipient, _ = hex.DecodeString(owner)
		if bytes.Equal(recipient, claimer) {
			return recipient, "", nil
		}
		if len(recipient) == 0 {
			return nil, "", errors.New("The registered node has no owner account")
		}
		return recipient, fmt.Sprintf("Claim on your node %s. It executes %s blocks after the block that carries this claim, unless you remove the node with your owner key.",
			wanted, withCommas(delayBlocks)), nil
	}
	return nil, "", errors.New("The node key is not in the node's registry")
}

// ComputeFields fills ctx.Computed for the fields the generic serialiser cannot produce; returns extra output fields.
// in.Ctx is the chain signed for: the key proof of register-gateway and register-relay binds its genesis hash.
func ComputeFields(in CustomInput, ctx *BodyContext) (map[string]any, error) {
	if ctx.Computed == nil {
		ctx.Computed = map[string][]byte{}
	}
	extra := map[string]any{}
	p := in.Params
	if TypedNodeLayout(in.Def.Command, p) {
		return typedNodeFields(in, ctx.Computed)
	}
	if _, ok := RegistryKeyProof[in.Def.Command]; ok {
		proof, err := registryKeyProof(in, ctx)
		if err != nil {
			return nil, err
		}
		ctx.Computed["key_proof"] = proof
		extra["key_proof"] = hex.EncodeToString(proof)
		return extra, nil
	}
	switch in.Def.Command {
	case "store-file":
		return storeFile(in, ctx.Computed)
	case "escrow-request":
		text := p["expiry"]
		if text == "" {
			text = "0"
		}
		expiry, err := ParseInteger(text, "uint64", "expiry")
		if err != nil {
			return nil, err
		}
		if expiry == 0 { // a number of blocks, from the real clock: the request closes at its own block's height + expiry
			timeout, err := ParseInteger(p["timeout"], "int64", "timeout")
			if err != nil {
				return nil, err
			}
			left := max(0, timeout-time.Now().Unix())
			expiry = max(1, (left+SmithingPeriod-1)/SmithingPeriod)
		}
		ctx.Computed["expiry"] = NewWriter().I64(expiry).Finish()
		return map[string]any{"expiry_blocks": uint64(expiry)}, nil
	case "register-node", "update-node", "claim-node":
		if in.Block == nil {
			return nil, Internal("proof of ownership needs the latest block")
		}
		node, err := KeyPairFromHex(p["node_privkey"])
		if err != nil {
			return nil, Usage("%v", err)
		}
		ctx.Computed["proof_of_ownership"] = ProofOfOwnership(in.Sender, node, *in.Block)
		extra["node_znk"] = node.NodeAddress()
		extra["owner_zbc"] = in.Sender.Address()
	case "fee-vote-reveal":
		if in.Sender.node != nil { // a chain with typed node keys: the envelope's signature is the voter's
			ctx.Computed["voter_signature"] = []byte{}
			break
		}
		h, err := hex.DecodeString(p["recent_block_hash"])
		if err != nil {
			return nil, Usage("recent_block_hash must be hex")
		}
		height, err := ParseInteger(p["recent_block_height"], "uint32", "recent_block_height")
		if err != nil {
			return nil, err
		}
		vote, err := ParseInteger(p["fee_vote"], "int64", "fee_vote")
		if err != nil {
			return nil, err
		}
		sig := in.Sender.Sign(NewWriter().Bytes(h).U32(uint32(height)).I64(vote).Finish())
		ctx.Computed["voter_signature"] = NewWriter().U32(uint32(len(sig))).Bytes(sig).Finish()
	case "gateway-heartbeat":
		gw, err := KeyPairFromHex(p["gateway_privkey"])
		if err != nil {
			return nil, Usage("gateway_privkey is not a valid key")
		}
		height, err := ParseInteger(p["reference_height"], "uint32", "reference_height")
		if err != nil {
			return nil, err
		}
		h, err := hex.DecodeString(p["reference_block_hash"])
		if err != nil || len(h) != 32 {
			return nil, Usage("reference_block_hash must be 32 bytes (64 hex)")
		}
		ctx.Computed["signature"] = gw.Sign(NewWriter().Bytes(gw.PublicKey).U32(uint32(height)).Bytes(h).Finish())
		extra["gateway_key"] = hex.EncodeToString(gw.PublicKey)
		extra["reference_height"] = height
		extra["reference_block_hash"] = p["reference_block_hash"]
	}
	return extra, nil
}

// RegistryKeyProof names the commands whose body ends with the registered key's proof (rule
// registry_key_proof_of_possession): what the key is, and the tag it signs under.
var RegistryKeyProof = map[string]struct{ What, Tag string }{
	"register-gateway": {"gateway", "ZBC-REGISTER-GATEWAY"}, "register-relay": {"relay", "ZBC-REGISTER-RELAY"}}

// RegistryKeyProofMessage is what the registered key signs in a RegisterGateway or RegisterRelay: tag || genesis hash ||
// sender account || the body before the proof.
func RegistryKeyProofMessage(tag string, genesisHash, senderAccount, body []byte) []byte {
	return NewWriter().Bytes([]byte(tag)).Bytes(genesisHash).Bytes(senderAccount).Bytes(body).Finish()
}

// registryKeyProof is the 64 bytes a RegisterGateway or RegisterRelay body ends with: signed here by the registered
// key, or given and checked.
func registryKeyProof(in CustomInput, ctx *BodyContext) ([]byte, error) {
	k := RegistryKeyProof[in.Def.Command]
	keyText, given := in.Params[k.What+"_privkey"], in.Params["key_proof"]
	if (keyText != "") == (given != "") {
		return nil, Usage("the %s key signs its registration (rule registry_key_proof_of_possession): give %s_privkey or the key_proof it made, one of the two", k.What, k.What)
	}
	if in.Ctx.Version != 2 || len(in.Ctx.GenesisHash) != 32 {
		return nil, Usage("the %s key's proof binds the chain's genesis hash: name the chain (--genesis <hex>, or a node), not v1", k.What)
	}
	w := NewWriter()
	for _, f := range in.Def.Body {
		if f.Name == "key_proof" {
			continue
		}
		b, err := EncodeField(f, in.Params, ctx)
		if err != nil {
			return nil, err
		}
		w.Bytes(b)
	}
	before := w.Finish()
	message, registered := RegistryKeyProofMessage(k.Tag, in.Ctx.GenesisHash, in.Sender.AccountBytes(), before), before[:32]
	if keyText != "" {
		if !IsHex(keyText, 64) {
			return nil, Usage("%s_privkey must be 64 hex characters (a 32-byte private key)", k.What)
		}
		kp, err := KeyPairFromHex(keyText)
		if err != nil {
			return nil, Usage("%s_privkey is not a valid key", k.What)
		}
		if !bytes.Equal(kp.PublicKey, registered) {
			return nil, Usage("%s_privkey is not the private key of the %s key named; nothing was signed", k.What, k.What)
		}
		return kp.Sign(message), nil
	}
	if !IsHex(given, 128) {
		return nil, Usage("key_proof must be the 64-byte proof as 128 hex characters")
	}
	proof, _ := hex.DecodeString(given)
	if !Ed25519Verify(message, proof, registered) {
		return nil, &ToolError{Code: ExitVerifyFailed, Message: fmt.Sprintf("the key proof was not made by the %s key for this registration (this sender, this chain, this key, domain and url); nothing was signed", k.What)}
	}
	return proof, nil
}

// What the chain holds of a stored file.
const (
	SmithingPeriod     = 15      // seconds a block
	StoredPieceSize    = 1 << 20 // rule stored_file_size_bound: every piece of a stored file is 1 MiB, the last may be shorter
	StoreFileMaxPieces = 100000
	StoreFileMaxAllow  = 16
)

// StoredFileManifestRoot is what the upload route returns for a file: SHA3-256(piece_size u32le || total_size u64le ||
// the piece ids).
func StoredFileManifestRoot(pieceSize uint32, totalSize int64, pieceIDs []byte) []byte {
	sum := sha3.Sum256(NewWriter().U32(pieceSize).I64(totalSize).Bytes(pieceIDs).Finish())
	return sum[:]
}

// StoredFileOwnerRoot is the root a StoreFile body carries (rule stored_file_owner_root): the manifest root bound to
// its owner and its access block.
func StoredFileOwnerRoot(manifestRoot, owner, access []byte) []byte {
	sum := sha3.Sum256(NewWriter().Bytes([]byte("ZBC-STORED-FILE")).Bytes(manifestRoot).U8(byte(len(owner))).Bytes(owner).Bytes(access).Finish())
	return sum[:]
}

func storeFile(in CustomInput, computed map[string][]byte) (map[string]any, error) {
	p := in.Params
	pieces, err := hex.DecodeString(p["piece_ids"])
	if err != nil || len(pieces) == 0 || len(pieces)%32 != 0 {
		return nil, Usage("piece_ids must be a nonzero multiple of 32 bytes")
	}
	count := int64(len(pieces) / 32)
	pieceSize, err := ParseInteger(p["piece_size"], "uint32", "piece_size")
	if err != nil {
		return nil, err
	}
	total, err := ParseInteger(p["total_size"], "int64", "total_size")
	if err != nil {
		return nil, err
	}
	if pieceSize != StoredPieceSize {
		return nil, Usage("piece_size must be %d (1 MiB): the chain refuses another piece size (rule stored_file_size_bound)", StoredPieceSize)
	}
	if count > StoreFileMaxPieces {
		return nil, Usage("too many pieces: at most %d", StoreFileMaxPieces)
	}
	if !((count-1)*StoredPieceSize < total && total <= count*StoredPieceSize) {
		return nil, Usage("total_size does not fit %d pieces of 1 MiB: it must be above %d and at most %d bytes (rule stored_file_size_bound)",
			count, (count-1)*StoredPieceSize, count*StoredPieceSize)
	}
	_, private := p["--private"]
	allowText, allowGiven := p["--allow"]
	var access []byte
	var allow []string
	if private || allowGiven {
		allow = SplitList(allowText)
		if allowGiven && len(allow) == 0 {
			return nil, Usage("--allow needs at least one account")
		}
		if len(allow) > StoreFileMaxAllow {
			return nil, Usage("--allow takes at most %d accounts", StoreFileMaxAllow)
		}
		flags := byte(0)
		if private {
			flags |= 1
		}
		if len(allow) > 0 {
			flags |= 2
		}
		access = []byte{flags}
		if len(allow) > 0 {
			access = append(access, byte(len(allow)))
			for _, a := range allow {
				acct, err := ParseAccount(a, "", "")
				if err != nil {
					return nil, Usage("--allow: %v", err)
				}
				b := acct.Bytes()
				access = append(append(access, byte(len(b))), b...)
			}
		}
	}
	manifest := StoredFileManifestRoot(uint32(pieceSize), total, pieces)
	if given := p["file_root"]; given != "auto" && given != "AUTO" {
		if !IsHex(given, 64) {
			return nil, Usage("file_root must be 'auto' or the manifest root as 64 hex characters")
		}
		if g, _ := hex.DecodeString(given); !bytes.Equal(g, manifest) {
			return nil, Usage("file_root is not the manifest root of these pieces (%s): nothing was signed", hex.EncodeToString(manifest))
		}
	}
	root := StoredFileOwnerRoot(manifest, in.Sender.AccountBytes(), access)
	computed["file_root"], computed["piece_count"], computed["access"] = root, NewWriter().U32(uint32(count)).Finish(), access
	extra := map[string]any{"file_root": hex.EncodeToString(root), "manifest_root": hex.EncodeToString(manifest),
		"root_form": "owner-bound (rule stored_file_owner_root)", "piece_count": count}
	if private {
		extra["access"] = "private"
	}
	if len(allow) > 0 {
		extra["allow"] = allow
	}
	return extra, nil
}

// MultisigParticipantDigest is what a participant of a multisig signs (rule multisig_participant_tag): bound to the
// chain and to the multisig account. genesisHash is 32 bytes.
func MultisigParticipantDigest(genesisHash, multisigAddress, inner []byte) ([]byte, error) {
	if len(genesisHash) != 32 {
		return nil, errors.New("a participant's signature binds the chain's genesis hash (32 bytes)")
	}
	sum := sha3.Sum256(NewWriter().Bytes([]byte("ZBC-MSIG")).Bytes(genesisHash).Bytes(multisigAddress).Bytes(inner).Finish())
	return sum[:], nil
}

// MultisigAddress is SHA3-256(min u32le || nonce u64le || count u32le || sorted participant addresses).
func MultisigAddress(participants [][]byte, nonce int64, minSignatures uint32) []byte {
	sorted := make([][]byte, len(participants))
	copy(sorted, participants)
	sort.Slice(sorted, func(i, j int) bool { return bytes.Compare(sorted[i], sorted[j]) < 0 })
	w := NewWriter().U32(minSignatures).I64(nonce).U32(uint32(len(sorted)))
	for _, a := range sorted {
		w.Bytes(a)
	}
	sum := sha3.Sum256(w.Finish())
	return sum[:]
}

// CustomBody builds the two fully custom bodies: multisig and app-settle.
func CustomBody(in CustomInput) ([]byte, map[string]any, error) {
	switch in.Def.Command {
	case "multisig":
		return multisigBody(in)
	case "app-settle":
		return settleBody(in)
	}
	return nil, nil, Internal("no custom body for %s", in.Def.Command)
}

func multisigBody(in CustomInput) ([]byte, map[string]any, error) {
	p := in.Params
	if len(in.Ctx.GenesisHash) != 32 {
		return nil, nil, Usage("a multisig participant signature is bound to one chain (rule multisig_participant_tag): name the chain " +
			"(--genesis <hex>, or a node), not v1")
	}
	var participants [][]byte
	for _, a := range SplitList(p["participants"]) {
		pa, err := ParseAccount(a, "", "")
		if err != nil {
			return nil, nil, accountError(err, "Invalid participant address: %s", Shown(a))
		}
		participants = append(participants, pa.Bytes())
	}
	if len(participants) == 0 {
		return nil, nil, Usage("Need at least one participant")
	}
	minSigs, err := ParseInteger(p["min_signatures"], "uint32", "min_signatures")
	if err != nil {
		return nil, nil, err
	}
	nonceStr := p["nonce"]
	if nonceStr == "" {
		nonceStr = "0"
	}
	nonce, err := ParseInteger(nonceStr, "int64", "nonce")
	if err != nil {
		return nil, nil, err
	}
	signers := SplitList(p["signer_privkeys"])
	if len(signers) == 0 {
		return nil, nil, Usage("Need at least one signer key")
	}
	recipient, err := ParseAccount(p["recipient"], "", "recipient")
	if err != nil {
		return nil, nil, accountError(err, "Invalid recipient")
	}
	amount, err := ParseInteger(p["amount"], "int64", "amount")
	if err != nil {
		return nil, nil, err
	}
	feeStr := p["inner_fee"]
	if feeStr == "" {
		feeStr = "10000000"
	}
	innerFee, err := ParseInteger(feeStr, "int64", "inner_fee")
	if err != nil {
		return nil, nil, err
	}
	msAddr := MultisigAddress(participants, nonce, uint32(minSigs))
	inner, _ := UnsignedBytes(Unsigned{Type: TypeSendZBC, Timestamp: in.Timestamp, Sender: TypedAddress(TypeZooBC, msAddr),
		Recipient: recipient.Bytes(), Fee: innerFee, Body: SendZBCBody(amount)})
	innerHashArr := sha3.Sum256(inner)
	innerDigest, _ := MultisigParticipantDigest(in.Ctx.GenesisHash, msAddr, inner)
	type sigEntry struct {
		addrHex string
		sig     []byte
	}
	var sigs []sigEntry
	for _, sk := range signers {
		kp, err := KeyPairFromHex(sk)
		if err != nil {
			return nil, nil, Usage("Invalid signer key")
		}
		sigs = append(sigs, sigEntry{hex.EncodeToString(kp.AccountBytes()), kp.Sign(innerDigest)})
	}
	sort.Slice(sigs, func(i, j int) bool { return sigs[i].addrHex < sigs[j].addrHex })
	w := NewWriter().U32(1).U32(uint32(minSigs)).I64(nonce).U32(uint32(len(participants)))
	for _, a := range participants {
		w.Bytes(a)
	}
	w.U32(uint32(len(inner))).Bytes(inner).U32(1).Bytes(innerHashArr[:]).U32(uint32(len(sigs)))
	for _, s := range sigs {
		a, _ := hex.DecodeString(s.addrHex)
		w.Bytes(a).U32(uint32(len(s.sig))).Bytes(s.sig)
	}
	extra := map[string]any{"multisig_address": hex.EncodeToString(msAddr), "multisig_zbc_address": MustEncodeZbcAddress(msAddr, "ZBC"),
		"min_signatures": minSigs, "inner_tx_hash": hex.EncodeToString(innerHashArr[:]), "inner_fee": innerFee, "inner_timestamp": in.Timestamp,
		"digest_form": "participant", "participant_digest": hex.EncodeToString(innerDigest),
		"fund_hint": "send ZBC to multisig_zbc_address before the signatures complete, else the inner tx stays in mempool"}
	return w.Finish(), extra, nil
}

func settleBody(in CustomInput) ([]byte, map[string]any, error) {
	p := in.Params
	appID, err := ParseInteger(p["app_id"], "int64", "app_id")
	if err != nil {
		return nil, nil, err
	}
	p0, err0 := KeyPairFromHex(p["p0_privkey"])
	p1, err1 := KeyPairFromHex(p["p1_privkey"])
	if err0 != nil || err1 != nil {
		return nil, nil, Usage("seat keys must be 64 hex")
	}
	seats := []KeyPair{p0, p1}
	turnStr := p["opening_turn"]
	if turnStr == "" {
		turnStr = "0"
	}
	turn, err := ParseInteger(turnStr, "uint8", "opening_turn")
	if err != nil {
		return nil, nil, err
	}
	if turn != 0 && turn != 1 {
		return nil, nil, Usage("opening_turn must be 0 or 1")
	}
	var cells []int64
	for _, c := range SplitList(p["moves"]) {
		n, err := ParseInteger(c, "uint8", "move")
		if err != nil {
			return nil, nil, err
		}
		cells = append(cells, n)
	}
	if len(cells) == 0 {
		return nil, nil, Usage("no moves given")
	}
	state := make([]byte, 9)
	entries := NewWriter()
	for k, cell := range cells {
		seat := (int(turn) + k) % 2
		if cell > 8 || state[cell] != 0 {
			return nil, nil, Usage("illegal move at seq %d", k+1)
		}
		move := []byte{byte(cell)}
		stateHash := sha3.Sum256(state)
		digest := sha3.Sum256(NewWriter().I64(appID).U32(uint32(k + 1)).Bytes(stateHash[:]).Bytes(move).Finish())
		entries.U8(byte(seat)).U16(uint16(len(move))).Bytes(move).Bytes(seats[seat].Sign(digest[:]))
		state[cell] = byte(seat + 1)
	}
	body := NewWriter().I64(appID).U32(uint32(len(cells))).U32(uint32(len(cells))).Bytes(entries.Finish()).Finish()
	return body, map[string]any{"app_id": appID, "opening_turn": turn, "final_seq": len(cells)}, nil
}
