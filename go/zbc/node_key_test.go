// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

package zbc

import (
	"encoding/hex"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
)

type nodeKeyVector struct {
	SecretText       string `json:"secret_text"`
	Type             byte   `json:"type"`
	Key              string `json:"key"`
	TypedKey         string `json:"typed_key"`
	KeyHash          string `json:"key_hash"`
	Name             string `json:"name"`
	NodeID           string `json:"node_id"`
	NodeAccount      string `json:"node_account"`
	ProofOfOwnership string `json:"proof_of_ownership"`
	DutySignature    string `json:"duty_signature"`
	Bodies           struct {
		Registration    string `json:"registration"`
		UpdateStake     string `json:"update_stake"`
		UpdateKeyChange string `json:"update_key_change"`
		Removal         string `json:"removal"`
		Claim           string `json:"claim"`
	} `json:"bodies"`
}

func TestNodeKeys(t *testing.T) {
	var d struct {
		Context struct {
			OwnerAccount  string `json:"owner_account"`
			BlockHash     string `json:"block_hash"`
			BlockHeight   uint32 `json:"block_height"`
			LockedBalance int64  `json:"locked_balance"`
			ProofMessage  string `json:"proof_message"`
			DutyDigest    string `json:"duty_digest"`
		}
		Keys      []nodeKeyVector
		Signature struct {
			SecretText     string `json:"secret_text"`
			Domain         string `json:"domain"`
			Message        string `json:"message"`
			TypedSignature string `json:"typed_signature"`
		}
		Invalid struct {
			TypedKeys []struct {
				Case     string
				TypedKey string `json:"typed_key"`
			} `json:"typed_keys"`
			SecretTexts []struct{ Case, Text string } `json:"secret_texts"`
		}
	}
	loadVectors(t, "node-keys.json", &d)
	owner, block, locked := unhex(t, d.Context.OwnerAccount), ReferenceBlock{unhex(t, d.Context.BlockHash), d.Context.BlockHeight}, d.Context.LockedBalance
	eq := func(what string, got []byte, want string) {
		t.Helper()
		if want == "" || hex.EncodeToString(got) != want {
			t.Errorf("%s: %x, want %s", what, got, want)
		}
	}
	eq("ownership message", OwnershipMessage(owner, block), d.Context.ProofMessage)
	keys := make([]NodeKey, len(d.Keys))
	for i, v := range d.Keys {
		k, err := NodeKeyFromTyped(unhex(t, v.TypedKey))
		if err != nil {
			t.Fatal(err)
		}
		keys[i] = k
		eq("key", k.Key, v.Key)
		eq("typed key", k.Typed(), v.TypedKey)
		eq("key hash", k.Hash(), v.KeyHash)
		eq("node account", k.AccountBytes(), v.NodeAccount)
		if k.Type != v.Type || k.Name() != v.Name || strconv.FormatInt(k.ID(), 10) != v.NodeID {
			t.Errorf("node key %s: %d %s %d", v.Name, k.Type, k.Name(), k.ID())
		}
	}
	for i, v := range d.Keys[:2] {
		other, hash, proof := 1-i, [32]byte(keys[i].Hash()), unhex(t, v.ProofOfOwnership)
		eq("registration", RegisterNodeBody(keys[i], owner, locked, proof), v.Bodies.Registration)
		eq("update, stake", UpdateNodeBody(hash, locked, proof, nil), v.Bodies.UpdateStake)
		eq("update, key change", UpdateNodeBody(hash, locked, unhex(t, d.Keys[other].ProofOfOwnership), &keys[other]), v.Bodies.UpdateKeyChange)
		eq("removal", RemoveNodeBody(hash), v.Bodies.Removal)
		eq("claim", ClaimNodeBody(hash, proof), v.Bodies.Claim)
	}
	node, err := NodeKeyPairFromText(d.Keys[0].SecretText)
	if err != nil {
		t.Fatal(err)
	}
	if k, ok := node.NodeKey(); !ok || !reflect.DeepEqual(k, keys[0]) {
		t.Error("the pair's typed key")
	}
	eq("proof of ownership", TypedProofOfOwnership(owner, node, block), d.Keys[0].ProofOfOwnership)
	eq("duty signature", node.SignDigest(unhex(t, d.Context.DutyDigest)), d.Keys[0].DutySignature)
	signer, err := NodeKeyPairFromText(d.Signature.SecretText)
	if err != nil {
		t.Fatal(err)
	}
	eq("typed signature", NodeSign(d.Signature.Domain, unhex(t, d.Signature.Message), signer), d.Signature.TypedSignature)
	for _, n := range d.Invalid.TypedKeys {
		if _, err := NodeKeyFromTyped(unhex(t, n.TypedKey)); err == nil {
			t.Errorf("%s: accepted", n.Case)
		}
	}
	for _, n := range d.Invalid.SecretTexts {
		if _, err := NodeKeyPairFromText(n.Text); err == nil {
			t.Errorf("%s: accepted", n.Case)
		}
	}
	if len(d.Invalid.TypedKeys) == 0 || len(d.Invalid.SecretTexts) == 0 {
		t.Error("no invalid cases read")
	}
}

func TestChainLayout(t *testing.T) {
	var d struct {
		ChainInfo []struct {
			Case  string
			Info  any
			Fees  any   `json:"fee_params"`
			Typed *bool `json:"typed_node_keys"`
		} `json:"chain_info"`
		LayoutCases []struct {
			Case, Command string
			Params        map[string]string
			Typed         *bool `json:"typed_node_keys"`
			Refused       bool
			NodeCommand   bool `json:"node_command"`
		} `json:"layout_cases"`
	}
	loadVectors(t, "node-keys.json", &d)
	for _, c := range d.ChainInfo {
		if got := TypedNodeKeys(c.Info, c.Fees); !reflect.DeepEqual(got, c.Typed) {
			t.Errorf("%s: wrong layout", c.Case)
		}
	}
	for _, c := range d.LayoutCases {
		if IsNodeCommand(c.Command) != c.NodeCommand {
			t.Errorf("%s: is it a node command?", c.Case)
		}
		err := CheckLayout(CommandByName[c.Command], c.Params, c.Typed)
		if te, ok := err.(*ToolError); (err != nil) != c.Refused || (c.Refused && (!ok || te.Code != ExitUsage)) {
			t.Errorf("%s: %v", c.Case, err)
		}
	}
	if len(d.ChainInfo) == 0 || len(d.LayoutCases) == 0 {
		t.Error("no cases read")
	}
}

func TestNodeNameIsNoAccount(t *testing.T) {
	var d struct {
		Texts []struct {
			Case, Text, Chain string
			Account           bool
		} `json:"account_texts"`
		Params []struct {
			Case, Command, Param string
			Params               map[string]string
		} `json:"account_params"`
	}
	loadVectors(t, "node-keys.json", &d)
	refused := func(name string, err error) {
		t.Helper()
		if err == nil || !(strings.Contains(err.Error(), "a node's name") || strings.Contains(err.Error(), "a node's own account")) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, c := range d.Texts {
		got, err := ParseAccount(c.Text, c.Chain, "")
		if c.Account {
			if want, _ := ParseAddress(c.Text, c.Chain); err != nil || !reflect.DeepEqual(got, want) {
				t.Errorf("%s: %v", c.Case, err)
			}
			continue
		}
		refused(c.Case, err)
		_, err = Escrow{Approver: c.Text, Timeout: 1}.Bytes()
		refused(c.Case+", approver", err)
		_, err = Escrow{Approver: c.Text, Timeout: 1}.Payload()
		refused(c.Case+", approver in the payload", err)
	}
	sender, _ := KeyPairFromHex(strings.Repeat("11", 32))
	ctx, _ := SigningContextOf(strings.Repeat("ab", 32))
	for _, c := range d.Params {
		def := CommandByName[c.Command]
		validated := false
		for _, p := range def.Params {
			if p.Name == c.Param {
				_, err := ValidateParam(p, c.Params[c.Param])
				refused(c.Case, err)
				validated = true
			}
		}
		if !validated {
			t.Errorf("%s: %s has no parameter %s", c.Case, c.Command, c.Param)
		}
		var err error
		if def.Custom == "multisig" || def.Custom == "settle" {
			_, _, err = CustomBody(CustomInput{Def: def, Params: c.Params, Sender: sender, Ctx: ctx, Timestamp: 1})
		} else {
			_, err = BuildBody(def, c.Params, &BodyContext{Sender: sender})
		}
		refused(c.Case+", body", err)
	}
	if len(d.Texts) == 0 || len(d.Params) == 0 {
		t.Error("no cases read")
	}
}

func TestNodeProofLines(t *testing.T) {
	type line struct {
		Case, Line, Message, Signature, Account string
		TypedKey                                string  `json:"typed_key"`
		BlockHeight                             uint32  `json:"block_height"`
		TipHeight                               *uint32 `json:"tip_height"`
		ExitCode                                int     `json:"exit_code"`
		ProofVerified                           *bool   `json:"proof_verified"`
	}
	var d struct {
		Lines      []line   `json:"proof_lines"`
		Checks     []line   `json:"proof_checks"`
		SmallOrder []string `json:"small_order_points"`
		Invalid    struct {
			Lines []line `json:"proof_lines"`
		}
	}
	loadVectors(t, "node-keys.json", &d)
	for _, g := range d.Lines {
		p, err := ReadNodeProof("  " + g.Line + "\n")
		if err != nil {
			t.Fatalf("%s: %v", g.Case, err)
		}
		if hex.EncodeToString(p.Key.Typed()) != g.TypedKey || hex.EncodeToString(p.Message) != g.Message || hex.EncodeToString(p.Signature) != g.Signature ||
			p.BlockHeight != g.BlockHeight || WriteNodeProof(p.Key, p.Proof()) != g.Line {
			t.Errorf("%s: read or written wrongly", g.Case)
		}
	}
	for _, n := range d.Invalid.Lines {
		if _, err := ReadNodeProof(n.Line); err == nil {
			t.Errorf("%s: accepted", n.Case)
		}
	}
	for _, c := range d.Checks {
		p, err := ReadNodeProof(c.Line)
		if err != nil {
			t.Fatalf("%s: %v", c.Case, err)
		}
		code := 0
		if err := CheckNodeProof(p, unhex(t, c.Account), c.TipHeight); err != nil {
			code = err.(*ToolError).Code
		}
		if code != c.ExitCode {
			t.Errorf("%s: exit %d, want %d", c.Case, code, c.ExitCode)
		}
		if code == 0 && (c.ProofVerified == nil || p.VerifiedHere() != *c.ProofVerified) {
			t.Errorf("%s: proof_verified is %v", c.Case, p.VerifiedHere())
		}
	}
	// a public key or an R of small order: refused, whatever the equation says (S = 0 and R = the identity fit the identity key)
	var mine []string
	for _, p := range SmallOrder {
		mine = append(mine, hex.EncodeToString(p))
	}
	want := append([]string{}, d.SmallOrder...)
	sort.Strings(mine)
	sort.Strings(want)
	if len(want) != 10 || !reflect.DeepEqual(mine, want) {
		t.Errorf("the points of small order: %v, want %v", mine, want)
	}
	one := unhex(t, d.SmallOrder[0])
	if Ed25519Verify([]byte("any message"), append(append([]byte{}, one...), make([]byte, 32)...), one) {
		t.Error("a signature under a key of small order was taken")
	}
	if len(d.Lines) == 0 || len(d.Invalid.Lines) == 0 || len(d.Checks) == 0 {
		t.Error("no cases read")
	}
}

func TestRegistryKeyProofs(t *testing.T) {
	var d struct {
		Proofs []struct {
			Command, Tag, Genesis, Message string
			SenderAccount                  string `json:"sender_account"`
			Body                           string `json:"body_without_proof"`
			Seed                           string `json:"registered_seed"`
			KeyProof                       string `json:"key_proof"`
		} `json:"key_proofs"`
	}
	loadVectors(t, "node-keys.json", &d)
	for _, k := range d.Proofs {
		def := CommandByName[k.Command]
		message := RegistryKeyProofMessage(RegistryKeyProof[k.Command].Tag, unhex(t, k.Genesis), unhex(t, k.SenderAccount), unhex(t, k.Body))
		kp, _ := KeyPairFromHex(k.Seed)
		if RegistryKeyProof[k.Command].Tag != k.Tag || hex.EncodeToString(message) != k.Message || hex.EncodeToString(kp.Sign(message)) != k.KeyProof ||
			def.Body[len(def.Body)-1].Name != "key_proof" {
			t.Errorf("%s: wrong key proof", k.Command)
		}
	}
	if len(d.Proofs) != 2 {
		t.Error("no cases read")
	}
}
