// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

package zbc

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func loadVectors(t *testing.T, name string, into any) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "spec", "vectors", name))
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber() // a number of a node's answer stays as it is written
	if err := dec.Decode(into); err != nil {
		t.Fatal(err)
	}
}

// loadStrict reads the list `key` of a vector file; a field of a vector that the test does not know is an error, so that
// no part of a vector is left out without a word.
func loadStrict[T any](t *testing.T, name, key string) []T {
	t.Helper()
	var top map[string]json.RawMessage
	loadVectors(t, name, &top)
	var raw []json.RawMessage
	if err := json.Unmarshal(top[key], &raw); err != nil || len(raw) == 0 {
		t.Fatalf("%s: no list %s: %v", name, key, err)
	}
	out := make([]T, len(raw))
	for i, one := range raw {
		dec := json.NewDecoder(bytes.NewReader(one))
		dec.UseNumber()
		dec.DisallowUnknownFields()
		if err := dec.Decode(&out[i]); err != nil {
			t.Fatalf("%s, %s %d: %v", name, key, i, err)
		}
	}
	return out
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestKeys(t *testing.T) {
	var d struct {
		Seeds []struct {
			Seed        string `json:"seed"`
			PublicKey   string `json:"public_key"`
			Address     string `json:"address"`
			NodeAddress string `json:"node_address"`
		}
		Wallets []struct {
			Mnemonic, Passphrase string
			Accounts             []struct {
				Index       int    `json:"index"`
				Path        string `json:"path"`
				Seed        string `json:"seed"`
				Address     string `json:"address"`
				NodeAddress string `json:"node_address"`
			}
		}
	}
	loadVectors(t, "keys.json", &d)
	for _, s := range d.Seeds {
		kp, err := KeyPairFromHex(s.Seed)
		if err != nil || hex.EncodeToString(kp.PublicKey) != s.PublicKey || kp.Address() != s.Address || kp.NodeAddress() != s.NodeAddress {
			t.Errorf("seed %s: %v %s %s", s.Seed, err, kp.Address(), kp.NodeAddress())
		}
	}
	for _, w := range d.Wallets {
		if !ValidateMnemonic(w.Mnemonic) {
			t.Errorf("mnemonic rejected")
		}
		for _, a := range w.Accounts {
			kp, path, err := WalletAccount(w.Mnemonic, a.Index, w.Passphrase)
			if err != nil || path != a.Path || hex.EncodeToString(kp.Seed) != a.Seed || kp.Address() != a.Address || kp.NodeAddress() != a.NodeAddress {
				t.Errorf("account %d: %v %s %s", a.Index, err, path, kp.Address())
			}
		}
	}
}

func TestAddresses(t *testing.T) {
	raw, _ := os.ReadFile(filepath.Join("..", "..", "spec", "vectors", "addresses.json"))
	var generic struct {
		Vectors []map[string]any
	}
	if err := json.Unmarshal(raw, &generic); err != nil {
		t.Fatal(err)
	}
	for _, v := range generic.Vectors {
		input, _ := v["input"].(string)
		chain, _ := v["chain"].(string)
		p, err := ParseAddress(input, chain)
		if valid, _ := v["valid"].(bool); valid {
			want, _ := v["address_bytes"].(string)
			typ, _ := v["account_type"].(float64)
			label, _ := v["type_label"].(string)
			if label == "" {
				t.Fatalf("%q: the vector names no type label", input)
			}
			if err != nil || p.Type != int(typ) || hex.EncodeToString(p.Bytes()) != want || p.TypeName() != label {
				t.Errorf("%q (%s): got type %d %s %q err %v", input, chain, p.Type, hex.EncodeToString(p.Bytes()), p.TypeName(), err)
			}
		} else if err == nil {
			t.Errorf("%q: accepted, reference refuses it", input)
		}
	}
}

func TestMessages(t *testing.T) {
	type messageVector struct {
		Seed        string `json:"seed"`
		MessageHex  string `json:"message_hex"`
		GenesisHash string `json:"genesis_hash"`
		Address     string `json:"address"`
		PublicKey   string `json:"public_key"`
		Digest      string `json:"digest"`
		Signature   string `json:"signature"`
		Scheme      string `json:"scheme"`
	}
	var d struct {
		Vectors  []messageVector
		LegacyV1 []messageVector `json:"legacy_v1"`
		Invalid  []struct{ Case, Address, Message, Signature, GenesisHash string }
	}
	loadVectors(t, "messages.json", &d)
	before, after := MessageSigningV1Sunset-1, MessageSigningV1Sunset
	for _, v := range d.Vectors {
		kp, _ := KeyPairFromHex(v.Seed)
		msg, genesis := unhex(t, v.MessageHex), unhex(t, v.GenesisHash)
		s, err := SignMessage(kp, msg, genesis)
		if err != nil || s.Scheme != v.Scheme || s.Scheme != MessageSigningScheme || s.GenesisHash != v.GenesisHash ||
			s.Address != v.Address || s.PublicKey != v.PublicKey || s.Digest != v.Digest || s.Signature != v.Signature {
			t.Errorf("sign %s: %v %+v", v.Seed, err, s)
		}
		sig := unhex(t, v.Signature)
		if !VerifyMessage(v.Address, msg, sig, genesis) {
			t.Errorf("verify %s failed", v.Seed)
		}
		if r := VerifyMessageAny(v.Address, msg, sig, genesis, after); !r.Valid || r.Scheme != MessageSigningScheme || hex.EncodeToString(r.Digest) != v.Digest {
			t.Errorf("verify-any %s: %+v", v.Seed, r)
		}
		if VerifyMessageV1(v.Address, msg, sig) || VerifyMessage(v.Address, msg, sig, nil) {
			t.Errorf("%s: a v2 signature verified as v1 or without a genesis", v.Seed)
		}
	}
	if _, err := SignMessage(KeyPair{}, []byte("x"), nil); err == nil {
		t.Error("sign without a genesis must fail")
	}
	genesis := unhex(t, d.Vectors[0].GenesisHash)
	for _, v := range d.LegacyV1 {
		msg, sig := unhex(t, v.MessageHex), unhex(t, v.Signature)
		if v.Scheme != MessageSigningSchemeV1 || hex.EncodeToString(MessageDigestV1(msg)) != v.Digest || !VerifyMessageV1(v.Address, msg, sig) {
			t.Errorf("legacy %s: digest or signature", v.Seed)
		}
		if VerifyMessage(v.Address, msg, sig, genesis) {
			t.Errorf("legacy %s: verified as v2", v.Seed)
		}
		if r := VerifyMessageAny(v.Address, msg, sig, genesis, before); !r.Valid || r.Scheme != MessageSigningV1Accepted || hex.EncodeToString(r.Digest) != v.Digest {
			t.Errorf("legacy %s before the sunset: %+v", v.Seed, r)
		}
		if r := VerifyMessageAny(v.Address, msg, sig, nil, before); !r.Valid || r.Scheme != MessageSigningV1Accepted {
			t.Errorf("legacy %s without a genesis: %+v", v.Seed, r)
		}
		if r := VerifyMessageAny(v.Address, msg, sig, genesis, after); r.Valid {
			t.Errorf("legacy %s accepted after the sunset", v.Seed)
		}
	}
	for _, n := range d.Invalid {
		sig, _ := hex.DecodeString(n.Signature)
		g, _ := hex.DecodeString(n.GenesisHash)
		if VerifyMessageAny(n.Address, []byte(n.Message), sig, g, before).Valid {
			t.Errorf("%s: verified, must not", n.Case)
		}
	}
}

type txVector struct {
	Name, Command, Key, Genesis, Chain string
	Type                               uint32
	Params                             map[string]string
	Options                            map[string]any
	Fee, Timestamp                     int64
	Message                            *string
	Escrow                             *struct {
		Approver            string
		Commission, Timeout int64
		Instruction         string
	}
	ReferenceBlock *struct {
		BlockHash string `json:"block_hash"`
		Height    uint32
	} `json:"reference_block"`
	Files        map[string]string
	NodeRegistry any `json:"node_registry"`
	Expected     struct {
		Body             string          `json:"body"`
		UnsignedBytes    string          `json:"unsigned_bytes"`
		Digest           string          `json:"digest"`
		Signature        string          `json:"signature"`
		TransactionBytes string          `json:"transaction_bytes"`
		TransactionHash  string          `json:"transaction_hash"`
		SigningVersion   int             `json:"signing_version"`
		Payload          json.RawMessage `json:"payload"`
	}
}

func (v txVector) sender() KeyPair {
	if IsNodeKeyText(v.Key) {
		kp, _ := NodeKeyPairFromText(v.Key)
		return kp
	}
	kp, _ := KeyPairFromHex(v.Key)
	return kp
}

// paramsOf is the parameters with the command's own options beside them, under their names with the two dashes, as the
// CLI passes them.
func (v txVector) paramsOf() map[string]string {
	out := map[string]string{}
	for k, x := range v.Params {
		out[k] = x
	}
	for k, x := range v.Options {
		if x == true {
			out["--"+k] = ""
		} else {
			out["--"+k] = fmt.Sprint(x)
		}
	}
	return out
}

func (v txVector) message() string {
	if v.Message == nil {
		return ""
	}
	return *v.Message
}

// checkSigned compares the body and then every part of the signed envelope; recipient is the one a builder gave.
func checkSigned(t *testing.T, v txVector, body, recipient []byte) {
	t.Helper()
	if hex.EncodeToString(body) != v.Expected.Body {
		t.Errorf("%s body: %s != %s", v.Name, hex.EncodeToString(body), v.Expected.Body)
		return
	}
	if v.Name == "claim-node/other-claimer" {
		// kept as committed (bare node keys, which the tools no longer build): its notice has the wording of the tools
		// before 0.7.2, so its body is compared and its envelope is not. node-keys.json has the claim with the notice of today.
		return
	}
	def := CommandByName[v.Command]
	kp := v.sender()
	if def.Recipient == "required" {
		r, err := ParseAccount(v.Params["recipient"], v.Chain, "")
		if err != nil {
			t.Fatal(err)
		}
		recipient = r.Bytes()
	} else if strings.HasPrefix(def.Recipient, "from:") {
		r, err := ParseAccount(v.Params[def.Recipient[5:]], "", "")
		if err != nil {
			t.Fatal(err)
		}
		recipient = r.Bytes()
	}
	var escrow *Escrow
	if v.Escrow != nil {
		escrow = &Escrow{Approver: v.Escrow.Approver, Commission: v.Escrow.Commission, Timeout: v.Escrow.Timeout, Instruction: v.Escrow.Instruction}
	}
	msg := []byte(v.message())
	if v.NodeRegistry != nil { // claim-node: the registered owner, and the notice when the signer is someone else
		node, _ := KeyPairFromHex(v.Params["node_privkey"])
		name := node.PublicKey
		if TypedNodeLayout(v.Command, v.Params) {
			a, err := ReadNodeArg(v.Params["node_privkey"], false)
			if err != nil {
				t.Fatalf("%s: %v", v.Name, err)
			}
			name = a.Hash
		}
		r, notice, err := ClaimNotice(v.NodeRegistry, name, kp.AccountBytes(), NodeClaimDelayBlocks)
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		recipient, msg = r, []byte(notice)
	}
	ctx, _ := SigningContextOf(v.Genesis)
	s, err := SignTransaction(Unsigned{Type: v.Type, Timestamp: v.Timestamp, Sender: kp.AccountBytes(), Recipient: recipient, Fee: v.Fee, Body: body, Escrow: escrow, Message: msg}, kp, ctx)
	if err != nil {
		t.Fatalf("%s: %v", v.Name, err)
	}
	for _, c := range [][2]string{{hex.EncodeToString(s.Unsigned), v.Expected.UnsignedBytes}, {hex.EncodeToString(s.Digest), v.Expected.Digest},
		{hex.EncodeToString(s.Signature), v.Expected.Signature}, {hex.EncodeToString(s.Bytes), v.Expected.TransactionBytes}, {hex.EncodeToString(s.Hash), v.Expected.TransactionHash}} {
		if c[0] != c[1] || c[1] == "" {
			t.Errorf("%s: envelope differs\n got %s\nwant %s", v.Name, c[0], c[1])
		}
	}
	if s.SigningVersion != v.Expected.SigningVersion || v.Expected.SigningVersion == 0 {
		t.Errorf("%s: signing version %d, want %d", v.Name, s.SigningVersion, v.Expected.SigningVersion)
	}
	var got, want map[string]any
	b, _ := json.Marshal(s.Payload)
	_ = json.Unmarshal(b, &got)
	_ = json.Unmarshal(v.Expected.Payload, &want)
	if want == nil || !reflect.DeepEqual(got, want) {
		t.Errorf("%s payload: %v != %v", v.Name, got, want)
	}
}

func TestCoreTransactions(t *testing.T) {
	for _, v := range loadStrict[txVector](t, "transactions.json", "vectors") {
		var body []byte
		if v.Command == "send-zbc" {
			n, _ := ParseInteger(v.Params["amount"], "int64", "amount")
			body = SendZBCBody(n)
		} else {
			n, _ := ParseInteger(v.Params["approval"], "uint32", "approval")
			body, _ = ApprovalEscrowBody(uint32(n), unhex(t, v.Params["transaction_hash"]))
		}
		checkSigned(t, v, body, nil)
	}
}

func allVectors(t *testing.T) []txVector {
	t.Helper()
	all, typed := loadStrict[txVector](t, "transactions-all.json", "vectors"), loadStrict[txVector](t, "node-keys.json", "transactions")
	if len(all) < 83 || len(typed) < 20 {
		t.Fatalf("vectors missing: %d and %d read", len(all), len(typed))
	}
	return append(all, typed...)
}

// Every vector through the library: the commands of commands.go through their builder, the recipient included.
func TestAllTransactionTypes(t *testing.T) {
	built := 0
	for _, v := range allVectors(t) {
		def := CommandByName[v.Command]
		if def == nil {
			t.Errorf("%s: no such command: %s", v.Name, v.Command)
			continue
		}
		kp := v.sender()
		ctx, err := SigningContextOf(v.Genesis)
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		in := CustomInput{Def: def, Params: v.paramsOf(), Sender: kp, Ctx: ctx, Timestamp: v.Timestamp}
		if v.ReferenceBlock != nil {
			in.Block = &ReferenceBlock{unhex(t, v.ReferenceBlock.BlockHash), v.ReferenceBlock.Height}
		}
		var body, recipient []byte
		switch {
		case slices.Contains(CustomBuilders, def.Custom):
			var b Built
			b, err = Build(def, v.paramsOf(), BuildInput{Sender: kp, Ctx: ctx, Chain: v.Chain, MessageBytes: len(v.message())})
			if err == nil && b.Type != v.Type {
				t.Errorf("%s: type %d, want %d", v.Name, b.Type, v.Type)
			}
			body, recipient = b.Body, b.Recipient
			built++
		case def.Custom == "multisig" || def.Custom == "settle":
			body, _, err = CustomBody(in)
		case def.Custom == "batch" || def.Custom == "voucher_create" || def.Custom == "voucher_claim":
			t.Errorf("%s: a vector of a command that has its own run: add its reading here", v.Name)
			continue
		default:
			bc := &BodyContext{Sender: kp, Files: map[string][]byte{}, Computed: map[string][]byte{}}
			for k, h := range v.Files {
				bc.Files[k] = unhex(t, h)
			}
			if _, err = ComputeFields(in, bc); err == nil {
				body, err = BuildBody(def, v.Params, bc)
			}
		}
		if err != nil {
			t.Errorf("%s: %v", v.Name, err)
			continue
		}
		checkSigned(t, v, body, recipient)
	}
	if built == 0 {
		t.Error("no vector went through a builder")
	}
}

// Every command, and every command that sends nothing, has a vector: of transactions-all.json or node-keys.json, or a
// case of commands.json that ends with exit 0 (voucher-create's keys are random: scripts/check-commands-cli.py).
func TestEveryCommandHasAVector(t *testing.T) {
	have := map[string]bool{"voucher-create": true}
	for _, v := range allVectors(t) {
		have[v.Command] = true
	}
	var d struct {
		Vectors []struct {
			Args     []string
			Expected struct {
				ExitCode *int `json:"exit_code"`
			}
		}
	}
	loadVectors(t, "commands.json", &d)
	for _, c := range d.Vectors {
		if c.Expected.ExitCode != nil && *c.Expected.ExitCode == 0 {
			have[c.Args[0]] = true
		}
	}
	if len(Commands) != 86 || len(Helpers) != 10 {
		t.Errorf("%d commands and %d helpers, want 86 and 10", len(Commands), len(Helpers))
	}
	for _, c := range Commands {
		if !have[c.Command] {
			t.Errorf("%s: no vector", c.Command)
		}
	}
	for _, h := range Helpers {
		if !have[h.Command] {
			t.Errorf("%s: no vector", h.Command)
		}
	}
}

func TestClaimNoticeRefusals(t *testing.T) {
	for _, v := range loadStrict[txVector](t, "transactions-all.json", "vectors") {
		if v.Name != "claim-node/other-claimer" {
			continue
		}
		node, _ := KeyPairFromHex(v.Params["node_privkey"])
		kp, _ := KeyPairFromHex(v.Key)
		var noOwner []any
		for _, n := range v.NodeRegistry.(map[string]any)["nodes"].([]any) {
			m := map[string]any{}
			for k, val := range n.(map[string]any) {
				m[k] = val
			}
			m["account_address"] = ""
			noOwner = append(noOwner, m)
		}
		for _, c := range []struct {
			registry any
			why      string
		}{{map[string]any{"nodes": []any{}}, "not in the node's registry"}, {map[string]any{"nodes": noOwner}, "no owner account"}} {
			if _, _, err := ClaimNotice(c.registry, node.PublicKey, kp.AccountBytes(), NodeClaimDelayBlocks); err == nil || !strings.Contains(err.Error(), c.why) {
				t.Errorf("claim notice: want %q, got %v", c.why, err)
			}
		}
		return
	}
	t.Fatal("no claim-node/other-claimer vector")
}

func TestTransactionID(t *testing.T) {
	if TransactionID(unhex(t, "4ac2d11be8fe534bf2b2776fa7c1a3ece08e17f3b71e8d796545f5edde8b86fa")) != 5427962248764179018 {
		t.Error("transaction id")
	}
}
