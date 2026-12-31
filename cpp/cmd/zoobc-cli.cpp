// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

// ZooBC unified transaction CLI — one binary that builds+signs+submits every wired tx type.
//   zbc-cli <command> <params...> [--api URL] [--fee N]      # default: JSON in/out (for other apps)
//   zbc-cli <command> --verbose                              # interactive prompts + human-readable output
//   echo '{...}' | zbc-cli <command> --json-input            # JSON params on stdin
//   zbc-cli list                                             # list all commands
// Reuses tx_common.h (the same framework the individual tools use), so signing/submit/JSON are identical.
#include "tx_common.h"
#include "airgap.h"
#include "wallet_notice.h"
#include "node_commands.h"
#include "registry_common.h"
#include "zoobc/consensus/rule_activation.h"
#include "zoobc/transaction/voucher.h"
#include "zoobc/transaction/reply_allowance.h"
#include "zoobc/transaction/escrow_trigger.h"
#include "zoobc/transaction/outside_source.h"
#include "zoobc/transaction/sender_list.h"
#include "zoobc/transaction/block_lines.h"
#include "zoobc/transaction/multisignature_service.h"
#include "zoobc/crypto/hash.h"
#include "zoobc/crypto/signature.h"
#include "zoobc/common/chain_identity.h"
#include "zoobc/transaction/account_group.h"
#include "zoobc/transaction/escrow_request_rules.h"
#include "zoobc/transaction/batch_rules.h"
#include "zoobc/transaction/account_state.h"
#include "zoobc/transaction/stored_file_rules.h"
#include "zoobc/util/cancel_pending_digest.h"
#include "zoobc/transaction/release_wait.h"
#include "zoobc/tools/node_url.h"
#include "zoobc/transaction/transaction_proof.h"
#if __has_include("network_kinds.h")
#include "network_kinds.h"   // config/network-kinds.txt: <network> <chain_id> <kind>, written by tools/CMakeLists.txt
#endif
#include <fstream>
#include <iterator>
#include <map>
#include <set>
#include <sstream>
#include <ctime>
#include <chrono>
#include <cerrno>
#include <fcntl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <sys/stat.h>
using namespace txc;
using TT = zoobc::TransactionType;

static std::vector<std::string> split_csv(const std::string& s){ std::vector<std::string> o; std::stringstream ss(s); std::string it;
    while(std::getline(ss,it,',')){ size_t a=it.find_first_not_of(" \t"), b=it.find_last_not_of(" \t"); if(a!=std::string::npos) o.push_back(it.substr(a,b-a+1)); } return o; }
static std::string to_hex(const std::vector<uint8_t>& v){ std::ostringstream o; for(uint8_t b:v) o<<std::hex<<std::setw(2)<<std::setfill('0')<<(int)b; return o.str(); }
static void u64(std::vector<uint8_t>& b, int64_t v){ for(int i=0;i<8;i++){ b.push_back((uint8_t)(v&0xff)); v>>=8; } }
static void u16(std::vector<uint8_t>& b, int v){ b.push_back(v&0xff); b.push_back((v>>8)&0xff); }
static void u32(std::vector<uint8_t>& b, uint32_t v){ for(int i=0;i<4;i++){ b.push_back((uint8_t)(v&0xff)); v>>=8; } }
static std::vector<uint8_t> hx(const std::string& h){
    // Forum #400: a ZNK_/ZBG_ address given where 64 hex characters are expected used to die inside
    // std::stoi with the bare message "stoi". Say what was expected.
    if (h.size()%2!=0 || h.find_first_not_of("0123456789abcdefABCDEF")!=std::string::npos)
        throw std::runtime_error("expected hex characters ("+std::to_string(h.size())+" given); a ZBC_/ZNK_/ZBG_ address is not accepted here, pass the raw 64-hex key");
    std::vector<uint8_t> v; for(size_t i=0;i+1<h.size();i+=2) v.push_back((uint8_t)std::stoi(h.substr(i,2),nullptr,16)); return v; }
// --chain <name>: read the envelope recipient as this chain (cli-contract.md). The builders have no
// access to ParsedParams, so main() parks the option here before calling them.
static std::string& chain_hint(){ static std::string s; return s; }
// --token N, parked by main() for the one builder that reads it (liquid-payment).
static std::optional<int64_t>& liquid_token_flag(){ static std::optional<int64_t> t; return t; }   // nothing: --token was not typed
// Command-specific options (0.6.0): main() lifts them out of argv before the shared parser sees
// them, and parks them here for the builder of the one command that reads each.
//   store-file --private / --allow <a,b,...>
struct CmdFlag { const char* name; bool takes_value; const char* help; };
//   register-node / update-node / claim-node --block-height <h> --block-hash <hex> (the block the proof of ownership
//   names), claim-node --node-owner <address>: given, nothing is asked of a node; --offline needs them.
static const CmdFlag kBlockHeightFlag{"--block-height", true,
    "  --block-height <h>      The recent block the proof of ownership names (its height), with --block-hash;\n"
    "                          given, the node is not asked (GET /api/v1/blocks/latest). Needed with --offline.\n"};
static const CmdFlag kBlockHashFlag{"--block-hash", true,
    "  --block-hash <hex>      That block's hash (64 hex), with --block-height.\n"};
static const std::map<std::string, std::vector<CmdFlag>>& cmd_flags(){
    static const std::map<std::string, std::vector<CmdFlag>> f = {
        {"store-file", {{"--private", false,
            "  --private               Owner only: the node serves the file's pieces to its owner alone.\n"
            "                          Not encryption: pieces replicate in the clear; encrypt what must stay secret.\n"},
                        {"--allow", true,
            "  --allow <a,b,...>       Also serve it to these accounts (at most 16, comma-separated).\n"
            "                          Either flag needs the storage_acl rule active on the chain.\n"}}},
        {"fund-escrow-request", {{"--request", true,
            "  --request <file>        The escrow request as a node answers it (its answer to GET /api/v1/escrow_requests?\n"
            "                          address=<you>, or the one row), read from the file instead of the node. Needed with --offline.\n"}}},
        {"voucher-create", {{"--qr-file", true,
            "  --qr-file <path>        Where the vouchers' QR texts are kept, owner-only (0600): a new file (an existing one is\n"
            "                          never overwritten). Default: vouchers-<time>-<key>.txt in this directory. Each line: QR\n"
            "                          text, amount, claim key. They are written BEFORE anything is signed, as <path>.unconfirmed;\n"
            "                          the node's answer settles it: accepted, it is named <path>; refused, it is named\n"
            "                          <path>.refused (no voucher was made, but the printed signed bytes stay valid until they\n"
            "                          expire: if they are sent again and taken, these are the vouchers' keys); not sent, unknown\n"
            "                          or --offline, it stays .unconfirmed (rename it once the creation is accepted). No key file\n"
            "                          is ever deleted once signed bytes exist. Nothing is created when the file cannot be written.\n"}}},
        {"voucher-claim", {{"--create-tx-id", true,
            "  --create-tx-id <id>     Which voucher of the key to claim when the key is in more than one (the default:\n"
            "                          each open voucher, in the node's order, until the node accepts a claim).\n"}}},
        {"sender-list-add", {{"--holder", true,
            "  --holder <address>      The account whose list it is (a group, when the key is its controller's). Default: the\n"
            "                          node's answer for the key's account (its group for a member); the key's own with --offline.\n"}}},
        {"sender-list-remove", {{"--holder", true,
            "  --holder <address>      As for sender-list-add.\n"}}},
        {"prove-tx", {{"--height", true,
            "  --height <h>            The transaction's block height (else the node's own index of it).\n"},
                      {"--proof-file", true,
            "  --proof-file <file>     The proof read from a file (a node's GET /api/v1/transactions/<hash>/proof, or the\n"
            "                          bundle --save wrote) instead of from --api.\n"},
                      {"--attested-by", true,
            "  --attested-by <urls>    Required: the nodes, comma-separated, whose chain gives the snapshot's root (GET\n"
            "                          /api/v1/archive/snapshots/<height>), asked now: at least two machines other than the --api\n"
            "                          node, each on the chain --network/--genesis names, all giving the same root. Machines are\n"
            "                          told apart by the addresses their names resolve to (all of loopback is one; a name that\n"
            "                          does not resolve is refused): this stops one machine counted twice by mistake, it cannot\n"
            "                          tell two machines of one operator apart. The result rests on nodes you trust.\n"
            "                          Each URL is read once and asked at the address compared; one with '@', '?', '#', a\n"
            "                          backslash or a space in its host part is refused (exit 2).\n"
            "                          With --offline (or when none answers) only the proof's bytes are checked: exit 12\n"
            "                          (unconfirmed), never 0.\n"},
                      {"--save", true,
            "  --save <file>           Also write the proof and the nodes' answers (a bundle) to this file: a note to oneself.\n"
            "                          Read again with --proof-file, its list of nodes is shown, never counted: the nodes are\n"
            "                          asked again (--attested-by), or with --offline only the bytes are checked (exit 12).\n"}}},
        {"archival-compare", {{"--archivals", true,
            "  --archivals <urls>      The archival nodes to ask, comma-separated. Default: those of the chain's archival\n"
            "                          registry (GET /api/v1/registry/archivals on --api).\n"},
                              {"--limit", true,
            "  --limit <n>             Ask at most n of them (default 8).\n"}}},
        {"storage-duty", {{"--node", true,
            "  --node <id|key>         The registry node to show: its node id, its ZNK_ name or its key hash, 64 hex (default:\n"
            "                          the node the API runs on).\n"}}},
        {"block-set", {{"--holder", true,
            "  --holder <address>      The account whose lines they are (a group, when the key is its controller's). Default: the\n"
            "                          node's answer for the key's account (its group for a member); the key's own with --offline.\n"}}},
        {"block-remove", {{"--holder", true,
            "  --holder <address>      As for block-set.\n"}}},
        {"block-show", {{"--test", true,
            "  --test <file>           One address a line: the lines naming each are found here (its entry computed locally),\n"
            "                          nothing of the file is sent to the node.\n"}}},
        {"sender-list-show", {{"--test", true,
            "  --test <file>           One address a line: each is tested against the list here (its entry computed locally),\n"
            "                          nothing of the file is sent to the node.\n"}}},
        {"register-node", {kBlockHeightFlag, kBlockHashFlag}},
        {"update-node", {kBlockHeightFlag, kBlockHashFlag}},
        {"claim-node", {kBlockHeightFlag, kBlockHashFlag, {"--node-owner", true,
            "  --node-owner <address>  The node's registered owner (its account in GET /api/v1/nodes), whom the claim's\n"
            "                          notice goes to; given, the registry is not asked. Needed with --offline.\n"}}},
    };
    return f;
}
static std::map<std::string, std::string>& cmd_opt(){ static std::map<std::string, std::string> o; return o; }
// The block a proof of ownership names: --block-height and --block-hash (both or neither). Neither: online the node is
// asked (`at` stays null); --offline refuses, naming both. 0 = go on, else the exit code (already reported).
static int proof_block(const std::string& cmd, const std::string& node_arg, const ParsedParams& params, BlockInfo& block, const BlockInfo*& at,
                       const std::function<void(const std::string&)>& emit_error){
    at = nullptr;
    auto h = cmd_opt().find("--block-height"), x = cmd_opt().find("--block-hash");
    if(h == cmd_opt().end() && x == cmd_opt().end()){
        auto a = read_node_arg(node_arg, "node");
        if(params.offline && a.IsOk() && a.Value().key)   // the node's own proof line names its block already
            return fail(emit_error, exit_code::USAGE, cmd + " --offline: the proof of ownership names a recent block of the chain; give the node's proof line, or pass "
                        "--block-height <h> and --block-hash <64 hex> (a node's GET /api/v1/blocks/latest, height and block_hash)");
        return 0;
    }
    if(h == cmd_opt().end() || x == cmd_opt().end())
        return fail(emit_error, exit_code::USAGE, "--block-height and --block-hash go together: the proof names the block by both");
    try { block.height = static_cast<uint32_t>(parse_whole_u64(h->second, "--block-height", UINT32_MAX)); }
    catch(const std::exception& e){ return fail(emit_error, exit_code::USAGE, e.what()); }
    if(!is_hex_string(x->second) || x->second.size() != 64)
        return fail(emit_error, exit_code::USAGE, "--block-hash must be the block's 64-hex hash");
    block.hash = hex_to_bytes(x->second); block.valid = true; at = &block;
    return 0;
}
// The run's parsed options, parked by main() for a builder that asks the node about a rule (node_rule_active).
static const ParsedParams*& run_params(){ static const ParsedParams* p = nullptr; return p; }
// Rule release_names_its_wait: the fewest blocks a release's named wait may be on the chain this run signs for, as the
// node's ChainWaitFloor gives it (consensus/registry_floor.h): TEST_CHAIN_ACTIVATION_FLOOR_BLOCKS on a chain whose chain_id
// is one of TEST_CHAIN_FLOOR_IDS, ACTIVATION_FLOOR_BLOCKS on any other. The chain is the network its genesis hash names
// among the chains these tools know (known_chains.h, ZBC_KNOWN_CHAINS), and its chain_id the one config/network-kinds.txt
// gives that network; a chain these tools do not know gets ACTIVATION_FLOOR_BLOCKS, the floor every chain takes.
// `chain` receives the network's name ("" when unknown).
static uint32_t release_wait_floor(const std::vector<uint8_t>& genesis, std::string& chain){
    chain = genesis.size() == 32 ? known_chain_name(to_hex(genesis)) : std::string();
    std::string id;
#if __has_include("network_kinds.h")
    for (const auto& row : kZbcNetworkKinds) if (row[0] && network_of_name(chain) == row[0]) id = row[1];
#endif
    for (const char* t : zoobc::constants::TEST_CHAIN_FLOOR_IDS)
        if (!id.empty() && id == t) return zoobc::constants::TEST_CHAIN_ACTIVATION_FLOOR_BLOCKS;
    return zoobc::constants::ACTIVATION_FLOOR_BLOCKS;
}
// Extra --help text for commands whose usage the shared printer cannot say.
static const std::map<std::string, std::string>& cmd_help(){
    static const std::map<std::string, std::string> h = {
        {"send-zbc-batch",
         "File format: one payment per line, `recipient,amount` (amount in atomic ZBC, 1 ZBC = 100000000);\n"
         "blank lines and lines starting with # are skipped; a comma, tab or space separates the two fields.\n"
         "The payments go out as SendZBCBatch transactions of at most 25 payments each, sent one after\n"
         "the other. --fee is PER PAYMENT (default 0.05 ZBC): a batch of n payments pays n x fee, the\n"
         "minimum the node asks of a batch. Every line is checked before anything is sent; the first\n"
         "transaction the node refuses stops the run, and the table says which lines were not sent.\n"
         "Output: one summary table (--verbose) or one JSON object (default).\n"},
        {"transfer-token-batch",
         "File format: one transfer per line, `token_id,recipient,amount` (amount in the token's atomic\n"
         "units); blank lines and lines starting with # are skipped. Transfers go out as\n"
         "TransferTokenBatch transactions of at most 32 transfers each, sent one after the other.\n"
         "--fee is PER TRANSFER (default 0.05 ZBC). Every line is checked before anything is sent; the\n"
         "first refusal stops the run. Output: one summary table (--verbose) or one JSON object.\n"},
        {"sender-list-add",
         "Rule sender_lists: an account's list of the senders it accepts only, or refuses, as rows of its own dataset, each\n"
         "entry a hash of the account and the sender (SHA3-256 of ZBC-SENDERS-1, the chain's genesis hash and the two typed\n"
         "addresses), never the address. One entry per transaction (one transaction per account per block); at most 1,000\n"
         "entries a list. KEEP YOUR OWN COPY of the addresses: the chain holds only hashes and cannot give them back.\n"
         "An address is one account in one format: the same key as ZBC_ and as Solana, the same 20 bytes as Ethereum and as\n"
         "Tron are different accounts, each its own entry. A group's list is changed by its controller only.\n"},
        {"storage-duty",
         "Rule storage_misses_counted: the storage rounds in which a registry node failed its archive checks, as the chain\n"
         "counts them (GET /api/v1/storage/duty): the misses in the window of the last rounds, how many of the forgiven ones\n"
         "are left, and each counted round (checks asked, not answered, wrong). Rule storage_misses_cost_score (from bundle\n"
         "700): a round above the forgiven number costs a share of the top score, taken max_rollback_height + 1 blocks after\n"
         "its tally; each such round shows its charge and the block. Also `zbc-cli storage duty [--node ...]`.\n"},
        {"sender-list-show",
         "Lists an account's sender list as the node holds it (the mode, the counts, every entry's hash and height). With\n"
         "--test <file>, says for each address of the file whether it is on the accept or the refuse list (computed here).\n"},
        {"fund-escrow-request",
         "Funds a receiver-issued escrow request naming you as the payer: reads it from the node\n"
         "(GET /api/v1/escrow_requests?address=<you>) and sends the escrowed SendZBC it asks for, with\n"
         "the request's exact amount, approver, commission, deadline and instruction, linked to the\n"
         "request (multi-party envelope). The request must be pending. --escrow-* options are not used.\n"
         "With --request <file> the answer is read from the file instead (signed --offline, no node).\n"},
    };
    return h;
}
// --unsigned --from <account> (air-gap signing, airgap.h): main() parks the named sender's public key here, and
// every place that took the sender from the key argument takes it from here instead. Its private key is empty:
// run_transaction hands the bytes to airgap::emit_unsigned before anything would sign.
static std::vector<uint8_t>& unsigned_sender(){ static std::vector<uint8_t> p; return p; }
static zoobc::Result<zoobc::crypto::KeyPair> sender_keypair(const std::string& key_arg){
    if(!unsigned_sender().empty()){ zoobc::crypto::KeyPair kp; kp.public_key = unsigned_sender(); return kp; }
    return derive_zbc_keypair(key_arg);
}
// The commands that sign no transaction (type 0 is also SendMessage's, the Empty type, so the type cannot say it).
static bool off_chain(const std::string& cmd){
    return cmd=="sign-message" || cmd=="verify-message" || cmd=="verify-wallet-notice" || cmd=="decrypt-message" || cmd=="cancel-pending" || cmd=="registration-proof" ||
           cmd=="sender-list-show" || cmd=="sender-list-check" || cmd=="sender-list-entry" || cmd=="storage-duty" ||
           cmd=="prove-tx" || cmd=="archival-compare" ||
           cmd=="block-show" || cmd=="block-check" || cmd=="block-entry";
}
// Commands --unsigned cannot prepare: what they sign besides the transaction needs the sender's key itself.
static const char* const kNodeSignsItself = "a node's own account sends it, signed with the node's key: run it with --offline where that key is, and send the signed bytes from here";
static const std::map<std::string, std::string>& unsigned_refused(){
    static const std::map<std::string, std::string> m = {
        {"queue-attendance", kNodeSignsItself}, {"fee-vote-commit", kNodeSignsItself}, {"fee-vote-reveal", kNodeSignsItself},
        {"multisig", "its participants sign the inner transaction: use zbc-multisig-offline"},
        {"voucher-create", "its claim keys are made where it is signed, and printed there as the vouchers' QR texts"},
    };
    return m;
}
static ParamDef PK(){ return {"Sender private key","sender_privkey","Sender private key (64 hex)","",true,nullptr}; }
static ParamDef NK(){ return {"Node key","node_privkey",kNodeKeyHelp,"",true,nullptr}; }
static ParamDef P(const char* n,const char* k,const char* pr,const char* d="",bool req=true){ return {n,k,pr,d,req,nullptr}; }
// Decode a hex string to bytes (for object ids). Throws on odd length / non-hex.

// Decode base64 into raw bytes. Needed because a JSON string is UTF-8, so arbitrary bytes cannot
// survive the `value` field: every byte above 0x7F would be re-encoded as two. Without this there
// is no way to put a PNG on chain at all, which would make the tokenicon: raster rule unusable.
static std::string b64d(const std::string& in) {
    static const std::string T =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out; int val = 0, bits = -8;
    for (unsigned char c : in) {
        if (c == '=' ) break;
        if (c == '\n' || c == '\r' || c == ' ' || c == '\t') continue;
        auto pos = T.find(static_cast<char>(c));
        if (pos == std::string::npos) throw std::runtime_error("not valid base64");
        val = (val << 6) + static_cast<int>(pos); bits += 6;
        if (bits >= 0) { out.push_back(static_cast<char>((val >> bits) & 0xFF)); bits -= 8; }
    }
    return out;
}

static std::vector<uint8_t> hexb(const std::string& s){
    if(s.size()%2) throw std::runtime_error("hex must be even length");
    auto nib=[](char c)->int{ if(c>='0'&&c<='9')return c-'0'; if(c>='a'&&c<='f')return c-'a'+10; if(c>='A'&&c<='F')return c-'A'+10; return -1; };
    std::vector<uint8_t> v; for(size_t i=0;i<s.size();i+=2){ int hi=nib(s[i]),lo=nib(s[i+1]); if(hi<0||lo<0) throw std::runtime_error("bad hex"); v.push_back((uint8_t)((hi<<4)|lo)); }
    return v;
}

// Whether the members of a node's answer are of the kinds the node writes: 's' a text, 'i' a whole number of 64 bits, 'b' true or
// false. A member that is not there says nothing. What a command signs is read from an answer only when this holds: a request's 1.5
// units were signed as 1, and a voucher whose creation was no number was claimed as the voucher of transaction 0.
static bool of_kinds(const json& row, std::initializer_list<std::pair<const char*, char>> kinds) {
    if (!row.is_object()) return false;
    for (const auto& [name, kind] : kinds) {
        const auto x = row.find(name);
        if (x == row.end()) continue;
        if (kind == 's' ? !x->is_string() : kind == 'b' ? !x->is_boolean()
                        : !x->is_number_integer() || (x->is_number_unsigned() && x->get<uint64_t>() > static_cast<uint64_t>(INT64_MAX))) return false;
    }
    return true;
}

// The release address of a RegisterRelease: the account of the release signer set, SHA3-256(threshold | nonce | count |
// the participants' sorted ZBC accounts), the address RELEASE.sig carries and installer/publish-release.sh writes into
// the registration drafts as 64 hex. The chain stores it as a typed account, so 64 hex is that set's ZooBC account
// 00000000 || the 32 bytes (a bare 32-byte key is no account: rule typed_accounts_only); the typed account's own hex (as
// /api/v1/release/list prints it) and any address text the shared decoder reads (ZBC_ ...) are taken too. Whatever the
// form, the bytes must pass the node's own checks of this field (transaction_validator.cpp, RegisterRelease):
// AccountState::ValidateAccountAddressBytes, and no full-key form (rule canonical_account_forms).
static std::vector<uint8_t> release_address_bytes(const std::string& text){
    const bool hex=!text.empty() && text.find_first_not_of("0123456789abcdefABCDEF")==std::string::npos;
    std::vector<uint8_t> a;
    if(hex && text.size()==64){ a={0,0,0,0}; auto b=hexb(text); a.insert(a.end(),b.begin(),b.end()); }
    else if(hex && text.size()>64 && text.size()%2==0) a=hexb(text);
    else {
        auto r=parse_address(text);
        if(!r.IsOk()) throw std::runtime_error("release_address: not an address ("+r.GetError().message+"); give the signer set's address as 64 hex");
        a=r.Value().address;
    }
    if(TransactionUtil::IsBareLegacyKey(a)) throw std::runtime_error(std::string("release_address: ")+TransactionUtil::kBareAccountRefused);
    auto ok=zoobc::transaction::AccountState::ValidateAccountAddressBytes(a, zoobc::consensus::kHeightUnknown);
    if(ok.IsErr()) throw std::runtime_error("release_address: "+ok.GetError().message);
    if(TransactionUtil::IsFullKeyAccountForm(a)) throw std::runtime_error(std::string("release_address: ")+TransactionUtil::kFullKeyFormRefused);
    return a;
}

// --- whole-number fields (forum #188, overnight devnet test 2026-09-25) ---------------------------
// Amounts, counts, heights and times are integers of atomic units. std::stoll read "1.5" as 1,
// "1e3" as 1 and "12abc" as 12 without a word (a schedule was mined paying 12 per fire from
// "12abc"), and an overflow said only "stoll". Every such field now refuses anything but a plain
// non-negative decimal integer, and names the field. Ids keep parse_id_i64 (they may be negative).
static const std::vector<ParamDef>*& cur_params(){ static const std::vector<ParamDef>* p = nullptr; return p; }
static std::string field_name(size_t i){
    const auto* ps = cur_params();
    return (ps && i < ps->size()) ? (*ps)[i].json_key : ("parameter " + std::to_string(i));
}
static uint64_t whole(const std::string& in, const std::string& field, uint64_t max){ return parse_whole_u64(in, field, max); }
static int64_t N(const std::vector<std::string>& v, size_t i){
    return static_cast<int64_t>(whole(v.at(i), field_name(i), static_cast<uint64_t>(INT64_MAX))); }
static uint64_t NU(const std::vector<std::string>& v, size_t i){ return whole(v.at(i), field_name(i), UINT64_MAX); }
static uint32_t NU32(const std::vector<std::string>& v, size_t i){ return static_cast<uint32_t>(whole(v.at(i), field_name(i), UINT32_MAX)); }
static int NI(const std::vector<std::string>& v, size_t i){ return static_cast<int>(whole(v.at(i), field_name(i), INT32_MAX)); }

// builder: (values) -> fills recipient (decoded, or empty), body, extra-json
using Builder = std::function<void(std::vector<std::string>&, std::vector<uint8_t>&, std::vector<uint8_t>&, json&)>;
// custom: full self-contained handler (build+sign+submit) for txs that don't fit the simple body-builder
// (multisig's inner tx + signatures, node reg's ProofOfOwnership + 2nd key). Returns the process exit code.
// Added LAST so existing aggregate-initialized entries (no custom) still compile (value-initialized to empty).
using CustomHandler = std::function<int(std::vector<std::string>&, ParsedParams&)>;
struct Cmd { std::string desc; uint32_t tx_type; bool has_recipient; std::vector<ParamDef> params; Builder build; CustomHandler custom{}; };
// Category for `list`/`help` grouping (display only; unknown -> "other").
static std::string category_of(const std::string& c){
    static const std::map<std::string,std::string> cat = {
        {"send-zbc","value"},{"liquid-payment","value"},{"liquid-payment-stop","value"},
        {"transfer-token","tokens"},{"issue-token","tokens"},{"mint-token","tokens"},{"burn-token","tokens"},{"finance-token","tokens"},
        {"send-zbc-batch","value"},{"voucher-create","value"},{"voucher-claim","value"},{"voucher-extend","value"},{"allowance-offer","value"},{"allowance-reply","value"},{"send-message","value"},{"transfer-token-batch","tokens"},{"fund-escrow-request","account"},
        {"swap-create","exchange"},{"swap-accept","exchange"},{"swap-cancel","exchange"},{"market-create","exchange"},{"order-place","exchange"},{"place-stop-order","exchange"},{"order-cancel","exchange"},
        {"app-create","apps"},{"app-join","apps"},{"app-move","apps"},{"app-resign","apps"},{"app-claim","apps"},{"app-settle","apps"},
        {"store-file","storage"},{"storage-duty","storage"},{"prove-tx","storage"},{"archival-compare","storage"},{"fund-stored-file","storage"},{"dfs-create-file","storage"},{"dfs-update-file","storage"},{"dfs-delete-file","storage"},{"add-prepaid-storage","storage"},{"close-longevity","storage"},
        {"setup-dataset","account"},{"remove-dataset","account"},{"transfer-dataset","account"},{"accept-dataset","account"},{"delete-dataset","account"},{"set-dataset-policy","account"},{"approve-escrow","account"},{"escrow-request","account"},{"create-trigger","account"},{"cancel-trigger","account"},{"escrow-approve-when","account"},{"declare-source","account"},{"attest-event","account"},{"queue-attendance","node"},{"multisig","account"},{"scheduled-transfer","account"},{"cancel-schedule","account"},{"reassign-schedule","account"},{"fee-vote-commit","account"},{"fee-vote-reveal","account"},
        {"register-node","node"},{"update-node","node"},{"remove-node","node"},{"claim-node","node"},
        {"register-gateway","gateway"},{"register-relay","gateway"},{"unregister-gateway","gateway"},{"registration-proof","gateway"},
        {"register-release","governance"},{"revoke-release","governance"},{"verify-wallet-notice","governance"},{"release-authority-propose","governance"},{"release-authority-accept","governance"},
        {"sign-message","keys"},{"verify-message","keys"},{"decrypt-message","keys"},{"cancel-pending","account"},
        {"sender-list-mode","account"},{"sender-list-add","account"},{"sender-list-remove","account"},{"sender-list-show","account"},{"sender-list-check","account"},{"sender-list-entry","account"},
        {"set-transact-policy","account"},{"block-set","account"},{"block-remove","account"},{"block-show","account"},{"block-check","account"},{"block-entry","account"},{"set-split-policy","account"},{"decline-escrow-request","account"},
        {"link-account","groups"},{"unlink-account","groups"},{"set-member-permissions","groups"},{"transfer-group-control","groups"},
    };
    auto it = cat.find(c); return it==cat.end() ? "other" : it->second;
}

// LinkAccount (55) / TransferGroupControl (58): the joining address (or the new controller) consents
// by signing a chain-bound digest with its own key. Only a ZBC key (consent kind 0) is supported here;
// a multisig or Ethereum consent needs its own signer.
static int group_consent_command(bool link, std::vector<std::string>& v, ParsedParams& params) {
    auto emit_error = make_emitter(params.json_output);
    auto kp = sender_keypair(v[0]);
    if (!kp.IsOk()) return fail(emit_error, exit_code::USAGE, kp.GetError().ToString());
    auto other = derive_zbc_keypair(v[1]);
    if (!other.IsOk()) return fail(emit_error, exit_code::USAGE, std::string(link ? "member" : "new controller") +
                                   " key: " + other.GetError().ToString());
    const uint32_t valid_until = NU32(v, 2);
    const uint32_t seq = (v.size() > 3 && !v[3].empty()) ? NU32(v, 3) : 0;
    if (!ensure_signing_context(params.api_url, params.genesis_hex, emit_error)) return last_exit_code();
    if (signing_context().version != 2 || signing_context().genesis_hash.size() != 32)
        return fail(emit_error, exit_code::USAGE, "a group consent is bound to one chain: it needs the chain's genesis (a node, or --genesis <hex>)");
    zoobc::chain::Identity::SetGenesisHash(signing_context().genesis_hash);
    std::vector<uint8_t> controller = {0, 0, 0, 0}; controller.insert(controller.end(), kp.Value().public_key.begin(), kp.Value().public_key.end());
    std::vector<uint8_t> second = {0, 0, 0, 0}; second.insert(second.end(), other.Value().public_key.begin(), other.Value().public_key.end());
    auto digest = link ? zoobc::transaction::group::LinkConsentDigest(controller, second, valid_until, seq)
                       : zoobc::transaction::group::ControlConsentDigest(controller, second, valid_until, seq);
    if (digest.IsErr()) return fail(emit_error, exit_code::INTERNAL, digest.GetError().ToString());
    zoobc::transaction::group::ConsentProof proof; proof.kind = 0; proof.signature.resize(64);
    crypto_sign_ed25519_detached(proof.signature.data(), nullptr, digest.Value().data(), digest.Value().size(),
                                 other.Value().private_key.data());
    std::vector<uint8_t> body;
    if (link) {
        zoobc::transaction::group::LinkBody b; b.member = second; b.valid_until_height = valid_until; b.link_seq = seq; b.proof = proof;
        body = zoobc::transaction::group::EncodeLinkBody(b);
    } else {
        zoobc::transaction::group::ControlBody b; b.new_controller = second; b.valid_until_height = valid_until; b.link_seq = seq; b.proof = proof;
        body = zoobc::transaction::group::EncodeControlBody(b);
    }
    json extra = {{link ? "member" : "new_controller", zoobc::crypto::ZoobcAddress::Encode(other.Value().public_key, "ZBC")},
                  {"valid_until_height", valid_until}, {"link_seq", seq}};
    return run_transaction(params, link ? (uint32_t)TT::LinkAccount : (uint32_t)TT::TransferGroupControl,
                           kp.Value().public_key, std::vector<uint8_t>{}, body, kp.Value(), KeyType::ZBC, extra, emit_error,
                           link ? "SUCCESS: link-account submitted!" : "SUCCESS: transfer-group-control submitted!");
}

// ---- batches from a file (send-zbc-batch, transfer-token-batch; SendZBCBatch 257, TransferTokenBatch 267) ----
// Every line is read and checked first (a bad line is a usage error naming it, and nothing is sent);
// then the actions go out in batches of the node's maximum (25 payments, 32 token transfers), one
// transaction after the other, each through run_transaction exactly as a single command would send
// it. The first refusal stops the run. One summary at the end: a table (--verbose) or one JSON object.
struct BatchAction { int line = 0; int64_t token = 0; std::vector<uint8_t> recipient; std::string display; int64_t amount = 0; };

static std::vector<std::string> split_fields(const std::string& line){
    std::vector<std::string> f; std::string cur;
    for(char c: line){ if(c==','||c=='\t'||c==' '){ if(!cur.empty()){ f.push_back(cur); cur.clear(); } } else cur+=c; }
    if(!cur.empty()) f.push_back(cur);
    for(auto& x: f) if(x.size()>1 && x.front()=='"' && x.back()=='"') x=x.substr(1,x.size()-2);   // a spreadsheet's quotes
    return f;
}

// A blank parts two fields: a private key with a blank in it (pasted from a wrapped line) is two of them, each too short to
// be known as one. True when `line` holds a run of 48 hex characters or more that only its blanks break.
static bool blank_breaks_a_key(const std::string& line){
    std::string joined;
    for(char c: line) if(c!=' '&&c!='\t') joined+=c;
    auto longest=[](const std::string& s){ size_t n=0; for(const auto& r: zoobc::tools::hex_runs(s)) n=std::max(n,r.second); return n; };
    return longest(joined)>longest(line);
}

static int batch_command(bool tokens, std::vector<std::string>& v, ParsedParams& params){
    auto emit_error = make_emitter(params.json_output);
    auto kp = sender_keypair(v[0]);
    if (!kp.IsOk()) return fail(emit_error, exit_code::USAGE, kp.GetError().ToString());
    std::ifstream in(v[1]);
    if (!in) return fail(emit_error, exit_code::USAGE, "cannot read the file " + v[1]);
    std::vector<BatchAction> acts; std::string line; int n = 0;
    while (std::getline(in, line)) {
        ++n;
        if (n == 1 && line.compare(0, 3, "\xEF\xBB\xBF") == 0) line.erase(0, 3);   // a spreadsheet's byte-order mark
        if (!line.empty() && line.back() == '\r') line.pop_back();
        size_t a = line.find_first_not_of(" \t");
        if (a == std::string::npos || line[a] == '#') continue;
        note_typed(line);   // a private key in the wrong column is named in the refusal, not shown
        auto f = split_fields(line.substr(a));
        const size_t want = tokens ? 3 : 2;
        const std::string form = std::string("expected ") + (tokens ? "token_id,recipient,amount" : "recipient,amount");
        const auto refuse = [&](const std::string& why) {
            return fail(emit_error, exit_code::USAGE, v[1] + " line " + std::to_string(n) + ": " +
                        (blank_breaks_a_key(line) ? form + "; nothing of the line is repeated: without its blanks it holds 48 or more hex "
                                                           "characters in a row, which may be a private key" : why));
        };
        if (f.size() != want) return refuse(form + " (" + std::to_string(f.size()) + " fields given)");
        BatchAction act; act.line = n;
        try {
            if (tokens) { act.token = parse_id_i64(f[0], "token_id"); if (act.token == 0) throw std::runtime_error("token_id 0 is ZBC: use send-zbc-batch"); }
            auto r = parse_address(f[tokens ? 1 : 0], chain_hint());
            if (!r.IsOk()) throw std::runtime_error("invalid recipient " + f[tokens ? 1 : 0] + ": " + r.GetError().message);
            act.recipient = r.Value().address; act.display = r.Value().display;
            act.amount = static_cast<int64_t>(parse_whole_u64(f[tokens ? 2 : 1], "amount", static_cast<uint64_t>(INT64_MAX)));
            if (act.amount <= 0) throw std::runtime_error("amount must be > 0");
        } catch (const std::exception& e) { return refuse(e.what()); }
        acts.push_back(std::move(act));
        if (acts.size() > 10000) return fail(emit_error, exit_code::USAGE, v[1] + ": more than 10000 lines; split the file");
    }
    if (acts.empty()) return fail(emit_error, exit_code::USAGE, v[1] + ": no " + (tokens ? "transfers" : "payments") + " in the file");

    const size_t per = tokens ? zoobc::transaction::batch::kMaxTokenTransfers : zoobc::transaction::batch::kMaxPayments;
    const uint32_t type = tokens ? (uint32_t)TT::TransferTokenBatch : (uint32_t)TT::SendZBCBatch;
    // --unsigned writes ONE file: one transaction, so at most one batch's worth of lines.
    if (params.unsigned_tx && acts.size() > per)
        return fail(emit_error, exit_code::USAGE, "--unsigned builds one transaction: at most " + std::to_string(per) + " lines (" +
                    std::to_string(acts.size()) + " given); split the file and export each part");
    // The fee is paid per line: one whose product passes 64 bits was signed as what was left of it (9 units, or less than none).
    const int64_t most_lines = static_cast<int64_t>(std::min(acts.size(), per));
    if (params.fee > INT64_MAX / most_lines)
        return fail(emit_error, exit_code::USAGE, "--fee " + std::to_string(params.fee) + " for each of the " + std::to_string(most_lines) +
                    " lines of a transaction is more than 9223372036854775807, the most a fee can be: nothing was signed");
    json rows = json::array(); int code = exit_code::OK; size_t sent_lines = 0;
    for (size_t start = 0; start < acts.size(); start += per) {
        const size_t end = std::min(acts.size(), start + per);
        json row = {{"index", static_cast<int>(rows.size()) + 1}, {"first_line", acts[start].line}, {"last_line", acts[end - 1].line},
                    {"actions", end - start}};
        int64_t total = 0; bool holds = true;   // a sum that passes 64 bits is not shown
        for (size_t i = start; i < end; ++i) holds = holds && !__builtin_add_overflow(total, acts[i].amount, &total);
        if (holds) row["total_amount"] = total;
        if (code != exit_code::OK) { row["status"] = "not sent"; rows.push_back(row); continue; }
        std::vector<uint8_t> body;
        if (tokens) {
            std::vector<zoobc::transaction::batch::TokenTransfer> t;
            for (size_t i = start; i < end; ++i) t.push_back({acts[i].token, acts[i].recipient, acts[i].amount});
            body = zoobc::transaction::batch::EncodeTokenTransfers(t);
        } else {
            std::vector<zoobc::transaction::batch::Payment> p;
            for (size_t i = start; i < end; ++i) p.push_back({acts[i].recipient, acts[i].amount});
            body = zoobc::transaction::batch::EncodePayments(p);
        }
        ParsedParams one = params; one.json_output = true;
        one.fee = params.fee * static_cast<int64_t>(end - start);
        row["fee"] = one.fee;
        if (params.unsigned_tx)   // the UNSIGNED file is the output
            return run_transaction(one, type, kp.Value().public_key, std::vector<uint8_t>{}, body, kp.Value(), KeyType::ZBC,
                                   json{{"actions", end - start}}, emit_error);
        std::ostringstream cap; auto* old = std::cout.rdbuf(cap.rdbuf());
        int rc = exit_code::INTERNAL;
        try { rc = run_transaction(one, type, kp.Value().public_key, std::vector<uint8_t>{}, body, kp.Value(), KeyType::ZBC,
                                   json{{"actions", end - start}}, emit_error_json); }
        catch (...) { std::cout.rdbuf(old); throw; }
        std::cout.rdbuf(old);
        json res = json::parse(cap.str(), nullptr, false);
        // the fee as sent: the node's price by size may have raised the default
        if (res.is_object() && res.contains("fee")) row["fee"] = res["fee"];
        else if (res.is_object() && res.contains("payload") && res["payload"].is_object() && res["payload"].contains("fee")) row["fee"] = res["payload"]["fee"];
        if (res.is_object() && res.contains("transaction_hash")) row["transaction_hash"] = res["transaction_hash"];
        if (rc == exit_code::OK) { row["status"] = params.offline ? "signed (offline)" : "submitted"; sent_lines += end - start;
            if (params.offline && res.is_object() && res.contains("transaction_bytes")) row["transaction_bytes"] = res["transaction_bytes"]; }
        else {
            // A batch whose POST may have reached the node is never called refused: it is "unknown" with its hash and its
            // signed bytes, so the caller checks /status or sends the same bytes again instead of paying twice.
            // no outcome in the answer: it stopped before its POST (nothing sent), or after it without one (unknown)
            const std::string none = last_post().hash.empty() ? "not_sent" : "unknown";
            const std::string outcome = res.is_object() ? res.value("outcome", none) : none;
            code = rc; row["status"] = outcome == "unknown" ? "unknown (check /status)" : outcome == "refused" ? "refused" : "not sent";
            row["exit_code"] = rc; row["error_class"] = exit_code::name(rc);
            row["error"] = res.is_object() && res.contains("error") ? res["error"] : json(cap.str());
            if (outcome == "unknown" && res.is_object()) {
                if (res.contains("signed")) row["signed"] = res["signed"];
                if (res.contains("transaction_bytes")) row["transaction_bytes"] = res["transaction_bytes"];
            }
        }
        rows.push_back(row);
    }
    if (params.json_output) {
        json out = {{"success", code == exit_code::OK}, {"command", tokens ? "transfer-token-batch" : "send-zbc-batch"},
                    {"lines", acts.size()}, {"lines_sent", sent_lines}, {"transactions", rows}};
        if (code != exit_code::OK) { out["exit_code"] = code; out["error_class"] = exit_code::name(code); }
        std::cout << out.dump(2) << std::endl;
    } else {
        std::cout << (tokens ? "transfer-token-batch" : "send-zbc-batch") << ": " << acts.size() << " lines, " << rows.size()
                  << " transaction(s)\n\n";
        std::cout << "  #  lines        actions  total amount        fee         status            transaction hash\n";
        for (const auto& r : rows) {
            char buf[256];
            const std::string lines = std::to_string(r["first_line"].get<int>()) + "-" + std::to_string(r["last_line"].get<int>());
            const std::string total = r.contains("total_amount") ? std::to_string(r["total_amount"].get<int64_t>()) : std::string("-");
            std::snprintf(buf, sizeof(buf), "%3d  %-11s  %7d  %18s  %10lld  %-16s  ", r["index"].get<int>(), lines.c_str(),
                          static_cast<int>(r["actions"].get<size_t>()), total.c_str(),
                          static_cast<long long>(r.value("fee", int64_t{0})), r["status"].get<std::string>().c_str());
            std::cout << buf << r.value("transaction_hash", std::string("-")) << "\n";
            if (r.contains("error")) std::cout << "     " << (r["error"].is_string() ? r["error"].get<std::string>() : r["error"].dump()) << "\n";
        }
        std::cout << "\n" << sent_lines << " of " << acts.size() << " lines " << (params.offline ? "signed" : "submitted")
                  << (code == exit_code::OK ? "" : std::string("; stopped: ") + exit_code::name(code)) << "\n";
    }
    return code;
}

// The other side of a decline (DeclineEscrowRequest, type 516): the sender of the transaction the target id names, the
// EscrowRequest (its requester) or the escrowed transaction (the escrow's sender), read from the node's
// GET /api/v1/transactions/<decimal id>. Throws when the node cannot say: the decline is not built without it.
// The other side of a decline, read from the node. A request: its own row first (GET /api/v1/escrow_requests?address=<the
// decliner>, which lists an open request, the only kind a decline can name, as long as it is open), then the request's
// transaction (nodes keep a transaction row only for their prune bound, about a day, and a node restored from a snapshot
// may hold none: second reading L5). An escrow: the escrowed transaction, which a node keeps while the escrow is pending.
// Not found: the words say what to pass instead.
static std::vector<uint8_t> counterparty_of(const std::string& api_url, int64_t target_id, const std::string& target,
                                            const std::vector<uint8_t>& decliner) {
    const std::string id = std::to_string(target_id);
    const std::string ask = target == "escrow"
        ? "name the counterparty as the 5th argument: the address of the escrowed transaction's sender (or '-' to leave it empty: "
          "it is then not told)"
        : "name the counterparty as the 5th argument: the requester's address, the account that sent escrow request " + id +
          " (its requester_address on /api/v1/escrow_requests?address=<you>), or '-' to leave it empty: it is then not told";
    const ApiTarget t = parse_api_url(api_url);
    auto typed = [](std::vector<uint8_t> who) { if (who.size() == 32) who.insert(who.begin(), 4, 0); return who; };   // a bare legacy key
    if (target != "escrow" && decliner.size() == 36) {
        httplib::Result rows = with_api_client(t, [&](auto& c) {
            return c.Get((t.path_prefix + "/api/v1/escrow_requests?address=" + to_hex(decliner)).c_str()); });
        if (rows && rows->status == 200) {
            const json j = json::parse(rows->body, nullptr, false);
            if (j.is_object() && j.contains("escrow_requests") && j["escrow_requests"].is_array())
                for (const auto& r : j["escrow_requests"]) {
                    if (!of_kinds(r, {{"id_str", 's'}, {"requester_address", 's'}}) || r.value("id_str", std::string()) != id || !is_hex_string(r.value("requester_address", std::string()))) continue;
                    std::vector<uint8_t> who = typed(hexb(r.value("requester_address", std::string())));
                    if (who.size() == 36) return who;
                }
        }
    }
    httplib::Result res = with_api_client(t, [&](auto& c) { return c.Get((t.path_prefix + "/api/v1/transactions/" + id).c_str()); });
    if (!res) throw std::runtime_error("cannot reach the node at " + api_url + " to read " + target + " " + id + " (who to tell): " + ask);
    if (res->status != 200)
        throw std::runtime_error("the node lists no open escrow request " + id + " of yours and answered HTTP " + std::to_string(res->status) +
                                 " for its transaction (a node keeps a transaction for about a day): " + ask);
    const json j = json::parse(res->body, nullptr, false);
    const uint32_t want = target == "escrow" ? 0xFFFFFFFFu : static_cast<uint32_t>(TT::EscrowRequest);
    if (!of_kinds(j, {{"sender_account_address", 's'}, {"transaction_type", 'i'}}) || !j.contains("sender_account_address") ||
        (want != 0xFFFFFFFFu && j.value("transaction_type", 0u) != want))
        throw std::runtime_error("transaction " + id + " on the node is not " + (target == "escrow" ? "an escrowed transaction" : "an escrow request") + ": " + ask);
    const std::string sender = j.value("sender_account_address", std::string());
    std::vector<uint8_t> who = is_hex_string(sender) ? typed(hexb(sender)) : std::vector<uint8_t>{};
    if (who.size() != 36) throw std::runtime_error("the node's transaction " + id + " names no sender: " + ask);
    return who;
}
// Whether `who` refuses escrow transactions (SetTransactPolicy bit 5, EscrowMultisig), as the node's account route says:
// a decline naming such an account is refused by its policy (wallet questions of 17 November, D-W4), so the tool leaves
// the field empty for it. An account the node does not know has no policy.
static bool refuses_escrow(const std::string& api_url, const std::vector<uint8_t>& who) {
    const ApiTarget t = parse_api_url(api_url);
    httplib::Result res = with_api_client(t, [&](auto& c) { return c.Get((t.path_prefix + "/api/v1/accounts/" + to_hex(who)).c_str()); });
    if (!res || res->status != 200) return false;
    const json j = json::parse(res->body, nullptr, false);
    const int64_t policy = j.is_object() && j.contains("transact_policy") && j["transact_policy"].is_number_integer() ? j["transact_policy"].get<int64_t>() : 0;
    return (policy >> static_cast<int>(zoobc::TxCategory::EscrowMultisig)) & 1;
}

// ---- fund-escrow-request: the payer's side of a receiver-issued EscrowRequest (type 260) ----
static int fund_escrow_request_command(std::vector<std::string>& v, ParsedParams& params){
    auto emit_error = make_emitter(params.json_output);
    auto kp = sender_keypair(v[0]);
    if (!kp.IsOk()) return fail(emit_error, exit_code::USAGE, kp.GetError().ToString());
    const int64_t id = parse_id_i64(v[1], "request_id");
    if (params.escrow.active)
        return fail(emit_error, exit_code::USAGE, "--escrow-* options are not used: the request fixes the escrow terms");
    const std::string me = zoobc::crypto::ZoobcAddress::Encode(kp.Value().public_key, "ZBC");
    json j;
    if (auto file = cmd_opt().find("--request"); file != cmd_opt().end()) {
        // The node's answer (or one row of it) saved to a file: read instead of the node, so it signs offline too.
        std::ifstream in(file->second);
        if (!in) return fail(emit_error, exit_code::USAGE, "--request: cannot read " + file->second);
        j = json::parse(in, nullptr, false);
        if (j.is_object() && !j.contains("escrow_requests")) j = json{{"escrow_requests", json::array({j})}};
        else if (j.is_array()) j = json{{"escrow_requests", j}};
        if (!j.is_object() || !j.contains("escrow_requests") || !j["escrow_requests"].is_array())
            return fail(emit_error, exit_code::USAGE, "--request: " + file->second + " holds no escrow request (GET /api/v1/escrow_requests?address=" + me + ")");
    } else {
        if (params.offline)
            return fail(emit_error, exit_code::USAGE, "fund-escrow-request --offline: the request's terms come from a node; pass --request <file> "
                        "holding its answer to GET /api/v1/escrow_requests?address=" + me + " (or run it without --offline)");
        const ApiTarget t = parse_api_url(params.api_url);
        httplib::Result res = with_api_client(t, [&](auto& c) {
            return c.Get((t.path_prefix + "/api/v1/escrow_requests?address=" + me).c_str()); });
        if (!res) return fail(emit_error, exit_code::UNREACHABLE, "cannot reach the node at " + params.api_url + " to read the request");
        if (res->status != 200) return fail(emit_error, res->status >= 500 ? exit_code::NODE_BUSY : exit_code::REJECTED,
                                            "the node answered HTTP " + std::to_string(res->status) + " for the escrow requests: " + res->body);
        j = json::parse(res->body, nullptr, false);
        if (!j.is_object() || !j.contains("escrow_requests") || !j["escrow_requests"].is_array())
            return fail(emit_error, exit_code::INTERNAL, "unexpected escrow_requests answer from the node");
    }
    const json* req = nullptr;
    for (const auto& r : j["escrow_requests"])
        if (of_kinds(r, {{"id_str", 's'}}) && r.value("id_str", std::string()) == std::to_string(id)) { req = &r; break; }
    if (!req) return fail(emit_error, exit_code::NOT_FOUND, "no escrow request " + std::to_string(id) + " names " + me + " as the payer");
    const auto incomplete = [&] { return fail(emit_error, exit_code::INTERNAL, "the node's escrow request " + std::to_string(id) + " is incomplete"); };
    if (!of_kinds(*req, {{"status_name", 's'}, {"requester_address", 's'}, {"approver_address", 's'}, {"proposed_amount", 'i'}, {"commission", 'i'},
                         {"timeout", 'i'}, {"instruction_hex", 's'}, {"instruction", 's'}})) return incomplete();
    const std::string status = req->value("status_name", std::string());
    if (status != "pending") return fail(emit_error, exit_code::REJECTED, "escrow request " + std::to_string(id) + " is " + status + ", not pending");
    for (const char* name : {"requester_address", "approver_address", "instruction_hex"}) if (!is_hex_string(req->value(name, std::string()))) return incomplete();
    std::vector<uint8_t> requester = hexb(req->value("requester_address", std::string()));
    const int64_t amount = req->value("proposed_amount", int64_t{0});
    params.escrow.active = true;
    params.escrow.approver_bytes = hexb(req->value("approver_address", std::string()));
    params.escrow.commission = req->value("commission", int64_t{0});
    params.escrow.timeout = req->value("timeout", int64_t{0});
    const std::string ih = req->value("instruction_hex", std::string());
    if (!ih.empty()) { auto b = hexb(ih); params.escrow.instruction.assign(b.begin(), b.end()); }
    else params.escrow.instruction = req->value("instruction", std::string());
    params.escrow.escrow_request_id = id;
    if (requester.empty() || params.escrow.approver_bytes.empty() || amount <= 0 || params.escrow.commission < 0 || params.escrow.timeout < 0) return incomplete();
    try { (void)json(params.escrow.instruction).dump(); } catch (const json::exception&) { return incomplete(); }   // no UTF-8: a payload cannot carry it
    if (requester.size() == 32) requester.insert(requester.begin(), 4, 0);   // a bare legacy key is the typed ZBC account
    if (const std::string no = node_account_refusal(requester, AccountUse::Receives); !no.empty()) return fail(emit_error, exit_code::USAGE, no);
    if (const std::string no = node_account_refusal(params.escrow.approver_bytes, AccountUse::Approves); !no.empty()) return fail(emit_error, exit_code::USAGE, no);
    json extra = {{"escrow_request_id", std::to_string(id)}, {"amount", amount}, {"requester", req->value("requester_address", std::string())}};
    return run_transaction(params, (uint32_t)TT::SendZBC, kp.Value().public_key, requester,
                           TransactionUtil::GetSendZBCBodyBytes(amount), kp.Value(), KeyType::ZBC, extra, emit_error,
                           "SUCCESS: fund-escrow-request submitted!");
}

// ---- approve-escrow: approve, reject or expire an escrow ----
// The approval of an escrow on a Deferred kind states its effect's size (rule escrow_every_kind): approval_escrow_body
// (tx_common.h) reads the escrowed transaction (the node, or the fourth argument offline), shows the figures and refuses
// below the rule; everything else keeps the 36-byte body.
static int approve_escrow_command(std::vector<std::string>& v, ParsedParams& params) {
    auto emit_error = make_emitter(params.json_output);
    auto kp = sender_keypair(v[0]);
    if (!kp.IsOk()) return fail(emit_error, exit_code::USAGE, kp.GetError().ToString());
    // 0/1/2 or the words (forum #400: "approve" used to be answered with an atomic-units error).
    if (v[1] == "approve") v[1] = "0"; else if (v[1] == "reject") v[1] = "1"; else if (v[1] == "expire") v[1] = "2";
    int a = -1; try { a = NI(v, 1); } catch (...) { a = -1; }
    if (a < 0 || a > 2) return fail(emit_error, exit_code::USAGE, "approval must be 0 (approve), 1 (reject) or 2 (expire)");
    // Full 32-byte hash of the escrowed tx (2026-09-08); the 8-byte id is derived from it on chain.
    auto h = hex_to_bytes(v[2]);
    if (h.size() != 32) return fail(emit_error, exit_code::USAGE, "transaction hash must be 64 hex characters");
    // The escrowed transaction is reported as escrowed_transaction_hash / transaction_id; the top-level transaction_hash
    // stays the hash of THIS approval (it used to be overwritten by the escrowed hash, so a caller could not track its own
    // submission — 2026-09-15).
    json ex = {{"approval", a}, {"escrowed_transaction_hash", v[2]}, {"transaction_id", TransactionUtil::GetTransactionID(h)}};
    std::vector<uint8_t> body;
    if (int rc = approval_escrow_body(params, a, h, v.size() > 3 ? v[3] : std::string(), ex, body, emit_error); rc != 0) return rc;
    return run_transaction(params, (uint32_t)TT::ApprovalEscrow, kp.Value().public_key, std::vector<uint8_t>{}, body, kp.Value(),
                           KeyType::ZBC, ex, emit_error, "SUCCESS: approve-escrow submitted!");
}

// The claimable voucher (rule claimable_voucher, transaction/voucher.h). A voucher's QR text is
//   ZBCV1:<the first 8 hex digits of the chain's genesis hash>:<the claim key's secret seed, 64 hex digits>
// upper case (a QR code's alphanumeric mode); a reader takes any case. Whoever holds it can claim the voucher.
static std::string voucher_qr(const std::vector<uint8_t>& genesis, const std::vector<uint8_t>& seed) {
    std::string t = "ZBCV1:" + bytes_to_hex(std::vector<uint8_t>(genesis.begin(), genesis.begin() + 4)) + ":" + bytes_to_hex(seed);
    for (auto& ch : t) ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
    return t;
}
static bool parse_voucher_qr(std::string text, std::string& genesis8, std::vector<uint8_t>& seed) {
    for (auto& ch : text) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    if (text.size() != 6 + 8 + 1 + 64 || text.compare(0, 6, "zbcv1:") != 0 || text[14] != ':') return false;
    genesis8 = text.substr(6, 8);
    const std::string s = text.substr(15);
    if (!is_hex_string(genesis8) || !is_hex_string(s)) return false;
    seed = hex_to_bytes(s);
    return seed.size() == 32;
}
// voucher-create <key> <count> <amount> <lifetime_blocks>: `count` vouchers of `amount` each, a fresh claim key apiece; the
// answer lists each voucher's claim key and QR text. The default fee is taken once per voucher; a given
// --fee is the whole transaction's.
static int voucher_create_command(std::vector<std::string>& v, ParsedParams& params) {
    auto emit_error = make_emitter(params.json_output);
    auto kp = sender_keypair(v[0]);
    if (!kp.IsOk()) return fail(emit_error, exit_code::USAGE, kp.GetError().ToString());
    const size_t count = static_cast<size_t>(whole(v[1], "count", zoobc::constants::VOUCHER_MAX_PER_TX));
    const int64_t amount = N(v, 2);
    const uint32_t life = static_cast<uint32_t>(whole(v[3], "lifetime_blocks", zoobc::constants::VOUCHER_MAX_LIFETIME_BLOCKS));
    if (count == 0) return fail(emit_error, exit_code::USAGE, "count: 1 to " + std::to_string(zoobc::constants::VOUCHER_MAX_PER_TX) + " vouchers");
    // Rule voucher_holds_tokens: an optional fifth parameter names a genesis coin or a user token; `amount` is then units of
    // it (no minimum but the token's step, which the node judges), and the allowance, the rent and the fee stay ZBC.
    const int64_t token_id = v.size() > 4 && !v[4].empty() ? parse_id_i64(v[4], "token_id") : 0;
    if (token_id != 0 && amount <= 0) return fail(emit_error, exit_code::USAGE, "amount: a token voucher holds at least one step of its token");
    if (token_id == 0 && amount < zoobc::constants::VOUCHER_MIN_AMOUNT)
        return fail(emit_error, exit_code::USAGE, "amount: a voucher holds at least " + std::to_string(zoobc::constants::VOUCHER_MIN_AMOUNT) + " units (0.1 ZBC)");
    if (life == 0) return fail(emit_error, exit_code::USAGE, "lifetime_blocks: 1 to " + std::to_string(zoobc::constants::VOUCHER_MAX_LIFETIME_BLOCKS));
    if (!ensure_signing_context(params.api_url, params.genesis_hex, emit_error)) return last_exit_code();
    if (signing_context().version != 2 || signing_context().genesis_hash.size() != 32)
        return fail(emit_error, exit_code::USAGE, "a voucher's QR text names its chain: it needs the chain's genesis (a node, or --genesis <hex>)");
    zoobc::transaction::voucher::CreateBody body;
    body.lifetime_blocks = life;
    body.token_id = token_id;
    json vouchers = json::array();
    std::string lines;   // the QR texts, written before anything is signed (second reading H1)
    for (size_t i = 0; i < count; ++i) {
        std::vector<uint8_t> seed(32), pub(crypto_sign_ed25519_PUBLICKEYBYTES), sk(crypto_sign_ed25519_SECRETKEYBYTES);
        randombytes_buf(seed.data(), seed.size());
        crypto_sign_ed25519_seed_keypair(pub.data(), sk.data(), seed.data());
        sodium_memzero(sk.data(), sk.size());
        body.entries.push_back({pub, amount});
        lines += voucher_qr(signing_context().genesis_hash, seed) + "\t" + std::to_string(amount) + "\t" + bytes_to_hex(pub) + "\n";
        vouchers.push_back({{"claim_key", bytes_to_hex(pub)}, {"amount", amount}});
        sodium_memzero(seed.data(), seed.size());
    }
    // Every QR text goes to a new owner-only file BEFORE anything is signed or sent, whatever the output mode and whatever
    // the node answers afterwards: a creation never reaches a chain under keys nobody holds (a crash, a kill or a lost
    // answer after the node took it could otherwise lose them). The file and its directory entry are synced to disk.
    // Nothing is created when the file cannot be written, and a file it could not finish is removed (its texts name
    // vouchers that were never made). It is written as <file>.unconfirmed and keeps that name until the node answers
    // (0.6.5, the devnet round on 0.6.4: a refused creation left a file that looked like money): accepted, it takes the
    // file's own name; refused (the node's 4xx: nothing of it was executed), it is named <file>.refused, never deleted:
    // the answer prints the signed bytes, valid until they expire, and sent again after a top-up they would make vouchers
    // under these keys (second reading M1); with any other outcome (not sent, unknown, --offline) it stays .unconfirmed and
    // the answer says what to do with it. Only a run stopped before anything was signed removes it.
    std::string path = cmd_opt().count("--qr-file") ? cmd_opt()["--qr-file"] : std::string();
    if (path.empty()) {
        char stamp[32]; const std::time_t now = std::time(nullptr); std::tm tm{}; gmtime_r(&now, &tm);
        std::strftime(stamp, sizeof stamp, "%Y%m%d-%H%M%S", &tm);
        path = std::string("vouchers-") + stamp + "-" + bytes_to_hex(body.entries[0].claim_key).substr(0, 8) + ".txt";
    }
    const std::string final_path = path;
    path += ".unconfirmed";
    const size_t slash = final_path.rfind('/');
    const std::string dir = slash == std::string::npos ? std::string(".") : (slash == 0 ? std::string("/") : final_path.substr(0, slash));
    auto sync_dir = [&dir]() {   // the directory entry too, or a crash could lose the name of a file whose bytes are on disk
        const int dfd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY);
        const bool ok = dfd >= 0 && (::fsync(dfd) == 0 || errno == EINVAL);   // EINVAL: a file system that cannot sync a directory
        if (dfd >= 0) ::close(dfd);
        return ok;
    };
    if (struct stat fst{}; ::lstat(final_path.c_str(), &fst) == 0) {
        sodium_memzero(lines.data(), lines.size());
        return fail(emit_error, exit_code::USAGE, "cannot write the vouchers' QR texts: " + final_path + " is there already (never "
                                                  "overwritten): nothing was signed; name another place with --qr-file");
    }
    {
        const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL, S_IRUSR | S_IWUSR);
        bool written = fd >= 0;
        if (written) {
            ssize_t off = 0;
            while (written && off < static_cast<ssize_t>(lines.size())) {
                const ssize_t w = ::write(fd, lines.data() + off, lines.size() - static_cast<size_t>(off));
                if (w <= 0) written = false; else off += w;
            }
            written = ::fsync(fd) == 0 && written;
            written = ::close(fd) == 0 && written;
            if (written) written = sync_dir();
            if (!written) ::unlink(path.c_str());   // created by this run (O_EXCL): no half-written list of unmade vouchers stays
        }
        sodium_memzero(lines.data(), lines.size());
        if (!written)
            return fail(emit_error, exit_code::USAGE, "cannot write the vouchers' QR texts to " + path + " (a new file, owner-only): " +
                                                      "nothing was signed; name another place with --qr-file");
    }
    std::cerr << "The " << count << " voucher QR text" << (count == 1 ? " is" : "s are") << " in " << path
              << " (readable by you only) until the node answers." << std::endl;
    ParsedParams one = params;
    if (!params.fee_given) one.fee = params.fee * static_cast<int64_t>(count);
    // The node's answer settles the file before the answer is printed (answer_hook, called by run_transaction once the
    // outcome is known), so the answer names the file as it is.
    bool settled = false;
    answer_hook() = [&](const std::string& outcome, json& fields) {
        settled = true;
        if (outcome == "accepted") {
            // link + unlink, never rename: rename would replace a file that appeared at the final name meanwhile
            if (::link(path.c_str(), final_path.c_str()) == 0) {
                ::unlink(path.c_str()); sync_dir();
                fields["qr_file"] = final_path; fields["qr_file_state"] = "accepted";
                std::cerr << "The node accepted the creation: the QR texts are in " << final_path << " (readable by you only). Each is "
                          << "the voucher's money once the creation is mined: print it, keep the file secret, delete it when printed." << std::endl;
            } else {
                fields["qr_file"] = path; fields["qr_file_state"] = "accepted, not renamed";
                std::cerr << "The node accepted the creation, but " << path << " could not be named " << final_path << " ("
                          << std::strerror(errno) << "): the QR texts stay in " << path << ". Each is the voucher's money: keep it secret." << std::endl;
            }
        } else if (outcome == "refused") {
            // link + unlink, as for accepted: the keys are never deleted while the printed signed bytes can still be mined
            const std::string refused_path = final_path + ".refused";
            char until[32] = "";
            if (const std::time_t e = static_cast<std::time_t>(last_post().expires); e > 0) {
                std::tm tm{}; gmtime_r(&e, &tm); std::strftime(until, sizeof until, "%Y-%m-%d %H:%M:%S UTC", &tm);
            }
            // After the expiry no new block can carry the bytes, but a copy sent elsewhere may be mined already, and a block
            // dated before it may still arrive by a fork: delete only once the status route no longer knows the hash too
            // (second look N2).
            const std::string expiry = until[0] ? std::string(" The signed bytes expire at ") + until + " (a block dated later "
                                                  "cannot carry them); the file can be deleted after that, once "
                                                  "/api/v1/transactions/" + last_post().hash + "/status says not_found." : std::string();
            if (::link(path.c_str(), refused_path.c_str()) == 0) {
                ::unlink(path.c_str()); sync_dir();
                fields["qr_file"] = refused_path;
            } else {
                fields["qr_file"] = path;
                std::cerr << path << " could not be named " << refused_path << " (" << std::strerror(errno) << "): it keeps its name." << std::endl;
            }
            fields["qr_file_state"] = "refused: not created; the keys of this refused attempt are kept in case the same signed "
                                      "transaction is sent again";
            if (until[0]) fields["qr_file_expires"] = until;
            std::cerr << "The node refused the creation: not created; the keys of this refused attempt are kept in "
                      << fields["qr_file"].get<std::string>() << " in case the same signed transaction is sent again." << expiry << std::endl;
        } else {
            fields["qr_file"] = path; fields["qr_file_state"] = "unconfirmed";
            std::cerr << (outcome == "offline" ? std::string("Not sent (--offline)")
                                               : "The node's answer does not say whether it took the creation (" + outcome + ")")
                      << ": the QR texts stay in " << path << ". Once the creation is accepted (its hash on "
                      << "/api/v1/transactions/<hash>/status), rename the file to " << final_path << "; if it is never mined, delete it." << std::endl;
        }
    };
    const json about = {{"lifetime_blocks", life}, {"token_id", std::to_string(token_id)}, {"vouchers", vouchers}, {"qr_file", path}, {"qr_file_state", "unconfirmed"}};
    const int rc = run_transaction(one, static_cast<uint32_t>(TT::CreateVoucher), kp.Value().public_key, std::vector<uint8_t>{},
                                   zoobc::transaction::voucher::EncodeCreate(body), kp.Value(), KeyType::ZBC, about, emit_error, "", about);
    answer_hook() = nullptr;
    if (!settled && last_post().hash.empty()) {   // stopped before anything was sent or printed: no creation can use these keys
        ::unlink(path.c_str()); sync_dir();
        std::cerr << "Nothing was sent: " << path << " (the QR texts of a creation that was never made) was removed." << std::endl;
    }
    return rc;
}
// voucher-claim <- | @env> <receiver>: signs the claim with the voucher's own key (no other key is needed: the voucher pays
// the fee from its allowance), naming the receiver. The QR text is a secret: from stdin (echo off at a terminal) or
// ZBC_VOUCHER, never the command line (second reading L5). Asks the node for the vouchers under the key first and claims
// the first open one the node accepts a claim of.
static int voucher_claim_command(std::vector<std::string>& v, ParsedParams& params) {
    auto emit_error = make_emitter(params.json_output);
    std::string g8; std::vector<uint8_t> seed;
    const bool parsed = parse_voucher_qr(v[0], g8, seed);
    sodium_memzero(v[0].data(), v[0].size());
    if (!parsed) return fail(emit_error, exit_code::USAGE, "not a voucher's QR text (ZBCV1:<8 hex>:<64 hex>)");
    auto kp = derive_zbc_keypair(bytes_to_hex(seed));
    sodium_memzero(seed.data(), seed.size());
    if (!kp.IsOk()) return fail(emit_error, exit_code::USAGE, kp.GetError().ToString());
    if (params.offline) return fail(emit_error, exit_code::USAGE, "voucher-claim asks the node for the voucher; it does not run --offline");
    if (!params.message_text.empty()) return fail(emit_error, exit_code::USAGE, "a claim carries no message");
    auto rec = parse_address(v[1], chain_hint());
    if (!rec.IsOk()) return fail(emit_error, exit_code::USAGE, "invalid receiver address: " + rec.GetError().message);
    if (!ensure_signing_context(params.api_url, params.genesis_hex, emit_error)) return last_exit_code();
    const auto& g = signing_context().genesis_hash;
    if (g.size() != 32 || bytes_to_hex(std::vector<uint8_t>(g.begin(), g.begin() + 4)) != g8)
        return fail(emit_error, exit_code::USAGE, "this voucher is for another network (its chain's genesis begins " + g8 + ")");
    const std::string key_hex = bytes_to_hex(kp.Value().public_key);
    const ApiTarget t = parse_api_url(params.api_url);
    // Every voucher under the key a claim can be sent for now, page by page (the node's cursor) in the node's order: open ones
    // first, the largest yield first, so a copy placed ahead of the creator's voucher pays the card holder at least as much
    // (third reading N1 and its last pass). A key is normally in one voucher; other creations may have named it too, and every
    // open one is the card holder's. --create-tx-id picks one.
    const std::string want = cmd_opt().count("--create-tx-id") ? cmd_opt()["--create-tx-id"] : std::string();
    std::vector<json> open;
    std::string why_not;
    size_t listed = 0;
    std::string cursor;
    for (size_t pages = 0; pages < 100; ++pages) {
        const std::string path = t.path_prefix + "/api/v1/vouchers/" + key_hex + "?limit=1000" + (cursor.empty() ? "" : "&cursor=" + cursor);
        auto res = with_api_client(t, [&](auto& cl) { return cl.Get(path.c_str()); });
        if (!res) return fail(emit_error, classify_transport_error(res.error()), "cannot read the voucher from " + params.api_url);
        if (res->status == 404) return fail(emit_error, exit_code::NOT_FOUND, "no voucher is held under this claim key (never made, or finished and forgotten)");
        if (res->status != 200) return fail(emit_error, res->status >= 500 ? exit_code::NODE_BUSY : exit_code::REJECTED,
                                            "the node answered HTTP " + std::to_string(res->status) + " for the voucher");
        json page = json::parse(res->body, nullptr, false);
        if (!page.is_object() || !page.contains("vouchers") || !page["vouchers"].is_array())
            return fail(emit_error, exit_code::INTERNAL, "the node's answer about the voucher is not the expected JSON");
        bool past_open = false;
        for (const auto& c : page["vouchers"]) {
            bool named = of_kinds(c, {{"create_tx_id", 's'}, {"status", 's'}, {"why_not", 's'}, {"claimable", 'b'}, {"blocks_left", 'i'}, {"amount", 'i'}, {"claim_yield", 'i'}});
            if (named) try { (void)parse_id_i64(c.value("create_tx_id", std::string()), "create_tx_id"); } catch (const std::exception&) { named = false; }
            if (!named) return fail(emit_error, exit_code::INTERNAL, "the node's answer about the voucher is not the expected JSON");
            ++listed;
            if (!(c.value("status", std::string()) == "open" && c.value("blocks_left", int64_t{0}) > 0)) past_open = true;
            if (!want.empty() && c.value("create_tx_id", std::string()) != want) continue;
            if (c.value("claimable", false)) open.push_back(c);
            else if (why_not.empty()) why_not = c.value("why_not", c.value("status", std::string("not claimable")));
        }
        if (!page.contains("next_cursor") || !page["next_cursor"].is_string()) break;   // the last page
        if (want.empty() ? past_open : !open.empty()) break;   // open ones come first: none is on a later page
        cursor = page["next_cursor"].get<std::string>();
        if (cursor.find_first_not_of("0123456789abcdef.-") != std::string::npos)
            return fail(emit_error, exit_code::INTERNAL, "the node's page cursor is not the expected text");
    }
    if (open.empty())
        return fail(emit_error, exit_code::REJECTED, want.empty()
            ? "no voucher under this claim key can be claimed now (" + std::to_string(listed) + " listed" +
              (why_not.empty() ? std::string() : "; the first: " + why_not) + ")"
            : "the voucher cannot be claimed now: " + (why_not.empty() ? std::string("no voucher of that creation under this key") : why_not));
    // Each open voucher in turn until the node accepts a claim: a refusal (a claim of it already pending, claimed or ended
    // meanwhile, the fee risen) moves on to the next; an accepted claim, an unknown outcome or any other failure ends the run.
    // The answer of an attempt that moves on is held back, so the run prints one answer, saying what it tried.
    json tried = json::array();
    for (size_t i = 0; i < open.size(); ++i) {
        const json& vj = open[i];
        const int64_t create_id = parse_id_i64(vj.value("create_tx_id", std::string()), "create_tx_id");
        ParsedParams one = params;
        if (!params.fee_given)
            if (int rc = fee_the_node_names(vj, {"claim_declare_fee", "claim_allowance"}, "voucher", emit_error, one.fee)) return rc;
        one.fee_given = true;   // the voucher's own figure, never replaced by a price by size
        const json about = {{"claim_key", key_hex}, {"create_tx_id", std::to_string(create_id)}, {"amount", vj.value("amount", int64_t{0})},
                            {"yield", vj.value("claim_yield", int64_t{0})}, {"receiver", v[1]}, {"open_vouchers", open.size()},
                            {"tried", tried}};
        const bool last = i + 1 == open.size();
        std::ostringstream held_out, held_err;
        std::streambuf* const out = last ? nullptr : std::cout.rdbuf(held_out.rdbuf());
        std::streambuf* const err = last ? nullptr : std::cerr.rdbuf(held_err.rdbuf());
        const int code = run_transaction(one, static_cast<uint32_t>(TT::ClaimVoucher), kp.Value().public_key, rec.Value().address,
                                         zoobc::transaction::voucher::EncodeClaim(create_id), kp.Value(), KeyType::ZBC, about, emit_error,
                                         "SUCCESS: claim sent for the voucher made by transaction " + std::to_string(create_id) +
                                         " (the receiver gets " + std::to_string(vj.value("claim_yield", int64_t{0})) + ")", about);
        if (out) { std::cout.rdbuf(out); std::cerr.rdbuf(err); }
        if (!last && code != 0 && last_post().outcome == "refused") {
            tried.push_back({{"create_tx_id", std::to_string(create_id)}, {"transaction_hash", last_post().hash}, {"refused", last_post().error}});
            std::cerr << "The node refused the claim of the voucher made by transaction " << create_id << " ("
                      << escape_text(last_post().error, true) << "); trying the next open voucher under this key (" << (i + 2)
                      << " of " << open.size() << ")" << std::endl;
            continue;
        }
        std::cerr << held_err.str();
        std::cout << held_out.str();
        if (code == 0 && !last)
            std::cerr << (open.size() - i - 1) << " more open voucher" << (open.size() - i - 1 == 1 ? " is" : "s are")
                      << " under this key, yours too (other creations named it): run voucher-claim again for the next" << std::endl;
        return code;
    }
    return last_exit_code();
}

// ---- Rules storage_misses_counted and storage_misses_cost_score: a registry node's counted missed storage rounds and their charges (GET /api/v1/storage/duty) ----
static bool sender_list_get(const ParsedParams& params, const std::string& path, json& out, int& code,
                            const std::function<void(const std::string&)>& emit_error);
static int storage_duty_command(std::vector<std::string>& v, ParsedParams& params){
    auto emit_error = make_emitter(params.json_output);
    if(params.offline) return fail(emit_error, exit_code::USAGE, "storage-duty reads the node; it does not run --offline");
    std::string node = (!v.empty()) ? v[0] : std::string();
    if(auto o = cmd_opt().find("--node"); o != cmd_opt().end()){
        if(!node.empty() && node != o->second) return fail(emit_error, exit_code::USAGE, "the node is named twice (an argument and --node)");
        node = o->second;
    }
    if(node.rfind("ZNK_", 0) == 0){   // the node's name: the node takes its key hash
        auto h = decode_node_name(node); if(h.IsErr()) return fail(emit_error, exit_code::USAGE, "--node: " + h.GetError().message);
        node = bytes_to_hex(h.Value());
    }
    const bool digits = !node.empty() && node.find_first_not_of("0123456789") == std::string::npos;
    if(!node.empty() && !digits && !(node.size() == 64 && is_hex_string(node)))
        return fail(emit_error, exit_code::USAGE, "--node must be a node id, its ZNK_ name or its key hash (64 hex): " + node);
    json d; int code = 0;
    if(!sender_list_get(params, "/api/v1/storage/duty" + (node.empty() ? std::string() : "?node=" + node), d, code, emit_error)) return code;
    if(params.json_output){ std::cout << d.dump(2) << std::endl; return exit_code::OK; }
    std::cout << "Node " << d.value("node_id", std::string()) << " (" << d.value("node_public_key", std::string()) << ")\n"
              << "Rule storage_misses_counted: " << (d.value("rule_active", false) ? "active" : "not active yet")
              << "; counted now: " << (d.value("counted_now", false) ? "yes" : "no (" + d.value("not_counted_reason", std::string()) + ")") << "\n"
              << "Missed rounds in the last " << d.value("window_rounds", 0) << ": " << d.value("misses_in_window", 0)
              << " (" << d.value("forgiven_left", 0) << " of the " << d.value("forgiven", 0) << " forgiven left)\n"
              << (d.value("charge_in_force", false) ? "Rule storage_misses_cost_score: in force; each round above the forgiven number costs " +
                                                         std::to_string(d.value("score_bps_per_miss", 0)) + " bps of the top score\n"
                                                    : std::string("Rule storage_misses_cost_score: not in force yet; no score is taken\n"));
    for(const auto& m : d.value("misses", json::array())){
        std::cout << "  round " << m.value("round", 0) << " (block " << m.value("tally_height", 0) << "): " << m.value("silent", 0)
                  << " not answered, " << m.value("wrong", 0) << " wrong of " << m.value("asked", 0) << " checks";
        if(m.value("charge_bps", 0) > 0)
            std::cout << "; charged " << m.value("charge_bps", 0) << " bps at block " << m.value("applies_at_height", 0)
                      << (m.value("applied", false) ? " (taken)" : " (to come)");
        std::cout << "\n";
    }
    return exit_code::OK;
}

// ---- D146: "prove this transaction" and several archival nodes compared ----
namespace tp = zoobc::transaction::tx_proof;
namespace zt = zoobc::tools;
// GET <base><path> as JSON from any node or archival (not only --api): false with `why` when it cannot be read.
// A node's JSON, asked at exactly the address its URL was read as (tools/node_url.h, ARCR70 P1): the connection goes to
// n.connect_address, the name stays for TLS and the Host header, and no second look-up happens; a redirect is not followed.
static bool get_json_at(const zt::NodeUrl& n, const std::string& path, json& out, int& status, std::string& why){
    status = 0;
    try {
        ApiTarget t; t.host = n.host; t.port = n.port; t.tls = n.tls; t.path_prefix = n.path_prefix;
        // A whole-request bound (ARCR70 H2's tarpit, met by a client too): a node or archival sending its answer a byte at a
        // time is dropped after 30 s, whatever each read takes.
        auto res = with_api_client(t, [&](auto& c){
            c.set_hostname_addr_map({{n.host, n.connect_address}});
            c.set_max_timeout(std::chrono::seconds(30));
            return c.Get((t.path_prefix + path).c_str());
        });
        const std::string& base = n.url;
        if(!res){ why = "cannot reach " + base + " at " + n.connect_address + " (or it did not answer within 30 s)"; return false; }
        status = res->status;
        out = json::parse(res->body, nullptr, false);
        if(out.is_discarded()){ why = base + " answered HTTP " + std::to_string(res->status) + " with no JSON"; return false; }
        if(res->status != 200){ why = base + " answered HTTP " + std::to_string(res->status) + ": " + (out.is_object() && out.contains("error") ? out["error"].dump() : res->body.substr(0, 200)); return false; }
        return true;
    } catch(const std::exception& e){ why = n.url + ": " + e.what(); return false; }
}
// The same for a URL not yet read: a URL refused, or a name that does not resolve, is status -1 (the caller's usage error).
static bool get_json_at(const std::string& base, const std::string& path, json& out, int& status, std::string& why){
    zt::NodeUrl n;
    if(!zt::ReadNodeUrl(base, n, why)){ status = -1; return false; }
    return get_json_at(n, path, out, status, why);
}
// Comma-separated URLs; the spaces around each are dropped, a space inside one is kept (and refused by tools/node_url.h).
static std::vector<std::string> split_urls(const std::string& s){
    std::vector<std::string> out; std::string cur;
    for(char ch : s + ","){
        if(ch == ','){
            while(!cur.empty() && (cur.back() == ' ' || cur.back() == '/')) cur.pop_back();
            const size_t lead = cur.find_first_not_of(' ');
            if(lead != std::string::npos) out.push_back(cur.substr(lead));
            cur.clear();
        } else cur += ch;
    }
    return out;
}
// "Is this transaction included?" (D146), on the word of nodes the user names (ARCR70 H1 and its re-read): the proof's
// pieces are checked against the root that at least two machines OTHER than the one that sent the proof attest alike,
// told apart by address, each on the chain the user names. A file's word on who agreed is never counted (N1): with a
// network the nodes are asked now; with --offline, or when none answers, only the bytes are checked and the answer says
// that nothing confirms the root (exit 12, unconfirmed). The result is inclusion, never outcome.
static int prove_tx_command(std::vector<std::string>& v, ParsedParams& params){
    auto emit_error = make_emitter(params.json_output);
    std::string h = v.empty() ? std::string() : v[0];
    std::transform(h.begin(), h.end(), h.begin(), [](unsigned char c){ return static_cast<char>(std::tolower(c)); });
    if(h.size() != 64 || !is_hex_string(h)) return fail(emit_error, exit_code::USAGE, "the transaction is named by its hash (64 hex)");
    const auto tx_hash = hex_to_bytes(h);
    std::string genesis = params.genesis_hex;
    std::transform(genesis.begin(), genesis.end(), genesis.begin(), [](unsigned char c){ return static_cast<char>(std::tolower(c)); });
    if(genesis.size() != 64 || !is_hex_string(genesis))
        return fail(emit_error, exit_code::USAGE, "name the chain the transaction is on: --network <name> (" + known_chain_list() + ") or --genesis <64 hex>");
    std::string height;
    if(auto o = cmd_opt().find("--height"); o != cmd_opt().end()){
        height = o->second;
        if(height.empty() || height.find_first_not_of("0123456789") != std::string::npos) return fail(emit_error, exit_code::USAGE, "--height is a block height");
    }
    // The proof: from the node at --api (the prover), or from a file (a proof, or a bundle --save wrote: only its proof is
    // read; what it says of who agreed is shown, never counted).
    json pj, file_says = json::array();
    std::vector<std::string> prover_addresses;   // the machines of the node that sent the proof (tools/node_url.h)
    const bool from_file = cmd_opt().count("--proof-file") > 0;
    if(from_file){
        const std::string path = cmd_opt()["--proof-file"];
        std::ifstream in(path);
        if(!in) return fail(emit_error, exit_code::USAGE, "cannot read " + path);
        json file = json::parse(in, nullptr, false);
        if(file.is_discarded() || !file.is_object()) return fail(emit_error, exit_code::USAGE, path + " is not JSON");
        pj = file.contains("proof") ? file["proof"] : file;
        if(file.contains("attestations") && file["attestations"].is_array())
            for(const auto& a : file["attestations"]) file_says.push_back(a.is_object() ? a.value("host", a.value("node", std::string("?"))) : std::string("?"));
    } else {
        if(params.offline) return fail(emit_error, exit_code::USAGE, "--offline checks a proof read from a file (--proof-file); it asks no node");
        int st = 0; std::string why;
        zt::NodeUrl prover;
        if(!zt::ReadNodeUrl(params.api_url, prover, why)) return fail(emit_error, exit_code::USAGE, "--api: " + why);
        if(!get_json_at(prover, "/api/v1/transactions/" + h + "/proof" + (height.empty() ? std::string() : "?height=" + height), pj, st, why))
            return fail(emit_error, st == 404 ? exit_code::NOT_FOUND : st == 0 ? exit_code::UNREACHABLE : st >= 500 ? exit_code::NODE_BUSY : exit_code::REJECTED, why);
        prover_addresses = prover.machines;
    }
    auto proof = tp::FromJson(pj);
    if(proof.IsErr()) return fail(emit_error, exit_code::VERIFY_FAILED, proof.GetError().message);
    const uint32_t ref = proof.Value().snapshot.reference_height;
    std::string file_list;
    for(const auto& x : file_says) file_list += (file_list.empty() ? "" : ", ") + x.get<std::string>();
    // Only the bytes (N1): --offline, or no node answered. Never exit 0.
    auto bytes_only = [&](const std::string& why_unconfirmed) -> int {
        auto ok = tp::Verify(proof.Value(), tx_hash, proof.Value().snapshot);
        if(ok.IsErr()) return fail(emit_error, exit_code::VERIFY_FAILED, ok.GetError().message);
        const std::string root = to_hex(proof.Value().snapshot.piece_root);
        const std::string line = "The proof's bytes are consistent: transaction " + h + " under root " + root + " at height " +
                                 std::to_string(ok.Value().block_height) + ". NOT confirmed: " + why_unconfirmed +
                                 (from_file ? ", and a file cannot show that the chain holds this root." : ".");
        json out = {{"success", false}, {"included", false}, {"confirmed", false}, {"consistent", true}, {"transaction_hash", h},
                    {"block_height", ok.Value().block_height}, {"piece_root", root}, {"snapshot_height", ref}, {"message", line},
                    {"exit_code", exit_code::UNCONFIRMED}, {"error_class", exit_code::name(exit_code::UNCONFIRMED)}};
        if(!file_says.empty()) out["file_says_agreed_not_checked"] = file_says;
        if(params.json_output) std::cout << out.dump(2) << std::endl;
        else {
            std::cout << line << "\n";
            if(!file_says.empty()) std::cout << "The file says these nodes agreed (not checked): " << file_list << "\n";
        }
        return exit_code::UNCONFIRMED;
    };
    if(params.offline) return bytes_only("no node was asked");
    // The root: the nodes the user names, asked now (a bundle's list is never used to choose them).
    if(!cmd_opt().count("--attested-by"))
        return fail(emit_error, exit_code::USAGE, "--attested-by <url,url,...>: at least " + std::to_string(tp::kMinAttestingHosts) +
                    " nodes you trust, on machines other than the one that sent the proof; the result rests on their word "
                    "(--offline checks only the proof's bytes)");
    std::vector<tp::Attestation> answers;
    json asked = json::array(), unanswered = json::array();
    // Each witness's URL read once (one parser, one look-up), all before any is asked; each asked at the address compared.
    std::vector<zt::NodeUrl> witnesses;
    for(const auto& u : split_urls(cmd_opt()["--attested-by"])){
        zt::NodeUrl n; std::string why;
        if(!zt::ReadNodeUrl(u, n, why)) return fail(emit_error, exit_code::USAGE, "--attested-by: " + why);
        witnesses.push_back(n);
    }
    for(const auto& n : witnesses){
        const std::string& u = n.url;
        const auto& addrs = n.machines;
        json a; int st = 0; std::string why;
        if(!get_json_at(n, "/api/v1/archive/snapshots/" + std::to_string(ref), a, st, why)){
            if(st != 0) return fail(emit_error, exit_code::VERIFY_FAILED, "the attested snapshot of height " + std::to_string(ref) + " could not be read from " + u + ": " + why);
            unanswered.push_back({{"node", u}, {"why", why}});
            continue;
        }
        auto at = tp::AttestedFromJson(a);
        if(at.IsErr()) return fail(emit_error, exit_code::VERIFY_FAILED, u + ": " + at.GetError().message);
        answers.push_back({n.host, addrs, a.value("genesis_hash", std::string()), at.Value()});
        asked.push_back({{"node", u}, {"host", n.host}, {"addresses", addrs}, {"asked_at", n.connect_address}, {"genesis", a.value("genesis_hash", std::string())},
                         {"snapshot", tp::AttestedJson(at.Value())}});
    }
    if(answers.empty()) return bytes_only("none of the nodes named answered");   // (from a node: the sentence ends there)
    auto agreed = tp::Agree(answers, prover_addresses, genesis);
    if(agreed.IsErr()) return fail(emit_error, exit_code::VERIFY_FAILED, agreed.GetError().message);
    auto ok = tp::Verify(proof.Value(), tx_hash, agreed.Value().value);
    if(ok.IsErr()) return fail(emit_error, exit_code::VERIFY_FAILED, ok.GetError().message);
    if(auto s = cmd_opt().find("--save"); s != cmd_opt().end()){
        json bundle = {{"bundle_format", 1}, {"genesis", genesis}, {"proof", pj}, {"attestations", asked},
                       {"note", "a note to oneself: what a file says of who agreed is never counted; ask nodes you choose"}};
        if(!zoobc::WriteFileWhole(s->second, bundle.dump(1) + "\n")) return fail(emit_error, exit_code::USAGE, "cannot write " + s->second);
    }
    const auto& tx = ok.Value().transaction;
    const auto& hosts = agreed.Value().hosts;
    std::string who;
    for(const auto& x : hosts) who += (who.empty() ? "" : ", ") + x;
    json amount = nullptr;
    if(tx.transaction_type == zoobc::TransactionType::SendZBC && tx.transaction_body_bytes.size() >= 8){
        int64_t am = 0;
        for(int i = 7; i >= 0; --i) am = (am << 8) | tx.transaction_body_bytes[static_cast<size_t>(i)];
        amount = am;
    }
    static const char* kNotMoved = "Whether the amount moved is NOT shown: a transaction is included even when it moved nothing but its fee.";
    static const char* kWitnessRule = "The nodes are told apart by address (all of loopback is one machine): this stops one machine counted twice by "
                                      "mistake; it cannot tell a node's IPv4 from its IPv6, nor two machines of one operator. The answer rests on "
                                      "nodes you chose because you trust them (your own node first), not on two thirds of the registry.";
    json pieces = json::array();
    for(const auto& p : proof.Value().pieces) pieces.push_back(p.index);
    json out = {{"success", true}, {"included", true}, {"confirmed", true}, {"transaction_hash", h}, {"block_height", ok.Value().block_height},
                {"according_to", hosts}, {"according_to_count", hosts.size()}, {"rests_on", kWitnessRule}, {"outcome", kNotMoved},
                {"transaction_type", static_cast<uint32_t>(tx.transaction_type)}, {"sender", to_hex(tx.sender_account_address)},
                {"recipient", to_hex(tx.recipient_account_address)}, {"amount", amount}, {"fee", tx.fee}, {"timestamp", tx.timestamp},
                {"body", to_hex(tx.transaction_body_bytes)}, {"message", to_hex(tx.message)}, {"snapshot_height", ref}, {"part", proof.Value().part},
                {"pieces", pieces}, {"piece_root", to_hex(agreed.Value().value.piece_root)}, {"attested_by", asked}};
    if(!unanswered.empty()) out["did_not_answer"] = unanswered;
    if(!file_says.empty()) out["file_says_agreed_not_checked"] = file_says;
    if(params.json_output){ std::cout << out.dump(2) << std::endl; return exit_code::OK; }
    std::cout << "Transaction " << h << " is included in the chain at height " << ok.Value().block_height << " according to "
              << hosts.size() << " nodes: " << who << ".\n"
              << kNotMoved << "\n"
              << "Type " << static_cast<uint32_t>(tx.transaction_type) << ", to " << to_hex(tx.recipient_account_address)
              << (amount.is_null() ? std::string() : ", amount " + std::to_string(amount.get<int64_t>())) << ", fee " << tx.fee << ".\n"
              << kWitnessRule << "\n";
    return exit_code::OK;
}
// Several archival nodes asked the same question (D146): a block (its height) or a transaction (its hash); the fields
// every archival must agree on are compared, the provenance (back-filled or the node's own) is shown, not compared.
static int archival_compare_command(std::vector<std::string>& v, ParsedParams& params){
    auto emit_error = make_emitter(params.json_output);
    if(params.offline) return fail(emit_error, exit_code::USAGE, "archival-compare asks archival nodes; it does not run --offline");
    std::string what = v.empty() ? std::string() : v[0];
    std::transform(what.begin(), what.end(), what.begin(), [](unsigned char c){ return static_cast<char>(std::tolower(c)); });
    const bool block = !what.empty() && what.size() <= 10 && what.find_first_not_of("0123456789") == std::string::npos;
    if(!block && !(what.size() == 64 && is_hex_string(what))) return fail(emit_error, exit_code::USAGE, "give a block height or a transaction hash (64 hex)");
    std::vector<std::string> urls;
    if(auto a = cmd_opt().find("--archivals"); a != cmd_opt().end()){
        urls = split_urls(a->second);
        for(const auto& u : urls){ zt::NodeUrl n; std::string why; if(!zt::ParseNodeUrl(u, n, why)) return fail(emit_error, exit_code::USAGE, "--archivals: " + why); }
    }
    else {
        json reg; int st = 0; std::string why;
        if(!get_json_at(params.api_url, "/api/v1/registry/archivals", reg, st, why)) return fail(emit_error, st == -1 ? exit_code::USAGE : st == 0 ? exit_code::UNREACHABLE : exit_code::REJECTED, why);
        for(const auto& r : reg.value("archivals", json::array())) if(r.is_object() && r.value("status", 0) == 0) { auto u = split_urls(r.value("url", std::string())); if(!u.empty()) urls.push_back(u[0]); }
        if(urls.empty()) return fail(emit_error, exit_code::NOT_FOUND, "the chain's archival registry names no archival node (give --archivals)");
    }
    size_t limit = 8;
    if(auto l = cmd_opt().find("--limit"); l != cmd_opt().end()){ try { limit = std::stoul(l->second); } catch(...) { return fail(emit_error, exit_code::USAGE, "--limit is a number"); } }
    if(urls.size() > limit) urls.resize(limit);
    // The fields compared: a block's identity and contents, a transaction's signed fields and place.
    static const std::vector<std::vector<std::string>> block_fields = {{"height"}, {"block_hash", "hash"}, {"previous_block_hash", "previous_hash"},
        {"timestamp"}, {"total_fee"}, {"total_coinbase"}, {"blocksmith_public_key"}, {"payload_length"}};
    static const std::vector<std::vector<std::string>> tx_fields = {{"transaction_hash"}, {"block_height"}, {"transaction_type"}, {"timestamp"},
        {"sender_account_address"}, {"recipient_account_address"}, {"amount"}, {"fee"}};
    const auto& fields = block ? block_fields : tx_fields;
    // A transaction's message and body (ARCR70 L5): compared where both archivals hold them (an archival may have evicted
    // a payload under its byte budget: then that field is not compared, and the answer says so).
    static const std::vector<std::string> tx_optional = {"message_hex", "raw"};
    const std::string path = block ? "/api/v1/blocks/" + what : "/api/v1/transactions/" + what;
    json rows = json::array();
    std::optional<json> ref; std::string ref_url; std::set<std::string> differ, not_compared; size_t answered = 0, missing = 0;
    for(const auto& u : urls){
        json a; int st = 0; std::string why;
        json row = {{"archival", u}};
        if(!get_json_at(u, path, a, st, why)){ row["error"] = why; if(st == 404) ++missing; rows.push_back(row); continue; }
        json vals = json::object();
        for(const auto& names : fields){
            for(const auto& n : names) if(a.contains(n)){ auto x = a[n]; if(x.is_string()){ std::string s = x.get<std::string>(); std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c){ return static_cast<char>(std::tolower(c)); }); x = s; } vals[names[0]] = x; break; }
        }
        if(!block) for(const auto& k : tx_optional) if(a.contains(k) && a[k].is_string()){ std::string x = a[k].get<std::string>(); std::transform(x.begin(), x.end(), x.begin(), [](unsigned char c){ return static_cast<char>(std::tolower(c)); }); vals[k] = x; }
        row["values"] = vals;
        if(a.contains("backfilled")) row["backfilled"] = a["backfilled"];
        ++answered;
        if(!ref){ ref = vals; ref_url = u; }
        else {
            for(const auto& names : fields){ const auto& k = names[0]; if(vals.value(k, json()) != ref->value(k, json())) differ.insert(k); }
            if(!block) for(const auto& k : tx_optional){
                if(vals.contains(k) && ref->contains(k)){ if(vals[k] != (*ref)[k]) differ.insert(k); }
                else not_compared.insert(k);
            }
        }
        rows.push_back(row);
    }
    json out = {{"what", block ? "block " + what : "transaction " + what}, {"asked", urls.size()}, {"answered", answered},
                {"agree", answered >= 2 && differ.empty()}, {"archivals", rows}};
    if(!not_compared.empty()) out["not_compared"] = json(std::vector<std::string>(not_compared.begin(), not_compared.end()));
    if(!differ.empty()) out["differ"] = json(std::vector<std::string>(differ.begin(), differ.end()));
    // Agreement needs two answers at least: one archival is nothing to compare (exit 10, as a difference is).
    const int code = answered == 0 ? (missing ? exit_code::NOT_FOUND : exit_code::UNREACHABLE)
                   : (!differ.empty() || answered < 2) ? exit_code::VERIFY_FAILED : exit_code::OK;
    out["success"] = code == exit_code::OK;
    if(answered == 1) out["note"] = "one archival answered: nothing to compare it with, so no agreement is said";
    if(params.json_output){ std::cout << out.dump(2) << std::endl; return code; }
    std::cout << out["what"].get<std::string>() << ": " << answered << " of " << urls.size() << " archival node(s) answered; "
              << (answered == 0 ? "none to compare" : answered == 1 ? "one is no agreement" : differ.empty() ? "they agree" : "they DIFFER") << "\n";
    for(const auto& r : rows){
        std::cout << "  " << r["archival"].get<std::string>() << ": ";
        if(r.contains("error")) std::cout << r["error"].get<std::string>() << "\n";
        else std::cout << r["values"].dump() << (r.value("backfilled", false) ? " (back-filled from a peer)" : "") << "\n";
    }
    if(!differ.empty()){ std::cout << "Fields that differ:"; for(const auto& d : differ) std::cout << " " << d; std::cout << "\n"; }
    return code;
}

// ---- Rule sender_lists (transaction/sender_list.h, docs/SENDER_LISTS.md) ----
namespace sl = zoobc::transaction::sender_list;
static std::string sender_list_name_ok(const std::string& l){ return (l == sl::kModeAccept || l == sl::kModeRefuse) ? l : std::string(); }
// GET a route of the node as JSON; false (reported) when it cannot be read.
static bool sender_list_get(const ParsedParams& params, const std::string& path, json& out, int& code,
                            const std::function<void(const std::string&)>& emit_error){
    const ApiTarget t = parse_api_url(params.api_url);
    httplib::Result res;
    try { res = with_api_client(t, [&](auto& c){ return c.Get((t.path_prefix + path).c_str()); }); }
    catch(const std::exception& e){ code = fail(emit_error, exit_code::UNREACHABLE, e.what()); return false; }
    if(!res){ code = fail(emit_error, classify_transport_error(res.error()), "cannot reach " + params.api_url); return false; }
    out = json::parse(res->body, nullptr, false);
    if(res->status != 200 || out.is_discarded() || !out.is_object()){
        const std::string why = (!out.is_discarded() && out.is_object() && out.contains("error")) ? out["error"].dump() : res->body.substr(0, 200);
        code = fail(emit_error, res->status >= 500 ? exit_code::NODE_BUSY : res->status == 404 ? exit_code::NOT_FOUND : exit_code::REJECTED,
                    "the node answered HTTP " + std::to_string(res->status) + ": " + why);
        return false;
    }
    return true;
}
// The account a node's answer names as the holder of a list. An entry made for another holder does nothing and looks as if it did, so a
// member that is no account in hex is no answer (a number in its place was passed over and the signer's own account taken). Its
// length is one byte in the entry's hash: 255 bytes at most.
static bool answered_holder(const json& answer, const char* name, std::vector<uint8_t>& holder, int& code, const std::function<void(const std::string&)>& emit_error) {
    const auto x = answer.find(name);
    if (x != answer.end() && x->is_string() && !x->get_ref<const std::string&>().empty() && x->get_ref<const std::string&>().size() <= 510 && is_hex_string(x->get_ref<const std::string&>())) { holder = hexb(x->get<std::string>()); return true; }
    code = fail(emit_error, exit_code::INTERNAL, "the node's answer about the list is not the expected JSON");
    return false;
}
// The rows of one page of a list, added to `rows`: a list of objects whose members are of these kinds (null, or not there: no rows).
static bool answered_rows(const json& page, const char* name, std::initializer_list<std::pair<const char*, char>> kinds, std::vector<json>& rows, int& code,
                          const std::function<void(const std::string&)>& emit_error) {
    const auto x = page.is_object() ? page.find(name) : page.end();
    bool good = page.is_object() && (x == page.end() || x->is_null() || x->is_array());
    if (good && x != page.end() && x->is_array()) for (const auto& row : *x) { good = good && of_kinds(row, kinds); rows.push_back(row); }
    if (!good) code = fail(emit_error, exit_code::INTERNAL, "the node's answer about the list is not the expected JSON");
    return good;
}
// The account whose list the key writes: --holder, else the node's answer for the key's account (its group for a member),
// else (--offline) the key's own account.
static bool sender_list_holder(const ParsedParams& params, const std::vector<uint8_t>& signer, std::vector<uint8_t>& holder, int& code,
                               const std::function<void(const std::string&)>& emit_error){
    auto h = cmd_opt().find("--holder");
    if(h != cmd_opt().end()){
        auto a = parse_address(h->second, chain_hint(), AccountUse::Names);
        if(!a.IsOk()){ code = fail(emit_error, exit_code::USAGE, "--holder is not an address"); return false; }
        holder = a.Value().address; return true;
    }
    holder = signer;
    if(params.offline) return true;
    json e;
    if(!sender_list_get(params, "/api/v1/sender-list/entry?holder=" + to_hex(signer) + "&sender=" + to_hex(signer), e, code, emit_error)) return false;
    return !e.contains("list_holder") || answered_holder(e, "list_holder", holder, code, emit_error);
}
static int sender_list_command(const std::string& cmd, std::vector<std::string>& v, ParsedParams& params){
    auto emit_error = make_emitter(params.json_output);
    int code = 0;
    if(cmd == "sender-list-entry" || cmd == "sender-list-show" || cmd == "sender-list-check"){
        if(cmd == "sender-list-entry"){
            auto h = parse_address(v[0], chain_hint(), AccountUse::Names), s = parse_address(v[1], chain_hint(), AccountUse::Names);
            if(!h.IsOk() || !s.IsOk()) return fail(emit_error, exit_code::USAGE, std::string("not an address: ") + (h.IsOk() ? v[1] : v[0]));
            if(!ensure_signing_context(params.api_url, params.genesis_hex, emit_error)) return last_exit_code();
            if(signing_context().genesis_hash.size() != 32) return fail(emit_error, exit_code::USAGE, "an entry is bound to one chain: it needs its genesis (a node, or --genesis <hex>)");
            const auto H = zoobc::transaction::AccountState::CanonicalAccountKey(h.Value().address);
            const auto S = zoobc::transaction::AccountState::CanonicalAccountKey(s.Value().address);
            auto e = sl::Entry(signing_context().genesis_hash, H, S);
            if(e.IsErr()) return fail(emit_error, exit_code::USAGE, e.GetError().message);
            json out = {{"holder", to_hex(H)}, {"sender", to_hex(S)}, {"genesis_hash", to_hex(signing_context().genesis_hash)}, {"entry", sl::Hex(e.Value())},
                        {"accept_property", sl::EntryProperty(sl::List::Accept, e.Value())}, {"refuse_property", sl::EntryProperty(sl::List::Refuse, e.Value())}};
            if(params.json_output) std::cout << out.dump(2) << std::endl;
            else std::cout << "Entry:   " << sl::Hex(e.Value()) << "\nAccept:  " << out["accept_property"].get<std::string>() << "\nRefuse:  " << out["refuse_property"].get<std::string>() << "\n";
            return exit_code::OK;
        }
        if(params.offline) return fail(emit_error, exit_code::USAGE, cmd + " reads the node; it does not run --offline");
        if(cmd == "sender-list-check"){
            auto r = parse_address(v[0], chain_hint(), AccountUse::Names), s = parse_address(v[1], chain_hint(), AccountUse::Names);
            if(!r.IsOk() || !s.IsOk()) return fail(emit_error, exit_code::USAGE, std::string("not an address: ") + (r.IsOk() ? v[1] : v[0]));
            json c;
            if(!sender_list_get(params, "/api/v1/accounts/" + to_hex(r.Value().address) + "/sender-list/check?sender=" + to_hex(s.Value().address), c, code, emit_error)) return code;
            if(params.json_output) std::cout << c.dump(2) << std::endl;
            else std::cout << (c.value("accepted", false) ? "ACCEPTED" : "REFUSED") << " (" << c.value("mode", std::string()) << "): " << c.value("reason", std::string()) << "\n";
            return c.value("accepted", false) ? exit_code::OK : exit_code::REJECTED;
        }
        // sender-list-show: every page of the list.
        auto a = parse_address(v[0], chain_hint(), AccountUse::Names);
        if(!a.IsOk()) return fail(emit_error, exit_code::USAGE, "not an address: " + v[0]);
        json first, page;
        std::vector<json> entries;
        std::string after;
        for(int pages = 0; pages < 10; ++pages){
            if(!sender_list_get(params, "/api/v1/accounts/" + to_hex(a.Value().address) + "/sender-list?limit=2001" + (after.empty() ? "" : "&after=" + after), page, code, emit_error)) return code;
            if(first.is_null()) first = page;
            if(!answered_rows(page, "entries", {{"list", 's'}, {"entry", 's'}}, entries, code, emit_error)) return code;
            if(!page.contains("next") || !page["next"].is_string()) break;
            after = page["next"].get<std::string>();
        }
        json out = first; out["entries"] = entries; out.erase("next");
        auto t = cmd_opt().find("--test");
        if(t != cmd_opt().end()){
            if(!ensure_signing_context(params.api_url, params.genesis_hex, emit_error)) return last_exit_code();
            std::ifstream in(t->second);
            if(!in) return fail(emit_error, exit_code::USAGE, "--test: cannot read " + t->second);
            std::set<std::string> on_accept, on_refuse;
            for(const auto& e : entries) (e.value("list", std::string()) == sl::kModeAccept ? on_accept : on_refuse).insert(e.value("entry", std::string()));
            std::vector<uint8_t> H;
            if(!answered_holder(first, "holder", H, code, emit_error)) return code;
            json tested = json::array();
            for(std::string line; std::getline(in, line);){
                size_t b = line.find_first_not_of(" \t\r"), z = line.find_last_not_of(" \t\r");
                if(b == std::string::npos || line[b] == '#') continue;
                const std::string addr = line.substr(b, z - b + 1);
                auto s = parse_address(addr, chain_hint(), AccountUse::Names);
                if(!s.IsOk()){ tested.push_back({{"address", addr}, {"error", "not an address"}}); continue; }
                auto e = sl::Entry(signing_context().genesis_hash, H, zoobc::transaction::AccountState::CanonicalAccountKey(s.Value().address));
                if(e.IsErr()){ tested.push_back({{"address", addr}, {"error", e.GetError().message}}); continue; }
                const std::string ex = sl::Hex(e.Value());
                tested.push_back({{"address", addr}, {"entry", ex}, {"on_accept_list", on_accept.count(ex) > 0}, {"on_refuse_list", on_refuse.count(ex) > 0}});
            }
            out["tested"] = tested;
        }
        if(params.json_output) std::cout << out.dump(2) << std::endl;
        else {
            std::cout << "Holder: " << out.value("holder_zbc", out.value("holder", std::string())) << "\nMode:   " << out.value("mode", std::string())
                      << "\nAccept: " << out.value("accept_count", 0) << " entries\nRefuse: " << out.value("refuse_count", 0) << " entries (cap " << out.value("cap", 0) << ")\n";
            for(const auto& e : entries) std::cout << "  " << e.value("list", std::string()) << " " << e.value("entry", std::string()) << " (block " << e.value("height", 0) << ")\n";
            if(out.contains("tested")) for(const auto& x : out["tested"])
                std::cout << "  test " << x.value("address", std::string()) << ": " << (x.contains("error") ? x["error"].get<std::string>()
                          : x.value("on_accept_list", false) ? "on the accept list" : x.value("on_refuse_list", false) ? "on the refuse list" : "on neither list") << "\n";
        }
        return exit_code::OK;
    }
    // The three writes: the key's own list (its group's, as its controller).
    auto kp = sender_keypair(v[0]);
    if(!kp.IsOk()) return fail(emit_error, exit_code::USAGE, kp.GetError().ToString());
    const auto signer = TransactionUtil::BuildAccountAddress(TransactionUtil::ACCOUNT_TYPE_ZBC, kp.Value().public_key);
    if(!params.message_text.empty()) return fail(emit_error, exit_code::USAGE, "a sender-list row carries no message");
    if(cmd == "sender-list-mode"){
        const std::string mode = v[1];
        if(mode != "off" && sender_list_name_ok(mode).empty()) return fail(emit_error, exit_code::USAGE, "the mode is accept, refuse or off");
        const bool off = mode == "off";
        const auto body = off ? TransactionUtil::GetRemoveAccountDatasetBodyBytes(sl::kModeProperty, "")
                              : TransactionUtil::GetSetupAccountDatasetBodyBytes(sl::kModeProperty, mode);
        const json about = {{"property", sl::kModeProperty}, {"mode", mode}};
        return run_transaction(params, static_cast<uint32_t>(off ? TT::RemoveAccountDataset : TT::SetupAccountDataset), kp.Value().public_key, {},
                               body, kp.Value(), KeyType::ZBC, about, emit_error,
                               off ? "SUCCESS: the sender list is switched off (both lists stay until their entries are removed)"
                                   : "SUCCESS: the sender list's mode is " + mode + " (switching never turns one list into the other)");
    }
    const std::string list = sender_list_name_ok(v[1]);
    if(list.empty()) return fail(emit_error, exit_code::USAGE, "the list is accept or refuse");
    const sl::List L = list == sl::kModeAccept ? sl::List::Accept : sl::List::Refuse;
    std::string property, entry_hex;
    std::vector<uint8_t> holder;
    const bool given_entry = cmd == "sender-list-remove" && v[2].size() == sl::kEntryHexLength && v[2].find_first_not_of("0123456789abcdef") == std::string::npos;
    if(given_entry){
        entry_hex = v[2];
    } else {
        auto s = parse_address(v[2], chain_hint(), AccountUse::Names);
        if(!s.IsOk()) return fail(emit_error, exit_code::USAGE, "not an address (any format the chain holds), nor a 64-hex entry: " + v[2]);
        if(!sender_list_holder(params, signer, holder, code, emit_error)) return code;
        if(!ensure_signing_context(params.api_url, params.genesis_hex, emit_error)) return last_exit_code();
        if(signing_context().genesis_hash.size() != 32) return fail(emit_error, exit_code::USAGE, "an entry is bound to one chain: it needs its genesis (a node, or --genesis <hex>)");
        auto e = sl::Entry(signing_context().genesis_hash, zoobc::transaction::AccountState::CanonicalAccountKey(holder),
                           zoobc::transaction::AccountState::CanonicalAccountKey(s.Value().address));
        if(e.IsErr()) return fail(emit_error, exit_code::USAGE, e.GetError().message);
        entry_hex = sl::Hex(e.Value());
    }
    property = std::string(sl::ListPrefix(L)) + entry_hex;
    const bool add = cmd == "sender-list-add";
    const auto body = add ? TransactionUtil::GetSetupAccountDatasetBodyBytes(property, "") : TransactionUtil::GetRemoveAccountDatasetBodyBytes(property, "");
    json about = {{"list", list}, {"entry", entry_hex}, {"property", property}};
    if(!holder.empty()) about["holder"] = to_hex(holder);
    return run_transaction(params, static_cast<uint32_t>(add ? TT::SetupAccountDataset : TT::RemoveAccountDataset), kp.Value().public_key, {},
                           body, kp.Value(), KeyType::ZBC, about, emit_error,
                           std::string("SUCCESS: ") + (add ? "added to" : "removed from") + " the " + list + " list: entry " + entry_hex +
                           " (keep the address yourself: the chain holds only this hash)");
}

// Rule reply_allowance: a reply whose fee the allowance of an offer pays (transaction/reply_allowance.h). The node is asked for
// the allowance: its giver is the reply's recipient, and the fee declared is a reply's minimum for this message (unless --fee).
static int allowance_reply_command(std::vector<std::string>& v, ParsedParams& params) {
    auto emit_error = make_emitter(params.json_output);
    auto kp = sender_keypair(v[0]);
    if (!kp.IsOk()) return fail(emit_error, exit_code::USAGE, kp.GetError().ToString());
    int64_t offer = 0;
    try { offer = parse_id_i64(v[1], "offer_tx_id"); } catch (const std::exception& e) { return fail(emit_error, exit_code::USAGE, e.what()); }
    if (params.offline) return fail(emit_error, exit_code::USAGE, "allowance-reply asks the node for the allowance; it does not run --offline");
    // A sealed message is the text and the sealed box's 52 bytes (the ZBE1 mark and crypto_box_SEALBYTES).
    const size_t bytes = params.message_text.size() + (params.encrypt_message && !params.message_text.empty() ? 52 : 0);
    const ApiTarget t = parse_api_url(params.api_url);
    const std::string path = t.path_prefix + "/api/v1/allowances/" + std::to_string(offer) + "?message_bytes=" + std::to_string(bytes);
    auto res = with_api_client(t, [&](auto& cl) { return cl.Get(path.c_str()); });
    if (!res) return fail(emit_error, classify_transport_error(res.error()), "cannot read the allowance from " + params.api_url);
    if (res->status == 404) return fail(emit_error, exit_code::NOT_FOUND, "no reply allowance of this offer (never offered, or finished and forgotten)");
    if (res->status != 200) return fail(emit_error, res->status >= 500 ? exit_code::NODE_BUSY : exit_code::REJECTED,
                                        "the node answered HTTP " + std::to_string(res->status) + " for the allowance");
    json a = json::parse(res->body, nullptr, false);
    if (!of_kinds(a, {{"giver", 's'}, {"can_reply", 'b'}, {"why_not", 's'}, {"left", 'i'}, {"replies_left", 'i'}}) || a.value("giver", std::string()).empty() ||
        !is_hex_string(a.value("giver", std::string())))
        return fail(emit_error, exit_code::INTERNAL, "the node's answer about the allowance is not the expected JSON");
    if (!a.value("can_reply", false))
        return fail(emit_error, exit_code::REJECTED, "the allowance cannot pay a reply now: " + a.value("why_not", std::string("unknown")));
    const std::vector<uint8_t> giver = hex_to_bytes(a.value("giver", std::string()));
    ParsedParams one = params;
    if (!params.fee_given)
        if (int rc = fee_the_node_names(a, {"reply_minimum_fee"}, "allowance", emit_error, one.fee)) return rc;
    one.fee_given = true;   // the allowance's own figure, never replaced by a price by size
    const json about = {{"offer_tx_id", std::to_string(offer)}, {"left", a.value("left", int64_t{0})},
                        {"replies_left", a.value("replies_left", 0)}, {"fee", one.fee}};
    return run_transaction(one, static_cast<uint32_t>(TT::AllowanceReply), kp.Value().public_key, giver,
                           zoobc::transaction::reply_allowance::EncodeReply(offer), kp.Value(), KeyType::ZBC, about, emit_error,
                           "SUCCESS: reply sent; the allowance of offer " + std::to_string(offer) + " pays its fee");
}

// Rule block_lines (docs/BLOCKING.md): an account's one list of lines "block or allow, a kind or everything, from everybody,
// me or an account". Lines are given as one argument, separated by commas: "block games everybody,allow games ZBC_..."
// (block-set), "games ZBC_...,funds me" (block-remove). An account is written as its address (its entry, a hash, is computed
// here for the holder's chain), or for a removal as its 64-hex entry.
namespace bl = zoobc::transaction::block_lines;
static std::vector<std::string> split_on(const std::string& s, char c){
    std::vector<std::string> out; std::string cur;
    for(char ch : s){ if(ch == c){ out.push_back(cur); cur.clear(); } else cur += ch; }
    out.push_back(cur);
    return out;
}
static std::vector<std::string> words_of(const std::string& s){
    std::vector<std::string> out; std::istringstream in(s); std::string w;
    while(in >> w) out.push_back(w);
    return out;
}
static int block_lines_command(const std::string& cmd, std::vector<std::string>& v, ParsedParams& params){
    auto emit_error = make_emitter(params.json_output);
    int code = 0;
    if(cmd == "block-entry"){
        auto h = parse_address(v[0], chain_hint(), AccountUse::Names), s = parse_address(v[1], chain_hint(), AccountUse::Names);
        if(!h.IsOk() || !s.IsOk()) return fail(emit_error, exit_code::USAGE, std::string("not an address: ") + (h.IsOk() ? v[1] : v[0]));
        if(!ensure_signing_context(params.api_url, params.genesis_hex, emit_error)) return last_exit_code();
        if(signing_context().genesis_hash.size() != 32) return fail(emit_error, exit_code::USAGE, "an entry is bound to one chain: it needs its genesis (a node, or --genesis <hex>)");
        const auto H = zoobc::transaction::AccountState::CanonicalAccountKey(h.Value().address);
        const auto S = zoobc::transaction::AccountState::CanonicalAccountKey(s.Value().address);
        auto e = sl::Entry(signing_context().genesis_hash, H, S);
        if(e.IsErr()) return fail(emit_error, exit_code::USAGE, e.GetError().message);
        json out = {{"holder", to_hex(H)}, {"sender", to_hex(S)}, {"genesis_hash", to_hex(signing_context().genesis_hash)}, {"entry", sl::Hex(e.Value())},
                    {"property", bl::Property(bl::Kind::Funds, bl::Who::Account, e.Value())}};
        if(params.json_output) std::cout << out.dump(2) << std::endl;
        else std::cout << "Entry:    " << sl::Hex(e.Value()) << "\nProperty: block:<kind>:" << sl::Hex(e.Value()) << "\n";
        return exit_code::OK;
    }
    if(cmd == "block-show" || cmd == "block-check"){
        if(params.offline) return fail(emit_error, exit_code::USAGE, cmd + " reads the node; it does not run --offline");
        if(cmd == "block-check"){
            auto r = parse_address(v[0], chain_hint(), AccountUse::Names), s = parse_address(v[1], chain_hint(), AccountUse::Names);
            if(!r.IsOk() || !s.IsOk()) return fail(emit_error, exit_code::USAGE, std::string("not an address: ") + (r.IsOk() ? v[1] : v[0]));
            std::string type = v.size() > 2 && !v[2].empty() ? v[2] : "1";
            if(type.find_first_not_of("0123456789") != std::string::npos) return fail(emit_error, exit_code::USAGE, "the type is a transaction type number");
            json c;
            if(!sender_list_get(params, "/api/v1/accounts/" + to_hex(r.Value().address) + "/block-lines/check?sender=" + to_hex(s.Value().address) + "&type=" + type, c, code, emit_error)) return code;
            if(params.json_output) std::cout << c.dump(2) << std::endl;
            else std::cout << (c.value("blocked", false) ? "BLOCKED: " : "ARRIVES: ") << c.value("reason", std::string()) << "\n";
            return c.value("blocked", false) ? exit_code::REJECTED : exit_code::OK;
        }
        auto a = parse_address(v[0], chain_hint(), AccountUse::Names);
        if(!a.IsOk()) return fail(emit_error, exit_code::USAGE, "not an address: " + v[0]);
        json first, page;
        std::vector<json> lines;
        std::string after;
        for(int pages = 0; pages < 10; ++pages){
            if(!sender_list_get(params, "/api/v1/accounts/" + to_hex(a.Value().address) + "/block-lines?limit=2000" + (after.empty() ? "" : "&after=" + after), page, code, emit_error)) return code;
            if(first.is_null()) first = page;
            if(!answered_rows(page, "lines", {{"action", 's'}, {"kind", 's'}, {"who", 's'}}, lines, code, emit_error)) return code;
            if(!page.contains("next") || !page["next"].is_string()) break;
            after = page["next"].get<std::string>();
        }
        json out = first; out["lines"] = lines; out.erase("next");
        auto t = cmd_opt().find("--test");
        if(t != cmd_opt().end()){
            if(!ensure_signing_context(params.api_url, params.genesis_hex, emit_error)) return last_exit_code();
            std::ifstream in(t->second);
            if(!in) return fail(emit_error, exit_code::USAGE, "--test: cannot read " + t->second);
            std::map<std::string, std::vector<std::string>> by_entry;   // entry -> "block games", ...
            for(const auto& l : lines) by_entry[l.value("who", std::string())].push_back(l.value("action", std::string()) + " " + l.value("kind", std::string()));
            std::vector<uint8_t> H;
            if(!answered_holder(first, "holder", H, code, emit_error)) return code;
            json tested = json::array();
            for(std::string line; std::getline(in, line);){
                size_t b = line.find_first_not_of(" \t\r"), z = line.find_last_not_of(" \t\r");
                if(b == std::string::npos || line[b] == '#') continue;
                const std::string addr = line.substr(b, z - b + 1);
                auto s = parse_address(addr, chain_hint(), AccountUse::Names);
                if(!s.IsOk()){ tested.push_back({{"address", addr}, {"error", "not an address"}}); continue; }
                auto e = sl::Entry(signing_context().genesis_hash, H, zoobc::transaction::AccountState::CanonicalAccountKey(s.Value().address));
                if(e.IsErr()){ tested.push_back({{"address", addr}, {"error", e.GetError().message}}); continue; }
                const std::string ex = sl::Hex(e.Value());
                tested.push_back({{"address", addr}, {"entry", ex}, {"lines", by_entry.count(ex) ? by_entry[ex] : std::vector<std::string>{}}});
            }
            out["tested"] = tested;
        }
        if(params.json_output) std::cout << out.dump(2) << std::endl;
        else {
            std::cout << "Holder: " << out.value("holder_zbc", out.value("holder", std::string())) << "\nLines:  " << out.value("count", 0)
                      << " (cap " << out.value("cap", 0) << ")\n";
            for(const auto& l : lines){
                const std::string who = l.value("who", std::string());
                std::cout << "  " << (who == "me" ? "I never send " + l.value("kind", std::string())
                                                  : l.value("action", std::string()) + " " + l.value("kind", std::string()) + " from " +
                                                    (who == "everybody" ? who : "the account of entry " + who))
                          << " (block " << l.value("height", 0) << ")\n";
            }
            if(out.contains("tested")) for(const auto& x : out["tested"]){
                std::cout << "  test " << x.value("address", std::string()) << ": ";
                if(x.contains("error")){ std::cout << x["error"].get<std::string>() << "\n"; continue; }
                if(x["lines"].empty()) std::cout << "no line names it\n";
                else { bool f = true; for(const auto& s : x["lines"]){ std::cout << (f ? "" : ", ") << s.get<std::string>(); f = false; } std::cout << "\n"; }
            }
        }
        return exit_code::OK;
    }
    // block-set and block-remove: the key's own lines (its group's, as its controller), up to 32 in one transaction.
    auto kp = sender_keypair(v[0]);
    if(!kp.IsOk()) return fail(emit_error, exit_code::USAGE, kp.GetError().ToString());
    const auto signer = TransactionUtil::BuildAccountAddress(TransactionUtil::ACCOUNT_TYPE_ZBC, kp.Value().public_key);
    if(!params.message_text.empty()) return fail(emit_error, exit_code::USAGE, "SetBlockLines here carries no message");
    const bool set = cmd == "block-set";
    std::vector<bl::Line> lines;
    std::vector<uint8_t> holder;
    bool holder_known = false;
    json about = json::array();
    for(const auto& part : split_on(v[1], ',')){
        auto w = words_of(part);
        if(w.empty()) continue;
        bl::Line l;
        size_t at = 0;
        if(set){
            if(w.size() != 3 || (w[0] != bl::kBlock && w[0] != bl::kAllow))
                return fail(emit_error, exit_code::USAGE, "a line is \"block|allow <kind|everything> <everybody|me|address>\": " + part);
            l.op = w[0] == bl::kBlock ? bl::Op::Block : bl::Op::Allow;
            at = 1;
        } else {
            if(w.size() != 2) return fail(emit_error, exit_code::USAGE, "a removal is \"<kind|everything> <everybody|me|address|64-hex entry>\": " + part);
            l.op = bl::Op::Remove;
        }
        auto k = bl::KindByName(w[at]);
        if(!k) return fail(emit_error, exit_code::USAGE, "the kind is everything, funds, tokens, messages, games, trading, records, escrows, requests, nodes, bridge or governance: " + w[at]);
        l.kind = *k;
        const std::string& who = w[at + 1];
        if(who == "everybody") l.who = bl::Who::Everybody;
        else if(who == "me") l.who = bl::Who::Me;
        else if(!set && who.size() == sl::kEntryHexLength && who.find_first_not_of("0123456789abcdef") == std::string::npos){
            l.who = bl::Who::Account;
            l.entry = hx(who);
        } else {
            auto s = parse_address(who, chain_hint(), AccountUse::Names);
            if(!s.IsOk()) return fail(emit_error, exit_code::USAGE, "not everybody, me, an address (any format the chain holds)" + std::string(set ? "" : " nor a 64-hex entry") + ": " + who);
            if(!holder_known){
                // The holder: --holder, else the node's answer for the key's account (its group for a member), the key's own --offline.
                if(!sender_list_holder(params, signer, holder, code, emit_error)) return code;
                holder_known = true;
            }
            if(!ensure_signing_context(params.api_url, params.genesis_hex, emit_error)) return last_exit_code();
            if(signing_context().genesis_hash.size() != 32) return fail(emit_error, exit_code::USAGE, "an entry is bound to one chain: it needs its genesis (a node, or --genesis <hex>)");
            auto e = sl::Entry(signing_context().genesis_hash, zoobc::transaction::AccountState::CanonicalAccountKey(holder),
                               zoobc::transaction::AccountState::CanonicalAccountKey(s.Value().address));
            if(e.IsErr()) return fail(emit_error, exit_code::USAGE, e.GetError().message);
            l.who = bl::Who::Account;
            l.entry = e.Value();
        }
        about.push_back({{"op", bl::OpName(l.op)}, {"kind", bl::KindName(l.kind)}, {"property", l.property()}});
        lines.push_back(l);
    }
    const auto body = bl::EncodeBody(lines);
    auto parsed = bl::ParseBody(body);
    if(parsed.IsErr()) return fail(emit_error, exit_code::USAGE, parsed.GetError().message);
    // The floor is one base fee a line (each line priced as its own row's transaction), so --fee's default is per line, as a
    // batch's is per action; a --fee given is the whole fee.
    ParsedParams one = params;
    if (!params.fee_given) one.fee = params.fee * static_cast<int64_t>(lines.size());
    return run_transaction(one, static_cast<uint32_t>(TT::SetBlockLines), kp.Value().public_key, {}, body, kp.Value(), KeyType::ZBC,
                           json{{"lines", about}}, emit_error,
                           "SUCCESS: " + std::to_string(lines.size()) + " line" + (lines.size() == 1 ? "" : "s") + (set ? " written" : " removed") +
                           " (keep the addresses yourself: the chain holds only their hashes)");
}

static std::map<std::string, Cmd> registry() {
    std::map<std::string, Cmd> m;
    // ---- value transfer ----
    m["send-zbc"] = {"Send ZBC to an address", (uint32_t)TT::SendZBC, true,
        {PK(), P("Recipient","recipient","recipient address (ZBC_/hex/eth); a node's ZNK_ name receives nothing"), P("Amount","amount","amount (atomic)")},
        [](std::vector<std::string>& v, std::vector<uint8_t>& rec, std::vector<uint8_t>& body, json& ex){
            auto r=parse_address(v[1], chain_hint()); if (!r.IsOk()) throw std::runtime_error("invalid recipient address: " + r.GetError().message); rec=r.Value().address;
            int64_t amt=N(v,2); body=TransactionUtil::GetSendZBCBodyBytes(amt); ex={{"amount",amt}}; }};
    m["send-zbc-batch"] = {"Send ZBC to many recipients from a file (SendZBCBatch, 25 per transaction)", (uint32_t)TT::SendZBCBatch, false,
        {PK(), P("File","file","path of a file of `recipient,amount` lines")}, nullptr,
        [](std::vector<std::string>& v, ParsedParams& p){ return batch_command(false, v, p); }};
    m["transfer-token-batch"] = {"Transfer tokens to many recipients from a file (TransferTokenBatch, 32 per transaction)", (uint32_t)TT::TransferTokenBatch, false,
        {PK(), P("File","file","path of a file of `token_id,recipient,amount` lines")}, nullptr,
        [](std::vector<std::string>& v, ParsedParams& p){ return batch_command(true, v, p); }};
    // ---- colored-coin tokens ----
    m["issue-token"] = {"Issue a colored-coin token", (uint32_t)TT::IssueToken, false,
        {PK(), P("Symbol","symbol","symbol e.g. GOLD"), P("Name","name","token name"), P("Decimals","decimals","0-8"),
         P("Supply","supply","total supply (atomic)"), P("Backing","backing","ZBC backing atomic (0=unbacked)"),
         P("Flags","flags","bit0 redeemable,bit1 mintable,bit3 unbacked","1",false),
         P("Survival","survival","ZBC atomic paid for the token's persistence, separate from the fee (rule uniform_fee_refund); where the chain gives a new token no free period "
           "it must pay for at least one period (token_persist_period_cost), or the node refuses the token","",false)},
        [](std::vector<std::string>& v, std::vector<uint8_t>&, std::vector<uint8_t>& body, json& ex){
            int dec=NI(v,3); int fl=(v.size()>6&&!v[6].empty())?static_cast<int>(whole(v[6],"flags",255)):1; int64_t sup=N(v,4),bk=N(v,5);
            if(dec<0||dec>8) throw std::runtime_error("decimals must be 0-8");
            body.push_back((uint8_t)dec); body.push_back((uint8_t)fl); u64(body,sup); u64(body,bk);
            put_bytes16(body, v[1], "symbol"); put_bytes16(body, v[2], "name");
            ex={{"symbol",v[1]},{"supply",sup},{"backing",bk},{"decimals",dec},{"flags",fl}};
            if(v.size()>7&&!v[7].empty()){ int64_t sv=N(v,7); if(sv<0) throw std::runtime_error("survival must be >= 0"); u64(body,sv); ex["survival"]=sv; } }};
    m["mint-token"] = {"Mint a mintable token (add backing)", (uint32_t)TT::MintToken, false,
        {PK(), P("Token id","token_id","token id"), P("Amount","amount","amount (atomic)"), P("Survival","survival","ZBC atomic paid for the token's persistence, separate from the fee (rule uniform_fee_refund; 0 = none)","",false)},
        [](std::vector<std::string>& v, std::vector<uint8_t>&, std::vector<uint8_t>& body, json& ex){
            int64_t t=parse_id_i64(v[1],"token_id"),a=N(v,2); u64(body,t); u64(body,a); ex={{"token_id",t},{"amount",a}};
            if(v.size()>3&&!v[3].empty()){ int64_t sv=N(v,3); if(sv<0) throw std::runtime_error("survival must be >= 0"); body.push_back(0); u64(body,sv); ex["survival"]=sv; } }};
    m["burn-token"] = {"Burn units of a redeemable token (returns their share of the backing; any other token is refused)", (uint32_t)TT::BurnToken, false,
        {PK(), P("Token id","token_id","token id"), P("Amount","amount","amount (atomic)"), P("Survival","survival","ZBC atomic paid for the token's persistence, separate from the fee (rule uniform_fee_refund; 0 = none)","",false)},
        [](std::vector<std::string>& v, std::vector<uint8_t>&, std::vector<uint8_t>& body, json& ex){
            int64_t t=parse_id_i64(v[1],"token_id"),a=N(v,2); u64(body,t); u64(body,a); ex={{"token_id",t},{"amount",a}};
            if(v.size()>3&&!v[3].empty()){ int64_t sv=N(v,3); if(sv<0) throw std::runtime_error("survival must be >= 0"); body.push_back(0); u64(body,sv); ex["survival"]=sv; } }};
    m["finance-token"] = {"Top up a token's survival financing", (uint32_t)TT::FinanceToken, false,
        {PK(), P("Token id","token_id","token id"),
         P("Amount","amount","ZBC atomic that buys persistence (every chain refuses a body without it, rule uniform_fee_refund; the fee pays the processing)")},
        [](std::vector<std::string>& v, std::vector<uint8_t>&, std::vector<uint8_t>& body, json& ex){
            int64_t t=parse_id_i64(v[1],"token_id"); u64(body,t); ex={{"token_id",t}};
            int64_t a=N(v,2); if(a<=0) throw std::runtime_error("amount must be > 0"); u64(body,a); ex["amount"]=a; }};
    // ---- exchange: swap offers ----
    m["swap-create"] = {"Create an atomic swap offer", (uint32_t)TT::CreateSwapOffer, false,
        {PK(), P("Give token","give_token","token to give (0=ZBC)"), P("Give amount","give_amount","atomic"),
         P("Want token","want_token","token to want (0=ZBC)"), P("Want amount","want_amount","atomic"), P("Expiry","expiry","unix secs (0=GTC)","0",false),
         P("Counterparty","counterparty","the only account that may take the offer, any address form that can sign (empty = open offer)","",false)},
        [](std::vector<std::string>& v, std::vector<uint8_t>&, std::vector<uint8_t>& body, json& ex){
            int64_t gt=parse_id_i64(v[1],"give_token"),ga=N(v,2),wt=parse_id_i64(v[3],"want_token"),wa=N(v,4),e=(v.size()>5&&!v[5].empty())?N(v,5):0;
            require_future_expiry(e, *run_params());
            u64(body,gt);u64(body,ga);u64(body,wt);u64(body,wa);u64(body,e); ex={{"give_token",gt},{"want_token",wt}};
            if(v.size()>6 && !v[6].empty()){   // 0.6.0: u32 LE length + the typed account (any kind that signs)
                auto cp=parse_address(v[6], chain_hint()); if (!cp.IsOk()) throw std::runtime_error("invalid counterparty address: " + cp.GetError().message);
                const auto& a=cp.Value().address; uint32_t n=(uint32_t)a.size();
                for(int i=0;i<4;i++) body.push_back((uint8_t)((n>>(8*i))&0xff));
                body.insert(body.end(),a.begin(),a.end()); ex["counterparty"]=v[6]; } }};
    // Rule swap_accept_terms: the accept carries the offer's terms as the taker saw them (40 bytes), and the chain fills it
    // only when the offer still holds exactly those terms. A chain before the rule reads the offer id and ignores the rest.
    m["swap-accept"] = {"Accept (fill) a swap offer at the terms you name (the offer's give and want, as you saw them)", (uint32_t)TT::AcceptSwapOffer, false,
        {PK(), P("Offer id","offer_id","the swap offer id"),
         P("Give token","give_token","the token the maker gives, which you receive (0=ZBC)"), P("Give amount","give_amount","atomic, what you receive"),
         P("Want token","want_token","the token the maker wants, which you pay (0=ZBC)"), P("Want amount","want_amount","atomic, what you pay")},
        [](std::vector<std::string>& v, std::vector<uint8_t>&, std::vector<uint8_t>& body, json& ex){
            int64_t o=parse_id_i64(v[1],"offer_id"), gt=parse_id_i64(v[2],"give_token"), ga=N(v,3), wt=parse_id_i64(v[4],"want_token"), wa=N(v,5);
            if(ga<=0||wa<=0) throw std::runtime_error("give_amount and want_amount must be > 0");
            u64(body,o); u64(body,gt); u64(body,ga); u64(body,wt); u64(body,wa);
            ex={{"offer_id",o},{"give_token",gt},{"give_amount",ga},{"want_token",wt},{"want_amount",wa}}; }};
    m["swap-cancel"] = {"Cancel an open swap offer", (uint32_t)TT::CancelSwapOffer, false,
        {PK(), P("Offer id","offer_id","the swap offer id")},
        [](std::vector<std::string>& v, std::vector<uint8_t>&, std::vector<uint8_t>& body, json& ex){ int64_t o=parse_id_i64(v[1],"offer_id"); u64(body,o); ex={{"offer_id",o}}; }};
    // ---- survival (rule survival_field): the owner ends a transaction's longevity record ----
    m["close-longevity"] = {"Vote to close the longevity record of a transaction you paid for (only payers whose money on it is not used up can vote; it closes when all of them have voted; "
                            "the remaining deposit goes to the longevity node pool, not back to you)",
        (uint32_t)TT::CloseLongevity, false,
        {PK(), P("Target transaction id","target_tx_id","the transaction whose record to close (signed int64 id)")},
        [](std::vector<std::string>& v, std::vector<uint8_t>&, std::vector<uint8_t>& body, json& ex){
            int64_t t=parse_id_i64(v[1],"target_tx_id");
            if(t==0) throw std::runtime_error("target_tx_id must not be 0");
            u64(body,t); ex={{"target_tx_id",std::to_string(t)},{"leftover_goes_to","longevity node pool"}}; }};
    // ---- exchange: order-book CLOB ----
    m["market-create"] = {"Open a (base,quote) CLOB market", (uint32_t)TT::CreateMarket, false,
        {PK(), P("Base token","base_token","base (0=ZBC)"), P("Quote token","quote_token","quote (0=ZBC)"), P("Deposit","deposit","ignored by the node: opening a market always costs the network's market_creation_cost (50 ZBC), charged on top of the fee","0",false)},
        [](std::vector<std::string>& v, std::vector<uint8_t>&, std::vector<uint8_t>& body, json& ex){
            int64_t b=parse_id_i64(v[1],"base_token"),q=parse_id_i64(v[2],"quote_token"),d=(v.size()>3&&!v[3].empty())?N(v,3):0; u64(body,b);u64(body,q);u64(body,d); ex={{"base",b},{"quote",q}}; }};
    m["order-place"] = {"Place a limit/market order", (uint32_t)TT::PlaceOrder, false,
        {PK(), P("Market id","market_id","market id"), P("Side","side","0=buy 1=sell"), P("Price","price","quote per base * 1e8"),
         P("Amount","amount","base amount atomic"), P("Flags","flags","bit0 market,bit1 post-only","0",false), P("Expiry","expiry","unix secs (0=GTC)","0",false)},
        [](std::vector<std::string>& v, std::vector<uint8_t>&, std::vector<uint8_t>& body, json& ex){
            int64_t mk=parse_id_i64(v[1],"market_id"); int side=static_cast<int>(whole(v[2],"side",1)); int64_t pr=N(v,3),am=N(v,4);
            int fl=(v.size()>5&&!v[5].empty())?static_cast<int>(whole(v[5],"flags",255)):0; int64_t e=(v.size()>6&&!v[6].empty())?N(v,6):0;
            if(!(fl&1)) require_future_expiry(e, *run_params());   // a market order never rests: its expiry does nothing
            u64(body,mk); body.push_back((uint8_t)side); u64(body,pr); u64(body,am); body.push_back((uint8_t)fl); u64(body,e);
            ex={{"market_id",mk},{"side",side},{"price",pr},{"amount",am}}; }};
    // Rule exchange_stop_orders: PlaceStopOrder (278), 43 bytes: the 34 of order-place, then the trigger price (8) and the
    // direction (1). The order sleeps with its funds held until a trade of its market is at or beyond the trigger (a
    // transaction's, or another stop order's the network placed just before in the same block); then the network places
    // it (limit, or with flags 1 a market order at the worst price `price`). Cancel it with order-cancel.
    m["place-stop-order"] = {"Place a stop order: it sleeps until the market trades at or beyond the trigger price, then is placed",
        (uint32_t)TT::PlaceStopOrder, false,
        {PK(), P("Market id","market_id","market id"), P("Side","side","0=buy 1=sell"), P("Price","price","quote per base * 1e8 (a market order: the worst price accepted)"),
         P("Amount","amount","base amount atomic"), P("Trigger price","trigger_price","quote per base * 1e8, above 0"),
         P("Direction","trigger_direction","0 = fire when a trade is at or below the trigger, 1 = at or above"),
         P("Flags","flags","bit0 market (post-only is refused)","0",false), P("Expiry","expiry","unix secs (0=GTC)","0",false)},
        [](std::vector<std::string>& v, std::vector<uint8_t>&, std::vector<uint8_t>& body, json& ex){
            int64_t mk=parse_id_i64(v[1],"market_id"); int side=static_cast<int>(whole(v[2],"side",1)); int64_t pr=N(v,3),am=N(v,4),tp=N(v,5);
            int dir=static_cast<int>(whole(v[6],"trigger_direction",1));
            int fl=(v.size()>7&&!v[7].empty())?static_cast<int>(whole(v[7],"flags",1)):0; int64_t e=(v.size()>8&&!v[8].empty())?N(v,8):0;
            require_future_expiry(e, *run_params());
            if(pr<=0||am<=0) throw std::runtime_error("price and amount must be > 0");
            if(tp<=0) throw std::runtime_error("trigger_price must be > 0");
            u64(body,mk); body.push_back((uint8_t)side); u64(body,pr); u64(body,am); body.push_back((uint8_t)fl); u64(body,e);
            u64(body,tp); body.push_back((uint8_t)dir);
            ex={{"market_id",std::to_string(mk)},{"side",side},{"price",pr},{"amount",am},{"flags",fl},{"expiry",e},
                {"trigger_price",tp},{"trigger_direction",dir},{"body_hex",to_hex(body)}}; }};
    // Rule claimable_voucher: vouchers a newcomer claims with nothing in the wallet (transaction/voucher.h).
    m["voucher-create"] = {"Make 1-100 vouchers in one transaction: ZBC, a genesis coin or a user token held under fresh claim keys, one QR text each, each claimed once before its end",
        (uint32_t)TT::CreateVoucher, false,
        {PK(), P("Count","count","how many vouchers (1-100)"), P("Amount","amount","per voucher, atomic: ZBC (at least 10000000 = 0.1 ZBC), or units of the token (a multiple of its step)"),
         P("Lifetime","lifetime_blocks","blocks until the voucher ends and goes back to you (1-2102400; 30 days is 172800; the record's rent is paid for all of it)"),
         P("Token","token_id","what the vouchers hold: 0 = ZBC, or a genesis coin's or user token's id (rule voucher_holds_tokens)","0",false)}, nullptr,
        [](std::vector<std::string>& v, ParsedParams& p){ return voucher_create_command(v, p); }};
    m["voucher-claim"] = {"Claim a voucher from its QR text into an account (the voucher pays the fee)",
        (uint32_t)TT::ClaimVoucher, true,
        {P("Voucher","voucher_qr","the voucher's QR text, ZBCV1:<8 hex>:<64 hex>: never on the command line; '-' reads stdin, '@env' or nothing reads ZBC_VOUCHER"),
         P("Receiver","receiver","the account that receives (ZBC_/hex/eth); a node's ZNK_ name receives nothing")}, nullptr,
        [](std::vector<std::string>& v, ParsedParams& p){ return voucher_claim_command(v, p); }};
    // Rule voucher_life_extended: anybody pays a waiting voucher more blocks. The claim key here is the PUBLIC half (the
    // node lists it: GET /api/v1/vouchers/<claim key>, /accounts/<creator>/vouchers); the QR text is never asked.
    m["voucher-extend"] = {"Pay a waiting voucher a longer life (anybody may): the record's rent for the added blocks, and its claim allowance topped up when fees rose",
        (uint32_t)TT::ExtendVoucher, false,
        {PK(), P("Creation","create_tx_id","the id of the CreateVoucher that made the voucher"),
         P("Claim key","claim_key","the voucher's PUBLIC claim key (64 hex), never its QR text"),
         P("Blocks","extra_blocks","blocks to add (1-2102400; 30 days is 172800); the end may be at most a year after the block that takes this")},
        [](std::vector<std::string>& v, std::vector<uint8_t>&, std::vector<uint8_t>& body, json& ex){
            zoobc::transaction::voucher::ExtendBody b;
            b.create_tx_id = parse_id_i64(v[1], "create_tx_id");
            b.claim_key = hx(v[2]);
            if (b.claim_key.size() != 32) throw std::runtime_error("claim_key must be the voucher's public claim key: 32 bytes (64 hex)");
            const int64_t extra = N(v, 3);
            if (extra < 1 || extra > static_cast<int64_t>(zoobc::constants::VOUCHER_MAX_LIFETIME_BLOCKS))
                throw std::runtime_error("extra_blocks: 1 to " + std::to_string(zoobc::constants::VOUCHER_MAX_LIFETIME_BLOCKS));
            b.extra_blocks = static_cast<uint32_t>(extra);
            body = zoobc::transaction::voucher::EncodeExtend(b);
            ex = {{"create_tx_id", std::to_string(b.create_tx_id)}, {"claim_key", v[2]}, {"extra_blocks", extra}}; }};
    // Rule reply_allowance: ZBC another account may spend only on the fees of its replies (transaction/reply_allowance.h).
    m["allowance-offer"] = {"Offer an account a response allowance: ZBC it may spend only on the fees of its replies to this offer (--message asks)",
        (uint32_t)TT::OfferReplyAllowance, true,
        {PK(), P("Recipient","recipient","the account that may reply (ZBC_/hex/eth); a node's ZNK_ name receives nothing"),
         P("Amount","amount","atomic ZBC held for the replies' fees; what is left comes back to you"),
         P("Replies","replies","how many replies it pays at most (1-100)"),
         P("Lifetime","lifetime_blocks","blocks until what is left comes back to you (2-172800; 30 days is 172800; the record's rent is paid for all of it)")},
        [](std::vector<std::string>& v, std::vector<uint8_t>& rec, std::vector<uint8_t>& body, json& ex){
            auto r = parse_address(v[1], chain_hint()); if (!r.IsOk()) throw std::runtime_error("invalid recipient address: " + r.GetError().message); rec = r.Value().address;
            zoobc::transaction::reply_allowance::OfferBody b;
            b.amount = N(v, 2);
            const int64_t replies = N(v, 3), life = N(v, 4);
            if (b.amount <= 0) throw std::runtime_error("amount must be above 0");
            if (replies < 1 || replies > static_cast<int64_t>(zoobc::constants::ALLOWANCE_MAX_REPLIES))
                throw std::runtime_error("replies: 1 to " + std::to_string(zoobc::constants::ALLOWANCE_MAX_REPLIES));
            if (life < static_cast<int64_t>(zoobc::constants::ALLOWANCE_MIN_LIFETIME_BLOCKS) || life > static_cast<int64_t>(zoobc::constants::ALLOWANCE_MAX_LIFETIME_BLOCKS))
                throw std::runtime_error("lifetime_blocks: " + std::to_string(zoobc::constants::ALLOWANCE_MIN_LIFETIME_BLOCKS) + " to " +
                                         std::to_string(zoobc::constants::ALLOWANCE_MAX_LIFETIME_BLOCKS));
            b.replies = static_cast<uint32_t>(replies); b.lifetime_blocks = static_cast<uint32_t>(life);
            body = zoobc::transaction::reply_allowance::EncodeOffer(b);
            ex = {{"recipient", r.Value().display}, {"amount", b.amount}, {"replies", replies}, {"lifetime_blocks", life}}; }};
    m["allowance-reply"] = {"Reply to an allowance offer: the offer's allowance pays the fee, so an empty account can answer (--message is the answer)",
        (uint32_t)TT::AllowanceReply, false,
        {PK(), P("Offer","offer_tx_id","the id of the OfferReplyAllowance (its recipient replies; the reply goes to its sender)")}, nullptr,
        [](std::vector<std::string>& v, ParsedParams& p){ return allowance_reply_command(v, p); }};
    // Rule sender_lists: who may send to an account (docs/SENDER_LISTS.md).
    m["sender-list-mode"] = {"Switch your sender list: accept only its senders, refuse its senders, or off", (uint32_t)TT::SetupAccountDataset, false,
        {PK(), P("Mode","mode","accept, refuse or off")}, nullptr,
        [](std::vector<std::string>& v, ParsedParams& p){ return sender_list_command("sender-list-mode", v, p); }};
    m["sender-list-add"] = {"Add a sender to your accept or refuse list (its hash, never the address; one entry a transaction)", (uint32_t)TT::SetupAccountDataset, false,
        {PK(), P("List","list","accept or refuse"), P("Sender","sender","the sender's address, any format the chain holds")}, nullptr,
        [](std::vector<std::string>& v, ParsedParams& p){ return sender_list_command("sender-list-add", v, p); }};
    m["sender-list-remove"] = {"Remove a sender from your accept or refuse list", (uint32_t)TT::RemoveAccountDataset, false,
        {PK(), P("List","list","accept or refuse"), P("Sender","sender","the sender's address, or its 64-hex entry")}, nullptr,
        [](std::vector<std::string>& v, ParsedParams& p){ return sender_list_command("sender-list-remove", v, p); }};
    m["storage-duty"] = {"Show a registry node's counted missed storage rounds and their charges (rules storage_misses_counted, storage_misses_cost_score)", 0, false,
        {P("Node","node","node id, ZNK_ name or key hash, 64 hex (default: the node the API runs on)","",false)}, nullptr,
        [](std::vector<std::string>& v, ParsedParams& p){ return storage_duty_command(v, p); }};
    m["prove-tx"] = {"Is a transaction included in the chain? Its piece of an archived snapshot, checked against the root two or more nodes you name attest", 0, false,
        {P("Transaction","transaction","the transaction's hash (64 hex)")}, nullptr,
        [](std::vector<std::string>& v, ParsedParams& p){ return prove_tx_command(v, p); }};
    m["archival-compare"] = {"Ask several archival nodes for a block or a transaction and compare their answers", 0, false,
        {P("Block or transaction","what","a block height, or a transaction's hash (64 hex)")}, nullptr,
        [](std::vector<std::string>& v, ParsedParams& p){ return archival_compare_command(v, p); }};
    m["sender-list-show"] = {"Show an account's sender list (mode, counts, entries); --test <file> tests addresses against it here", 0, false,
        {P("Account","account","the list's account (a member's is its group's)")}, nullptr,
        [](std::vector<std::string>& v, ParsedParams& p){ return sender_list_command("sender-list-show", v, p); }};
    m["sender-list-check"] = {"Would the next block accept a payment from this sender to this account? (its sender list)", 0, false,
        {P("Recipient","recipient","the account paid"), P("Sender","sender","the account that would send (for a voucher claim: the voucher's creator)")}, nullptr,
        [](std::vector<std::string>& v, ParsedParams& p){ return sender_list_command("sender-list-check", v, p); }};
    m["sender-list-entry"] = {"The entry (hash) and the two row names of a sender on a holder's list, computed here", 0, false,
        {P("Holder","holder","the list's account"), P("Sender","sender","the sender's account")}, nullptr,
        [](std::vector<std::string>& v, ParsedParams& p){ return sender_list_command("sender-list-entry", v, p); }};
    // Rule block_lines: the one list of lines (docs/BLOCKING.md).
    m["block-set"] = {"Write lines of your one blocking list: \"block|allow <kind|everything> <everybody|me|address>\", comma-separated, up to 32", (uint32_t)TT::SetBlockLines, false,
        {PK(), P("Lines","lines","e.g. \"block games everybody,allow games ZBC_...\"")}, nullptr,
        [](std::vector<std::string>& v, ParsedParams& p){ return block_lines_command("block-set", v, p); }};
    m["block-remove"] = {"Remove lines of your blocking list: \"<kind|everything> <everybody|me|address|64-hex entry>\", comma-separated", (uint32_t)TT::SetBlockLines, false,
        {PK(), P("Lines","lines","e.g. \"games everybody,funds me\"")}, nullptr,
        [](std::vector<std::string>& v, ParsedParams& p){ return block_lines_command("block-remove", v, p); }};
    m["block-show"] = {"Show an account's blocking lines; --test <file> says here which lines name each address of the file", 0, false,
        {P("Account","account","the lines' account (a member's are its group's)")}, nullptr,
        [](std::vector<std::string>& v, ParsedParams& p){ return block_lines_command("block-show", v, p); }};
    m["block-check"] = {"Would the next block let this sender's transaction reach this account? (its lines)", 0, false,
        {P("Recipient","recipient","the account it reaches"), P("Sender","sender","the account that would send (for a voucher claim: the voucher's creator)"),
         P("Type","type","the transaction type number (default 1, SendZBC)","1",false)}, nullptr,
        [](std::vector<std::string>& v, ParsedParams& p){ return block_lines_command("block-check", v, p); }};
    m["block-entry"] = {"The entry (hash) of a sender on a holder's lines, computed here", 0, false,
        {P("Holder","holder","the lines' account"), P("Sender","sender","the sender's account")}, nullptr,
        [](std::vector<std::string>& v, ParsedParams& p){ return block_lines_command("block-entry", v, p); }};
    m["order-cancel"] = {"Cancel a resting order", (uint32_t)TT::CancelOrder, false,
        {PK(), P("Order id","order_id","order id")},
        [](std::vector<std::string>& v, std::vector<uint8_t>&, std::vector<uint8_t>& body, json& ex){ int64_t o=parse_id_i64(v[1],"order_id"); u64(body,o); ex={{"order_id",o}}; }};
    // ---- on-chain apps (docs/APPS_DESIGN.md) ----
    m["app-create"] = {"Create an app (2P or solo-vs-house; channel 1 = a state channel, settled with app-settle)", (uint32_t)TT::CreateApp, false,
        {PK(), P("App type","app_type","1 ttt,3 c4,6 gomoku,16 dice,17 coinflip"), P("Stake token","stake_token","0=ZBC"),
         P("Stake amount","stake_amount","atomic"), P("Seats","seats","2=PvP, 1=solo","2",false),
         P("Params (hex)","params_hex","solo bet e.g. coinflip choice '00'","",false), P("Opponent","opponent","the invited opponent: any address that can sign, or its typed-account hex (open if empty)","",false),
         P("Channel","channel","1 = a state channel: the two players move off chain and settle with app-settle (seats 2); 0 = moves on chain","0",false)},
        [](std::vector<std::string>& v, std::vector<uint8_t>&, std::vector<uint8_t>& body, json& ex){
            const uint64_t gt=whole(v[1],"app_type",255); int64_t st=parse_id_i64(v[2],"stake_token"),sa=N(v,3);
            const uint64_t seats=(v.size()>4&&!v[4].empty())?whole(v[4],"seats",255):2;
            const uint64_t channel=(v.size()>7&&!v[7].empty())?whole(v[7],"channel",1):0;
            if(channel==1&&seats!=2) throw std::runtime_error("a state channel has two seats (seats 2)");
            std::vector<uint8_t> prm=(v.size()>5&&!v[5].empty())?hx(v[5]):std::vector<uint8_t>();
            body.push_back((uint8_t)gt); u64(body,st); u64(body,sa); body.push_back((uint8_t)seats); put_bytes16(body, prm, "params_hex");
            ex={{"app_type",gt},{"stake_token",st},{"stake_amount",sa},{"seats",seats},{"channel",channel}};
            if(v.size()>6&&!v[6].empty()){   // 0.6.0: u32 LE length + the opponent's typed account (any kind that signs)
                std::vector<uint8_t> op; auto pa=parse_address(v[6], chain_hint());
                if(pa.IsOk()) op=pa.Value().address;
                else if(v[6].find_first_not_of("0123456789abcdefABCDEF")!=std::string::npos) throw std::runtime_error("invalid opponent address: "+pa.GetError().message);
                else { op=hx(v[6]); if(const std::string no=node_account_refusal(op, AccountUse::Receives); !no.empty()) throw std::runtime_error("invalid opponent address: "+no); }
                if(op.size()<4||op.size()>255) throw std::runtime_error("invalid opponent address");
                const uint32_t n=(uint32_t)op.size(); for(int i=0;i<4;i++) body.push_back((uint8_t)((n>>(8*i))&0xff));
                body.insert(body.end(),op.begin(),op.end()); ex["opponent"]=v[6]; }
            // The channel byte comes last: alone after the params, or after the opponent (app_rules::ParseCreateAppBody).
            if(channel!=0) body.push_back((uint8_t)channel); }};
    m["app-join"] = {"Join an open app", (uint32_t)TT::JoinApp, false,
        {PK(), P("App id","app_id","app id")},
        [](std::vector<std::string>& v, std::vector<uint8_t>&, std::vector<uint8_t>& body, json& ex){ int64_t g=parse_id_i64(v[1],"app_id"); u64(body,g); ex={{"app_id",g}}; }};
    m["app-move"] = {"Submit a move (move bytes as hex)", (uint32_t)TT::AppMove, false,
        {PK(), P("App id","app_id","app id"), P("Move (hex)","move_hex","move bytes (ttt cell '04')")},
        [](std::vector<std::string>& v, std::vector<uint8_t>&, std::vector<uint8_t>& body, json& ex){
            int64_t g=parse_id_i64(v[1],"app_id"); auto mv=hx(v[2]); u64(body,g); put_bytes16(body, mv, "move_hex"); ex={{"app_id",g},{"move",v[2]}}; }};
    m["app-resign"] = {"Resign an app", (uint32_t)TT::ResignApp, false,
        {PK(), P("App id","app_id","app id")},
        [](std::vector<std::string>& v, std::vector<uint8_t>&, std::vector<uint8_t>& body, json& ex){ int64_t g=parse_id_i64(v[1],"app_id"); u64(body,g); ex={{"app_id",g}}; }};
    m["app-claim"] = {"Claim a timed-out app", (uint32_t)TT::ClaimAppTimeout, false,
        {PK(), P("App id","app_id","app id")},
        [](std::vector<std::string>& v, std::vector<uint8_t>&, std::vector<uint8_t>& body, json& ex){ int64_t g=parse_id_i64(v[1],"app_id"); u64(body,g); ex={{"app_id",g}}; }};
    // ---- liquid payments / escrow / triggers / storage / oracle ----
    m["liquid-payment"] = {"Stream ZBC or a token over time (vesting)", (uint32_t)TT::LiquidPayment, true,
        {PK(), P("Recipient","recipient","recipient address"), P("Amount","amount","atomic"), P("Complete minutes","complete_minutes","full-vesting period (min)"),
         P("Token id","token_id","token to stream (0 or empty = ZBC; --token N does the same)","",false)},
        [](std::vector<std::string>& v, std::vector<uint8_t>& rec, std::vector<uint8_t>& body, json& ex){
            auto r=parse_address(v[1], chain_hint()); if (!r.IsOk()) throw std::runtime_error("invalid recipient: " + r.GetError().message); rec=r.Value().address;
            int64_t amt=N(v,2); uint64_t mins=NU(v,3);
            // The token was ignored: --token was accepted and a ZBC stream built (16-byte body), so
            // 5.00000000 of a token became 5 ZBC (overnight devnet test 2026-09-25). A token stream
            // is the 24-byte body with the token id, as zbc-liquid-pay and spec/vectors build it.
            int64_t tok=(v.size()>4&&!v[4].empty())?parse_id_i64(v[4],"token_id"):liquid_token_flag().value_or(0);
            if(liquid_token_flag()&&*liquid_token_flag()!=tok)
                throw std::runtime_error("token_id and --token disagree; give it once");
            body=TransactionUtil::GetLiquidPaymentBodyBytes(amt, mins, tok); ex={{"amount",amt},{"complete_minutes",mins}};
            if(tok!=0) ex["token_id"]=std::to_string(tok); }};
    m["liquid-payment-stop"] = {"Stop a liquid payment", (uint32_t)TT::LiquidPaymentStop, false,
        {PK(), P("Transaction id","transaction_id","the liquid payment tx id")},
        [](std::vector<std::string>& v, std::vector<uint8_t>&, std::vector<uint8_t>& body, json& ex){ int64_t t=parse_id_i64(v[1],"transaction_id"); body=TransactionUtil::GetLiquidPaymentStopBodyBytes(t); ex={{"transaction_id",t}}; }};
    m["approve-escrow"] = {"Approve/reject/expire an escrow (an approval of an escrow on a Deferred kind states its effect's size)", (uint32_t)TT::ApprovalEscrow, false,
        {PK(), P("Approval","approval","0=approve 1=reject 2=expire"), P("Transaction hash","transaction_hash","escrowed tx hash (64 hex)"),
         P("Escrowed bytes","escrowed_bytes","the escrowed transaction's signed bytes (hex): offline, instead of asking the node","",false)}, nullptr,
        [](std::vector<std::string>& v, ParsedParams& p){ return approve_escrow_command(v, p); }};
    m["create-trigger"] = {"Schedule a future SendZBC (keeper)", (uint32_t)TT::CreateTrigger, true,
        {PK(), P("Recipient","recipient","where the scheduled SendZBC fires"), P("Fire height","fire_height","future block height"),
         P("Amount","amount","atomic ZBC locked now"), P("Event id","event_id","optional oracle event id","",false)},
        [](std::vector<std::string>& v, std::vector<uint8_t>& rec, std::vector<uint8_t>& body, json& ex){
            auto r=parse_address(v[1], chain_hint()); if (!r.IsOk()) throw std::runtime_error("invalid recipient: " + r.GetError().message); rec=r.Value().address;
            int64_t fh=N(v,2), amt=N(v,3); u64(body,fh); u64(body,amt);
            if(v.size()>4 && !v[4].empty()){ u32(body,(uint32_t)v[4].size()); body.insert(body.end(),v[4].begin(),v[4].end()); }
            ex={{"fire_height",fh},{"amount",amt}}; }};
    m["cancel-trigger"] = {"Cancel a pending trigger (refund)", (uint32_t)TT::CancelTrigger, false,
        {PK(), P("Trigger id","trigger_id","the trigger id")},
        [](std::vector<std::string>& v, std::vector<uint8_t>&, std::vector<uint8_t>& body, json& ex){ int64_t t=parse_id_i64(v[1],"trigger_id"); u64(body,t); ex={{"trigger_id",t}}; }};
    // Rule escrow_approved_by_fact (transaction/escrow_trigger.h): an escrow's approver lets the chain approve it on a fact.
    m["escrow-approve-when"] = {"Approver: let the chain approve an escrow when a fact is proved: a height, an event decided with a value, an app decided, a payment of at least X from A to B, another escrow approved (the trigger's rent to until_height is paid now)",
        (uint32_t)TT::ApproveEscrowWhen, false,
        {PK(), P("Escrow","escrow_hash","the escrowed transaction's hash (64 hex)"),
         P("Until","until_height","the last block the trigger waits in (at most 2102400 blocks ahead)"),
         P("Fact","fact","height | event | app | payment | escrow"),
         P("A","a","height: the block; event: its id; app: its id; payment: the coin (0 = ZBC, else a token id); escrow: the other escrowed transaction's hash"),
         P("B","b","event: the value; app: the winner (empty = a draw); payment: the least amount, atomic","",false),
         P("C","c","payment: the payer (ZBC_/hex/eth)","",false), P("D","d","payment: the payee (ZBC_/hex/eth)","",false)},
        [](std::vector<std::string>& v, std::vector<uint8_t>&, std::vector<uint8_t>& body, json& ex){
            zoobc::transaction::escrow_trigger::Body b;
            b.escrow_hash = hx(v[1]);
            if (b.escrow_hash.size() != 32) throw std::runtime_error("escrow_hash must be 64 hex characters");
            b.until_height = static_cast<uint32_t>(whole(v[2], "until_height", UINT32_MAX));
            auto arg = [&](size_t i) { return v.size() > i ? v[i] : std::string(); };
            auto addr = [&](const std::string& s, const char* what) {
                auto r = parse_address(s, chain_hint());
                if (!r.IsOk()) throw std::runtime_error(std::string("invalid ") + what + ": " + r.GetError().message);
                return r.Value().address;
            };
            const std::string fact = v[3];
            if (fact == "height") { b.fact = zoobc::transaction::escrow_trigger::Fact::Height; b.height = static_cast<uint32_t>(whole(v[4], "height", UINT32_MAX)); }
            else if (fact == "event") { b.fact = zoobc::transaction::escrow_trigger::Fact::Event; b.event_id = v[4]; b.event_value = arg(5); }
            else if (fact == "app") { b.fact = zoobc::transaction::escrow_trigger::Fact::App; b.app_id = parse_id_i64(v[4], "app_id");
                                      if (!arg(5).empty()) b.winner = addr(arg(5), "winner"); }
            else if (fact == "payment") { b.fact = zoobc::transaction::escrow_trigger::Fact::Payment; b.token_id = parse_id_i64(v[4], "token_id");
                                          b.min_amount = N(v, 5); b.from = addr(arg(6), "payer"); b.to = addr(arg(7), "payee"); }
            else if (fact == "escrow") { b.fact = zoobc::transaction::escrow_trigger::Fact::Escrow; b.other_hash = hx(v[4]);
                                         if (b.other_hash.size() != 32) throw std::runtime_error("the other escrow's hash must be 64 hex characters"); }
            else throw std::runtime_error("fact must be height, event, app, payment or escrow");
            body = zoobc::transaction::escrow_trigger::Encode(b);
            auto parsed = zoobc::transaction::escrow_trigger::Parse(body, zoobc::consensus::kHeightUnknown);   // the node's own words for a body it refuses
            if (parsed.IsErr()) throw std::runtime_error(parsed.GetError().message);
            ex = {{"escrow_hash", v[1]}, {"until_height", b.until_height}, {"fact", fact}, {"body_hex", to_hex(body)}}; }};
    // Rule outside_sources (transaction/outside_source.h): an outside source the registry nodes fetch at its rounds.
    m["declare-source"] = {"Declare an outside source: every registry node fetches the https URL at each round, extracts the JSON pointer and attests it; two thirds decide (rent and the rounds' duties are paid now)",
        (uint32_t)TT::DeclareSource, false,
        {PK(), P("URL","url","https://<host name>/<path> (no IP address, no port)"), P("Pointer","pointer","RFC 6901 JSON pointer, e.g. /price ('' = the whole document)"),
         P("First","first_height","the first round's block (above the next block)"), P("Interval","interval","blocks between rounds (0 for one round, else at least 4)"),
         P("Rounds","rounds","1-1000"), P("Form","form","number | text"), P("Decimals","decimals","a number: rounded to 0-18 decimals, as whole units","0",false)},
        [](std::vector<std::string>& v, std::vector<uint8_t>&, std::vector<uint8_t>& body, json& ex){
            zoobc::transaction::outside_source::Body b;
            b.url = v[1]; b.pointer = v[2];
            b.first_height = static_cast<uint32_t>(whole(v[3], "first_height", UINT32_MAX));
            b.interval = static_cast<uint32_t>(whole(v[4], "interval", UINT32_MAX));
            b.rounds = static_cast<uint16_t>(whole(v[5], "rounds", 65535));
            if (v[6] == "number") b.form = zoobc::transaction::outside_source::Form::Number;
            else if (v[6] == "text") b.form = zoobc::transaction::outside_source::Form::Text;
            else throw std::runtime_error("form must be number or text");
            b.decimals = (v.size() > 7 && !v[7].empty()) ? static_cast<uint8_t>(whole(v[7], "decimals", 255)) : 0;
            body = zoobc::transaction::outside_source::Encode(b);
            auto parsed = zoobc::transaction::outside_source::Parse(body);   // the node's own words for a body it refuses
            if (parsed.IsErr()) throw std::runtime_error(parsed.GetError().message);
            ex = {{"url", b.url}, {"pointer", b.pointer}, {"first_height", b.first_height}, {"interval", b.interval}, {"rounds", b.rounds},
                  {"form", v[6]}, {"decimals", b.decimals}, {"body_hex", to_hex(body)}}; }};
    m["add-prepaid-storage"] = {"Fund dataset storage rent", (uint32_t)TT::AddPrepaidStorage, false,
        {PK(), P("Amount","amount","atomic ZBC")},
        [](std::vector<std::string>& v, std::vector<uint8_t>&, std::vector<uint8_t>& body, json& ex){ int64_t a=N(v,1); u64(body,a); ex={{"amount",a}}; }};
    m["queue-attendance"] = {"Queued node: prove you are online this window (block height + hash of a block at most 120 blocks old; fee from the stake)", (uint32_t)TT::QueueAttendance, false,
        {NK(), P("Block height","block_height","height of a recent block (<= 120 blocks old)"), P("Block hash","block_hash","that block's hash (64 hex)")},
        [](std::vector<std::string>& v, std::vector<uint8_t>&, std::vector<uint8_t>& body, json& ex){
            const uint32_t h = NU32(v,1); auto hash = hx(v[2]);
            if (hash.size() != 32) throw std::runtime_error("block hash must be 32 bytes (64 hex)");
            u32(body, h); body.insert(body.end(), hash.begin(), hash.end()); ex={{"block_height",h},{"block_hash",v[2]}}; }};
    m["attest-event"] = {"Attest an event (a registry node: any event, fee 0; of events the protocol does not define, at most 8 attestations in 720 blocks, repeats included; the release authority: its bridge namings, for a fee)", (uint32_t)TT::AttestEvent, false,
        {P("Sender key","sender_privkey",kAttesterHelp), P("Event id","event_id","the event's id"), P("Value","value","attested value")},
        nullptr,
        [](std::vector<std::string>& v, ParsedParams& params) -> int {
            zoobc::crypto::KeyPair from; from.public_key = unsigned_sender();
            return attest_event(params, v[0], unsigned_sender().empty() ? nullptr : &from, v[1], v[2], make_emitter(params.json_output)); }};
    // ---- account datasets / fee voting ----
    m["fee-vote-commit"] = {"Commit a fee vote (hash)", (uint32_t)TT::FeeVoteCommitment, false,
        {NK(), P("Vote hash","vote_hash","32-byte vote hash (64 hex)")},
        [](std::vector<std::string>& v, std::vector<uint8_t>&, std::vector<uint8_t>& body, json& ex){
            auto h=hx(v[1]); if(h.size()!=32) throw std::runtime_error("vote_hash must be 32 bytes (64 hex)");
            body=TransactionUtil::GetFeeVoteCommitBodyBytes(h); ex={{"vote_hash",v[1]}}; }};
    m["setup-dataset"] = {"Set an account-dataset property", (uint32_t)TT::SetupAccountDataset, true,
        {PK(), P("Subject","recipient","dataset subject address (ZBC_), a dataset's ZBS_ address to write a record into it, or `self` for the signer's own account"), P("Property","property","key"), P("Value","value","value","",false), P("Value (base64)","value_b64","value as base64, for bytes a JSON string cannot carry","",false)},
        [](std::vector<std::string>& v, std::vector<uint8_t>& rec, std::vector<uint8_t>& body, json& ex){
            auto kp=sender_keypair(v[0]); if(!kp.IsOk()) throw std::runtime_error("bad key");
            auto setter=TransactionUtil::BuildAccountAddress(TransactionUtil::ACCOUNT_TYPE_ZBC, kp.Value().public_key);
            // A dataset can be written onto ANY account (setter = the signer, subject = whoever), so the subject
            // is a parameter; `self` saves typing one's own address when the two are the same (the common case,
            // e.g. release.nodes_per_block on the release authority's own account, 2026-09-28).
            if(v[1]=="self"||v[1]=="me"){ rec=setter; }
            else { auto r=parse_address(v[1], chain_hint()); if (!r.IsOk()) throw std::runtime_error("invalid subject address (a ZBC_ address, or `self`): " + r.GetError().message); rec=r.Value().address; }
            std::string dsval=v[3];
            if(v.size()>4 && !v[4].empty()){ try { dsval=b64d(v[4]); } catch(const std::exception& e){ throw std::runtime_error(std::string("value_b64 is not valid base64: ")+e.what()); } }
            if(dsval.empty()) throw std::runtime_error("give value or value_b64");
            body=TransactionUtil::GetSetupAccountDatasetBodyBytes(v[2], dsval); ex={{"property",v[2]},{"value_bytes",(int)dsval.size()}}; }};
    m["remove-dataset"] = {"Remove an account-dataset property", (uint32_t)TT::RemoveAccountDataset, true,
        {PK(), P("Subject","recipient","dataset subject address (ZBC_), or `self` for the signer's own account"), P("Property","property","key"), P("Value","value","not needed: the node removes the property whatever value is sent (accepted for older scripts)","",false), P("Value (base64)","value_b64","not needed, as value","",false)},
        [](std::vector<std::string>& v, std::vector<uint8_t>& rec, std::vector<uint8_t>& body, json& ex){
            auto kp=sender_keypair(v[0]); if(!kp.IsOk()) throw std::runtime_error("bad key");
            auto setter=TransactionUtil::BuildAccountAddress(TransactionUtil::ACCOUNT_TYPE_ZBC, kp.Value().public_key);
            // A dataset can be written onto ANY account (setter = the signer, subject = whoever), so the subject
            // is a parameter; `self` saves typing one's own address when the two are the same (the common case,
            // e.g. release.nodes_per_block on the release authority's own account, 2026-09-28).
            if(v[1]=="self"||v[1]=="me"){ rec=setter; }
            else { auto r=parse_address(v[1], chain_hint()); if (!r.IsOk()) throw std::runtime_error("invalid subject address (a ZBC_ address, or `self`): " + r.GetError().message); rec=r.Value().address; }
            std::string dsval=v[3];
            if(v.size()>4 && !v[4].empty()){ try { dsval=b64d(v[4]); } catch(const std::exception& e){ throw std::runtime_error(std::string("value_b64 is not valid base64: ")+e.what()); } }
            body=TransactionUtil::GetRemoveAccountDatasetBodyBytes(v[2], dsval); ex={{"property",v[2]},{"value_bytes",(int)dsval.size()}}; }};
    // ---- dataset objects: transfer / accept / policy / delete ----
    m["transfer-dataset"] = {"Propose transfer of a dataset object", (uint32_t)TT::TransferDataset, false,
        {PK(), P("Object id","object_id","dataset object id (64 hex = creating tx hash)"), P("New owner","new_owner","new owner address (ZBC_)")},
        [](std::vector<std::string>& v, std::vector<uint8_t>& rec, std::vector<uint8_t>& body, json& ex){
            (void)rec; auto oid=hexb(v[1]); if(oid.size()!=32) throw std::runtime_error("object_id must be 64 hex");
            auto no=parse_address(v[2]); if (!no.IsOk()) throw std::runtime_error("invalid new-owner address: " + no.GetError().message);
            body=oid; body.insert(body.end(), no.Value().address.begin(), no.Value().address.end());
            ex={{"object_id",v[1]},{"new_owner",v[2]}}; }};
    m["accept-dataset"] = {"Accept a pending dataset transfer", (uint32_t)TT::AcceptDataset, false,
        {PK(), P("Object id","object_id","dataset object id (64 hex)")},
        [](std::vector<std::string>& v, std::vector<uint8_t>& rec, std::vector<uint8_t>& body, json& ex){
            (void)rec; auto oid=hexb(v[1]); if(oid.size()!=32) throw std::runtime_error("object_id must be 64 hex");
            body=oid; ex={{"object_id",v[1]}}; }};
    m["delete-dataset"] = {"Vote to delete a dataset (the owner, or a funder with money left on it). It is deleted when the owner has voted and the votes hold more than half of the money left on it; "
                           "when no money is left on it, the owner's vote alone deletes it at once. Its deposit goes to the longevity pool. A public and final dataset is never deleted.", (uint32_t)TT::DeleteDataset, false,
        {PK(), P("Object id","object_id","dataset object id (64 hex)")},
        [](std::vector<std::string>& v, std::vector<uint8_t>& rec, std::vector<uint8_t>& body, json& ex){
            (void)rec; auto oid=hexb(v[1]); if(oid.size()!=32) throw std::runtime_error("object_id must be 64 hex");
            body=oid; ex={{"object_id",v[1]}}; }};
    m["set-dataset-policy"] = {"Set a dataset's mode: 0 private (only the owner writes), 1 open (anyone writes, each in its own keys), 2 public (anyone writes, one shared key space), 3 public and final (as public, and its mode never changes again: from bundle 700, rule dataset_public_final; only while every record in it is the owner's)", (uint32_t)TT::SetDatasetPolicy, false,
        {PK(), P("Object id","object_id","64 hex"), P("Mode","mode","0 private, 1 open, 2 public, 3 public and final")},
        [](std::vector<std::string>& v, std::vector<uint8_t>& rec, std::vector<uint8_t>& body, json& ex){
            (void)rec; auto oid=hexb(v[1]); if(oid.size()!=32) throw std::runtime_error("object_id must be 64 hex");
            int mode=NI(v,2); if(mode<0||mode>3) throw std::runtime_error("mode must be 0 (private), 1 (open), 2 (public) or 3 (public and final; the chain takes it from bundle 700)");
            body=oid; body.push_back((uint8_t)mode);
            ex={{"object_id",v[1]},{"mode",mode}}; }};
    // ---- value / tokens ----
    m["transfer-token"] = {"Transfer a held token to a recipient", (uint32_t)TT::TransferToken, true,
        {PK(), P("Recipient","recipient","recipient address (ZBC_/hex/eth); a node's ZNK_ name receives nothing"),
         P("Token id","token_id","token id (decimal int64)"), P("Amount","amount","amount (atomic)"), P("Survival","survival","ZBC atomic paid for the token's persistence, separate from the fee (rule uniform_fee_refund; 0 = none)","",false)},
        [](std::vector<std::string>& v, std::vector<uint8_t>& rec, std::vector<uint8_t>& body, json& ex){
            auto r=parse_address(v[1], chain_hint()); if (!r.IsOk()) throw std::runtime_error("invalid recipient address: " + r.GetError().message); rec=r.Value().address;
            int64_t tid=parse_id_i64(v[2],"token_id"), amt=N(v,3);
            if(amt<=0) throw std::runtime_error("amount must be > 0");
            u64(body,tid); u64(body,amt); ex={{"token_id",tid},{"amount",amt}};
            if(v.size()>4&&!v[4].empty()){ int64_t sv=N(v,4); if(sv<0) throw std::runtime_error("survival must be >= 0"); body.push_back(0); u64(body,sv); ex["survival"]=sv; } }};
    m["fund-escrow-request"] = {"Fund an escrow request that names you as the payer (escrowed SendZBC linked to it)", (uint32_t)TT::SendZBC, false,
        {PK(), P("Request id","request_id","the escrow request id (decimal)")}, nullptr,
        [](std::vector<std::string>& v, ParsedParams& p){ return fund_escrow_request_command(v, p); }};
    // ---- account / escrow ----
    m["escrow-request"] = {"Create a recipient-initiated escrow request", (uint32_t)TT::EscrowRequest, false,
        {PK(), P("Proposed sender","proposed_sender","proposed sender address"),
         P("Amount","amount","proposed amount (atomic)"),
         P("Approver","approver","third-party approver address"),
         P("Commission","commission","approver commission (atomic)","0",false),
         P("Timeout","timeout","escrow timeout (future unix seconds)"),
         P("Instruction","instruction","instructions (optional)","",false),
         P("Expiry","expiry","blocks the request stays open (a block count, not a time; 0 = the blocks until timeout at 15 s a block)","0",false)},
        [](std::vector<std::string>& v, std::vector<uint8_t>& rec, std::vector<uint8_t>& body, json& ex){
            auto s=parse_address(v[1]); if (!s.IsOk()) throw std::runtime_error("invalid proposed sender: " + s.GetError().message);
            auto a=parse_address(v[3], "", AccountUse::Approves); if (!a.IsOk()) throw std::runtime_error("invalid approver: " + a.GetError().message);
            // The recipient field names the proposed payer (docs/escrow-message-spec.md, "Submit EscrowRequest"), so the
            // payer's wallet is told and its history lists the request; the tool left it empty.
            rec=s.Value().address;
            zoobc::model::EscrowRequestTransactionBody b;
            b.proposed_sender=s.Value().address; b.proposed_amount=N(v,2);
            b.approver_address=a.Value().address;
            b.commission=(v.size()>4&&!v[4].empty())?N(v,4):0;
            b.timeout=N(v,5);
            b.instruction=(v.size()>6)?v[6]:std::string();
            b.expiry=(v.size()>7&&!v[7].empty())?N(v,7):0;
            // The node reads expiry as a BLOCK COUNT (the request closes at creation height + expiry).
            // Copying the timeout, a Unix time, here made every request open for ~1.79e9 blocks
            // (overnight devnet test 2026-09-25). Omitted: the blocks until the timeout, at the
            // 15-second smithing period, at least one.
            if(b.expiry<=0){
                const int64_t now=static_cast<int64_t>(std::time(nullptr));
                const int64_t secs=b.timeout>now? b.timeout-now : 0;
                b.expiry=std::max<int64_t>(1,(secs+zoobc::constants::SMITHING_PERIOD-1)/zoobc::constants::SMITHING_PERIOD);
            }
            body=TransactionUtil::GetEscrowRequestBodyBytes(b);
            ex={{"proposed_sender",s.Value().display},{"proposed_amount",b.proposed_amount},{"approver",a.Value().display},{"expiry_blocks",b.expiry}}; }};
    m["fee-vote-reveal"] = {"Reveal a fee vote (reveal phase)", (uint32_t)TT::FeeVoteReveal, false,
        {NK(), P("Recent block hash","recent_block_hash","reference block hash (64 hex)"),
         P("Recent block height","recent_block_height","reference block height"),
         P("Fee vote","fee_vote","the fee scale this node votes for, a whole number from 1 to 100000000; 1000000 is the start and gives a base fee of 0.025 ZBC, which moves in proportion")},
        [](std::vector<std::string>& v, std::vector<uint8_t>&, std::vector<uint8_t>& body, json& ex){
            if(v[1].size()!=64) throw std::runtime_error("recent_block_hash must be 64 hex chars (32 bytes)");
            zoobc::model::FeeVoteInfo vi;
            vi.recent_block_hash=hx(v[1]); vi.recent_block_height=NU32(v,2); vi.fee_vote=N(v,3);
            body=TransactionUtil::GetFeeVoteRevealBodyBytes(vi);
            ex={{"fee_vote",vi.fee_vote},{"recent_block_height",vi.recent_block_height}}; }};
    // ---- scheduler ----
    m["scheduled-transfer"] = {"Schedule vesting/recurring transfers to a recipient", (uint32_t)TT::ScheduledTransfer, true,
        {PK(), P("Recipient","recipient","where each fire pays"),
         P("Token id","token_id","token to send (0 = ZBC)","0",false),
         P("Per-fire amount","per_fire_amount","amount per fire (atomic, >0)"),
         P("Interval seconds","interval_seconds","seconds between fires (required if >1 fire)","0",false),
         P("Remaining fires","remaining_fires","number of fires (>=1)"),
         P("Cliff seconds","cliff_seconds","delay before first fire","0",false),
         P("Funding mode","funding_mode","0 = pre-lock now, 1 = pull-at-fire","0",false),
         P("Cancel policy","cancel_policy","0 or 1","0",false),
         P("End time","end_time","unix-seconds cutoff (0 = none)","0",false)},
        [](std::vector<std::string>& v, std::vector<uint8_t>& rec, std::vector<uint8_t>& body, json& ex){
            auto r=parse_address(v[1], chain_hint()); if (!r.IsOk()) throw std::runtime_error("invalid recipient: " + r.GetError().message); rec=r.Value().address;
            int64_t tid=(v.size()>2&&!v[2].empty())?parse_id_i64(v[2],"token_id"):0;
            int64_t per=N(v,3);
            int64_t iv=(v.size()>4&&!v[4].empty())?N(v,4):0;
            int32_t fires=(int32_t)NI(v,5);
            int64_t cliff=(v.size()>6&&!v[6].empty())?N(v,6):0;
            int fm=(v.size()>7&&!v[7].empty())?static_cast<int>(whole(v[7],"funding_mode",1)):0;
            int cp=(v.size()>8&&!v[8].empty())?static_cast<int>(whole(v[8],"cancel_policy",1)):0;
            int64_t endt=(v.size()>9&&!v[9].empty())?N(v,9):0;
            u64(body,tid); u64(body,per); u64(body,iv); u32(body,(uint32_t)fires); u64(body,cliff);
            body.push_back((uint8_t)fm); body.push_back((uint8_t)cp); u64(body,endt); body.push_back(0);
            ex={{"token_id",tid},{"per_fire_amount",per},{"remaining_fires",fires}}; }};
    // ---- 0.5.0 types that had no command (overnight devnet test 2026-09-25) ----
    m["set-transact-policy"] = {"Refuse whole categories of transactions, sent or received (SetTransactPolicy)", (uint32_t)TT::SetTransactPolicy, false,
        {PK(), P("Categories","categories","comma list of categories to REFUSE: payments,apps,tokens,exchange,data,escrow,node,bridge,governance, or 'none' to allow all")},
        [](std::vector<std::string>& v, std::vector<uint8_t>&, std::vector<uint8_t>& body, json& ex){
            static const std::vector<std::string> names = {"payments","apps","tokens","exchange","data","escrow","node","bridge","governance"};
            uint32_t mask = 0; json refused = json::array();
            for (const auto& c : split_csv(v[1])) {
                if (c == "none" || c == "0") continue;
                auto it = std::find(names.begin(), names.end(), c);
                if (it == names.end()) throw std::runtime_error("unknown category '" + c + "' (payments,apps,tokens,exchange,data,escrow,node,bridge,governance)");
                mask |= 1u << static_cast<uint32_t>(it - names.begin()); refused.push_back(c);
            }
            body.push_back(static_cast<uint8_t>(mask & 0xff)); body.push_back(static_cast<uint8_t>((mask >> 8) & 0xff));
            ex={{"mask",mask},{"refused",refused}}; }};
    m["set-split-policy"] = {"Forward incoming credits to up to 10 recipients by share (SetSplitPolicy)", (uint32_t)TT::SetSplitPolicy, false,
        {PK(), P("Recipients","recipients","ADDRESS=PERCENT[,ADDRESS=PERCENT...] (up to two decimals), or 'clear'")},
        [](std::vector<std::string>& v, std::vector<uint8_t>&, std::vector<uint8_t>& body, json& ex){
            const auto items = split_csv(v[1]);
            if (items.empty() || (items.size() == 1 && (items[0] == "clear" || items[0] == "none"))) { body.push_back(0); ex={{"cleared",true}}; return; }
            if (items.size() > 10) throw std::runtime_error("at most 10 recipients");
            body.push_back(static_cast<uint8_t>(items.size())); uint32_t sum = 0; json rj = json::array();
            for (const auto& it : items) {
                const size_t eq = it.find('=');
                if (eq == std::string::npos) throw std::runtime_error("recipient '" + it + "' is not ADDRESS=PERCENT");
                auto a = parse_address(it.substr(0, eq), chain_hint()); if (!a.IsOk()) throw std::runtime_error("invalid recipient " + it.substr(0, eq) + ": " + a.GetError().message);
                std::string pct = it.substr(eq + 1); const size_t dot = pct.find('.');
                std::string ip = dot == std::string::npos ? pct : pct.substr(0, dot), fp = dot == std::string::npos ? "" : pct.substr(dot + 1);
                if (fp.size() > 2) throw std::runtime_error("share '" + pct + "': at most two decimals");
                while (fp.size() < 2) fp += '0';
                const uint32_t bp = static_cast<uint32_t>(parse_whole_u64(ip.empty() ? "0" : ip, "share", 100)) * 100 +
                                    static_cast<uint32_t>(parse_whole_u64(fp, "share", 99));
                if (bp == 0 || bp > 10000) throw std::runtime_error("share '" + pct + "' must be between 0.01 and 100");
                sum += bp;
                body.push_back(static_cast<uint8_t>(a.Value().address.size())); body.insert(body.end(), a.Value().address.begin(), a.Value().address.end());
                u16(body, static_cast<int>(bp)); rj.push_back({{"address",a.Value().display},{"share_bp",bp}});
            }
            if (sum > 10000) throw std::runtime_error("shares add up to more than 100%");
            ex={{"recipients",rj},{"stays_in_account_bp",10000-sum}}; }};
    m["decline-escrow-request"] = {"Decline an escrow request (payer) or a pending escrow (recipient) (DeclineEscrowRequest)", (uint32_t)TT::DeclineEscrowRequest, false,
        {PK(), P("Target id","target_id","the EscrowRequest id, or the escrowed transaction's id"),
         P("Reason","reason","why (UTF-8, at most 512 bytes)","",false),
         P("Target","target","'request' (you are the payer) or 'escrow' (you are the recipient)","request",false),
         P("Counterparty","counterparty","who is told, in the recipient field: the requester (target request) or the escrow's "
           "sender (target escrow); left out, read from the node (an open request's row, else the sender of transaction <target id>, "
           "which a node keeps for about a day); '-' leaves it empty","",false)},
        [](std::vector<std::string>& v, std::vector<uint8_t>& rec, std::vector<uint8_t>& body, json& ex){
            zoobc::transaction::DeclineEscrowRequestBody b;
            b.request_id = parse_id_i64(v[1], "target_id");
            b.reason = v.size() > 2 ? v[2] : std::string();
            const std::string t = v.size() > 3 && !v[3].empty() ? v[3] : "request";
            if (t == "escrow") b.target = zoobc::transaction::DeclineTarget::Escrow;
            else if (t != "request") throw std::runtime_error("target must be 'request' or 'escrow'");
            if (b.reason.size() > zoobc::constants::ESCROW_REQUEST_DECLINE_REASON_MAX) throw std::runtime_error("reason is longer than 512 bytes");
            body = zoobc::transaction::EncodeDeclineEscrowRequestBody(b);
            ex={{"target_id",std::to_string(b.request_id)},{"target",t}};
            // The recipient field names the other side (docs/escrow-message-spec.md: the requester of a request, the
            // escrow's sender), so its wallet is told and its history lists the decline; the tool left it empty.
            const std::string who = v.size() > 4 ? v[4] : std::string();
            if (who == "-") { ex["recipient"] = ""; ex["recipient_note"] = "left empty on purpose: the other side is not told"; }
            else if (!who.empty()) {
                auto a = parse_address(who, chain_hint()); if (!a.IsOk()) throw std::runtime_error("invalid counterparty address: " + a.GetError().message);
                rec = a.Value().address; ex["recipient"] = to_hex(rec);
            } else if (run_params() && run_params()->offline) {
                ex["recipient"] = ""; ex["recipient_note"] = "--offline: the other side is not told; name it as the counterparty to tell it";
            } else {
                const std::string api = run_params() ? run_params()->api_url : std::string();
                std::vector<uint8_t> me;
                if (auto kp = sender_keypair(v[0]); kp.IsOk()) { me.assign(4, 0); me.insert(me.end(), kp.Value().public_key.begin(), kp.Value().public_key.end()); }
                auto other = counterparty_of(api, b.request_id, t, me);
                if (refuses_escrow(api, other)) {
                    ex["recipient"] = ""; ex["recipient_note"] = "left empty: " + to_hex(other) + " refuses escrow transactions (its transact "
                                                                 "policy, bit 5), and a decline naming it would be refused";
                } else { rec = other; ex["recipient"] = to_hex(rec); }
            } }};
    m["unlink-account"] = {"Remove a member address from your account group, or leave it (UnlinkAccount)", (uint32_t)TT::UnlinkAccount, false,
        {PK(), P("Member","member","the address leaving the group (yours to leave; any member if you are the controller)")},
        [](std::vector<std::string>& v, std::vector<uint8_t>&, std::vector<uint8_t>& body, json& ex){
            auto a = parse_address(v[1], chain_hint()); if (!a.IsOk()) throw std::runtime_error("invalid member address: " + a.GetError().message);
            zoobc::transaction::group::UnlinkBody b; b.member = a.Value().address;
            body = zoobc::transaction::group::EncodeUnlinkBody(b); ex={{"member",a.Value().display}}; }};
    m["set-member-permissions"] = {"Set what a member of your group may spend (SetMemberPermissions, controller only)", (uint32_t)TT::SetMemberPermissions, false,
        {PK(), P("Member","member","the member address"),
         P("Flags","flags","1 = may spend, 3 = may spend and move tokens, 0 = receive only"),
         P("Spend limit","spend_limit","atomic ZBC per period (0 = no limit)","0",false),
         P("Period","period_blocks","blocks per limit window (required when spend_limit > 0)","0",false)},
        [](std::vector<std::string>& v, std::vector<uint8_t>&, std::vector<uint8_t>& body, json& ex){
            auto a = parse_address(v[1], chain_hint()); if (!a.IsOk()) throw std::runtime_error("invalid member address: " + a.GetError().message);
            zoobc::transaction::group::PermissionsBody b; b.member = a.Value().address;
            const int fl = NI(v, 2); if (fl < 0 || fl > 3) throw std::runtime_error("flags must be 0-3");
            b.flags = static_cast<uint8_t>(fl);
            b.spend_limit = (v.size() > 3 && !v[3].empty()) ? N(v, 3) : 0;
            b.period_blocks = (v.size() > 4 && !v[4].empty()) ? NU32(v, 4) : 0;
            if (b.spend_limit > 0 && b.period_blocks == 0) throw std::runtime_error("period_blocks is required with a spend_limit");
            body = zoobc::transaction::group::EncodePermissionsBody(b);
            ex={{"member",a.Value().display},{"flags",fl},{"spend_limit",b.spend_limit},{"period_blocks",b.period_blocks}}; }};
    m["link-account"] = {"Link another address into your account group; it consents with its key (LinkAccount)", (uint32_t)TT::LinkAccount, false,
        {PK(), {"Member private key","member_privkey","private key (64 hex) of the ZBC address that joins; it signs its consent","",true,nullptr},
         P("Valid until height","valid_until_height","the consent expires after this block height"),
         P("Link counter","link_seq","the group's current link_seq (0 for a new group; GET /accounts/<you> group.link_seq)","0",false)},
        nullptr, [](std::vector<std::string>& v, ParsedParams& p){ return group_consent_command(true, v, p); }};
    m["transfer-group-control"] = {"Hand control of your group to another member; it consents with its key (TransferGroupControl)", (uint32_t)TT::TransferGroupControl, false,
        {PK(), {"New controller private key","new_controller_privkey","private key (64 hex) of the member taking control; it signs its consent","",true,nullptr},
         P("Valid until height","valid_until_height","the consent expires after this block height"),
         P("Link counter","link_seq","the group's current link_seq (GET /accounts/<you> group.link_seq)","0",false)},
        nullptr, [](std::vector<std::string>& v, ParsedParams& p){ return group_consent_command(false, v, p); }};
    m["cancel-schedule"] = {"Cancel a pending scheduled transfer", (uint32_t)TT::CancelSchedule, false,
        {PK(), P("Schedule id","schedule_id","the schedule id")},
        [](std::vector<std::string>& v, std::vector<uint8_t>&, std::vector<uint8_t>& body, json& ex){
            int64_t s=parse_id_i64(v[1],"schedule_id"); u64(body,s); ex={{"schedule_id",s}}; }};
    m["reassign-schedule"] = {"Reassign a scheduled transfer to a new recipient", (uint32_t)TT::ReassignSchedule, false,
        {PK(), P("Schedule id","schedule_id","the schedule id"),
         P("New recipient","new_recipient","new recipient address")},
        [](std::vector<std::string>& v, std::vector<uint8_t>&, std::vector<uint8_t>& body, json& ex){
            int64_t s=parse_id_i64(v[1],"schedule_id"); u64(body,s);
            auto r=parse_address(v[2]); if (!r.IsOk()) throw std::runtime_error("invalid new recipient: " + r.GetError().message);
            body.insert(body.end(), r.Value().address.begin(), r.Value().address.end());
            ex={{"schedule_id",s},{"new_recipient",r.Value().display}}; }};
    // ---- storage / node / gateway ----
    m["store-file"] = {"Store a file manifest on-chain (pay storage rent)", (uint32_t)TT::StoreFile, false,
        {PK(), P("File root","file_root","'auto' (computed here), or the manifest root (64 hex) = SHA3-256(u32le piece_size | u64le total_size | piece ids), as the upload route returns it"),
         P("Total size","total_size","total file size in bytes (the pieces hold it: above (count - 1) MiB, at most count MiB)"),
         P("Piece size","piece_size","piece size in bytes: 1048576 (1 MiB)"),
         P("Deposit","deposit","rent deposit (atomic ZBC): at least one period's rent, paid to the storage pool when the file is anchored"),
         P("Piece ids","piece_ids","piece-id hashes concatenated as one hex string (count x 32 bytes)")},
        [](std::vector<std::string>& v, std::vector<uint8_t>&, std::vector<uint8_t>& body, json& ex){
            int64_t total=N(v,2); uint32_t psz=NU32(v,3); int64_t dep=N(v,4);
            if(psz==0) throw std::runtime_error("piece_size must be > 0");
            auto pieces=hx(v[5]); if(pieces.empty()||pieces.size()%32!=0) throw std::runtime_error("piece_ids must be a nonzero multiple of 32 bytes");
            uint32_t pcount=(uint32_t)(pieces.size()/32);
            // Rules stored_file_size_bound and stored_file_owner_root: where they apply to the block the file goes into (the
            // node says, or --rule states it offline), the file declares 1 MiB pieces that hold its size, and its root binds
            // the owner and the access block; where they do not yet, the body that chain takes (the bare manifest root, any
            // piece size). Nothing is guessed.
            std::string why;
            const auto size_form = rule_form_of(*run_params(), "stored_file_size_bound", why);
            if(!size_form) throw std::runtime_error(why);
            const auto owner_form = rule_form_of(*run_params(), "stored_file_owner_root", why);
            if(!owner_form) throw std::runtime_error(why);
            const bool size_rule = *size_form, owner_rule = *owner_form;
            if(size_rule){
                const std::string why=zoobc::transaction::rent_schedule::StoreFileSizeProblem(static_cast<uint64_t>(total), psz, pcount);
                if(!why.empty()) throw std::runtime_error(why+" (rule stored_file_size_bound; the upload route splits a file into 1 MiB pieces)");
            }
            // The manifest root (the upload route's): 'auto' uses it; a given root is checked against it before anything is
            // signed (the node refuses a root that is not derived from it).
            std::vector<uint8_t> mbuf; u32(mbuf,psz); u64(mbuf,total); mbuf.insert(mbuf.end(), pieces.begin(), pieces.end());
            auto mr=zoobc::crypto::Hash::SHA3_256(mbuf); if(mr.IsErr()) throw std::runtime_error("could not hash the manifest");
            const std::vector<uint8_t> manifest(mr.Value().begin(), mr.Value().end());
            if(v[1]!="auto"&&v[1]!="AUTO"){
                auto given=hx(v[1]); if(given.size()!=32) throw std::runtime_error("file_root must be 32 bytes (64 hex), or 'auto'");
                if(given!=manifest) throw std::runtime_error("file_root is not the manifest root of these pieces: expected "+
                    bytes_to_hex(manifest)+" = SHA3-256(u32le piece_size | u64le total_size | piece ids); pass 'auto' to use it");
            }
            // Access control (rule storage_acl): flags(1) bit0 owner-only, bit1 an allow list follows as
            // count(u8) | count x [addr_len(u8) | address]. Neither flag: no block, a public file as before.
            std::vector<uint8_t> access;
            const bool priv=cmd_opt().count("--private")>0; auto al=cmd_opt().find("--allow");
            if(priv||al!=cmd_opt().end()){
                std::vector<std::vector<uint8_t>> allow; json shown=json::array();
                if(al!=cmd_opt().end()){
                    for(const auto& a: split_csv(al->second)){
                        auto r=parse_address(a, chain_hint()); if (!r.IsOk()) throw std::runtime_error("--allow: invalid address "+a + ": " + r.GetError().message);
                        if(r.Value().address.size()>255) throw std::runtime_error("--allow: address too long: "+a);
                        allow.push_back(r.Value().address); shown.push_back(r.Value().display); }
                    if(allow.empty()) throw std::runtime_error("--allow needs at least one address");
                    if(allow.size()>16) throw std::runtime_error("--allow takes at most 16 addresses ("+std::to_string(allow.size())+" given)");
                }
                access.push_back((uint8_t)((priv?1:0)|(allow.empty()?0:2)));
                if(!allow.empty()){ access.push_back((uint8_t)allow.size());
                    for(const auto& a: allow){ access.push_back((uint8_t)a.size()); access.insert(access.end(), a.begin(), a.end()); } }
                ex["access"]=priv?"private":"public"; if(!allow.empty()) ex["allow"]=shown;
            }
            // The record's root: SHA3("ZBC-STORED-FILE" | manifest root | owner length | owner account | access block), so
            // the record is the signer's own and a copy of this body by another account names a root it cannot match.
            std::vector<uint8_t> root=manifest;
            if(owner_rule){
                auto kp=sender_keypair(v[0]); if(!kp.IsOk()) throw std::runtime_error("bad key");
                const auto owner=TransactionUtil::BuildAccountAddress(TransactionUtil::ACCOUNT_TYPE_ZBC, kp.Value().public_key);
                root=zoobc::transaction::rent_schedule::OwnerBoundRoot(manifest, zoobc::transaction::AccountState::CanonicalAccountKey(owner), access);
                if(root.size()!=32) throw std::runtime_error("could not hash the file's root");
            }
            body.insert(body.end(), root.begin(), root.end());
            u64(body,total); u32(body,psz); u64(body,dep); u32(body,pcount);
            body.insert(body.end(), pieces.begin(), pieces.end());
            body.insert(body.end(), access.begin(), access.end());
            ex["file_root"]=bytes_to_hex(root); ex["manifest_root"]=bytes_to_hex(manifest);
            ex["root_form"]=owner_rule ? "owner-bound (rule stored_file_owner_root)" : "the manifest root (the node does not apply stored_file_owner_root yet)";
            ex["total_size"]=total; ex["piece_size"]=psz; ex["deposit"]=dep; ex["piece_count"]=pcount; }};
    // ---- on-chain files (DFS) and messages ----
    // DFSCreateFile (8) / DFSUpdateFile (264): u32 path_len | path | u32 content_len | content (the whole body at most
    // 64 KB); DFSDeleteFile (520): u32 path_len | path. The node checks the path and, at admission, that the file does
    // (update, delete) or does not (create) exist.
    auto dfs_file = [](std::vector<std::string>& v, std::vector<uint8_t>& body, json& ex){
        const std::string& path=v[1]; if(path.empty()||path[0]!='/') throw std::runtime_error("path must start with /");
        std::ifstream in(v[2], std::ios::binary); if(!in) throw std::runtime_error("cannot read content file: "+v[2]);
        std::vector<uint8_t> content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        u32(body,(uint32_t)path.size()); body.insert(body.end(),path.begin(),path.end());
        u32(body,(uint32_t)content.size()); body.insert(body.end(),content.begin(),content.end());
        ex={{"path",path},{"content_bytes",content.size()},{"body_bytes",body.size()}}; };
    m["dfs-create-file"] = {"Create an on-chain file at a path (the whole body at most 64 KB)", (uint32_t)TT::DFSCreateFile, false,
        {PK(), P("Path","path","absolute DFS path, e.g. /docs/readme.txt"), P("Content file","content_file","local file whose bytes become the content")},
        [dfs_file](std::vector<std::string>& v, std::vector<uint8_t>&, std::vector<uint8_t>& body, json& ex){ dfs_file(v, body, ex); }};
    m["dfs-update-file"] = {"Replace the content of an on-chain file of yours (the whole body at most 64 KB)", (uint32_t)TT::DFSUpdateFile, false,
        {PK(), P("Path","path","absolute path of a file you created"), P("Content file","content_file","local file whose bytes become the new content")},
        [dfs_file](std::vector<std::string>& v, std::vector<uint8_t>&, std::vector<uint8_t>& body, json& ex){ dfs_file(v, body, ex); }};
    m["dfs-delete-file"] = {"Delete an on-chain file of yours (each payer of its deposit gets its unused part back)", (uint32_t)TT::DFSDeleteFile, false,
        {PK(), P("Path","path","absolute path of a file you created")},
        [](std::vector<std::string>& v, std::vector<uint8_t>&, std::vector<uint8_t>& body, json& ex){
            const std::string& path=v[1]; if(path.empty()||path[0]!='/') throw std::runtime_error("path must start with /");
            u32(body,(uint32_t)path.size()); body.insert(body.end(),path.begin(),path.end());
            ex={{"path",path}}; }};
    // SendMessage (the Empty type, 0): no body; the transaction carries its message (--message, sealed with --encrypt).
    m["send-message"] = {"Send a message to a recipient, with no other effect (--message <text>; --encrypt seals it to the recipient)", (uint32_t)TT::Empty, true,
        {PK(), P("Recipient","recipient","recipient address")},
        nullptr,
        [](std::vector<std::string>& v, ParsedParams& params) -> int {
            auto emit_error = make_emitter(params.json_output);
            if(params.message_text.empty())
                return fail(emit_error, exit_code::USAGE, "send-message carries only its message: give --message <text> (--encrypt seals it to the recipient)");
            auto kp=sender_keypair(v[0]); if(!kp.IsOk()) return fail(emit_error, exit_code::USAGE, kp.GetError().ToString());
            auto r=parse_address(v[1], chain_hint()); if(!r.IsOk()) return fail(emit_error, exit_code::USAGE, "invalid recipient: "+r.GetError().ToString());
            json extra={{"recipient",r.Value().display}};
            return run_transaction(params,(uint32_t)TT::Empty,kp.Value().public_key,r.Value().address,std::vector<uint8_t>{},kp.Value(),KeyType::ZBC,extra,emit_error,"SUCCESS: message sent!"); }};
    m["fund-stored-file"] = {"Add to an active stored file's rent deposit (anyone may; nothing added comes back)", (uint32_t)TT::FundStoredFile, false,
        {PK(), P("File root","file_root","the stored file's root (64 hex)"),
         P("Amount","amount","atomic ZBC to add (>= 1000000 = 0.01 ZBC)")},
        [](std::vector<std::string>& v, std::vector<uint8_t>&, std::vector<uint8_t>& body, json& ex){
            auto root=hx(v[1]); if(root.size()!=32) throw std::runtime_error("file_root must be 32 bytes (64 hex)");
            int64_t amt=N(v,2); if(amt<1000000) throw std::runtime_error("amount below the minimum (1000000)");
            body.insert(body.end(), root.begin(), root.end()); u64(body,amt);
            ex={{"file_root",v[1]},{"amount",amt}}; }};
    m["remove-node"] = {"Remove a node registration (v[0] = OWNER key; signs the tx)", (uint32_t)TT::RemoveNodeRegistration, false,
        {PK(), P("Node","node_privkey","the node's name (ZNK_...), as zoobc-node --show-node-key prints it; its proof line or its key (@<file>, -, @env) name it too")},
        nullptr,
        [](std::vector<std::string>& v, ParsedParams& params) -> int {
            auto emit_error = make_emitter(params.json_output);
            auto owner = sender_keypair(v[0]); if(owner.IsErr()) return fail(emit_error, exit_code::USAGE, owner.GetError().ToString());
            return remove_node(params, owner.Value(), v[1], emit_error); }};
    m["unregister-gateway"] = {"Unregister an on-chain gateway (refund stake)", (uint32_t)TT::UnregisterGateway, false,
        {PK(), P("Gateway key","gateway_key","gateway public key (64 hex, 32 bytes)")},
        [](std::vector<std::string>& v, std::vector<uint8_t>&, std::vector<uint8_t>& body, json& ex){
            body=hx(v[1]); if(body.size()!=32) throw std::runtime_error("gateway_key must be 32 bytes (64 hex)");
            ex={{"gateway_key",v[1]}}; }};
    // Liveness proof for a registered gateway. The reference block must be RECENT and its hash
    // must match the real chain at that height, so a beat cannot be pre-generated or replayed —
    // it proves the gateway is both running and synced. Signed by the gateway's OWNER account.
    //
    // Height and hash are parameters rather than fetched here: the scheduling agent
    // (scripts/gateway-heartbeat.sh) already talks to a node to pick a fresh reference, and keeping
    // the fetch there lets the agent choose which node it trusts.
    // The GATEWAY's private key signs the proof; the sender merely relays and pays the fee. That
    // separation is the point: a gateway host holds a key that can prove liveness and nothing else,
    // instead of the owner's account key. Sender and gateway key are deliberately independent here.
    m["gateway-heartbeat"] = {"Prove a gateway is alive (signed by the GATEWAY key; any sender may relay)", (uint32_t)TT::GatewayHeartbeat, false,
        {PK(), P("Gateway private key","gateway_privkey","the GATEWAY's own private key (64 hex) — not the owner's"),
         P("Reference height","reference_height","height of a recent confirmed block"),
         P("Reference hash","reference_block_hash","that block's hash (64 hex, 32 bytes)")},
        [](std::vector<std::string>& v, std::vector<uint8_t>&, std::vector<uint8_t>& body, json& ex){
            auto gkp=derive_zbc_keypair(v[1]);
            if(gkp.IsErr()) throw std::runtime_error("gateway_privkey is not a valid key");
            const auto& gk = gkp.Value().public_key;
            long long h=0; try { h=N(v,2); } catch(...) { throw std::runtime_error("reference_height must be a number"); }
            if(h<0||h>0xffffffffLL) throw std::runtime_error("reference_height out of range");
            auto rh=hx(v[3]); if(rh.size()!=32) throw std::runtime_error("reference_block_hash must be 32 bytes (64 hex)");
            body.insert(body.end(),gk.begin(),gk.end());
            u32(body,(uint32_t)h);
            body.insert(body.end(),rh.begin(),rh.end());
            auto sig = zoobc::crypto::Signature::Sign(body, gkp.Value().private_key);
            if(sig.IsErr()) throw std::runtime_error("could not sign the heartbeat");
            body.insert(body.end(), sig.Value().begin(), sig.Value().end());
            if(body.size()!=132) throw std::runtime_error("internal: heartbeat body must be exactly 132 bytes");
            ex={{"gateway_key",to_hex(gk)},{"reference_height",h},{"reference_block_hash",v[3]}}; }};
    // ---- state-channel app settle (TESTING: needs both seat keys) ----
    m["app-settle"] = {"Settle a 1-v-1 TTT channel app (replay + vouchers; TESTING, needs both seat keys)", (uint32_t)TT::SettleApp, false,
        {PK(), P("App id","app_id","the channel app id"),
         P("Seat-0 private key","p0_privkey","seat-0 privkey (64 hex) — signs seat-0 vouchers"),
         P("Seat-1 private key","p1_privkey","seat-1 privkey (64 hex) — signs seat-1 vouchers"),
         P("Opening seat","opening_turn","seat that moves first, 0 or 1","0",false),
         P("Moves","moves","ttt cells in play order, comma-separated e.g. 0,3,1,4,2")},
        [](std::vector<std::string>& v, std::vector<uint8_t>&, std::vector<uint8_t>& body, json& ex){
            int64_t gid=parse_id_i64(v[1],"app_id");
            auto p0=derive_zbc_keypair(v[2]); if(!p0.IsOk()) throw std::runtime_error("bad seat-0 key");
            auto p1=derive_zbc_keypair(v[3]); if(!p1.IsOk()) throw std::runtime_error("bad seat-1 key");
            int turn=(v.size()>4&&!v[4].empty())?NI(v,4):0;
            if(turn!=0&&turn!=1) throw std::runtime_error("opening_turn must be 0 or 1");
            std::vector<int> cells; { std::stringstream ss(v[5]); std::string t;
                while(std::getline(ss,t,',')){ if(!t.empty()) cells.push_back(static_cast<int>(whole(t, "cells", INT32_MAX))); } }
            if(cells.empty()) throw std::runtime_error("no moves given");
            std::vector<uint8_t> state(9,0); std::vector<std::vector<uint8_t>> entries;
            for(size_t k=0;k<cells.size();k++){
                int seat=(turn+(int)k)%2, cell=cells[k];
                if(cell<0||cell>8||state[cell]!=0) throw std::runtime_error("illegal move at seq "+std::to_string(k+1));
                std::vector<uint8_t> move={(uint8_t)cell};
                auto ph=zoobc::crypto::Hash::SHA3_256(state); if(!ph.IsOk()) throw std::runtime_error("hash failed");
                std::vector<uint8_t> buf; u64(buf,gid); u32(buf,(uint32_t)(k+1));
                buf.insert(buf.end(),ph.Value().begin(),ph.Value().end()); buf.insert(buf.end(),move.begin(),move.end());
                auto dg=zoobc::crypto::Hash::SHA3_256(buf); if(!dg.IsOk()) throw std::runtime_error("digest hash failed");
                const auto& signer=(seat==0)?p0.Value():p1.Value();
                auto sig=zoobc::crypto::Signature::Sign(dg.Value(),signer.private_key); if(!sig.IsOk()) throw std::runtime_error("voucher sign failed");
                std::vector<uint8_t> s=sig.Value(); s.resize(64);
                std::vector<uint8_t> e; e.push_back((uint8_t)seat); u16(e,(int)move.size());
                e.insert(e.end(),move.begin(),move.end()); e.insert(e.end(),s.begin(),s.end());
                entries.push_back(std::move(e)); state[cell]=(uint8_t)(seat+1);
            }
            u64(body,gid); u32(body,(uint32_t)cells.size()); u32(body,(uint32_t)cells.size());
            for(auto& e:entries) body.insert(body.end(),e.begin(),e.end());
            ex={{"app_id",gid},{"opening_turn",turn},{"final_seq",cells.size()}}; }};
    // ---- governance (signed releases) ----
    m["register-release"] = {"Register a signed release (release authority only)", (uint32_t)TT::RegisterRelease, false,
        {PK(), P("Version","version","release version string (1-256 chars)"),
         P("Manifest hash","manifest_hash","manifest hash (64 hex, 32 bytes)"),
         P("Release address","release_address","the release signer set's address: 64 hex as RELEASE.sig and publish-release.sh give it, its ZBC_ form, or the typed account's hex as /release/list shows it"),
         P("Activation wait","activation_wait","rule release_names_its_wait: the blocks this release's rules wait after this registration, from the chain's floor (60 on the devnet and the testnet, 5760 on any other chain or one these tools do not know; a lower wait is refused before anything is signed) to 40320; blank = the chain's floor. Floors bundles from 608 on; a node refuses it before the rule is on","",false)},
        [](std::vector<std::string>& v, std::vector<uint8_t>&, std::vector<uint8_t>& body, json& ex){
            const std::string& ver=v[1]; if(ver.empty()||ver.size()>256) throw std::runtime_error("version length must be 1-256");
            auto mh=hx(v[2]); if(mh.size()!=32) throw std::runtime_error("manifest_hash must be 32 bytes (64 hex)");
            // A release address is a ZooBC account by definition (the hash of a signer set, 64 hex), never a foreign key.
            auto ra=release_address_bytes(v[3]);
            u32(body,(uint32_t)ver.size()); body.insert(body.end(),ver.begin(),ver.end());
            body.insert(body.end(),mh.begin(),mh.end());
            body.insert(body.end(),ra.begin(),ra.end());
            ex={{"version",ver},{"release_address",to_hex(ra)}};
            if(v.size()>4 && !v[4].empty()){
                const uint32_t w=static_cast<uint32_t>(whole(v[4],"activation_wait",zoobc::constants::RELEASE_WAIT_MAX_BLOCKS));
                if(w==0) throw std::runtime_error("activation_wait: 1 to 40320 blocks, or leave it out for the chain's floor");
                // Below the chain's floor the node refuses it at admission: refused here, before anything is signed.
                const ParsedParams* rp=run_params();
                if(!rp || !ensure_signing_context(rp->api_url, rp->genesis_hex, [](const std::string&){}))
                    throw std::runtime_error("activation_wait: the wait is checked against the chain's floor, so the chain must be named: --genesis <hex> or --api <node>");
                std::string chain; const uint32_t least=release_wait_floor(signing_context().genesis_hash, chain);
                if(w<least) throw std::runtime_error("activation_wait "+std::to_string(w)+" is below the floor of "+
                    (chain.empty() ? std::string("this chain (one these tools do not know: the floor of every chain but the devnet and the testnet)") : "the "+chain)+
                    ", "+std::to_string(least)+" blocks: name "+std::to_string(least)+" or more, or leave it out for the floor");
                zoobc::transaction::release_wait::AppendWait(body,w);
                ex["activation_wait"]=w; ex["rules_switch_on"]=zoobc::transaction::release_wait::SwitchLine(w);
            }
            if(ra.size()==36&&ra[0]==0&&ra[1]==0&&ra[2]==0&&ra[3]==0)
                ex["release_address_zbc"]=zoobc::crypto::ZoobcAddress::Encode(std::vector<uint8_t>(ra.begin()+4,ra.end()),"ZBC"); }};
    m["revoke-release"] = {"Revoke a previously registered release", (uint32_t)TT::RevokeRelease, false,
        {PK(), P("Version","version","release version string to revoke (1-256 chars)")},
        [](std::vector<std::string>& v, std::vector<uint8_t>&, std::vector<uint8_t>& body, json& ex){
            const std::string& ver=v[1]; if(ver.empty()||ver.size()>256) throw std::runtime_error("version length must be 1-256");
            u32(body,(uint32_t)ver.size()); body.insert(body.end(),ver.begin(),ver.end());
            ex={{"version",ver}}; }};
    m["release-authority-propose"] = {"Propose a new release authority", (uint32_t)TT::ReleaseAuthorityPropose, false,
        {PK(), P("New authority","new_authority","proposed new release-authority address")},
        [](std::vector<std::string>& v, std::vector<uint8_t>&, std::vector<uint8_t>& body, json& ex){
            auto a=parse_address(v[1], "zbc"); if (!a.IsOk()) throw std::runtime_error("invalid new authority address: " + a.GetError().message);   // a ZooBC account
            body=a.Value().address; ex={{"new_authority",a.Value().display}}; }};
    m["release-authority-accept"] = {"Accept a pending release-authority handover", (uint32_t)TT::ReleaseAuthorityAccept, false,
        {PK()},
        [](std::vector<std::string>& v, std::vector<uint8_t>&, std::vector<uint8_t>& body, json& ex){
            (void)v; body.clear(); ex={{"action","accept release authority"}}; }};
    // Rule registry_key_proof_of_possession: where it is active the registered key (the gateway's, the relay's) signs the
    // registration, so its private key is a parameter too (registry_common.h: add_registry_key_proof).
    m["register-gateway"] = {"Register an on-chain gateway (key + domain + url, locks stake; the gateway key signs it)", (uint32_t)TT::RegisterGateway, false,
        {PK(), P("Gateway key","gateway_key","gateway public key (ZBG_ address or 64 hex)"),
         P("Domain","domain","gateway domain (e.g. gw.example.com)"),
         P("URL","url","gateway base URL (e.g. https://gw.example.com)"),
         P("Gateway private key","gateway_privkey","the gateway key's private key, which signs the registration (required where rule registry_key_proof_of_possession is active): never on the command line; set ZBC_REGISTERED_KEY (GATEWAY_KEY of the gateway's identity file), pass - to read it from stdin, or give it in --json-input","",false),
         P("Key proof","key_proof","instead of the gateway's private key: the proof it made for this registration on its own box (zbc-cli registration-proof, 128 hex)","",false)},
        nullptr,
        [](std::vector<std::string>& v, ParsedParams& params) -> int {
            auto emit_error = make_emitter(params.json_output);
            auto kp=sender_keypair(v[0]); if(!kp.IsOk()){ return fail(emit_error, exit_code::USAGE, kp.GetError().ToString()); }
            auto gk=decode_registry_key(v[1]); if(!gk.IsOk()){ return fail(emit_error, exit_code::USAGE, "gateway_key: " + gk.GetError().ToString()); }
            const std::string& dom=v[2]; const std::string& url=v[3];
            if(dom.empty()||dom.size()>256){ return fail(emit_error, exit_code::USAGE, "domain length must be 1-256"); }
            if(url.empty()){ return fail(emit_error, exit_code::USAGE, "url is required"); }
            auto body=reg_body(gk.Value(),dom,url);
            json extra={{"gateway_key",bytes_to_hex(gk.Value())},{"domain",dom},{"url",url}};
            if(int prc=add_registry_key_proof(params,TT::RegisterGateway,kp.Value().public_key,gk.Value(),v.size()>4?v[4]:std::string(),body,extra,emit_error,
                                              v.size()>5?v[5]:std::string())) return prc;
            return run_transaction(params,(uint32_t)TT::RegisterGateway,kp.Value().public_key,std::vector<uint8_t>{},body,kp.Value(),KeyType::ZBC,extra,emit_error,"SUCCESS: register-gateway submitted!");
        }};
    m["register-relay"] = {"Register a relay a gateway runs (relay key + gateway key + domain + url; the relay key signs it)", (uint32_t)TT::RegisterRelay, false,
        {PK(), P("Relay key","relay_key","relay public key (ZBR_ address or 64 hex)"),
         P("Gateway key","gateway_key","public key (ZBG_ address or 64 hex) of the gateway this relay serves"),
         P("Domain","domain","relay domain (e.g. relay.example.com)"),
         P("URL","url","relay base URL (e.g. https://relay.example.com)"),
         P("Relay private key","relay_privkey","the relay key's private key, which signs the registration (required where rule registry_key_proof_of_possession is active): never on the command line; set ZBC_REGISTERED_KEY, pass - to read it from stdin, or give it in --json-input","",false),
         P("Key proof","key_proof","instead of the relay's private key: the proof it made for this registration on its own box (zbc-cli registration-proof, 128 hex)","",false)},
        nullptr,
        [](std::vector<std::string>& v, ParsedParams& params) -> int {
            auto emit_error = make_emitter(params.json_output);
            auto kp=sender_keypair(v[0]); if(!kp.IsOk()){ return fail(emit_error, exit_code::USAGE, kp.GetError().ToString()); }
            auto rk=decode_registry_key(v[1]); if(!rk.IsOk()){ return fail(emit_error, exit_code::USAGE, "relay_key: " + rk.GetError().ToString()); }
            auto gk=decode_registry_key(v[2]); if(!gk.IsOk()){ return fail(emit_error, exit_code::USAGE, "gateway_key: " + gk.GetError().ToString()); }
            const std::string& dom=v[3]; const std::string& url=v[4];
            if(dom.empty()||dom.size()>256){ return fail(emit_error, exit_code::USAGE, "domain length must be 1-256"); }
            if(url.empty()){ return fail(emit_error, exit_code::USAGE, "url is required"); }
            auto gkv=gk.Value();
            auto body=reg_body(rk.Value(),dom,url,&gkv);
            json extra={{"relay_key",bytes_to_hex(rk.Value())},{"gateway_key",bytes_to_hex(gkv)},{"domain",dom},{"url",url}};
            if(int prc=add_registry_key_proof(params,TT::RegisterRelay,kp.Value().public_key,rk.Value(),v.size()>5?v[5]:std::string(),body,extra,emit_error,
                                              v.size()>6?v[6]:std::string())) return prc;
            return run_transaction(params,(uint32_t)TT::RegisterRelay,kp.Value().public_key,std::vector<uint8_t>{},body,kp.Value(),KeyType::ZBC,extra,emit_error,"SUCCESS: register-relay submitted!");
        }};
    // The registered key's proof of a RegisterGateway / RegisterRelay (rule registry_key_proof_of_possession), made on the
    // box that holds that key, for the account that registers: the account (a wallet) builds the registration from the
    // printed fields without ever holding the gateway's or the relay's key. Inputs are exactly what the proof signs: the
    // kind (its tag), the chain, the registering account, the registered key (from its private key, which comes from
    // ZBC_REGISTERED_KEY or stdin, never the command line), for a relay the gateway it serves, the domain and the url.
    m["registration-proof"] = {"Make a gateway's or relay's key proof for a registration another account sends (no transaction)", 0, false,
        {P("Kind","kind","gateway or relay"),
         P("Owner","owner","the account that sends the registration (ZBC_ address, or its typed account hex)"),
         P("Domain","domain","the domain the registration names (e.g. gw.example.com)"),
         P("URL","url","the url the registration names (e.g. https://gw.example.com)"),
         P("Gateway key","gateway_key","for a relay: the gateway it serves (ZBG_ address or 64 hex); empty for a gateway","",false),
         P("Registered private key","registered_privkey","the gateway's (or relay's) private key: never on the command line; set ZBC_REGISTERED_KEY, pass - to read it from stdin, or give it in --json-input","",false)},
        nullptr,
        [](std::vector<std::string>& v, ParsedParams& params) -> int {
            namespace rkp = zoobc::transaction::registry_key_proof;
            auto emit_error = make_emitter(params.json_output);
            const std::string kind = v[0];
            if(kind!="gateway" && kind!="relay") return fail(emit_error, exit_code::USAGE, "kind must be gateway or relay, got \""+kind+"\"");
            const auto type = kind=="relay" ? TT::RegisterRelay : TT::RegisterGateway;
            auto owner = parse_address(v[1]);
            if(!owner.IsOk()) return fail(emit_error, exit_code::USAGE, "owner: "+owner.GetError().ToString());
            const std::string& dom=v[2]; const std::string& url=v[3];
            if(dom.empty()||dom.size()>256) return fail(emit_error, exit_code::USAGE, "domain length must be 1-256");
            if(url.empty()||url.size()>1024) return fail(emit_error, exit_code::USAGE, "url length must be 1-1024");
            const std::string gw_arg = v.size()>4 ? v[4] : std::string();
            if(kind=="gateway" && !gw_arg.empty()) return fail(emit_error, exit_code::USAGE, "a gateway's registration names no gateway key: leave gateway_key empty");
            if(kind=="relay" && gw_arg.empty()) return fail(emit_error, exit_code::USAGE, "a relay's registration names the gateway it serves: give gateway_key");
            std::vector<uint8_t> gw;
            if(kind=="relay"){ auto g=decode_registry_key(gw_arg); if(!g.IsOk()) return fail(emit_error, exit_code::USAGE, "gateway_key: "+g.GetError().ToString()); gw=g.Value(); }
            const std::string priv = v.size()>5 ? v[5] : std::string();
            if(priv.empty()) return fail(emit_error, exit_code::USAGE, "the "+kind+" key's private key signs the proof: set ZBC_REGISTERED_KEY or pass - to read it from stdin");
            auto rk = derive_zbc_keypair(priv);
            if(!rk.IsOk()) return fail(emit_error, exit_code::USAGE, "registered_privkey: "+rk.GetError().ToString());
            if(!ensure_signing_context(params.api_url, params.genesis_hex, emit_error)) return last_exit_code();
            const auto& ctx = signing_context();
            if(ctx.version!=2 || ctx.genesis_hash.size()!=32)
                return fail(emit_error, exit_code::USAGE, "the key proof binds the chain's genesis hash: name the chain (--genesis <hex>, or a node), not v1");
            if(!zoobc::chain::Identity::SetGenesisHash(ctx.genesis_hash)) return fail(emit_error, exit_code::INTERNAL, "this run already signs for another chain");
            const auto body = reg_body(rk.Value().public_key, dom, url, kind=="relay" ? &gw : nullptr);
            auto proof = registry_key_proof_for(type, owner.Value().address, body, rk.Value().private_key);
            if(proof.IsErr()) return fail(emit_error, exit_code::INTERNAL, proof.GetError().ToString());
            // The fields register-gateway / register-relay take (--json-input), the proof in the private key's place.
            json reg = kind=="relay"
                ? json{{"relay_key",bytes_to_hex(rk.Value().public_key)},{"gateway_key",bytes_to_hex(gw)},{"domain",dom},{"url",url},{"key_proof",bytes_to_hex(proof.Value())}}
                : json{{"gateway_key",bytes_to_hex(rk.Value().public_key)},{"domain",dom},{"url",url},{"key_proof",bytes_to_hex(proof.Value())}};
            const auto message = rkp::Message(type, owner.Value().address, body);
            if(params.json_output){
                json out={{"success",true},{"kind",kind},{"tag",rkp::TagFor(type)},{"genesis_hash",to_hex(ctx.genesis_hash)},
                          {"owner",owner.Value().display},{"owner_account_hex",bytes_to_hex(owner.Value().address)},
                          {"registered_key",bytes_to_hex(rk.Value().public_key)},{"signed_message_bytes",message.size()},
                          {"proof",bytes_to_hex(proof.Value())},{"registration",reg}};
                std::cout<<out.dump(2)<<std::endl;
            } else {
                std::cout<<"Key proof:    "<<bytes_to_hex(proof.Value())<<"\n"
                         <<"Registration: "<<reg.dump()<<"\n"
                         <<"(the owner adds sender_privkey and sends it: zbc-cli register-"<<kind<<" --json-input)\n";
            }
            return exit_code::OK; }};
    // ---- node lifecycle (custom handlers: ProofOfOwnership + owner-signed) ----
    m["register-node"] = {"Register a node (v[0]=OWNER/signer; + the node's proof line or key)", (uint32_t)TT::NodeRegistration, false,
        {PK(), P("Node","node_privkey",kNodeProofHelp), P("Locked balance","locked_balance","stake to lock (atomic)")},
        nullptr,
        [](std::vector<std::string>& v, ParsedParams& params) -> int {
            auto emit_error = make_emitter(params.json_output);
            auto owner = sender_keypair(v[0]); if(owner.IsErr()) return fail(emit_error, exit_code::USAGE, owner.GetError().ToString());
            const int64_t locked = N(v,2);
            BlockInfo given{}; const BlockInfo* at=nullptr; if(int brc=proof_block("register-node", v[1], params, given, at, emit_error)) return brc;
            return register_node(params, owner.Value(), v[1], locked, at, emit_error); }};
    // For a key change the node is named (its key may be lost or stolen) and the NEW key proves itself.
    m["update-node"] = {"Raise a node's stake or change its key (v[0]=OWNER/signer; + the node by its ZNK_ name; for a new key also the new key's proof line or the new key)", (uint32_t)TT::NodeRegistrationUpdate, false,
        {PK(), P("Node","node_privkey",(std::string("the node's ZNK_ name is enough, to raise the stake (the owner's key signs) and for a key change; or ") + kNodeProofHelp).c_str()),
         P("Locked balance","locked_balance","new stake to lock (atomic); never lower than the current one (a genesis registry node's is 0)"),
         P("New node key","new_node_privkey","to change the node's key: the NEW key's proof line, zoobc-node --node-proof <node.conf> --next --account <owner> (or @<file> holding it), or the new key: @<key file>, - (its text from stdin) or @env (ZBC_NEW_NODE_KEY)","",false)},
        nullptr,
        [](std::vector<std::string>& v, ParsedParams& params) -> int {
            auto emit_error = make_emitter(params.json_output);
            auto owner = sender_keypair(v[0]); if(owner.IsErr()) return fail(emit_error, exit_code::USAGE, owner.GetError().ToString());
            const std::string next = v.size()>3 ? v[3] : std::string();
            const int64_t locked = N(v,2);
            BlockInfo given{}; const BlockInfo* at=nullptr; if(int brc=proof_block("update-node", next.empty() ? v[1] : next, params, given, at, emit_error)) return brc;
            return update_node(params, owner.Value(), v[1], locked, next, at, emit_error); }};
    m["claim-node"] = {"Claim a node's lock: after a waiting time of 40,320 blocks the node is deleted and its stake goes to the claimer (v[0]=OWNER/signer; + the node's proof line or key)", (uint32_t)TT::ClaimNodeRegistration, false,
        {PK(), P("Node","node_privkey",kNodeProofHelp)},
        nullptr,
        [](std::vector<std::string>& v, ParsedParams& params) -> int {
            auto emit_error = make_emitter(params.json_output);
            auto owner = sender_keypair(v[0]); if(owner.IsErr()) return fail(emit_error, exit_code::USAGE, owner.GetError().ToString());
            BlockInfo given{}; const BlockInfo* at=nullptr; if(int brc=proof_block("claim-node", v[1], params, given, at, emit_error)) return brc;
            std::vector<uint8_t> node_owner; const std::vector<uint8_t>* owner_at=nullptr;
            if(auto o=cmd_opt().find("--node-owner"); o!=cmd_opt().end()){
                auto a=parse_address(o->second); if(!a.IsOk()) return fail(emit_error, exit_code::USAGE, "--node-owner: " + a.GetError().ToString());
                node_owner=a.Value().address; owner_at=&node_owner;
            } else if(params.offline){
                return fail(emit_error, exit_code::USAGE, "claim-node --offline: the claim's notice goes to the node's registered owner; pass "
                            "--node-owner <address> (the node's account_address in a node's GET /api/v1/nodes)");
            }
            return claim_node(params, owner.Value(), v[1], at, owner_at, emit_error); }};
    // ---- multisig (custom handler: inner tx + signatures) ----
    m["multisig"] = {"N-of-M multisig SendZBC (inner tx + participant signatures)", (uint32_t)TT::MultiSignature, false,
        { PK(), P("Participants","participants","comma-separated participant ZBC addresses"),
          P("Minimum signatures","min_signatures","required signatures (N of M)"),
          P("Nonce","nonce","multisig account nonce","0",false),
          P("Signer private keys","signer_privkeys","comma-separated participant keys that sign now"),
          P("Recipient","recipient","inner SendZBC recipient address"),
          P("Amount","amount","inner SendZBC amount (atomic units)"),
          P("Inner fee","inner_fee","inner SendZBC fee (atomic units); empty = the node's price, at least 10000000. A second signer gives the same inner_fee and --timestamp","",false) },
        nullptr,
        [](std::vector<std::string>& v, ParsedParams& params) -> int {
            auto emit_error = make_emitter(params.json_output);
            auto submitter_kp = derive_zbc_keypair(v[0]);
            if(!submitter_kp.IsOk()){ return fail(emit_error, exit_code::USAGE, submitter_kp.GetError().ToString()); }
            std::vector<std::vector<uint8_t>> participants;
            for(auto& p: split_csv(v[1])){ auto pr=parse_address(p, "", AccountUse::Participates); if(!pr.IsOk()){ return fail(emit_error, exit_code::USAGE, "Invalid participant address: "+p+": "+pr.GetError().message); } participants.push_back(pr.Value().address); }
            if(participants.empty()){ return fail(emit_error, exit_code::USAGE, "Need at least one participant"); }
            uint32_t min_sigs=NU32(v,2); int64_t nonce=N(v,3);
            auto signer_keys=split_csv(v[4]); if(signer_keys.empty()){ return fail(emit_error, exit_code::USAGE, "Need at least one signer key"); }
            auto recip=parse_address(v[5]); if(!recip.IsOk()){ return fail(emit_error, exit_code::USAGE, "Invalid recipient: "+recip.GetError().ToString()); }
            int64_t amount=N(v,6), inner_fee=0;
            auto multisig_addr=zoobc::transaction::MultisignatureService::GenerateMultisigAddress(participants, nonce, min_sigs);
            if(multisig_addr.empty()){ emit_error("Failed to generate multisig address"); return 1; }
            std::vector<uint8_t> inner_body; TransactionUtil::WriteUint64LE(inner_body,(uint64_t)amount);
            std::vector<uint8_t> empty;
            // Inner-tx sender = the multisig account as a ZBC-TYPED 36-byte address (prefix + 32-byte hash);
            // the node deserializes it this way (executor:5111). Bare hash -> "end of bytes (body)".
            std::vector<uint8_t> inner_sender; TransactionUtil::WriteInt32LE(inner_sender, ACCOUNT_TYPE_ZBC);
            inner_sender.insert(inner_sender.end(), multisig_addr.begin(), multisig_addr.end());
            if(!ensure_signing_context(params.api_url, params.genesis_hex, emit_error)) return last_exit_code();
            const int64_t inner_ts=transaction_timestamp(params);
            if(int frc=multisig_inner_fee(params, v[7], inner_sender, inner_body, inner_ts, emit_error, inner_fee)) return frc;
            auto inner_unsigned=build_transaction_bytes_multikey(1,inner_ts,inner_sender,recip.Value().address,(uint32_t)TT::SendZBC,inner_fee,inner_body,empty,empty);
            auto inner_hash_r=zoobc::crypto::Hash::SHA3_256(inner_unsigned); if(inner_hash_r.IsErr()){ emit_error("Failed to hash inner tx"); return 1; }
            auto inner_hash=inner_hash_r.Value();   // the KEY the chain collects signatures under
            // Participants sign what the block the multisig goes into counts (rule multisig_participant_tag, asked of the node
            // or stated with --rule, never guessed): from the rule the participant digest SHA3-256("ZBC-MSIG" | genesis |
            // multisig address | inner bytes), before it the ordinary transaction digest of the inner bytes; inner_hash
            // stays the key the chain collects the signatures under.
            if(signing_context().version!=2 || signing_context().genesis_hash.size()!=32)
                return fail(emit_error, exit_code::USAGE, "a multisig participant signature is bound to one chain: it needs the chain's genesis (a node, or --genesis <hex>)");
            bool participant_tag=false;
            if(int rrc=rule_form(params, "multisig_participant_tag", &participant_tag, emit_error)) return rrc;
            auto inner_digest_r=participant_tag
                ? zoobc::transaction::MultisignatureService::ParticipantDigest(inner_unsigned, inner_sender, signing_context().genesis_hash)
                : TransactionUtil::SigningDigest(inner_unsigned, signing_context().genesis_hash);
            if(inner_digest_r.IsErr()){ emit_error("Failed to digest inner tx: "+inner_digest_r.GetError().ToString()); return 1; }
            auto inner_digest=inner_digest_r.Value();
            zoobc::model::SignatureInfo sig_info; sig_info.transaction_hash=inner_hash;
            for(auto& sk: signer_keys){ auto kp=derive_zbc_keypair(sk); if(!kp.IsOk()){ return fail(emit_error, exit_code::USAGE, "Invalid signer key"); }
                auto sig=zoobc::crypto::Signature::Sign(inner_digest, kp.Value().private_key); if(sig.IsErr()){ emit_error("Failed to sign inner tx: "+sig.GetError().ToString()); return 1; }
                std::vector<uint8_t> sa; TransactionUtil::WriteInt32LE(sa, ACCOUNT_TYPE_ZBC); sa.insert(sa.end(), kp.Value().public_key.begin(), kp.Value().public_key.end());
                sig_info.signatures[to_hex(sa)]=sig.Value(); }
            zoobc::model::MultiSignatureTransactionBody mbody; zoobc::model::MultiSignatureInfo info;
            info.minimum_signatures=min_sigs; info.nonce=nonce; info.addresses=participants;
            mbody.multi_signature_info=info; mbody.unsigned_transaction_bytes=inner_unsigned; mbody.signature_info=sig_info;
            auto body_bytes=zoobc::transaction::MultisignatureService::GetBodyBytes(mbody);
            std::string ms_zbc=zoobc::crypto::ZoobcAddress::Encode(multisig_addr,"ZBC");
            json extra={{"multisig_address",to_hex(multisig_addr)},{"multisig_zbc_address",ms_zbc},{"min_signatures",min_sigs},{"inner_tx_hash",to_hex(inner_hash)},{"inner_fee",inner_fee},{"inner_timestamp",inner_ts},{"digest_form",participant_tag?"participant":"transaction"},{participant_tag?"participant_digest":"transaction_digest",to_hex(inner_digest)},{"fund_hint","send ZBC to multisig_zbc_address before the signatures complete, else the inner tx stays in mempool"}};
            std::vector<uint8_t> empty_recip;
            return run_transaction(params,(uint32_t)TT::MultiSignature,submitter_kp.Value().public_key,empty_recip,body_bytes,submitter_kp.Value(),KeyType::ZBC,extra,emit_error,"SUCCESS: MultiSignature submitted!",
                                   json{{"inner_fee",inner_fee},{"inner_timestamp",inner_ts},{"inner_tx_hash",to_hex(inner_hash)}});
        }};
    // ---- off-chain: message signing (no transaction, no node) ----
    // Scheme ZBC-MSG-v2 (tx_common.h): digest = SHA3-256("ZBC-MSG-v2" ‖ genesis hash, 32 bytes ‖ message), signature =
    // Ed25519(seed, digest): a signature is good on one chain only. v1 (no genesis hash) is refused since 1 December 2026.
    // Lets an application prove control of a ZBC_ address off-chain ("this payout address is mine")
    // with a signature that can never be mistaken for a transaction, a proof-of-ownership or a
    // multisig participant signature. Verification needs only the address: it IS the public key.
    m["sign-message"] = {"Sign a message with a private key (ZBC-MSG-v2: bound to one chain, needs --genesis <hex> or a node)", 0, false,
        {PK(), P("Message","message","text to sign (hex bytes with --hex)")},
        nullptr,
        [](std::vector<std::string>& v, ParsedParams& params) -> int {
            auto emit_error = make_emitter(params.json_output);
            auto kp=derive_zbc_keypair(v[0]); if(!kp.IsOk()) return fail(emit_error, exit_code::USAGE, kp.GetError().ToString());
            std::vector<uint8_t> msg;
            if(params.hex_input){ try { msg=hexb(v[1]); } catch(const std::exception& e){ return fail(emit_error, exit_code::USAGE, std::string("--hex message is not valid hex: ")+e.what()); } }
            else msg.assign(v[1].begin(), v[1].end());
            // ZBC-MSG-v2 binds the signature to one chain (forum #392): the genesis comes from a node or --genesis.
            if(!ensure_signing_context(params.api_url, params.genesis_hex, emit_error)) return last_exit_code();
            if(signing_context().genesis_hash.size()!=32) return fail(emit_error, exit_code::USAGE, "ZBC-MSG-v2 binds the signature to one chain: it needs the chain's genesis (a node, or --genesis <hex>)");
            auto dg=message_signing_digest_v2(msg, signing_context().genesis_hash); if(dg.IsErr()) { emit_error("digest failed: "+dg.GetError().ToString()); return exit_code::INTERNAL; }
            auto sig=zoobc::crypto::Signature::Sign(dg.Value(), kp.Value().private_key);
            if(sig.IsErr()) { emit_error("sign failed: "+sig.GetError().ToString()); return exit_code::INTERNAL; }
            std::string addr=zoobc::crypto::ZoobcAddress::Encode(kp.Value().public_key,"ZBC");
            if(params.json_output){
                json out={{"success",true},{"scheme",MESSAGE_SIGNING_SCHEME_V2},{"genesis_hash",to_hex(signing_context().genesis_hash)},{"address",addr},{"public_key",to_hex(kp.Value().public_key)},
                          {"message_hex",to_hex(msg)},{"digest",to_hex(dg.Value())},{"signature",to_hex(sig.Value())}};
                if(!params.hex_input) out["message"]=v[1];
                std::cout<<out.dump(2)<<std::endl;
            } else {
                std::cout<<"Address:   "<<addr<<"\nDigest:    "<<to_hex(dg.Value())<<"\nSignature: "<<to_hex(sig.Value())<<"\n";
            }
            return exit_code::OK; }};
    m["cancel-pending"] = {"Ask the node to drop YOUR pending transaction (signed; local to that node: --api is the node's own, not a gateway's)", 0, false,
        {PK(), P("Transaction hash","transaction_hash","hash of your pending transaction (64 hex)")},
        nullptr,
        [](std::vector<std::string>& v, ParsedParams& params) -> int {
            auto emit_error = make_emitter(params.json_output);
            auto kp=derive_zbc_keypair(v[0]); if(!kp.IsOk()) return fail(emit_error, exit_code::USAGE, kp.GetError().ToString());
            std::vector<uint8_t> h; try { h=hexb(v[1]); } catch(const std::exception& e){ return fail(emit_error, exit_code::USAGE, std::string("transaction hash is not valid hex: ")+e.what()); }
            if(h.size()!=32) return fail(emit_error, exit_code::USAGE, "transaction hash must be 64 hex characters");
            if(params.offline) return fail(emit_error, exit_code::USAGE, "cancel-pending asks a node to drop a transaction it holds, so it "
                                            "does not run --offline: run it without --offline, against the node that holds the transaction");
            if(!ensure_signing_context(params.api_url, params.genesis_hex, emit_error)) return last_exit_code();
            if(signing_context().genesis_hash.size()!=32) return fail(emit_error, exit_code::USAGE, "the cancel request is bound to one chain: it needs the chain's genesis (a node, or --genesis <hex>)");
            // The timestamped cancel (ZBC-CANCEL-v2): the signing time is in the digest and in the body, so a cancel seen
            // once cannot be replayed against the same transaction pooled again; the node takes it within 5 minutes.
            const int64_t signed_at=transaction_timestamp(params);
            auto dg=zoobc::util::CancelPendingDigestAt(h, signing_context().genesis_hash, signed_at);
            if(dg.IsErr()) { emit_error("digest failed: "+dg.GetError().ToString()); return exit_code::INTERNAL; }
            auto sig=zoobc::crypto::Signature::Sign(dg.Value(), kp.Value().private_key);
            if(sig.IsErr()) { emit_error("sign failed: "+sig.GetError().ToString()); return exit_code::INTERNAL; }
            const ApiTarget t = parse_api_url(params.api_url);
            json body={{"signature",to_hex(sig.Value())},{"timestamp",signed_at}};
            httplib::Result res;
            try { res = with_api_client(t, [&](auto& c){ return c.Delete((t.path_prefix+"/api/v1/transactions/pending/"+to_hex(h)).c_str(), body.dump(), "application/json"); }); }
            catch(const std::exception& e){ return fail(emit_error, exit_code::UNREACHABLE, e.what()); }
            if(!res) return fail(emit_error, classify_transport_error(res.error()), httplib::to_string(res.error()));
            json out = json::parse(res->body, nullptr, false);
            const std::string hint = res->status==405 ? "this address takes no cancel (a gateway passes only GET and POST): give the API of the node that holds the transaction, --api http://<node>:8080" : "";
            if(params.json_output){ if(out.is_discarded() || !out.is_object()) out={{"raw",res->body}}; out["http_code"]=res->status;
                if(!hint.empty()) out["hint"]=hint;
                // What was signed and sent: the digest, the signing time and the signature.
                out["timestamp"]=signed_at; out["digest"]=to_hex(dg.Value()); out["signature"]=to_hex(sig.Value());
                std::cout<<out.dump(2)<<std::endl; }
            else { std::cout<<"Signed at: "<<signed_at<<"\nDigest:    "<<to_hex(dg.Value())<<"\n"<<res->body<<std::endl; if(!hint.empty()) std::cerr<<"Hint: "<<hint<<std::endl; }
            if(res->status==200) return exit_code::OK;
            if(res->status==404) return exit_code::NOT_FOUND;
            if(res->status==403) return exit_code::VERIFY_FAILED;
            if(res->status>=500) return exit_code::NODE_BUSY;
            return exit_code::REJECTED; }};
    m["verify-message"] = {"Verify a message signature against a ZBC_ address (ZBC-MSG-v2 with the chain genesis; signatures of the old form v1 are refused since 1 December 2026)", 0, false,
        {P("Address","address","signer's ZBC_ address (or 64-hex public key)"),
         P("Message","message","the signed text (hex bytes with --hex)"),
         P("Signature","signature","64-byte Ed25519 signature, 128 hex")},
        nullptr,
        [](std::vector<std::string>& v, ParsedParams& params) -> int {
            auto emit_error = make_emitter(params.json_output);
            auto a=parse_address(v[0]);
            if(!a.IsOk() || zooBC_text(a.Value().address).rfind("ZBC_",0)!=0)
                return fail(emit_error, exit_code::USAGE, "address must be a ZBC_ account (Ed25519) address");
            std::vector<uint8_t> pub(a.Value().address.begin()+4, a.Value().address.end());
            std::vector<uint8_t> msg, sig;
            if(params.hex_input){ try { msg=hexb(v[1]); } catch(const std::exception& e){ return fail(emit_error, exit_code::USAGE, std::string("--hex message is not valid hex: ")+e.what()); } }
            else msg.assign(v[1].begin(), v[1].end());
            try { sig=hexb(v[2]); } catch(const std::exception&){ return fail(emit_error, exit_code::USAGE, "signature must be hex"); }
            if(sig.size()!=64) return fail(emit_error, exit_code::USAGE, "signature must be 64 bytes (128 hex characters)");
            // v2 first (needs the chain genesis: a node, or --genesis <hex>); v1 only until its sunset.
            bool valid=false; std::string scheme=MESSAGE_SIGNING_SCHEME_V2; std::vector<uint8_t> digest;
            if(ensure_signing_context(params.api_url, params.genesis_hex, [](const std::string&){}) && signing_context().genesis_hash.size()==32){
                auto dg2=message_signing_digest_v2(msg, signing_context().genesis_hash);
                if(dg2.IsOk()){ auto ok2=zoobc::crypto::Signature::Verify(dg2.Value(), sig, pub); valid = ok2.IsOk() && ok2.Value(); digest=dg2.Value(); }
            }
            const int64_t now_s = static_cast<int64_t>(std::time(nullptr));
            if(!valid && now_s < MESSAGE_SIGNING_V1_SUNSET){
                auto dg1=message_signing_digest(msg);
                if(dg1.IsOk()){ auto ok1=zoobc::crypto::Signature::Verify(dg1.Value(), sig, pub); if(ok1.IsOk() && ok1.Value()){ valid=true; scheme=std::string(MESSAGE_SIGNING_SCHEME)+" (accepted until 2026-12-01)"; digest=dg1.Value(); } }
            }
            if(!valid && digest.empty()){ auto dg1=message_signing_digest(msg); if(dg1.IsOk()) digest=dg1.Value(); }
            std::string addr=zoobc::crypto::ZoobcAddress::Encode(pub,"ZBC");
            if(params.json_output){
                json out={{"success",true},{"valid",valid},{"scheme",scheme},{"address",addr},{"digest",to_hex(digest)},
                          {"exit_code",valid?exit_code::OK:exit_code::VERIFY_FAILED},{"error_class",exit_code::name(valid?exit_code::OK:exit_code::VERIFY_FAILED)}};
                std::cout<<out.dump(2)<<std::endl;
            } else {
                std::cout<<(valid?"VALID":"INVALID")<<" signature for "<<addr<<"\n";
            }
            return valid ? exit_code::OK : exit_code::VERIFY_FAILED; }};
    // ---- off-chain: the chain's wallet update notice, as a gateway takes the wallet by it (tools/wallet_notice.h) ----
    // Reads a node's answer to GET /api/v1/accounts/<publisher>/datasets/own/wallet.release (or the listing
    // .../datasets?property=wallet.release) from a file (nothing is asked of a node) and judges it against the PINNED
    // publisher given: the newest row it set on itself, its fields' shapes, its signature, and against this machine's
    // clock (a notice published more than 10 minutes ahead of it, or in milliseconds, is refused). JSON (the CLI's default), or with -v one line: "ok <version> <sha256> <published> <height> <url>" (exit 0),
    // "none <why>" (exit 7) or "refused <why>" (exit 10); installer/scripts/zoobc-gateway-wallet.sh reads the line.
    m["verify-wallet-notice"] = {"Check the chain's wallet.release notice in a node's answer: set and signed by the wallet publisher (no node asked)", 0, false,
        {P("Publisher","publisher","the chain's pinned wallet publisher (ZBC_, or 72 / 64 hex): never an account a node names"),
         P("Answer file","answer_file","a file holding the node's answer to GET /api/v1/accounts/<authority>/datasets/own/wallet.release")},
        nullptr,
        [](std::vector<std::string>& v, ParsedParams& params) -> int {
            namespace wn = zoobc::tools::wallet_notice;
            auto emit_error = make_emitter(params.json_output);
            std::ifstream in(v[1], std::ios::binary);
            if(!in) return fail(emit_error, exit_code::USAGE, "cannot read the answer file " + v[1]);
            std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
            if(text.size() > 16u * 1024 * 1024) return fail(emit_error, exit_code::USAGE, "the answer file is larger than 16 MiB");
            const json answer = json::parse(text, nullptr, false);
            const wn::Result r = wn::check_wallet_notice(answer, v[0], static_cast<int64_t>(std::time(nullptr)));
            const int code = r.verdict == wn::Verdict::Ok ? exit_code::OK : r.verdict == wn::Verdict::None ? exit_code::NOT_FOUND : exit_code::VERIFY_FAILED;
            const char* word = r.verdict == wn::Verdict::Ok ? "ok" : r.verdict == wn::Verdict::None ? "none" : "refused";
            if(params.json_output){
                json out={{"success",r.verdict==wn::Verdict::Ok},{"verdict",word},{"exit_code",code},{"error_class",exit_code::name(code)}};
                if(r.verdict==wn::Verdict::Ok){ out["version"]=r.version; out["sha256"]=r.sha256; out["url"]=r.url; out["published"]=r.published; out["height"]=r.height; }
                else out["reason"]=r.reason;
                std::cout<<out.dump(2)<<std::endl;
            } else if(r.verdict==wn::Verdict::Ok){
                std::cout<<"ok "<<r.version<<" "<<r.sha256<<" "<<r.published<<" "<<r.height<<" "<<r.url<<"\n";
            } else {
                std::cout<<word<<" "<<r.reason<<"\n";
            }
            return code; }};
    // ---- off-chain: read a message sealed with --encrypt (message_encryption.h) ----
    // The field is 'ZBE1' ‖ libsodium sealed box to the recipient's Curve25519 key (converted from the
    // Ed25519 account key). Only the recipient's seed opens it; nothing in it identifies the sender.
    // The same operation as zbc-message-decrypt, under the CLI's JSON shape and exit codes: 2 when the
    // field is not a sealed message, 10 when the key does not open it (the authentication tag fails).
    m["decrypt-message"] = {"Decrypt a transaction message sealed with --encrypt, with the recipient's private key (off-chain)", 0, false,
        {{"Recipient private key","sender_privkey","the recipient's private key (64 hex); '-' or omitted = ZBC_KEY","",true,nullptr},
         P("Message","message_hex","the transaction's message field as hex: ZBE1 then the sealed box")},
        nullptr,
        [](std::vector<std::string>& v, ParsedParams& params) -> int {
            auto emit_error = make_emitter(params.json_output);
            auto kp=derive_zbc_keypair(v[0]); if(!kp.IsOk()) return fail(emit_error, exit_code::USAGE, kp.GetError().ToString());
            std::vector<uint8_t> field;
            try { field=hexb(v[1]); } catch(const std::exception&){ return fail(emit_error, exit_code::USAGE, "message_hex must be hex"); }
            if(!zoobc::crypto::MessageEncryption::IsEncrypted(field)) return fail(emit_error, exit_code::USAGE, "message is not encrypted (no ZBE1 prefix)");
            auto dec=zoobc::crypto::MessageEncryption::Decrypt(field, hex_to_bytes(v[0]));
            if(dec.IsErr()) return fail(emit_error, exit_code::VERIFY_FAILED, "decryption failed: the key does not open this message, or it is corrupted");
            const auto& pt=dec.Value();
            std::string addr=zoobc::crypto::ZoobcAddress::Encode(kp.Value().public_key,"ZBC");
            if(params.json_output){
                json out={{"success",true},{"recipient",addr},{"message_hex",to_hex(pt)},{"message",std::string(pt.begin(),pt.end())}};
                std::cout<<out.dump(2,' ',false,json::error_handler_t::replace)<<std::endl;
            } else {
                std::cout.write(reinterpret_cast<const char*>(pt.data()), static_cast<std::streamsize>(pt.size())); std::cout<<"\n";
            }
            return exit_code::OK; }};
    return m;
}

int main(int argc, char* argv[]) {
    zoobc::ForbidCoreDumps();
    enable_address_announcement();   // each address read is said on stderr before signing (a terminal, or ZBC_ANNOUNCE_ADDRESSES)
    note_typed(argc, argv);
    auto reg = registry();
    if (argc < 2) {
        std::cout << "ZooBC unified transaction CLI\nUsage: zbc-cli <command> <params...> [--api URL] [--fee N] [--timeout S] [--verbose] [--json-input]\n"
                  << "       zbc-cli list   (show all commands)      zbc-cli <command> --help  (options, env vars, exit codes)\n";
        return exit_code::USAGE;
    }
    std::string cmd = argv[1];
    // `zbc-cli storage duty ...` is `zbc-cli storage-duty ...`.
    static char storage_duty_name[] = "storage-duty";
    if (cmd == "storage" && argc >= 3 && std::string(argv[2]) == "duty") {
        for (int i = 2; i + 1 < argc; ++i) argv[i] = argv[i + 1];
        --argc;
        argv[1] = storage_duty_name;
        cmd = argv[1];
    }
    // ---- air-gap signing (airgap.h): sign UNSIGNED files offline, send SIGNED files online ----
    if (cmd == "sign-tx") { if (sodium_init() < 0) return exit_code::INTERNAL; return airgap::sign_tx_command(argc, argv); }
    if (cmd == "submit") { if (sodium_init() < 0) return exit_code::INTERNAL; return airgap::submit_command(argc, argv); }
    // ---- `help <tx>` : print the JSON field schema for one command (what to send) ----
    if (cmd == "help" && argc >= 3) {
        if (std::string(argv[2]) == "sign-tx") { airgap::sign_tx_usage(std::cout); return 0; }
        if (std::string(argv[2]) == "submit") { airgap::submit_usage(std::cout); return 0; }
        auto hit = reg.find(argv[2]);
        if (hit == reg.end()) { std::cerr << "Unknown command: " << without_typed_keys(argv[2]) << " (try `zbc-cli list`)\n"; return exit_code::USAGE; }
        const Cmd& c = hit->second;
        std::cout << argv[2] << " — " << c.desc << "  ("
                  << (off_chain(argv[2]) ? std::string("no transaction") : "tx type " + std::to_string(c.tx_type)) << ")\n";
        std::cout << "JSON fields (default: JSON in/out; --json-input reads them on stdin; positional order matches):\n";
        json sample = json::object();
        for (const auto& p : c.params) {
            std::cout << "  " << p.json_key;
            for (size_t i = p.json_key.size(); i < 18; i++) std::cout << ' ';
            std::cout << (p.required ? "(required) " : "(optional) ") << p.prompt;
            if (!p.default_value.empty()) std::cout << "  [default: " << p.default_value << "]";
            std::cout << "\n";
            sample[p.json_key] = p.default_value.empty() ? "..." : p.default_value;
        }
        std::cout << "Sample: " << sample.dump() << "\n";
        std::cout << "Run with --verbose to be prompted for each field and get human-readable output.\n";
        return 0;
    }
    // ---- `version` : what this build is and what it can do -------------------------------
    // An integrator supporting more than one build needs to branch on capability, and before this
    // the only way was to probe `list` for a discriminator command. Asked for by the StarTasks
    // integration 2026-09-17. Capability names are stable; new ones are only ever added.
    if (cmd == "version" || cmd == "--version" || cmd == "-V") {
        json caps = json::array();
        caps.push_back("exit_codes");        // distinct usage/network/chain exit codes, 0-10
        caps.push_back("timeout");           // --timeout / ZBC_TIMEOUT / timeout_seconds
        caps.push_back("env_key");           // ZBC_KEY, and '-' / '@env' as the key placeholder
        caps.push_back("message_signing");   // sign-message / verify-message
        caps.push_back("message_signing_v2"); // ZBC-MSG-v2: chain-bound digest; v1 is refused since 2026-12-01 (MESSAGE_SIGNING_V1_SUNSET)
        caps.push_back("json_input");        // --json-input, JSON on stdin
        caps.push_back("offline");           // --offline + --genesis, unsigned/signed bytes, no node
        caps.push_back("escrow_string_ints");// escrow.commission / escrow.timeout accept strings
        caps.push_back("airgap");            // --unsigned --from, sign-tx, submit (UNSIGNED/SIGNED files, airgap.h)
        json out;
        out["version"] = ZOOBC_VERSION;
        out["commit"] = ZOOBC_GIT_COMMIT;
        out["signing_version"] = 2;
        out["commands"] = reg.size();
        out["capabilities"] = caps;
        std::cout << out.dump() << std::endl;
        return 0;
    }
    // ---- `list` / `--help` : all commands, grouped by category ----
    if (cmd == "list" || cmd == "--help" || cmd == "-h" || cmd == "help") {
        std::cout << "ZooBC unified transaction CLI — " << reg.size() << " commands.\n"
                  << "  Default: JSON in, JSON out.   --verbose: prompt each field + text output.\n"
                  << "  echo '{...}' | zbc-cli <cmd> --json-input     zbc-cli help <cmd>  (fields for one tx)\n\n";
        const char* order[] = {"value","tokens","exchange","apps","storage","account","groups","node","gateway","governance","keys","other"};
        for (const char* g : order) {
            bool header=false;
            for (auto& kv : reg) {
                if (category_of(kv.first) != g) continue;
                if (!header) { std::cout << "[" << g << "]\n"; header=true; }
                std::cout << "  " << kv.first;
                for (size_t i = kv.first.size(); i < 26; i++) std::cout << ' ';
                std::cout << kv.second.desc << "\n";
            }
            if (header) std::cout << "\n";
        }
        std::cout << "[air-gap]  (the key stays on an offline computer; https://zoobc.com/manuals/cli/#offline-signing)\n"
                  << "  <command> ... --unsigned --from <account>   any transaction command, without the key: an UNSIGNED file\n"
                  << "  sign-tx <file|folder>...  [--yes]          offline: decode, show, ask, sign; writes SIGNED files\n"
                  << "  submit <file|folder>...  [--wait]          online: check and send SIGNED files, one per block with --wait\n\n";
        std::cout << "First param is the sender private key (or set ZBC_KEY and omit it / pass '-'); verify-message takes an address.\n"
                  << "`zbc-cli help <cmd>` shows a command's JSON fields; `zbc-cli <cmd> --help` the options, env vars and exit codes.\n";
        return 0;
    }
    auto it = reg.find(cmd);
    if (it == reg.end()) { std::cerr << "Unknown command: " << without_typed_keys(cmd) << " (try `zbc-cli list`)\n"; return exit_code::USAGE; }
    Cmd& c = it->second;

    ToolConfig config;
    config.name = "zbc-cli " + cmd; config.description = c.desc; config.tx_type = c.tx_type;
    config.takes_token = cmd == "liquid-payment";
    config.params = c.params; config.has_recipient = c.has_recipient;
    ParsedParams params; auto emit_error = make_emitter(params.json_output);
    // This command's own options (cmd_flags) come out of argv here; the shared parser refuses any
    // option it does not know, so another command's option still fails as a usage error.
    std::vector<char*> args{argv[1]};
    // --unsigned --from <account> [--note <text>] (air-gap signing): lifted out here, like cmd_flags.
    bool unsigned_mode = false, json_input = false; std::string from_arg, note_arg;
    static char unsigned_placeholder[] = "@unsigned";
    {
        auto fl = cmd_flags().find(cmd);
        for (int i = 2; i < argc; ++i) {
            const std::string a = argv[i];
            if (a == "--unsigned") { unsigned_mode = true; continue; }
            if (a == "--from" || a == "--note") {
                if (i + 1 >= argc) return fail(emit_error, exit_code::USAGE, a + " requires a value");
                (a == "--from" ? from_arg : note_arg) = argv[++i];
                continue;
            }
            if (a == "--json-input") json_input = true;
            if (a == "--help" || a == "-h") {
                print_tool_usage(config, argv[1]);
                if (fl != cmd_flags().end()) { std::cout << "\nOptions of " << cmd << ":\n"; for (const auto& f : fl->second) std::cout << f.help; }
                auto h = cmd_help().find(cmd); if (h != cmd_help().end()) std::cout << "\n" << h->second;
                if (!off_chain(cmd) && !unsigned_refused().count(cmd))
                    std::cout << "\nAir-gap signing (https://zoobc.com/manuals/cli/#offline-signing):\n"
                                 "  --unsigned --from <ZBC_ account>  build it WITHOUT the key (leave the key out): an UNSIGNED file on\n"
                                 "                          stdout, valid for a day, for `zbc-cli sign-tx` on an offline computer;\n"
                                 "                          needs --genesis <hex> or --api to name the chain\n"
                                 "  --note <text>           carried in the file, shown by the signer (not checked)\n";
                return 0;
            }
            const CmdFlag* hit = nullptr;
            if (fl != cmd_flags().end()) for (const auto& f : fl->second) if (a == f.name) hit = &f;
            if (!hit) { args.push_back(argv[i]); continue; }
            if (cmd_opt().count(a)) return fail(emit_error, exit_code::USAGE, a + " is given twice");
            if (hit->takes_value) {
                if (i + 1 >= argc) return fail(emit_error, exit_code::USAGE, a + " requires a value");
                cmd_opt()[a] = argv[++i];
            } else cmd_opt()[a] = "1";
        }
    }
    if (!unsigned_mode && (!from_arg.empty() || !note_arg.empty()))
        return fail(emit_error, exit_code::USAGE, "--from and --note go with --unsigned (air-gap signing)");
    if (unsigned_mode) {
        // The online machine never holds the sender's key: the key argument is left out (a placeholder takes its
        // place), ZBC_KEY is not read, and the sender is the account --from names.
        if (off_chain(cmd)) return fail(emit_error, exit_code::USAGE, cmd + " is not a transaction: --unsigned does not apply");
        if (auto r = unsigned_refused().find(cmd); r != unsigned_refused().end())
            return fail(emit_error, exit_code::USAGE, cmd + " cannot be prepared --unsigned: " + r->second);
        if (c.params.empty() || c.params[0].json_key != "sender_privkey")
            return fail(emit_error, exit_code::USAGE, cmd + " has no sender key argument: --unsigned does not apply");
        if (from_arg.empty())
            return fail(emit_error, exit_code::USAGE, "--unsigned needs --from <account>: the ZBC_ address (or 00000000 + 64 hex) that will sign it");
        std::vector<uint8_t> pub;
        std::string f = from_arg;
        if (f.size() == 72 && f.find_first_not_of("0123456789abcdefABCDEF") == std::string::npos) {
            if (f.compare(0, 8, "00000000") != 0)
                return fail(emit_error, exit_code::USAGE, "--from: a typed account of another kind; only a ZBC_ account (00000000 + key) signs here");
            pub = hex_to_bytes(f.substr(8));
        } else {
            auto a = parse_address(f);
            if (!a.IsOk() || a.Value().address.size() != 36 || a.Value().address[0] || a.Value().address[1] ||
                a.Value().address[2] || a.Value().address[3])
                return fail(emit_error, exit_code::USAGE, "--from must be a ZBC_ account (its Ed25519 key signs on the offline computer): " + f);
            pub.assign(a.Value().address.begin() + 4, a.Value().address.end());
        }
        unsigned_sender() = pub;
#ifdef _WIN32
        _putenv_s("ZBC_KEY", "");
#else
        unsetenv("ZBC_KEY");
#endif
        if (json_input) config.params[0].default_value = unsigned_placeholder;
        else args.insert(args.begin() + 1, unsigned_placeholder);
        params.expiry = airgap::DEFAULT_EXPIRY;   // valid for a day unless --expiry says otherwise
        unsigned_tx_hook() = airgap::emit_unsigned;
    }
    // shift argv by 1 so parse_params consumes the subcommand as argv[0]
    int rc = parse_params(config, static_cast<int>(args.size()), args.data(), params, [&](const std::string& mm){ emit_error(mm); });
    if (rc != 0) return rc == -1 ? 0 : rc;
    if (unsigned_mode) {
        if (params.offline) return fail(make_emitter(params.json_output), exit_code::USAGE, "--unsigned and --offline exclude each other: --offline signs with the key");
        if (params.values.empty() || params.values[0] != unsigned_placeholder)
            return fail(make_emitter(params.json_output), exit_code::USAGE,
                        "--unsigned: a key was given; leave the key out (the online machine must never hold it)");
        params.unsigned_tx = true;
        params.unsigned_command = cmd;
        params.unsigned_note = note_arg;
    }
    emit_error = make_emitter(params.json_output);
    if (!init_sodium(emit_error)) return exit_code::INTERNAL;
    chain_hint() = params.chain;
    if (params.token_given) liquid_token_flag() = params.token_id;
    if (params.token_given && cmd != "liquid-payment")
        return fail(emit_error, exit_code::USAGE, "--token applies to liquid-payment only; " + cmd + " does not read it");
    // Custom handler (multisig, node reg, sign/verify): fully self-contained.
    // A builder or handler throws only for arguments it cannot use (bad address, out-of-range
    // value, bad hex), so an exception here is a usage error, not an internal one.
    cur_params() = &c.params;
    run_params() = &params;
    const bool as_node = !config.params.empty() && config.params[0].json_key == "node_privkey";   // the node's own account sends it
    // What was typed is checked by now, the JSON input too: a value of another kind than a command reads stands in a node's answer, or in
    // the file that holds one.
    const auto odd_answer = [&](const json::exception& e) {
        return fail(emit_error, exit_code::INTERNAL, std::string("the node's answer (or the file that holds it) is not the expected JSON: ") + e.what());
    };
    if (c.custom) {
        try { return c.custom(params.values, params); }
        catch (const json::exception& e) { return odd_answer(e); }
        catch (const std::exception& e) { return fail(emit_error, exit_code::USAGE, e.what()); }
    }
    try {
        std::vector<uint8_t> recipient, body; json extra;
        cur_params() = &c.params;
        if (as_node) {
            c.build(params.values, recipient, body, extra);
            return run_node_duty(params, c.tx_type, params.values[0], "node_privkey", body, extra, emit_error, "SUCCESS: " + cmd + " submitted!");
        }
        auto kp = sender_keypair(params.values[0]);
        if (!kp.IsOk()) return fail(emit_error, exit_code::USAGE, kp.GetError().ToString());
        c.build(params.values, recipient, body, extra);
        // The builder's fields in every answer, a refusal too (what it read from the node, or why it left a field empty).
        return run_transaction(params, c.tx_type, kp.Value().public_key, recipient, body, kp.Value(),
                               KeyType::ZBC, extra, emit_error, "SUCCESS: " + cmd + " submitted!", extra);
    } catch (const json::exception& e) { return odd_answer(e);
    } catch (const std::exception& e) { return fail(emit_error, exit_code::USAGE, e.what()); }
}
