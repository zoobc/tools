// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#include <iostream>
#include <iomanip>
#include <sstream>
#include <vector>
#include <string>
#include <cstring>
#include <cstdlib>
#include <fstream>
#include <sys/stat.h>
#include <unistd.h>
#include <termios.h>
#include "zoobc/crypto/quantum_account.h"
#include "zoobc/crypto/slip10.h"
#include "zoobc/crypto/signature.h"
#include "zoobc/crypto/node_key.h"
#include "gen_common.h"
#include "zoobc/common/no_core_dump.h"
#include "zoobc/tools/typed_keys.h"

// zbc-wallet-gen — HD wallet (SLIP-10 + BIP-39) address generator.
// Wallet accounts at m/44'/883'/N' (the wallet's own path). Node keys (--node) on the role branch of docs/KEY_PATHS.md,
// m/883'/<chain>'/1'/(n-1)', which no wallet derives: a node key made from a wallet's phrase is never one of its accounts.
// The old --node path (the wallet's account path: with --account 0 the node key WAS the owner's key) only behind
// --legacy-account-path, with a warning.
// Shared I/O standard (gen_common.h): JSON by default, human-readable in a terminal, -v forces human,
// --json forces JSON, --help/-h prints help.

using namespace zoobc;
using namespace zoobc::crypto;

static std::string to_hex(const std::vector<uint8_t>& data) {
    std::stringstream ss;
    for (uint8_t b : data) ss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(b);
    return ss.str();
}

// One line from standard input, without echo when it is a terminal: a phrase or passphrase on the command line sits in
// the process list and the shell history for as long as either lives.
static std::string read_secret_line(const char* what) {
    const bool tty = isatty(STDIN_FILENO);
    termios old_t{};
    if (tty) {
        std::cerr << what << ": " << std::flush;
        if (tcgetattr(STDIN_FILENO, &old_t) == 0) { termios t = old_t; t.c_lflag &= ~static_cast<tcflag_t>(ECHO); tcsetattr(STDIN_FILENO, TCSANOW, &t); }
    }
    std::string line;
    std::getline(std::cin, line);
    if (tty) { tcsetattr(STDIN_FILENO, TCSANOW, &old_t); std::cerr << "\n"; }
    if (!line.empty() && line.back() == '\r') line.pop_back();
    return line;
}

static bool read_file_line(const std::string& path, std::string& out) {
    // A file holding a phrase or a passphrase is read only when no other user can read it (chmod 600).
    struct stat st{};
    if (::stat(path.c_str(), &st) != 0 || (st.st_mode & 077)) return false;
    std::ifstream f(path);
    if (!f) return false;
    std::getline(f, out);
    if (!out.empty() && out.back() == '\r') out.pop_back();
    return true;
}
static bool whole(const std::string& s, long long lo, long long hi, long long& v) {
    if (s.empty() || s.size() > 12 || s.find_first_not_of("0123456789") != std::string::npos) return false;
    v = std::stoll(s);
    return v >= lo && v <= hi;
}

// The chain numbers of docs/KEY_PATHS.md (the same table as installer/release/keys-core.js and tools/published-keys.py;
// tests/key_paths_tables_test.py checks they agree). A number once given is never given again.
struct KeyPathChain { const char* id; uint32_t code; };
static const KeyPathChain kKeyPathChains[] = {
    {"zoobc-main", 1}, {"zoobc-test", 2}, {"zoobc-dev", 3}, {"zoobc-local", 4},
};
static constexpr uint32_t kRolePurpose = 883, kRoleNode = 1, kMaxNodeNumber = 10;

static void print_usage(const char* prog) {
    std::cerr << "Usage: " << prog << " [--mnemonic - | --mnemonic-file PATH | --random] [OPTIONS]\n"
              << "  HD wallet (SLIP-10 + BIP-39). Default output JSON; human in a terminal.\n"
              << "Options:\n"
              << "  --mnemonic -         Read an existing BIP-39 phrase from standard input (no echo at a terminal)\n"
              << "  --mnemonic-file P    Read it from the first line of file P (only its owner may read it: chmod 600)\n"
              << "  --mnemonic \"WORDS\"   The phrase on the command line (visible to every process; for tests)\n"
              << "                       A phrase is lower case, single spaces, words of the BIP-39 English list\n"
              << "                       with a valid checksum; any other spelling is refused (exit 2)\n"
              << "  --random             Generate from a new random 24-word mnemonic\n"
              << "  --password -         Read the optional BIP-39 passphrase from standard input\n"
              << "  --password-file P    Read it from the first line of file P\n"
              << "  --password \"PASS\"    The passphrase on the command line (visible to every process)\n"
              << "  ZBC_MNEMONIC, ZBC_PASSPHRASE  read when no phrase / passphrase is given\n"
              << "  --account N          First account index (default 0, at most 2147483647)\n"
              << "  --count N            Number of addresses (default 1, max 100)\n"
              << "  --quantum            Quantum accounts (ZBQ_, sign with Ed25519 and ML-DSA-44; since 0.7.3) instead of ZBC_\n"
              << "                       accounts: account N of the same words, at m/44'/883'/N'/18'; zbc-send --quantum\n"
              << "  --node --chain ID    Node keys (ZNK_) of that chain on its role branch,\n"
              << "                       m/883'/<chain>'/1'/(n-1)', the same keys the offline keys page makes;\n"
              << "                       ID: zoobc-main, zoobc-test, zoobc-dev, zoobc-local\n"
              << "  --number n           With --node: the first node number (1-10, default 1); --count: how many\n"
              << "  --legacy-account-path  With --node: the OLD path m/44'/883'/N' (--account N), which is the wallet's\n"
              << "                       account path: such a node key IS a wallet account. Only to re-make an old key.\n"
              << "  -v/--verbose | --json | --help/-h\n";
}

int main(int argc, char* argv[]) {
    zoobc::ForbidCoreDumps();
    zoobc::tools::note_typed_and_guard_stderr(argc, argv);
    auto mode = zbctool::parse_mode(argc, argv);
    std::string mnemonic, password;
    uint32_t start_account = 0;
    int count = 1;
    bool is_node = false, is_quantum = false, use_random = false, legacy_path = false, account_given = false, number_given = false;
    std::string chain_id;
    long long first_number = 1;

    bool mnemonic_stdin = false, password_stdin = false;
    std::string mnemonic_file, password_file;
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (zbctool::is_mode_flag(arg)) continue;
        for (const char* v : {"--mnemonic", "--mnemonic-file", "--password", "--password-file", "--account", "--chain", "--number", "--count"})
            if (arg == v && i + 1 >= argc) return zbctool::refuse_missing_value(argv[0], arg);
        if (arg == "--mnemonic" && i + 1 < argc) { mnemonic = argv[++i]; mnemonic_stdin = (mnemonic == "-"); }
        else if (arg == "--mnemonic-file" && i + 1 < argc) mnemonic_file = argv[++i];
        else if (arg == "--password" && i + 1 < argc) { password = argv[++i]; password_stdin = (password == "-"); }
        else if (arg == "--password-file" && i + 1 < argc) password_file = argv[++i];
        else if (arg == "--account" && i + 1 < argc) {
            long long v = 0;
            if (!whole(argv[++i], 0, 0x7FFFFFFF, v)) { std::cerr << "Error: --account must be a whole number 0 .. 2147483647\n"; return zbctool::kExitUsage; }
            start_account = static_cast<uint32_t>(v); account_given = true;
        }
        else if (arg == "--chain" && i + 1 < argc) chain_id = argv[++i];
        else if (arg == "--number" && i + 1 < argc) {
            if (!whole(argv[++i], 1, kMaxNodeNumber, first_number)) { std::cerr << "Error: --number must be a whole number 1 .. " << kMaxNodeNumber << "\n"; return zbctool::kExitUsage; }
            number_given = true;
        }
        else if (arg == "--legacy-account-path") legacy_path = true;
        else if (arg == "--count" && i + 1 < argc) {
            long long v = 0;
            if (!whole(argv[++i], 1, 100, v)) { std::cerr << "Error: count must be between 1 and 100\n"; return zbctool::kExitUsage; }
            count = static_cast<int>(v);
        }
        else if (arg == "--node") is_node = true;
        else if (arg == "--quantum") is_quantum = true;
        else if (arg == "--random") use_random = true;
        else return zbctool::refuse_option(argv[0], arg);   // one line, before anything is read or made
    }
    if (mode.help) { print_usage(argv[0]); return 0; }
    if (mnemonic.empty() && !use_random) if (const char* e = std::getenv("ZBC_MNEMONIC"); e && *e) mnemonic = e;
    if (password.empty()) if (const char* e = std::getenv("ZBC_PASSPHRASE"); e && *e) password = e;
    if (!mnemonic.empty() && use_random) { std::cerr << "Error: --random makes a new mnemonic: give it or a mnemonic, not both\n"; return zbctool::kExitUsage; }
    uint32_t chain_code = 0;
    if (!chain_id.empty()) {
        for (const auto& c : kKeyPathChains) if (chain_id == c.id) chain_code = c.code;
        if (!chain_code) { std::cerr << "Error: unknown --chain " << zoobc::tools::without_typed_keys(chain_id) << " (zoobc-main, zoobc-test, zoobc-dev, zoobc-local)\n"; return zbctool::kExitUsage; }
    }
    if (!is_node && (!chain_id.empty() || number_given || legacy_path)) {
        std::cerr << "Error: --chain, --number and --legacy-account-path are for --node (a wallet account is the same on every chain)\n"; return zbctool::kExitUsage;
    }
    if (is_node && is_quantum) { std::cerr << "Error: --quantum makes accounts, --node makes node keys: give one of the two\n"; return zbctool::kExitUsage; }
    const bool role_branch = is_node && !legacy_path;
    if (role_branch) {
        if (chain_code == 0) {
            std::cerr << "Error: --node needs --chain <id>: node keys are per chain, on m/883'/<chain>'/1'/(n-1)'.\n"
                      << "       The old path m/44'/883'/N' is the wallet's ACCOUNT path (that node key is a wallet account);\n"
                      << "       only to re-make such an old key: --node --legacy-account-path --account N\n";
            return zbctool::kExitUsage;
        }
        if (account_given) { std::cerr << "Error: with --node --chain, name the node with --number n (1-" << kMaxNodeNumber << "), not --account\n"; return zbctool::kExitUsage; }
        if (first_number + count - 1 > kMaxNodeNumber) { std::cerr << "Error: --number + --count passes node " << kMaxNodeNumber << "\n"; return zbctool::kExitUsage; }
        // A BIP-39 passphrase changes every key: node keys made with one are not the keys the offline keys page makes from
        // the same words (it takes none, as the wallet takes none). One left in the environment would do it unseen.
        if (!password.empty() || !password_file.empty()) {
            std::cerr << "Error: --node --chain takes no passphrase (" << (std::getenv("ZBC_PASSPHRASE") && *std::getenv("ZBC_PASSPHRASE") && password != "-" ? "ZBC_PASSPHRASE is set" : "--password given")
                      << "): with one, these node keys would not be the keys the offline keys page and the wallet make from the\n"
                      << "       same words. Unset ZBC_PASSPHRASE (or drop --password) and run again.\n";
            return zbctool::kExitUsage;
        }
    }
    if (is_node && legacy_path) {
        if (!chain_id.empty()) { std::cerr << "Error: --legacy-account-path takes no --chain: the old path has no chain\n"; return zbctool::kExitUsage; }
        std::cerr << "WARNING: --legacy-account-path: m/44'/883'/N' is the wallet's ACCOUNT path. A node key made here IS wallet\n"
                  << "         account N of this phrase (with --account 0, the owner's own key). Use it only to re-make an old key;\n"
                  << "         new node keys: --node --chain <id>.\n";
    }
    if (static_cast<long long>(start_account) + count - 1 > 0x7FFFFFFF) { std::cerr << "Error: --account + --count passes the last account index (2147483647)\n"; return zbctool::kExitUsage; }

    if (!mnemonic_file.empty() && !read_file_line(mnemonic_file, mnemonic)) {
        std::cerr << "Error: cannot read the phrase from " << mnemonic_file << "\n"; return zbctool::kExitUsage;
    }
    if (!password_file.empty() && !read_file_line(password_file, password)) {
        std::cerr << "Error: cannot read the passphrase from " << password_file << "\n"; return zbctool::kExitUsage;
    }
    if (mnemonic_stdin) mnemonic = read_secret_line("Recovery phrase");
    if (password_stdin) password = read_secret_line("Passphrase");
    if (mnemonic.empty() && !use_random) { std::cerr << "Error: provide --mnemonic or --random\n"; return zbctool::kExitUsage; }
    if (!use_random) {
        // The seed is made from the phrase exactly as written, so a phrase in any other spelling, a word out of the
        // list or a wrong word would give another wallet without a word of warning: refused.
        auto checked = BIP39::CheckMnemonic(mnemonic);
        if (checked.IsErr()) { std::cerr << "Error: invalid recovery phrase: " << checked.GetError().message << "\n"; return zbctool::kExitUsage; }
    }
    if (count < 1 || count > 100) { std::cerr << "Error: count must be between 1 and 100\n"; return zbctool::kExitUsage; }

    if (use_random) {
        auto m = BIP39::GenerateMnemonic(24);
        if (!m.IsOk()) { std::cerr << "Error generating mnemonic: " << m.GetError().ToString() << "\n"; return 1; }
        mnemonic = m.Value();
    }

    auto seed_result = BIP39::MnemonicToSeed(mnemonic, password);
    if (!seed_result.IsOk()) { std::cerr << "Error: mnemonic->seed: " << seed_result.GetError().ToString() << "\n"; return 1; }
    auto seed = seed_result.Value();

    const std::string prefix = is_node ? "ZNK" : "ZBC";
    struct Acct { uint32_t index; std::string path, address, pub, priv; long long number = 0; std::string typed; };
    std::vector<Acct> accts;
    for (int i = 0; i < count; ++i) {
        // the role branch: node n of the chain at m/883'/<chain>'/1'/(n-1)'; else the wallet's account path m/44'/883'/N'
        const long long number = role_branch ? first_number + i : 0;
        const uint32_t idx = role_branch ? static_cast<uint32_t>(number - 1) : start_account + i;
        const std::string path = role_branch
            ? "m/" + std::to_string(kRolePurpose) + "'/" + std::to_string(chain_code) + "'/" + std::to_string(kRoleNode) + "'/" + std::to_string(idx) + "'"
            : "m/44'/883'/" + std::to_string(idx) + "'" + (is_quantum ? "/18'" : "");
        auto kr = role_branch || is_quantum ? SLIP10::DeriveForPath(path, seed) : SLIP10::DeriveZoobcAccount(idx, seed);
        if (!kr.IsOk()) { std::cerr << "Error deriving " << path << ": " << kr.GetError().ToString() << "\n"; return 1; }
        auto key = kr.Value();
        auto pub = key.GetPublicKey();
        // a node is named by its key hash (0.7.2): its ZNK_ text is the hash's, and the genesis states the typed key
        std::string typed;
        std::vector<uint8_t> named = pub;
        if (is_node) {
            auto node_key = zoobc::crypto::NodePublicKey::FromParts(static_cast<uint8_t>(zoobc::crypto::NodeKeyType::Ed25519), pub);
            if (!node_key.IsOk()) { std::cerr << "Error: " << path << ": " << node_key.GetError().ToString() << "\n"; return 1; }
            named.assign(node_key.Value().Hash().begin(), node_key.Value().Hash().end());
            typed = to_hex(node_key.Value().Typed());
        }
        std::string addr = is_quantum ? std::string() : ZoobcAddress::Encode(named, prefix);
        if (is_quantum) {   // one secret at the path, two keys (include/zoobc/crypto/quantum_account.h)
            auto q = zoobc::crypto::quantum_account::Key::FromSeed(seed, idx);
            if (!q.IsOk()) { std::cerr << "Error: " << path << ": " << q.GetError().ToString() << "\n"; return 1; }
            pub = q.Value().PublicKeys();
            addr = zoobc::crypto::quantum_account::AddressText(q.Value().Address());
        }
        if (addr.empty()) { std::cerr << "Error encoding address for " << path << "\n"; return 1; }
        std::vector<uint8_t> seed_32(key.key.begin(), key.key.end());
        accts.push_back({idx, path, addr, to_hex(pub), to_hex(seed_32), number, typed});
    }

    if (!mode.verbose) {
        std::cout << "{\"type\":\"" << (is_node ? "node" : is_quantum ? "quantum" : "wallet") << "\"";
        if (role_branch) std::cout << ",\"chain\":\"" << chain_id << "\"";
        if (use_random) std::cout << ",\"mnemonic\":\"" << mnemonic << "\"";
        std::cout << ",\"accounts\":[";
        for (size_t i = 0; i < accts.size(); ++i)
            std::cout << (i ? "," : "") << "{\"account\":" << accts[i].index
                      << (role_branch ? ",\"number\":" + std::to_string(accts[i].number) : std::string()) << ",\"path\":\"" << accts[i].path
                      << "\",\"address\":\"" << accts[i].address << "\",\"public_key\":\"" << accts[i].pub
                      << (is_node ? "\",\"key_type\":\"ed25519\",\"typed_public_key\":\"" + accts[i].typed : std::string())
                      << "\",\"private_key\":\"" << accts[i].priv << "\"}";
        std::cout << "]}\n";
        return 0;
    }

    if (use_random) {
        std::cout << "New BIP-39 mnemonic (24 words) — BACK THIS UP:\n"
                  << "==============================================\n" << mnemonic
                  << "\n==============================================\n\n";
    }
    std::cout << "ZooBC " << (is_node ? "Node" : is_quantum ? "Quantum" : "Wallet") << " HD Addresses\n=========================\n\n";
    for (size_t i = 0; i < accts.size(); ++i) {
        if (accts.size() > 1) { if (role_branch) std::cout << "Node " << accts[i].number << ":\n"; else std::cout << "Account " << accts[i].index << ":\n"; }
        std::cout << "Path:        " << accts[i].path << "\nAddress:     " << accts[i].address
                  << "\nPublic Key:  " << (is_node ? accts[i].typed + " (typed: 01, then the Ed25519 key)" : is_quantum ? std::string("Ed25519 ") + accts[i].pub.substr(0, 64) + " and ML-DSA-44 (1,312 bytes: --json)" : accts[i].pub) << "\nPrivate Key: " << accts[i].priv << "\n";
        if (accts.size() > 1 && i < accts.size() - 1) std::cout << "---\n";
    }
    if (role_branch) std::cout << "\n  - Node keys of " << chain_id << " on m/883'/" << chain_code << "'/1'/(n-1)'. Keep the mnemonic + keys SECRET.\n";
    else std::cout << "\n  - Derivation path m/44'/883'/N' (ZooBC coin type 883). Keep the mnemonic + keys SECRET.\n";
    return 0;
}
