// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#pragma once

#include <string>
#include <vector>
#include <map>
#include <memory>
#include <cstdint>
#include "zoobc/common/result.h"
#include "zoobc/crypto/node_key.h"

namespace zoobc {
namespace config {

/**
 * Node configuration structure
 */
struct NodeConfig {
    // [node] section
    std::string listen_address;        // Address to bind to (e.g., "0.0.0.0:8001")
    std::string advertise_address;     // Address to advertise to peers (e.g., "1.2.3.4:8001", defaults to listen_address)

    // Node identity (REQUIRED for all nodes)
    std::shared_ptr<const crypto::NodeSigningKey> node_key;   // the key with its type (zoobc/crypto/node_key_text.h)
    std::shared_ptr<const crypto::NodeSigningKey> node_next_key;   // node_next_private_key: the node's other key while it changes its key (core/node_keys.h); usually none
    std::string node_owner_address;             // ZBC_xxx address of the node owner (can send commands to this node)

    // [network] section
    std::vector<std::string> seed_peers;  // Format: host:port
    int seed_api_port;  // API port used when querying seed peers (default: 8080)
    bool p2p_enabled;  // Enable P2P networking (set to false to run in standalone mode)
    // Ask the home router to map the P2P port (UPnP, else NAT-PMP). OFF unless node.conf sets it (ARCR70 L3; the owner's
    // decision: "a setting in the node config file"); the installer's home-router question writes true.
    bool upnp_enabled;
    // [network] upnp_lease_seconds: the lease asked of the router (default 3,600, 120 to 86,400); the mapping is made again at
    // half the lifetime the router grants.
    uint32_t upnp_lease_seconds = 3600;
    bool require_bidirectional;  // Require proven inbound connectivity (UPnP)
    // 0.6.0: the node's public address. public_ip (IPv4) is advertised as stated and nothing is looked up;
    // discover_public_ip = false looks nothing up either (no ipinfo.io / api.ipify.org / checkip.amazonaws.com,
    // no seed node) and advertises advertise_address as written. Default: discover, as before.
    std::string public_ip;
    bool discover_public_ip = true;

    // [api] section
    bool api_enabled;
    std::string api_host;
    int api_port;
    // The port this API is reached at from outside when a forward maps another number to api_port (0 = not set): the
    // identity proof is then signed for the node's own addresses with this port only (api_server.cpp
    // IdentityAuthorityRefusal); without it, for its interface addresses with api_port.
    int api_advertise_port;
    // API admission (forum topics 281 and 354). trusted_proxies: peers whose X-Real-IP /
    // X-Forwarded-For name the real client (the gateway on this box); every other peer is keyed
    // by its own address and its forwarding headers are ignored. Limits are per client; 0 = off.
    std::vector<std::string> api_trusted_proxies;
    int api_write_requests_per_minute;     // POST/PUT/DELETE (default 300)
    int api_read_requests_per_minute;      // GET (default 0 = not limited)
    int api_auth_failure_lockout_threshold; // failed signed auths in 5 min before lockout (default 20)
    int api_auth_failure_lockout_seconds;   // default 300
    // Slow connections (security review 2026-11-07, F1): open connections per client address (a global
    // IPv6 client by its /64; trusted_proxies exempt; 0 = no cap), and the total time a request may take to
    // send its line and headers, then its body.
    int api_max_connections_per_ip;         // default 16
    int api_header_timeout_seconds;         // default 10 (1..600)
    int api_body_timeout_seconds;           // default 30 (1..600)
    bool registry_allow_private_hosts;      // private chain on a LAN: admit loopback/RFC1918 registry URLs (default false)

    // [rpc] section — wallet RPC adapters embedded in the node core (auto-on for every node).
    bool eth_rpc_enabled;        // MetaMask Ethereum JSON-RPC (default: true)
    std::string eth_rpc_host;    // default 127.0.0.1 — the adapter forwards unmetered writes to the node; widen deliberately (forum #381/#443)
    int eth_rpc_port;            // default 8545
    uint64_t eth_rpc_chain_id;   // 0 = derive from the genesis hash (883 on testnet); see rpc_defaults.h
    // The Bitcoin-style RPC adapter was removed in 0.6.3 (it could not send a transaction); its btc_rpc_* keys are
    // read only to tell the operator they are ignored. The names of those found, or empty.
    std::string removed_rpc_keys;

    // [database] section
    std::string db_path;
    bool statement_cache;    // statement_cache: keep compiled statements per connection (default true; false = compile
                             // each statement for its call, as before 0.6.5; ZOOBC_STMT_CACHE=0 does the same)
    std::string db_backend;  // sqlite (default), mysql (archival scaffolding)
    std::string mysql_host;
    int mysql_port;
    std::string mysql_database;
    std::string mysql_user;
    std::string mysql_password;

    // [logging] section
    std::string log_path;
    std::string log_level;  // debug, info, warning, error
    uint64_t max_log_file_size;  // Maximum log file size in bytes before rotation (0 = no limit)

    // [storage] section — decentralized storage data plane (Phase 6a): this node stores/serves/rotates
    // content-addressed pieces for its deterministic assignment. ON by default (SP12, 0.5.8): holding its
    // share of the snapshot archive is a duty of a registry seat, and the decentralised storage keeps every
    // snapshot only if the registered nodes hold their shares. `enabled = false` still switches it off: the
    // node then holds nothing, proves nothing and earns none of the archive's reward (no other penalty).
    bool storage_enabled = true;
    // [storage] keep_extra_mb (D169): the most MiB of archive pieces this node keeps beyond those it must hold (pieces it
    // held before the registry moved, which serve the network's refills); 0 = no limit but the free-disk floor.
    uint64_t storage_keep_extra_mb = 0;
    // [storage] keep_whole_archive (second reading, L3): also fetch and keep every other piece of every archived snapshot,
    // while the disk is above its floor (and within keep_extra_mb when set). Off by default.
    bool storage_keep_whole_archive = false;

    // [archival] section
    bool archival_node;               // Enable archival node mode (explorer / stable API endpoint)
    // Keep ALL blocks and transactions locally — never prune below snapshot N-1.
    // Pruning is LOCAL storage policy, not consensus: a node that keeps more is not divergent, it is
    // simply a node with more history. This exists so a fleet can retain full history WITHOUT
    // depending on archival nodes, until decentralized payload retention (funded longevity + the
    // possession proofs that enforce it) is built. Costs disk, nothing else.
    bool keep_all_history;
    // Self-heal a permanently wedged node by discarding the local chain and re-syncing from the
    // network. Default FALSE: detection is safe to run everywhere, but the WIPE has fleet-wide
    // blast radius if the detector ever misfires, so it is opt-in until the detector has been
    // observed on a live fleet. See wedge_detector.h.
    bool auto_resync;
    std::string public_api_url;       // Public URL for API clients (e.g., https://node.example.com)
    std::string public_api_hostname;  // Public hostname (optional; informational)
    // Node-side supervisor gate for the archival API child (mirrors the [bridge] gate). When
    // archival_node=true and the data dir has >= archive_min_disk_gb free, the node spawns and
    // supervises zoobc-archival-api as a child; too small -> logged + node runs normally.
    int64_t archive_min_disk_gb;      // min free disk (GB) on the data dir to run archival (default 20)
    std::string archive_binary;       // zoobc-archival-api path ("" = auto: next to the node, then PATH)

    // [bridge] section — the node's part of the foreign-chain (BTC/ETH) bridge. The keeper (zbc-bridge) runs under a
    // system user of its own, as a service of its own, and holds the bridge key; the node holds the node key and opens
    // the bridge door (transaction/bridge_door.h), a unix socket through which that one user hands the node the bridge
    // events to sign (owner decision D118). The keeper's own bridge key lives in its own file (bridge.json `key_file`),
    // never in node.conf.
    bool bridge_enabled;             // default true — open the door when its user exists (and start the child when asked)
    int64_t bridge_min_disk_gb;      // child only: min free disk (GB) on the data dir (default 20)
    int64_t bridge_min_ram_mb;       // child only: min free RAM (MB) (default 512)
    std::string bridge_config_path;  // child only: keeper config path (default ~/.zoobc/bridge.json)
    std::string bridge_binary;       // child only: zbc-bridge path ("" = auto: BridgeSupervisor::LocateBinary)
    bool bridge_child;               // default false — true: the node starts the keeper as its CHILD, under its own user
                                     // (a local test chain; the bridge key is then not separated from the node)
    std::string bridge_door_user;    // the one user the door answers (default zoobc-bridge); with child = true it is
                                     // the node's own user, whatever this says
    std::string bridge_door_path;    // the door's socket ("" = <data dir>/bridge-door.sock)

    // [notifications] section — optional asynchronous claim e-mail.
    std::string smtp_host;
    int smtp_port = 25;
    std::string smtp_tls = "off";
    std::string smtp_user;
    std::string smtp_password;
    std::string smtp_from;
    std::vector<std::string> notify_email;

    // [desktop] section — ZooBC Desktop served to this node's owner on 127.0.0.1 (desktop/desktop_listener.h). Off by
    // default (the owner decides, QUESTIONS); enabled = true turns on the listener and its release check together.
    bool desktop_enabled = false;
    std::string desktop_address = "127.0.0.1";   // 127.0.0.1 or localhost only: anything else is refused at start
    int desktop_port = 8420;
    std::string desktop_folder;                  // "" = <data dir>/desktop: the unpacked versions and state.json
    std::string desktop_shipped_zip;             // "" = desktop/ZooBC-Desktop-v<shipped>.zip next to the node binary
    std::vector<std::string> desktop_mirrors = {"https://zoobc.app/download/{file}"};   // "{file}" = the zip's name
    std::string desktop_ca_file;                 // "" = the system's certificates
    int desktop_check_minutes = 60;              // 1..1440

    // [sources] section — the fetcher of the outside sources (rule outside_sources, services/source_fetcher.h). On by
    // default on a registry node (D151: every registry node fetches); fetch = false switches it off (this node abstains).
    // test_route = <host>=<ip>:<port> and test_ca_file = <pem> are for a test chain only.
    bool sources_fetch = true;
    std::string sources_test_route;
    std::string sources_test_ca_file;

    // Defaults
    NodeConfig()
        : listen_address("0.0.0.0:8001"),
          seed_api_port(8080),
          p2p_enabled(true),
          upnp_enabled(false),
          require_bidirectional(false),
          api_enabled(true),
          api_host("0.0.0.0"),
          api_port(8080),
          api_advertise_port(0),
          api_trusted_proxies({"127.0.0.0/8", "::1"}),
          api_write_requests_per_minute(300),
          api_read_requests_per_minute(0),
          api_auth_failure_lockout_threshold(20),
          api_auth_failure_lockout_seconds(300),
          api_max_connections_per_ip(16),
          api_header_timeout_seconds(10),
          api_body_timeout_seconds(30),
          registry_allow_private_hosts(false),
          eth_rpc_enabled(true),
          eth_rpc_host("127.0.0.1"),
          eth_rpc_port(8545),
          eth_rpc_chain_id(0),
          removed_rpc_keys(),
          db_path("~/.zoobc/node.db"),
          statement_cache(true),
          db_backend("sqlite"),
          mysql_host("127.0.0.1"),
          mysql_port(3306),
          log_path("~/.zoobc/logs/node.log"),
          log_level("info"),
          max_log_file_size(50 * 1024 * 1024),  // 50MB default
          archival_node(false),
          keep_all_history(false),
          auto_resync(true),   // 0.5.8 (review item 11 F2): a wedged node rebuilds itself from the spine-anchored snapshots
          public_api_url(""),
          public_api_hostname(""),
          archive_min_disk_gb(20),
          archive_binary(""),
          bridge_enabled(true),
          bridge_min_disk_gb(20),
          bridge_min_ram_mb(512),
          bridge_config_path("~/.zoobc/bridge.json"),
          bridge_binary(""),
          bridge_child(false),
          bridge_door_user("zoobc-bridge"),
          bridge_door_path("") {}
};

// Where the node takes its public address from at start (main.cpp): a stated public_ip, a lookup (external
// services first, then the seed nodes), or nowhere (discover_public_ip = false and no public_ip).
enum class PublicIpSource { Configured, Discover, None };
inline PublicIpSource PublicIpSourceOf(const NodeConfig& c) {
    if (!c.public_ip.empty()) return PublicIpSource::Configured;
    return c.discover_public_ip ? PublicIpSource::Discover : PublicIpSource::None;
}

/**
 * Configuration file parser (INI format)
 */
class ConfigParser {
public:
    /**
     * Load configuration from file
     * @param config_path Path to config file (e.g., ~/.zoobc/node.conf)
     * @return Parsed configuration
     */
    static Result<NodeConfig> LoadFromFile(const std::string& config_path);

    // The node key of a node.conf, or of a key file (one line, the key text: zoobc/crypto/node_key_text.h). Mode 0600 as below.
    static Result<crypto::NodeSigningKey> LoadNodeKey(const std::string& path);
    // A new key in a new key file, mode 0600. A file that exists is never touched.
    static Result<crypto::NodeSigningKey> NewNodeKeyFile(crypto::NodeKeyType type, const std::string& path);

    // 20 F4 (mode): node.conf can hold the node private key and SMTP password in plaintext, so any
    // local user, backup or log collector could hold them. The installer now writes 0600;
    // the daemon fixes a wider mode itself when it owns the file (and says so once) and refuses to
    // start only when it cannot. Error names the mode and the one-line fix.
    static Result<void> RequirePrivateMode(const std::string& config_path);
    static Result<void> RequirePrivateModeForSecrets(const NodeConfig& config, const std::string& config_path);
    // The daemon's own requirement: a [node] section with the key pair and the owner (LoadFromFile also loads files
    // without [node], which the tests and tools use for other sections).
    static Result<void> RequireNodeIdentity(const NodeConfig& config);

    /**
     * Expand home directory in path (~/ -> /home/user/)
     */
    static std::string ExpandPath(const std::string& path);

private:
    /**
     * Parse INI file into sections and key-value pairs
     */
    static Result<std::map<std::string, std::map<std::string, std::string>>>
    ParseIniFile(const std::string& config_path);

    /**
     * Convert hex string to bytes
     */
    static std::vector<uint8_t> HexToBytes(const std::string& hex);

    /**
     * Trim whitespace from string
     */
    static std::string Trim(const std::string& str);
};

}  // namespace config
}  // namespace zoobc
