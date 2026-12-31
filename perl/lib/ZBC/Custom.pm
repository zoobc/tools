# SPDX-License-Identifier: MIT
# Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
package ZBC::Custom;
# The hand-written parts the descriptions mark computed or custom (spec/transactions/README.md).
use strict; use warnings;
use Exporter 'import';
use ZBC::SHA3 ();
use ZBC::Ed25519 ();
use ZBC::Address qw(parse_account parse_address encode_zbc_address);
use ZBC::Body qw(parse_integer split_list encode_field len8 len16);
use ZBC::Encoding qw(is_hex from_hex to_hex);
use ZBC::Error;
use ZBC::ExitCode qw(usage VERIFY_FAILED);
use ZBC::Keys qw(key_pair);
use ZBC::NodeKeys qw(typed_node_fields typed_node_layout);
use ZBC::Transaction qw(SEND_ZBC u32 u64 unsigned_bytes signing_digest);

our @EXPORT_OK = qw(proof_of_ownership compute_fields multisig_address custom_body claim_notice NODE_CLAIM_DELAY_BLOCKS
                    registry_key_proof_kind registry_key_proof_message multisig_participant_digest
                    stored_file_manifest_root stored_file_owner_root SMITHING_PERIOD);
our %EXPORT_TAGS = (all => \@EXPORT_OK);

use constant { SMITHING_PERIOD => 15,              # seconds a block
               STORED_PIECE_SIZE => 1 << 20,       # rule stored_file_size_bound: every piece of a stored file is 1 MiB, the last may be shorter
               STORE_FILE_MAX_PIECES => 100000, STORE_FILE_MAX_ALLOW => 16 };


# owner address (36) || block hash (32) || height u32le, then the NODE key's signature over those 72 bytes (signing.md
# section 6): the node consents to being owned by that account, and the chain verifies with the node's public key.
sub proof_of_ownership {
    my ($owner, $block_hash, $height, $node) = @_;
    die "proof of ownership is signed by the node key\n" unless $node;
    my $msg = $owner->account_bytes . $block_hash . u32($height);
    return $msg . ZBC::Ed25519::sign($msg, $node->seed);
}

# How long another account's claim on a node waits for the owner (node rule claim_notifies_owner), when the node does not say.
use constant NODE_CLAIM_DELAY_BLOCKS => 40320;

sub _grouped { my ($n) = @_; 1 while $n =~ s/\A([0-9]+)([0-9]{3})/$1,$2/; return $n; }

# (recipient, message) of a claim-node transaction: the node's registered owner and the notice it is sent. $registry is
# the reply of GET /api/v1/nodes (decoded), $claimer the claiming account (36 typed bytes), $delay_blocks the chain's wait
# (node_claim_delay_blocks of GET /api/v1/blockchain/fee-params; 40320 when the node does not say). The recipient is the
# owner account the registry lists for the node key. When the claimer is someone else, the message is "Claim on your node
# <node key hex>. It executes D blocks after the block that carries this claim, unless you remove the node with your owner
# key." with D written 40,320; the owner's own claim carries none. Dies when the node key is not in the registry, has no
# owner, or the reply cannot be read. On a chain with typed node keys pass the node's key hash as $node_public_key.
sub claim_notice {
    my ($registry, $node_public_key, $claimer, $delay_blocks) = @_;
    $delay_blocks //= NODE_CLAIM_DELAY_BLOCKS;
    die "Cannot read the registered node owner: the reply is not a JSON object\n" unless ref $registry eq 'HASH';
    my $nodes = $registry->{nodes} || [];
    die "Cannot read the registered node owner: nodes is not a list\n" unless ref $nodes eq 'ARRAY';
    my $wanted = to_hex($node_public_key);
    for my $node (@$nodes) {
        die "Cannot read the registered node owner: a node is not a JSON object\n" unless ref $node eq 'HASH';
        my $key = $node->{node_public_key} // '';
        next if ref $key || $key ne $wanted;
        my $owner = $node->{account_address} // '';
        die "Cannot read the registered node owner: account_address is not hex\n" if ref $owner || !is_hex($owner);
        my $recipient = from_hex($owner);
        return ($recipient, '') if $recipient eq $claimer;
        die "The registered node has no owner account\n" if $recipient eq '';
        return ($recipient, sprintf("Claim on your node %s. It executes %s blocks after the block that carries this claim, unless you remove "
                                    . "the node with your owner key.", $wanted, _grouped("$delay_blocks")));
    }
    die "The node key is not in the node's registry\n";
}

# The commands whose body ends with the registered key's proof (rule registry_key_proof_of_possession): what the key is,
# and the tag it signs under.
my %REGISTRY_KEY_PROOF = ('register-gateway' => ['gateway', 'ZBC-REGISTER-GATEWAY'], 'register-relay' => ['relay', 'ZBC-REGISTER-RELAY']);
sub registry_key_proof_kind { my ($command) = @_; return @{ $REGISTRY_KEY_PROOF{$command} // [] }; }

# What the registered key signs in a RegisterGateway or RegisterRelay: tag || genesis hash || sender account || the body
# before the proof.
sub registry_key_proof_message {
    my ($tag, $genesis_hash, $sender_account, $body) = @_;
    die "the key proof binds the chain's genesis hash (32 bytes)\n" unless length($genesis_hash) == 32;
    return $tag . $genesis_hash . $sender_account . $body;
}

# The 64 bytes a RegisterGateway or RegisterRelay body ends with: signed here by the registered key, or given and checked.
sub _registry_key_proof {
    my ($spec, $params, $sender, $computed, $ctx) = @_;
    my ($what, $tag) = registry_key_proof_kind($spec->{command});
    my ($key_text, $given) = ($params->{"${what}_privkey"} // '', $params->{key_proof} // '');
    die usage("the $what key signs its registration (rule registry_key_proof_of_possession): give ${what}_privkey or the key_proof it made, one of the two")
        if !!length($key_text) == !!length($given);
    die usage("the $what key's proof binds the chain's genesis hash: name the chain (--genesis <hex>, or a node), not v1")
        unless $ctx && $ctx->version == 2 && length($ctx->genesis_hash) == 32;
    my $before = join '', map { encode_field($_, $params, $sender, {}, $computed) } grep { $_->{name} ne 'key_proof' } @{ $spec->{body} };
    my $message = registry_key_proof_message($tag, $ctx->genesis_hash, $sender->account_bytes, $before);
    my $registered = substr $before, 0, 32;
    if (length $key_text) {
        die usage("${what}_privkey must be 64 hex characters (a 32-byte private key)") unless is_hex($key_text, 64);
        my $kp = key_pair($key_text);
        die usage("${what}_privkey is not the private key of the $what key named; nothing was signed") unless $kp->public_key eq $registered;
        return ZBC::Ed25519::sign($message, $kp->seed);
    }
    die usage("key_proof must be the 64-byte proof as 128 hex characters") unless is_hex($given, 128);
    my $proof = from_hex($given);
    die ZBC::Error->new(VERIFY_FAILED, "the key proof was not made by the $what key for this registration (this sender, this chain, this key, domain and url); nothing was signed")
        unless ZBC::Ed25519::verify($message, $proof, $registered);
    return $proof;
}

# `ctx` (the ZBC::SigningContext) is needed by register-gateway and register-relay only: their key proof binds the chain.
sub compute_fields {
    my ($spec, $params, $sender, $computed, $reference_block, $ctx) = @_;
    my ($cmd, %extra) = ($spec->{command});
    return typed_node_fields($cmd, $params, $sender, $computed, $reference_block) if typed_node_layout($cmd, $params);
    if ($REGISTRY_KEY_PROOF{$cmd}) {
        $computed->{key_proof} = _registry_key_proof($spec, $params, $sender, $computed, $ctx);
        return { key_proof => to_hex($computed->{key_proof}) };
    }
    return _store_file($params, $sender, $computed) if $cmd eq 'store-file';
    if ($cmd eq 'escrow-request') {
        my $expiry = parse_integer(length($params->{expiry} // '') ? $params->{expiry} : '0', 'uint64', 'expiry');
        if ($expiry eq '0') {   # a number of blocks, from the real clock: the request closes at its own block's height + expiry
            my $left = parse_integer($params->{timeout}, 'int64', 'timeout') - time;
            $left = 0 if $left < 0;
            $expiry = int(($left + SMITHING_PERIOD - 1) / SMITHING_PERIOD);
            $expiry = 1 if $expiry < 1;
        }
        $computed->{expiry} = u64($expiry);
        return { expiry_blocks => 0 + $expiry };
    }
    if ($cmd eq 'register-node' || $cmd eq 'update-node' || $cmd eq 'claim-node') {
        die "proof of ownership needs the latest block\n" unless $reference_block;
        die usage("node_privkey must be 64 hex characters (32 bytes)") unless is_hex($params->{node_privkey} // '', 64);
        my $node = key_pair($params->{node_privkey});
        $computed->{proof_of_ownership} = proof_of_ownership($sender, $reference_block->[0], $reference_block->[1], $node);
        $extra{node_znk} = $node->node_address;
        $extra{owner_zbc} = $sender->address;
    } elsif ($cmd eq 'fee-vote-reveal' && $sender->isa('ZBC::NodeKeyPair')) {
        $computed->{voter_signature} = '';   # a chain with typed node keys: the envelope's signature is the voter's
    } elsif ($cmd eq 'fee-vote-reveal') {
        my $info = from_hex($params->{recent_block_hash}) . u32(parse_integer($params->{recent_block_height}, 'uint32', 'recent_block_height'))
                 . u64(parse_integer($params->{fee_vote}, 'int64', 'fee_vote'));
        my $sig = ZBC::Ed25519::sign($info, $sender->seed);
        $computed->{voter_signature} = u32(length $sig) . $sig;
    } elsif ($cmd eq 'gateway-heartbeat') {
        die usage("gateway_privkey is not a valid key") unless is_hex($params->{gateway_privkey} // '', 64);
        my $gw = key_pair($params->{gateway_privkey});
        my $h = parse_integer($params->{reference_height}, 'uint32', 'reference_height');
        my $block_hash = from_hex($params->{reference_block_hash} // '');
        die usage("reference_block_hash must be 32 bytes (64 hex)") unless length($block_hash) == 32;
        $computed->{signature} = ZBC::Ed25519::sign($gw->public_key . u32($h) . $block_hash, $gw->seed);
        @extra{qw(gateway_key reference_height reference_block_hash)} = (to_hex($gw->public_key), 0 + $h, $params->{reference_block_hash});
    }
    return \%extra;
}

# What the upload route returns for a file: SHA3-256(piece_size u32le || total_size u64le || the piece ids).
sub stored_file_manifest_root { my ($piece_size, $total_size, $piece_ids) = @_; return ZBC::SHA3::sha3_256(u32($piece_size) . u64($total_size) . $piece_ids); }

# The root a StoreFile body carries (rule stored_file_owner_root): the manifest root bound to its owner and its access block.
sub stored_file_owner_root {
    my ($manifest_root, $owner, $access) = @_;
    return ZBC::SHA3::sha3_256('ZBC-STORED-FILE' . $manifest_root . len8('the owner', $owner) . $access);
}

# `params` holds the options --private (there or not) and --allow (a list of accounts) under those names.
sub _store_file {
    my ($params, $sender, $computed) = @_;
    my $hex = $params->{piece_ids} // '';
    die usage("piece_ids must be hex") unless is_hex($hex);
    my $pieces = from_hex($hex);
    die usage("piece_ids must be a nonzero multiple of 32 bytes") if !length($pieces) || length($pieces) % 32;
    my $count = length($pieces) / 32;
    my $piece_size = parse_integer($params->{piece_size}, 'uint32', 'piece_size');
    my $total = parse_integer($params->{total_size}, 'int64', 'total_size');
    die usage(sprintf "piece_size must be %d (1 MiB): the chain refuses another piece size (rule stored_file_size_bound)", STORED_PIECE_SIZE) if $piece_size != STORED_PIECE_SIZE;
    die usage("too many pieces: at most " . STORE_FILE_MAX_PIECES) if $count > STORE_FILE_MAX_PIECES;
    die usage(sprintf "total_size does not fit %d pieces of 1 MiB: it must be above %d and at most %d bytes (rule stored_file_size_bound)",
                      $count, ($count - 1) * STORED_PIECE_SIZE, $count * STORED_PIECE_SIZE)
        unless ($count - 1) * STORED_PIECE_SIZE < $total && $total <= $count * STORED_PIECE_SIZE;
    my ($private, $allow_text) = (exists $params->{'--private'} ? 1 : 0, $params->{'--allow'});
    my ($access, @allow) = ('');
    if ($private || defined $allow_text) {
        @allow = split_list($allow_text // '');
        die usage("--allow needs at least one account") if defined $allow_text && !@allow;
        die usage("--allow takes at most " . STORE_FILE_MAX_ALLOW . " accounts") if @allow > STORE_FILE_MAX_ALLOW;
        $access = chr(($private ? 1 : 0) | (@allow ? 2 : 0));
        if (@allow) {
            $access .= chr(scalar @allow);
            for my $a (@allow) {
                my $b = eval { parse_account($a)->bytes };
                die usage("--allow: " . ZBC::Error::text($@)) unless defined $b;
                $access .= len8('--allow: an account', $b);
            }
        }
    }
    my $manifest = stored_file_manifest_root($piece_size, $total, $pieces);
    my $given = $params->{file_root} // '';
    if ($given ne 'auto' && $given ne 'AUTO') {
        die usage("file_root must be 'auto' or the manifest root as 64 hex characters") unless is_hex($given, 64);
        die usage(sprintf "file_root is not the manifest root of these pieces (%s): nothing was signed", to_hex($manifest)) if from_hex($given) ne $manifest;
    }
    my $root = stored_file_owner_root($manifest, $sender->account_bytes, $access);
    @$computed{qw(file_root piece_count access)} = ($root, u32($count), $access);
    my %extra = (file_root => to_hex($root), manifest_root => to_hex($manifest), root_form => 'owner-bound (rule stored_file_owner_root)', piece_count => $count);
    $extra{access} = 'private' if $private;
    $extra{allow} = [@allow] if @allow;
    return \%extra;
}

# What a participant of a multisig signs (rule multisig_participant_tag): bound to the chain and to the multisig account.
sub multisig_participant_digest {
    my ($genesis_hash, $multisig_address, $inner) = @_;
    die "a participant's signature binds the chain's genesis hash (32 bytes)\n" unless length($genesis_hash // '') == 32;
    return ZBC::SHA3::sha3_256('ZBC-MSIG' . $genesis_hash . $multisig_address . $inner);
}

# SHA3-256(min u32le || nonce u64le || count u32le || sorted participant addresses).
sub multisig_address {
    my ($participants, $nonce, $min_signatures) = @_;
    my @s = sort @$participants;
    return ZBC::SHA3::sha3_256(u32($min_signatures) . u64($nonce) . u32(scalar @s) . join('', @s));
}

# (body bytes, extra output fields) of the two fully custom bodies: multisig and app-settle.
sub custom_body {
    my ($spec, $params, $sender, $ctx, $timestamp) = @_;
    return _multisig($params, $ctx, $timestamp) if $spec->{command} eq 'multisig';
    return _settle($params) if $spec->{command} eq 'app-settle';
    die "no custom body for $spec->{command}\n";
}

sub _multisig {
    my ($p, $ctx, $timestamp) = @_;
    die usage("a multisig participant signature is bound to one chain (rule multisig_participant_tag): name the chain "
              . "(--genesis <hex>, or a node), not v1") unless length($ctx->genesis_hash) == 32;
    my @participants = map { parse_account($_)->bytes } split_list($p->{participants});
    die usage("Need at least one participant") unless @participants;
    my $min_sigs = parse_integer($p->{min_signatures}, 'uint32', 'min_signatures');
    my $nonce = parse_integer(length($p->{nonce} // '') ? $p->{nonce} : '0', 'int64', 'nonce');
    my @signers = split_list($p->{signer_privkeys});
    die usage("Need at least one signer key") unless @signers;
    my $recipient = parse_account($p->{recipient}, '', 'recipient');
    my $amount = parse_integer($p->{amount}, 'int64', 'amount');
    my $inner_fee = parse_integer(length($p->{inner_fee} // '') ? $p->{inner_fee} : '10000000', 'int64', 'inner_fee');
    my $ms_addr = multisig_address(\@participants, $nonce, $min_sigs);
    my $inner = unsigned_bytes(SEND_ZBC, $timestamp, pack('l<', 0) . $ms_addr, $recipient->bytes, $inner_fee, u64($amount));
    my $inner_hash = ZBC::SHA3::sha3_256($inner);
    my $inner_digest = multisig_participant_digest($ctx->genesis_hash, $ms_addr, $inner);
    my @sigs;
    for my $sk (@signers) {
        die usage("Invalid signer key") unless is_hex($sk, 64);
        my $kp = key_pair($sk);
        push @sigs, [to_hex($kp->account_bytes), ZBC::Ed25519::sign($inner_digest, $kp->seed)];
    }
    @sigs = sort { $a->[0] cmp $b->[0] } @sigs;   # the node keeps them in a map ordered by address hex
    my $body = u32(1) . u32($min_sigs) . u64($nonce) . u32(scalar @participants) . join('', @participants);
    $body .= u32(length $inner) . $inner . u32(1) . $inner_hash . u32(scalar @sigs);
    $body .= from_hex($_->[0]) . u32(length $_->[1]) . $_->[1] for @sigs;
    my %extra = (multisig_address => to_hex($ms_addr), multisig_zbc_address => encode_zbc_address($ms_addr), min_signatures => 0 + $min_sigs,
                 inner_tx_hash => to_hex($inner_hash), inner_fee => 0 + $inner_fee, inner_timestamp => 0 + $timestamp,
                 digest_form => 'participant', participant_digest => to_hex($inner_digest), fund_hint => 'send ZBC to multisig_zbc_address before the signatures complete, else the inner tx stays in mempool');
    return ($body, \%extra);
}

sub _settle {
    my ($p) = @_;
    my $app_id = parse_integer($p->{app_id}, 'int64', 'app_id');
    die usage("seat keys must be 64 hex") unless is_hex($p->{p0_privkey} // '', 64) && is_hex($p->{p1_privkey} // '', 64);
    my @seats = (key_pair($p->{p0_privkey}), key_pair($p->{p1_privkey}));
    my $turn = parse_integer(length($p->{opening_turn} // '') ? $p->{opening_turn} : '0', 'uint8', 'opening_turn');
    die usage("opening_turn must be 0 or 1") unless $turn == 0 || $turn == 1;
    my @cells = map { parse_integer($_, 'uint8', 'move') } split_list($p->{moves});
    die usage("no moves given") unless @cells;
    my @state = (0) x 9;
    my $entries = '';
    for my $k (0 .. $#cells) {
        my $cell = $cells[$k];
        my $seat = ($turn + $k) % 2;
        die usage(sprintf 'illegal move at seq %d', $k + 1) if $cell > 8 || $state[$cell] != 0;
        my $move = chr $cell;
        my $digest = ZBC::SHA3::sha3_256(u64($app_id) . u32($k + 1) . ZBC::SHA3::sha3_256(pack 'C9', @state) . $move);
        $entries .= chr($seat) . len16('a move', $move) . ZBC::Ed25519::sign($digest, $seats[$seat]->seed);
        $state[$cell] = $seat + 1;
    }
    my $body = u64($app_id) . u32(scalar @cells) . u32(scalar @cells) . $entries;
    return ($body, { app_id => 0 + $app_id, opening_turn => 0 + $turn, final_seq => scalar @cells });
}

1;
