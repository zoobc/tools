# SPDX-License-Identifier: MIT
# Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
package ZBC::NodeKeys;
# Typed node keys: the layout of a chain that has them (spec/node-keys.md). A chain with bare node keys
# names a node by its Ed25519 public key; everything outside this module keeps that layout. ML-DSA-44 keys are data here:
# their type, length, hash, name and account, and the bodies built from a typed key and a proof made elsewhere. This
# library does not sign with them.
use strict; use warnings;
use Exporter 'import';
use ZBC::SHA3 ();
use ZBC::Ed25519 ();
use MIME::Base64 ();
use JSON::PP ();
use ZBC::Address qw(NODE encode_zbc_address typed_address is_node_name parse_key32);
use ZBC::Encoding qw(from_hex to_hex);
use ZBC::Error;
use ZBC::ExitCode qw(usage VERIFY_FAILED);
use ZBC::JSON qw(json_text);
use ZBC::Keys ();
use ZBC::Transaction qw(u32 u64);

our @EXPORT_OK = qw(NODE_KEY_ED25519 NODE_KEY_ML_DSA_44 NODE_OWNER_DOMAIN NODE_DUTY_DOMAIN node_key node_key_pair is_node_key_text node_sign
                    ownership_message typed_proof_of_ownership register_node_body update_node_body remove_node_body claim_node_body
                    typed_node_keys check_layout is_node_command typed_node_fields takes_node_key sends_duty
                    NODE_PROOF_WORD NODE_PROOF_LIFE_BLOCKS KEY_CHANGE_NOTE is_node_proof_text write_node_proof read_node_proof check_node_proof
                    node_arg is_typed_node_text typed_node_layout needs_reference_block check_node_args paid_by_the_node proof_verified_here);
our %EXPORT_TAGS = (all => \@EXPORT_OK);

use constant { NODE_KEY_ED25519 => 1, NODE_KEY_ML_DSA_44 => 2, NODE_OWNER_DOMAIN => 'ZBC-NODE-OWNER-V1', NODE_DUTY_DOMAIN => 'ZBC-DUTY-V1' };
my %KINDS = (1 => ['ed25519', 32], 2 => ['ml-dsa-44', 1312]);
# The length of a typed signature of a key type, its type byte included.
my %SIGNATURE = (1 => 65, 2 => 2421);
# NODE_PROOF_WORD begins a proof line (spec/node-keys.md 8); a proof of ownership stays good NODE_PROOF_LIFE_BLOCKS after the block it names.
use constant { NODE_PROOF_WORD => 'ZBCNODE1:', NODE_PROOF_LIFE_BLOCKS => 720 };
# What the output of a key change says.
use constant KEY_CHANGE_NOTE => 'The change takes effect node_key_change_delay_blocks after its block (GET /api/v1/blockchain/fee-params); until then the node '
    . 'works with its old key. The replaced key can never be used again.';
# The commands that take the node's key as node_privkey and name the node in their body.
my %NODE_KEY_COMMANDS = map { $_ => 1 } qw(register-node update-node remove-node claim-node);
# The commands a node's own account may send; true: only a node may send it on a chain with typed node keys.
my %DUTY_COMMANDS = ('fee-vote-commit' => 1, 'fee-vote-reveal' => 1, 'governance-vote' => 1, 'queue-attendance' => 1, 'attest-event' => 0);
# The one a node's own account pays a fee for (a queued node's comes from its stake).
my %PAID_BY_THE_NODE = ('queue-attendance' => 1);
sub paid_by_the_node { my ($command) = @_; return exists $PAID_BY_THE_NODE{$command}; }
sub takes_node_key { my ($command) = @_; return exists $NODE_KEY_COMMANDS{$command}; }
sub sends_duty     { my ($command) = @_; return exists $DUTY_COMMANDS{$command}; }

package ZBC::NodeKey;
# A node's public key with its type.
sub type      { ord $_[0]->{typed} }
sub type_name { $KINDS{ $_[0]->type }[0] }            # ed25519 or ml-dsa-44
sub key       { substr $_[0]->{typed}, 1 }            # without the type byte
sub typed     { $_[0]->{typed} }                      # type byte || key: what a registration carries
# SHA3-256('ZBC-NODE-KEY-V1' || typed key): what names the node on the chain.
sub hash      { ZBC::SHA3::sha3_256('ZBC-NODE-KEY-V1' . $_[0]->{typed}) }
# The node's ZNK_ text, over the key hash.
sub name      { ZBC::Address::encode_zbc_address($_[0]->hash, 'ZNK') }
# The node's own account: type 17 || key hash (36 bytes). It sends duties and receives nothing.
sub account_bytes { ZBC::Address::typed_address(ZBC::Address::NODE, $_[0]->hash) }
sub id        { unpack('Q<', substr $_[0]->hash, 0, 8) & (~0 >> 1) }

package ZBC::NodeKeyPair;
# A node's Ed25519 key pair on a chain with typed node keys; as the sender of a transaction it is the node's own account.
our @ISA = ('ZBC::KeyPair');
sub node_key      { ZBC::NodeKeys::node_key(chr(ZBC::NodeKeys::NODE_KEY_ED25519) . $_[0]->public_key) }
sub address       { $_[0]->node_key->name }
sub node_address  { $_[0]->node_key->name }
sub account_bytes { $_[0]->node_key->account_bytes }
sub sign_digest   { ZBC::NodeKeys::node_sign(ZBC::NodeKeys::NODE_DUTY_DOMAIN, $_[1], $_[0]) }

package ZBC::NodeKeys;

# A ZBC::NodeKey from type byte || key; dies on an unknown type or a length that is not the type's.
sub node_key {
    my ($typed) = @_;
    die "empty node key\n" unless defined $typed && length $typed;
    my $kind = $KINDS{ ord $typed } or die sprintf("unknown node key type %d\n", ord $typed);
    die sprintf("a node key of type %s has %d bytes, got %d\n", @$kind, length($typed) - 1) unless length($typed) == 1 + $kind->[1];
    return bless { typed => $typed }, 'ZBC::NodeKey';
}

# Whether a key text is meant as a typed node key, well written or not: it begins with a type word and a colon.
sub is_node_key_text { my ($text) = @_; return ($text // '') =~ /\A(?:ed25519|ml-dsa-44):/i ? 1 : 0; }

# A ZBC::NodeKeyPair from `ed25519:<64 hex>`. The text is a secret: no error repeats it.
sub node_key_pair {
    my ($text) = @_;
    die "ML-DSA-44 node keys are data only here: this tool does not sign with them\n" if ($text // '') =~ /\Aml-dsa-44:/;
    my ($secret) = ($text // '') =~ /\Aed25519:([0-9a-fA-F]{64})\z/ or die "a node's key must be written ed25519:<64 hex characters>\n";
    die "a node's key cannot be zero\n" unless $secret =~ /[^0]/;
    my $seed = from_hex($secret);
    return ZBC::NodeKeyPair->new(seed => $seed, public_key => ZBC::Ed25519::public_key($seed));
}

# A typed Ed25519 signature: 01 || Ed25519(seed, domain || 00 || message).
sub node_sign { my ($domain, $message, $kp) = @_; return chr(NODE_KEY_ED25519) . ZBC::Ed25519::sign("$domain\0$message", $kp->seed); }

# What a node's key signs, under ZBC-NODE-OWNER-V1, to be owned by an account; `block` is [hash bytes, height].
sub ownership_message { my ($owner_account, $block) = @_; return $owner_account . _hash32($block->[0]) . u32($block->[1]); }
sub typed_proof_of_ownership {
    my ($owner_account, $node, $block) = @_;
    my $msg = ownership_message($owner_account, $block);
    return $msg . node_sign(NODE_OWNER_DOMAIN, $msg, $node);
}

sub _hash32 { my ($h) = @_; die "a hash must be 32 bytes\n" unless length($h) == 32; return $h; }
sub register_node_body { my ($key, $owner_account, $locked_balance, $proof) = @_; return $key->typed . $owner_account . u64($locked_balance) . $proof; }
# `new_key` changes the node's key; the proof is then the new key's.
sub update_node_body {
    my ($current_key_hash, $locked_balance, $proof, $new_key) = @_;
    return _hash32($current_key_hash) . u64($locked_balance) . ($new_key ? $new_key->typed : "\0") . $proof;
}
sub remove_node_body { my ($key_hash) = @_; return _hash32($key_hash); }
sub claim_node_body  { my ($key_hash, $proof) = @_; return _hash32($key_hash) . $proof; }

# Whether a text is meant as a proof line, well written or not.
sub is_node_proof_text { my ($text) = @_; return ($text // '') =~ /\A\s*\Q${\ NODE_PROOF_WORD}\E/ ? 1 : 0; }

# The proof line of a typed key (ZBC::NodeKey) and its proof of ownership (message || typed signature).
sub write_node_proof {
    my ($key, $proof) = @_;
    my $b = $key->typed . $proof;
    return NODE_PROOF_WORD . MIME::Base64::encode_base64($b . substr(ZBC::SHA3::sha3_256($b), 0, 4), '');
}

# Reads a proof line into { key => ZBC::NodeKey, message, signature (typed: its type byte first), proof (message || signature),
# block_height }; dies otherwise. The signature inside is not checked here: check_node_proof does that. Nothing in it is secret.
sub read_node_proof {
    my ($line) = @_;
    my $damaged = "the node's proof is damaged: copy the whole line again\n";
    (my $text = $line // '') =~ s/\A\s+|\s+\z//g;
    my $word = NODE_PROOF_WORD;
    die "this is not a node's proof: it begins with $word\n" unless index($text, $word) == 0;
    my $body = substr $text, length $word;
    die $damaged unless length($body) % 4 == 0 && $body =~ m{\A[A-Za-z0-9+/]*={0,2}\z};
    my $all = MIME::Base64::decode_base64($body);
    die $damaged unless length($all) >= 5 && MIME::Base64::encode_base64($all, '') eq $body;   # no bits left over in the last character
    my $b = substr $all, 0, -4;
    die $damaged unless substr(ZBC::SHA3::sha3_256($b), 0, 4) eq substr($all, -4);
    my $kind = $KINDS{ ord $b } or die "the node's proof names a key type this program does not know\n";
    my ($key_size, $sig_size) = (1 + $kind->[1], $SIGNATURE{ ord $b });
    die "the node's proof is too short for its key type\n" unless length($b) > $key_size + $sig_size;
    my $message = substr $b, $key_size, length($b) - $key_size - $sig_size;
    my $signature = substr $b, -$sig_size;
    return { key => node_key(substr $b, 0, $key_size), message => $message, signature => $signature, proof => $message . $signature,
             block_height => length($message) >= 4 ? unpack('V', substr $message, -4) : 0 };
}

# Whether check_node_proof verifies the signature of a proof line read: an Ed25519 one. An ML-DSA-44 one is for the C++ tools
# and the chain.
sub proof_verified_here { my ($p) = @_; return $p->{key}->type == NODE_KEY_ED25519 ? 1 : 0; }

# Dies on a proof that is not good for `account`, the typed account that signs the transaction. Usage error: made for
# another account, or too old for a chain at `tip_height` (undef = not asked). Exit 10: the signature is not the key's.
# An ML-DSA-44 signature is not verified here (this library does not hold that algorithm): the chain judges it.
sub check_node_proof {
    my ($p, $account, $tip_height) = @_;
    die usage("this proof was made for another account than the one that signs here: make it again on the node for this account")
        unless length($p->{message}) == length($account) + 36 && substr($p->{message}, 0, length $account) eq $account;
    my $key = $p->{key};
    my $good = ord($p->{signature}) == $key->type;
    $good = ZBC::Ed25519::verify(NODE_OWNER_DOMAIN . "\0" . $p->{message}, substr($p->{signature}, 1), $key->key) if $good && $key->type == NODE_KEY_ED25519;
    die ZBC::Error->new(VERIFY_FAILED, "the proof's signature is not the node key's: make it again on the node") unless $good;
    die usage(sprintf("this proof names block %d and the chain is at %d: it is too old (%d blocks at most); make it again on the node", $p->{block_height}, $tip_height, NODE_PROOF_LIFE_BLOCKS))
        if defined $tip_height && $tip_height + 1 > $p->{block_height} + NODE_PROOF_LIFE_BLOCKS;
    return;
}

# What stands in a node's place on the command line: { hash, name, key (ZBC::NodeKey or undef), pair (its key pair or undef),
# proof (its proof line read, or undef) }. Reads `ed25519:<64 hex>`, a proof line, or (where nothing has to be proven) a ZNK_
# name. Dies; no error repeats the text.
sub node_arg {
    my ($text, $name_will_do) = @_;
    $text //= '';
    if (is_node_proof_text($text)) {
        my $proof = read_node_proof($text);
        return { hash => $proof->{key}->hash, name => $proof->{key}->name, key => $proof->{key}, proof => $proof };
    }
    if (is_node_name($text)) {
        die "a node's name proves nothing: give the node's proof line or its key\n" unless $name_will_do;
        my $hash = eval { parse_key32($text) };
        die "not a valid ZNK_ name\n" unless defined $hash && length($hash) == 32;
        return { hash => $hash, name => encode_zbc_address($hash, 'ZNK') };
    }
    my $pair = node_key_pair($text);
    my $key = $pair->node_key;
    return { hash => $key->hash, name => $key->name, key => $key, pair => $pair };
}

# Whether a node argument asks for the layout with typed node keys: a typed key or a proof line.
sub is_typed_node_text { my ($text) = @_; return is_node_key_text($text) || is_node_proof_text($text) ? 1 : 0; }

# Whether the parameters of a registration command ask for the layout with typed node keys (spec/node-keys.md 7).
sub typed_node_layout {
    my ($command, $params) = @_;
    return 0 unless takes_node_key($command);
    my $node = $params->{node_privkey} // '';
    return is_typed_node_text($node) || is_node_name($node) || ($command eq 'update-node' && length($params->{new_node_privkey} // '')) ? 1 : 0;
}

# Whether a proof of ownership is made here, from the latest block. A proof line names its own block.
sub needs_reference_block {
    my ($spec, $params) = @_;
    return $spec->{needs_node} ? 1 : 0 unless $spec->{needs_node} && typed_node_layout($spec->{command}, $params);
    return 1 if $spec->{command} eq 'claim-node';   # the notice names the block after the latest
    my $new = $spec->{command} eq 'update-node' ? $params->{new_node_privkey} // '' : '';
    return is_node_proof_text(length $new ? $new : $params->{node_privkey}) ? 0 : 1;
}

sub _read_arg {
    my ($field, $text, $name_will_do) = @_;
    my $a = eval { node_arg($text, $name_will_do) };
    unless ($a) { die usage("$field: " . ZBC::Error::text($@)); }
    return $a;
}
# The node a registration command names and, in a key change, its new key (or undef).
sub _node_args {
    my ($command, $params) = @_;
    my $new = $command eq 'update-node' ? $params->{new_node_privkey} // '' : '';
    my $node = _read_arg('node_privkey', $params->{node_privkey}, $command eq 'remove-node' || length $new);
    return ($node, undef) unless length $new;
    my $next = _read_arg('new_node_privkey', $new, 0);
    die usage("new_node_privkey is the node's present key: nothing to change") if $next->{hash} eq $node->{hash};
    return ($node, $next);
}

# Before anything is asked of a node: dies on node arguments that cannot be right, and on a proof line that is not this sender's.
sub check_node_args {
    my ($spec, $params, $sender) = @_;
    return unless typed_node_layout($spec->{command}, $params);
    my ($node, $next) = _node_args($spec->{command}, $params);
    my $proving = $next // $node;
    check_node_proof($proving->{proof}, $sender->account_bytes) if $spec->{command} ne 'remove-node' && $proving->{proof};
    return;
}

# Which node keys a chain has (spec/node-keys.md 6): 1 = typed, 0 = bare, undef = not known. `info` is the node/info reply,
# `fee_params` the fee-params reply (undef = not read). No version number decides.
sub typed_node_keys {
    my ($info, $fee_params) = @_;
    my $type = ref $info eq 'HASH' ? $info->{node_key_type} : undef;
    return 1 if json_text($type) && length $type;   # a text that is not empty: true, 5 or a list decides nothing
    return undef unless ref $fee_params eq 'HASH';
    return exists $fee_params->{node_key_change_delay_blocks} ? 1 : 0;   # there with a null value too
}

# Whether a command signs for a node or names it in its body, so that it has to learn which node keys the chain has.
sub is_node_command { my ($command) = @_; return takes_node_key($command) || sends_duty($command) ? 1 : 0; }

# Dies (usage error) on parameters that cannot be right for a chain whose layout is known (spec/node-keys.md 7).
sub check_layout {
    my ($spec, $params, $typed) = @_;
    return unless defined $typed;
    if (!$typed) {
        die usage("this chain has bare node keys: give the node's key as 64 hex characters, without a type word")
            if grep { $_->{kind} eq 'privkey' && !$_->{list} && is_typed_node_text($params->{ $_->{name} }) } @{ $spec->{params} };
        die usage("this chain has bare node keys: a node's key cannot be changed there") if $spec->{command} eq 'update-node' && length($params->{new_node_privkey} // '');
        return;
    }
    my $command = $spec->{command};
    my $node = $params->{node_privkey} // '';
    die usage("this chain has typed node keys: give the node's key as ed25519:<64 hex characters>")
        if ($NODE_KEY_COMMANDS{$command} && !(is_typed_node_text($node) || is_node_name($node))) || ($DUTY_COMMANDS{$command} && !is_node_key_text($params->{ $spec->{sender_key} } // ''));
}

# message || typed signature: made here with the node's key at the latest block, or the one of its proof line, checked.
sub _ownership_proof {
    my ($a, $sender, $reference_block) = @_;
    if ($a->{proof}) { check_node_proof($a->{proof}, $sender->account_bytes, $reference_block ? $reference_block->[1] : undef); return $a->{proof}{proof}; }
    die "proof of ownership needs the latest block\n" unless $reference_block;
    return typed_proof_of_ownership($sender->account_bytes, $a->{pair}, $reference_block);
}

# Fill the fields of the registration bodies on a chain with typed node keys (spec/node-keys.md 4, 8 and 9); returns a hash of extra output fields.
sub typed_node_fields {
    my ($command, $params, $sender, $computed, $reference_block) = @_;
    my ($node, $next) = _node_args($command, $params);
    $computed->{node_public_key} = $command eq 'register-node' ? $node->{key}->typed : $node->{hash};
    my %extra = (node_znk => $node->{name});
    @extra{qw(node_key_type node_key_hash)} = ($node->{key}->type_name, to_hex($node->{hash})) if $node->{key};
    return \%extra if $command eq 'remove-node';
    $extra{owner_zbc} = $sender->address;
    if ($next) {   # a key change: the new key proves itself, the present one is only named
        $computed->{proof_of_ownership} = $next->{key}->typed . _ownership_proof($next, $sender, $reference_block);
        @extra{qw(new_node_znk new_node_key_type new_node_key_hash key_change)} = ($next->{name}, $next->{key}->type_name, to_hex($next->{hash}), KEY_CHANGE_NOTE);
        $extra{proof_verified} = proof_verified_here($next->{proof}) ? JSON::PP::true() : JSON::PP::false() if $next->{proof};
        return \%extra;
    }
    # an update says before the proof whether it changes the key: 00 = it does not
    $computed->{proof_of_ownership} = ($command eq 'update-node' ? "\0" : '') . _ownership_proof($node, $sender, $reference_block);
    $extra{proof_verified} = proof_verified_here($node->{proof}) ? JSON::PP::true() : JSON::PP::false() if $node->{proof};
    return \%extra;
}

1;
