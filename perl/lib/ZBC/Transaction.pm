# SPDX-License-Identifier: MIT
# Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
package ZBC::Transaction;
# The transaction envelope, escrow block, chain-bound digest, signature, hash and submit payload (spec/signing.md).
use strict; use warnings;
use Exporter 'import';
use ZBC::SHA3 ();
use ZBC::Ed25519 ();
use JSON::PP ();
use ZBC::Address qw(EMPTY NODE_RECEIVES_NOTHING NODE_APPROVES_NO_ESCROW is_node_account);
use ZBC::Encoding qw(is_hex from_hex to_hex);
use ZBC::Keys qw(key_pair);

our @EXPORT_OK = qw(TX_SIGNING_TAG EMPTY_ACCOUNT SEND_ZBC APPROVAL_ESCROW APPROVE REJECT EXPIRE u32 u64 unsigned_bytes signing_digest
                    transaction_hash transaction_id sign_transaction send_zbc_body approval_escrow_body);
our %EXPORT_TAGS = (all => \@EXPORT_OK);

use constant { TX_SIGNING_TAG => 'ZBC-TX', SEND_ZBC => 1, APPROVAL_ESCROW => 4, APPROVE => 0, REJECT => 1, EXPIRE => 2 };
use constant EMPTY_ACCOUNT => pack('l<', EMPTY);

sub u32 { my ($v) = @_; return pack 'L<', $v; }
# int64 or uint64 as 8 little-endian bytes (two's complement for negatives).
sub u64 { my ($v) = @_; return substr("$v", 0, 1) eq '-' ? pack('q<', $v) : pack('Q<', $v); }

package ZBC::Escrow;
# approver: the approver's address as text, or approver_bytes: its typed bytes instead; escrow_request_id: the EscrowRequest
# this escrow funds (signing.md 3), 0 = none.
sub new {
    my ($class, %f) = @_;
    return bless { approver => $f{approver} // '', commission => $f{commission} // 0, timeout => $f{timeout} // 0, instruction => $f{instruction} // '',
                   approver_bytes => $f{approver_bytes} // '', escrow_request_id => $f{escrow_request_id} // 0 }, $class;
}
sub approver    { $_[0]->{approver} }
sub commission  { $_[0]->{commission} }
sub timeout     { $_[0]->{timeout} }
sub instruction { $_[0]->{instruction} }
sub escrow_request_id { $_[0]->{escrow_request_id} }
sub approver_account {
    my ($self) = @_;
    return length $self->{approver_bytes} ? $self->{approver_bytes} : ZBC::Address::parse_account($self->{approver}, '', 'approver')->bytes;
}
sub _has_request { my ($self) = @_; return "$self->{escrow_request_id}" ne '0' && "$self->{escrow_request_id}" ne ''; }
sub to_bytes {
    my ($self) = @_;
    my $ins = $self->{instruction};
    my $request = $self->_has_request ? "\x01" . ZBC::Transaction::u32(0) . ZBC::Transaction::u64($self->{escrow_request_id}) : "\0";
    return $self->approver_account . ZBC::Transaction::u64($self->{commission}) . ZBC::Transaction::u64($self->{timeout})
         . ZBC::Transaction::u32(length $ins) . $ins . $request;
}
sub to_payload {
    my ($self) = @_;
    my $d = { approver_address => ZBC::Encoding::to_hex($self->approver_account),
              commission => 0 + $self->{commission}, timeout => 0 + $self->{timeout} };
    $d->{instruction} = $self->{instruction} if length $self->{instruction};
    if ($self->_has_request) { $d->{multi_party} = JSON::PP::true(); $d->{escrow_request_id} = "$self->{escrow_request_id}"; }
    return $d;
}

package ZBC::SigningContext;
# typed_node_keys: what node/info said of the chain's node keys (ZBC::NodeKeys::typed_node_keys); undef = nothing.
sub new {
    my ($class, $version, $genesis_hash, $typed_node_keys) = @_;
    return bless { version => $version, genesis_hash => $genesis_hash // '', typed_node_keys => $typed_node_keys }, $class;
}
sub typed_node_keys { $_[0]->{typed_node_keys} }
sub version      { $_[0]->{version} }
sub genesis_hash { $_[0]->{genesis_hash} }
# From 64-hex genesis (version 2), 32 raw bytes, or 'v1'/'legacy' (version 1); dies otherwise.
sub of {
    my ($class, $genesis) = @_;
    return $class->new(2, $genesis) if length($genesis) == 32 && $genesis !~ /\A[0-9a-fA-F]{32}\z/;
    return $class->of_text($genesis);
}
# The same from a text that was typed: 32 characters of it are never 32 bytes of a hash.
sub of_text {
    my ($class, $genesis) = @_;
    return $class->new(1) if $genesis eq 'v1' || $genesis eq 'legacy';
    die "--genesis must be the 64-hex genesis block hash (or 'v1' for the legacy digest)\n" unless ZBC::Encoding::is_hex($genesis, 64);
    return $class->new(2, ZBC::Encoding::from_hex($genesis));
}

package ZBC::SignedTransaction;
sub new { my ($class, %f) = @_; return bless {%f}, $class; }
sub unsigned        { $_[0]->{unsigned} }
sub digest          { $_[0]->{digest} }
sub signature       { $_[0]->{signature} }
sub bytes           { $_[0]->{bytes} }
sub hash            { $_[0]->{hash} }
sub payload         { $_[0]->{payload} }
sub signing_version { $_[0]->{signing_version} }
sub genesis_hash    { $_[0]->{genesis_hash} }

package ZBC::Transaction;

# Fields 1-11 of the envelope: the bytes the digest covers. `recipient` is typed bytes or ''; `escrow` a ZBC::Escrow or undef.
sub unsigned_bytes {
    my ($tx_type, $timestamp, $sender, $recipient, $fee, $body, $escrow, $message, $version) = @_;
    $message //= ''; $version //= 1;
    my $out = u32($tx_type) . chr($version & 0xFF) . u64($timestamp) . $sender;
    $out .= (!defined $recipient || $recipient eq '' || $recipient !~ /[^\0]/) ? EMPTY_ACCOUNT : $recipient;
    $out .= u64($fee) . u32(length $body) . $body;
    $out .= $escrow ? $escrow->to_bytes : EMPTY_ACCOUNT;
    return $out . u32(length $message) . $message;
}

# SHA3-256('ZBC-TX' || genesis || unsigned) for version 2; SHA3-256(unsigned) for version 1.
sub signing_digest {
    my ($unsigned, $ctx) = @_;
    return ZBC::SHA3::sha3_256($ctx->version == 2 ? TX_SIGNING_TAG . $ctx->genesis_hash . $unsigned : $unsigned);
}

sub transaction_hash { my ($unsigned, $signature) = @_; return ZBC::SHA3::sha3_256($unsigned . $signature); }

# The int64 id: the first 8 bytes of the hash, little-endian, signed.
sub transaction_id { my ($hash) = @_; return unpack 'q<', substr($hash, 0, 8); }

# Build, sign and hash a transaction for the chain of `ctx`; `recipient` is typed bytes or ''. Returns a ZBC::SignedTransaction.
# Dies with a ZBC::Address::NodeAccountError, before anything is signed, when the recipient or the escrow approver is a node's
# own account.
sub sign_transaction {
    my ($tx_type, $timestamp, $sender, $recipient, $fee, $body, $ctx, $escrow, $message, $version) = @_;
    $recipient //= ''; $message //= ''; $version //= 1;
    die ZBC::Address::NodeAccountError->new(NODE_RECEIVES_NOTHING) if is_node_account($recipient);
    die ZBC::Address::NodeAccountError->new(NODE_APPROVES_NO_ESCROW) if $escrow && is_node_account($escrow->approver_account);
    my $unsigned = unsigned_bytes($tx_type, $timestamp, $sender->account_bytes, $recipient, $fee, $body, $escrow, $message, $version);
    my $digest = signing_digest($unsigned, $ctx);
    my $signature = $sender->sign_digest($digest);
    my $full = $unsigned . $signature;
    # 0.6.0 (rule typed_accounts_only): sender and recipient go typed, as signed (the node refuses a bare 32-byte key).
    my $recipient_json = $recipient eq '' ? '' : to_hex($recipient);
    my $payload = { version => 0 + $version, timestamp => 0 + $timestamp, sender_account_address => to_hex($sender->account_bytes),
                    recipient_account_address => $recipient_json, transaction_type => 0 + $tx_type, fee => 0 + $fee,
                    transaction_body_bytes => to_hex($body), signature => to_hex($signature) };
    $payload->{message_hex} = to_hex($message) if length $message;
    $payload->{escrow} = $escrow->to_payload if $escrow;
    return ZBC::SignedTransaction->new(unsigned => $unsigned, digest => $digest, signature => $signature, bytes => $full,
                                       hash => ZBC::SHA3::sha3_256($full), payload => $payload, signing_version => $ctx->version, genesis_hash => $ctx->genesis_hash);
}

sub send_zbc_body { my ($amount) = @_; return u64($amount); }

sub approval_escrow_body {
    my ($approval, $escrowed_transaction_hash) = @_;
    die "Transaction hash must be 64 hex characters (the escrowed transaction's SHA3-256 hash)\n" unless length($escrowed_transaction_hash) == 32;
    return u32($approval) . $escrowed_transaction_hash;
}

1;
