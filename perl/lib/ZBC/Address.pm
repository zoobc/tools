# SPDX-License-Identifier: MIT
# Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
package ZBC::Address;
# Account addresses: the ZBC_/ZBQ_/ZNK_/ZBS_ text form and every recipient form of spec/addresses.md.
# Parsing functions die with a one-line message (no trailing newline) on invalid input.
use strict; use warnings;
use Exporter 'import';
use ZBC::SHA3 ();
use ZBC::Encoding qw(is_hex from_hex to_hex base32_encode base32_decode base58_decode base58check_decode segwit_decode
                     bech32_decode_plain bech32_encode_plain keccak256 ss58_decode RIPPLE_ALPHABET);

our @EXPORT_OK = qw(zbc_significant ZOOBC BITCOIN EMPTY ESTONIA_EID ETHEREUM BITCOIN_P2PKH BITCOIN_P2SH BITCOIN_P2WPKH BITCOIN_P2WSH BITCOIN_TAPROOT
                    DATASET SOLANA POLKADOT CARDANO RIPPLE TRON TEZOS NODE account_type_name payload_length typed_address
                    encode_zbc_address decode_zbc_address parse_address parse_account parse_key32 is_node_name is_node_account NODE_NAME
                    NODE_RECEIVES_NOTHING NODE_APPROVES_NO_ESCROW cardano_enterprise eip55_fails);
our %EXPORT_TAGS = (all => \@EXPORT_OK);

use constant { ZOOBC => 0, BITCOIN => 1, EMPTY => 2, ESTONIA_EID => 3, ETHEREUM => 4, BITCOIN_P2PKH => 5, BITCOIN_P2SH => 6,
               BITCOIN_P2WPKH => 7, BITCOIN_P2WSH => 8, BITCOIN_TAPROOT => 9, DATASET => 10, SOLANA => 11, POLKADOT => 12,
               CARDANO => 13, RIPPLE => 14, TRON => 15, TEZOS => 16,
               NODE => 17,       # a node's own account on a chain with typed node keys (ZBC::NodeKeys)
               QUANTUM => 18 };  # an account that signs with Ed25519 and ML-DSA-44 (addresses.md 2a); these tools pay it, and do not sign for it

my %TYPE_NAMES = (0 => 'ZooBC', 1 => 'Bitcoin', 3 => 'Estonia eID', 4 => 'Ethereum', 5 => 'Bitcoin P2PKH', 6 => 'Bitcoin P2SH',
                  7 => 'Bitcoin P2WPKH', 8 => 'Bitcoin P2WSH', 9 => 'Bitcoin Taproot', 10 => 'DataSet', 11 => 'Solana',
                  12 => 'Polkadot', 13 => 'Cardano', 14 => 'Ripple', 15 => 'Tron', 16 => 'Tezos', 17 => 'Node', 18 => 'Quantum');
my %CHAINS = (zbc => 'zbc', zoobc => 'zbc', btc => 'btc', bitcoin => 'btc', eth => 'eth', ethereum => 'eth', evm => 'eth',
              sol => 'sol', solana => 'sol', dot => 'dot', polkadot => 'dot', substrate => 'dot', ada => 'ada', cardano => 'ada',
              xrp => 'xrp', ripple => 'xrp', trx => 'trx', tron => 'trx', xtz => 'xtz', tezos => 'xtz', zbs => 'zbs', dataset => 'zbs');

# The chain each account type is written in: a --chain btc/ada/xrp/trx/xtz reading must agree with it.
my %CHAIN_OF_TYPE = (0 => 'zbc', 18 => 'zbc', 10 => 'zbs', 1 => 'btc', 5 => 'btc', 6 => 'btc', 7 => 'btc', 8 => 'btc', 9 => 'btc', 4 => 'eth',
                     11 => 'sol', 12 => 'dot', 13 => 'ada', 14 => 'xrp', 15 => 'trx', 16 => 'xtz');
my %CHAIN_NAMES = (btc => 'Bitcoin', ada => 'Cardano', xrp => 'Ripple', trx => 'Tron', xtz => 'Tezos');

sub account_type_name { my ($t) = @_; return $TYPE_NAMES{$t} // "type $t"; }

# Payload length by account type, as the node parses an envelope.
sub payload_length { my ($t) = @_; return 20 if grep { $t == $_ } (1, 4, 5, 6, 7, 14, 15, 16); return $t == 13 ? 28 : 32; }

sub typed_address { my ($t, $payload) = @_; return pack('l<', $t) . $payload; }

# SHA3-256(payload || prefix)[0..2]; of a ZBQ_ text the four type bytes 12000000 come first (addresses.md 2a).
sub _checksum { my ($payload, $prefix) = @_; return substr ZBC::SHA3::sha3_256(($prefix eq 'ZBQ' ? typed_address(QUANTUM, $payload) : $payload) . $prefix), 0, 3; }

# PREFIX_ + base32(payload || checksum) in seven groups of eight.
sub encode_zbc_address {
    my ($payload, $prefix) = @_;
    $prefix //= 'ZBC';
    die "address payload must be 32 bytes and the prefix 3 characters" unless length($payload) == 32 && length($prefix) == 3;
    my $b32 = base32_encode($payload . _checksum($payload, $prefix));
    return $prefix . join '', map { '_' . substr($b32, 8 * $_, 8) } 0 .. 6;
}

# The 59 significant characters of a ZooBC address: separators (_ -) and whitespace dropped, upper case (addresses.md 2). Before Perl 5.18
# \s holds no vertical tab.
sub zbc_significant { my ($text) = @_; (my $n = $text // '') =~ s/[-_\s\x0b]//g; return uc $n; }

# (upper-case prefix, 32-byte payload) of a ZooBC address in any spelling, or an empty list.
sub decode_zbc_address {
    my ($text) = @_;
    my $norm = zbc_significant($text);
    return () if length($norm) < 3;
    my $prefix = substr $norm, 0, 3;
    my $body = substr $norm, 3;
    return () if length($body) != 56;
    my $raw = base32_decode($body);
    return () unless defined $raw && length($raw) == 35;
    my $payload = substr $raw, 0, 32;
    return () if _checksum($payload, $prefix) ne substr($raw, 32);
    return ($prefix, $payload);
}

package ZBC::Address::Parsed;
# What parse_address returns: type, payload, display (the text as given; a Cardano base address: its enterprise address) and
# note: how the text was read, when that is not obvious (a Cardano base address).
sub new { my ($class, $type, $payload, $display, $note) = @_; return bless { type => $type, payload => $payload, display => $display, note => $note // '' }, $class; }
sub type      { $_[0]->{type} }
sub payload   { $_[0]->{payload} }
sub display   { $_[0]->{display} }
sub note      { $_[0]->{note} }
sub bytes     { ZBC::Address::typed_address($_[0]->{type}, $_[0]->{payload}) }
# The recipient_type the tools print: the account type's name.
sub type_name { ZBC::Address::account_type_name($_[0]->{type}) }

package ZBC::Address::NodeAccountError;
# A node's name, or its account, where another account is asked. The text is shown as it is, without anything before it.
use overload '""' => sub { $_[0]->{message} }, fallback => 1;
sub new { my ($class, $message) = @_; return bless { message => $message }, $class; }
sub message { $_[0]->{message} }

package ZBC::Address;

sub _p { return ZBC::Address::Parsed->new(@_); }
sub _hex_n { my ($s, $n) = @_; return length($s) == $n && $s =~ /\A[0-9a-fA-F]*\z/ ? 1 : 0; }
sub _0x { my ($a) = @_; return substr($a, 0, 2) eq '0x' || substr($a, 0, 2) eq '0X'; }

# Shape only: PREFIX then a separator, or the bare form: 59 significant characters, ZBC/ZBQ/ZBS prefix, base32 body.
sub _looks_zbc {
    my ($a) = @_;
    return 1 if length($a) > 4 && substr($a, 3, 1) =~ /\A[_-]\z/;
    my $n = zbc_significant($a);
    return (length($n) == 59 && $n =~ /\A(?:ZBC|ZBQ|ZBS)[A-Z2-7]{56}\z/) ? 1 : 0;
}

sub _zbc_form {
    my ($a) = @_;
    my ($prefix, $payload) = decode_zbc_address($a);
    die "invalid ZooBC address checksum\n" unless defined $prefix;
    return _p($prefix eq 'ZBS' ? DATASET : $prefix eq 'ZBQ' ? QUANTUM : ZOOBC, $payload, $a);
}

# addresses.md 3, step 6: the reading the chain named asks for, or detection.
sub _hinted {
    my ($a, $hint) = @_;
    die "empty address\n" if $a eq '';
    $hint //= '';
    if ($hint eq 'eth') {
        my $h = length($a) > 2 && _0x($a) ? substr($a, 2) : $a;
        die "not a 20-byte Ethereum address\n" unless _hex_n($h, 40);
        return _p(ETHEREUM, from_hex($h), $a);
    }
    if ($hint eq 'sol') {
        my $d = base58_decode($a);
        die "not a 32-byte Solana address\n" unless defined $d && length($d) == 32;
        return _p(SOLANA, $d, $a);
    }
    if ($hint eq 'dot') {
        my ($prefix, $id) = ss58_decode($a);
        die "not a valid SS58 address\n" unless defined $prefix;
        return _p(POLKADOT, $id, $a);
    }
    return _zbc_form($a) if $hint eq 'zbc' || $hint eq 'zbs';
    # btc, ada, xrp, trx, xtz: detection reads the address; the hint is a check, never a reading
    my $p = _auto($a);
    die sprintf("not a %s address: it reads as %s\n", $CHAIN_NAMES{$hint}, account_type_name($p->type))
        if $hint ne '' && ($CHAIN_OF_TYPE{ $p->type } // '') ne $hint;
    return $p;
}

sub _bech32_bitcoin {
    my ($a) = @_;
    my ($hrp, $version, $prog) = segwit_decode($a);
    die "invalid Bitcoin bech32 address\n" unless defined $hrp;
    return _p(BITCOIN_P2WPKH, $prog, $a) if $version == 0 && length($prog) == 20;
    return _p(BITCOIN_P2WSH, $prog, $a)  if $version == 0 && length($prog) == 32;
    return _p(BITCOIN_TAPROOT, $prog, $a) if $version == 1 && length($prog) == 32;
    die "unsupported Bitcoin witness program\n";
}

sub _base58_bitcoin {
    my ($a) = @_;
    my $raw = base58_decode($a);
    if (defined $raw && length($raw) == 25) {
        my $body = base58check_decode($a);
        if (defined $body && length($body) == 21) {
            return _p(BITCOIN_P2PKH, substr($body, 1), $a) if ord($body) == 0x00;
            return _p(BITCOIN_P2SH, substr($body, 1), $a)  if ord($body) == 0x05;
        }
    }
    return undef;
}

# The main network's enterprise address (addr1v...) of a 28-byte payment key hash.
sub cardano_enterprise { my ($key_hash) = @_; return bech32_encode_plain('addr', "\x61" . $key_hash); }

sub _cardano {
    my ($a) = @_;
    my ($hrp, $raw) = bech32_decode_plain($a);
    die "invalid Cardano address (a typo or a wrong checksum)\n" unless defined $hrp && $hrp eq 'addr' && length $raw;
    my ($kind, $network) = (ord($raw) >> 4, ord($raw) & 0x0F);
    die "a Cardano address of another network than the main network (network id $network)\n" if $network != 1;
    return _p(CARDANO, substr($raw, 1, 28), $a) if $kind == 6 && length($raw) == 29;
    if (($kind == 0 || $kind == 2) && length($raw) == 57) {
        # a base address (payment key + stake part) is the account of its payment key, written as its enterprise address
        my $shown = cardano_enterprise(substr $raw, 1, 28);
        return _p(CARDANO, substr($raw, 1, 28), $shown, "$a is read as the account $shown (the enterprise address of its payment key)");
    }
    die "a Cardano base address whose payment part is a script: no key signs for it\n" if $kind == 1 || $kind == 3;
    die "a Cardano pointer address: give the base (addr1q\xE2\x80\xA6) or enterprise (addr1v\xE2\x80\xA6) address of the payment key\n" if $kind == 4;
    die "a Cardano pointer address of a script: no key signs for it\n" if $kind == 5;
    die "a Cardano enterprise address of a script: no key signs for it\n" if $kind == 7;
    die "a Cardano reward (stake) address: it holds no payment key, so it names no account\n" if $kind == 14 || $kind == 15;
    die "invalid Cardano address (a header or a length no Cardano address has)\n";
}

use constant ONE_CASE => "read as a Solana key only with the chain named (--chain solana): a Solana key is written in upper and lower case letters, "
    . "and this text is in one case (but for at most one letter), as a mistyped Bitcoin bech32 address is";

# Detection (addresses.md 3, step 7). A text that begins like one form's address and is refused as it goes on to the
# forms below that carry a checksum; the forms without one (Solana, 64 hex) are never tried for such a text.
sub _auto {
    my ($a) = @_;
    my @refusal;
    return _p(ETHEREUM, from_hex(substr $a, 2), $a) if length($a) == 42 && _0x($a) && _hex_n(substr($a, 2), 40);
    return _zbc_form($a) if _looks_zbc($a);
    if (lc(substr $a, 0, 5) =~ /\A(?:bc1|tb1|bcrt1)/) {
        my $p = eval { _bech32_bitcoin($a) };
        return $p if $p;
        chomp(my $e = "$@"); push @refusal, $e;
    }
    my $first = substr $a, 0, 1;
    if (($first eq '1' || $first eq '3') && length($a) >= 26 && length($a) <= 35) {
        my $p = _base58_bitcoin($a);
        return $p if $p;
    }
    my $low = lc substr $a, 0, 11;
    my $decided = length($a) > 5 && (substr($a, 0, 5) eq 'addr1' || substr($a, 0, 5) eq 'ADDR1');
    my $cardano_note = '';
    if (index($low, 'addr_test1') == 0) { $cardano_note = "a Cardano testnet address: the account is the main network's addr1\xE2\x80\xA6 address of the same key"; }
    elsif (index($low, 'stake1') == 0 || index($low, 'stake_test1') == 0) { $cardano_note = "a Cardano reward (stake) address: it holds no payment key, so it names no account"; }
    elsif (!$decided && length($a) > 5 && index($low, 'addr1') == 0) { $cardano_note = "invalid Cardano address (a typo or a wrong checksum)"; }
    if ($decided) {
        my $p = eval { _cardano($a) };
        return $p if $p;
        chomp(my $e = "$@"); push @refusal, $e;
    }
    if ($first eq 'T' && length($a) == 34) {
        my $body = base58check_decode($a);
        return _p(TRON, substr($body, 1), $a) if defined $body && length($body) == 21 && ord($body) == 0x41;
        push @refusal, 'invalid Tron address';
    }
    if ($first eq 'r' && length($a) >= 25 && length($a) <= 35) {
        my $body = base58check_decode($a, RIPPLE_ALPHABET);
        return _p(RIPPLE, substr($body, 1), $a) if defined $body && length($body) == 21 && ord($body) == 0x00;
        push @refusal, 'invalid Ripple address';
    }
    if (substr($a, 0, 3) eq 'tz1') {
        my $body = base58check_decode($a);
        return _p(TEZOS, substr($body, 3), $a) if defined $body && length($body) == 23 && substr($body, 0, 3) eq "\x06\xa1\x9f";
        push @refusal, 'invalid Tezos address';
    }
    my ($ssp, $ssid) = ss58_decode($a);
    return _p(POLKADOT, $ssid, $a) if defined $ssp && length($ssid) == 32;
    if (!@refusal && length($a) >= 32 && length($a) <= 44) {
        my $d = base58_decode($a);
        if (defined $d && length($d) == 32) {
            my $lower = () = $a =~ /[a-z]/g;
            my $upper = () = $a =~ /[A-Z]/g;
            return _p(SOLANA, $d, $a) if ($lower < $upper ? $lower : $upper) > 1;
            push @refusal, ONE_CASE;
        }
    }
    return _p(ZOOBC, from_hex($a), $a) if !@refusal && _hex_n($a, 64);
    die join('; ', @refusal) . "\n" if @refusal;
    my $raw = base58_decode($a);
    die "a Cardano Byron (legacy) address: give the Shelley address (addr1\xE2\x80\xA6) of the account\n"
        if defined $raw && length($raw) > 40 && substr($raw, 0, 3) eq "\x82\xd8\x18";
    die "$cardano_note\n" if $cardano_note ne '';
    die "unrecognised address. Supported: ZooBC (ZBC_/ZBQ_/ZBS_), Bitcoin, Ethereum, Solana, Polkadot, Cardano, Ripple, Tron, Tezos. "
        . "Use --chain to force one.\n";
}

# Whether 40 hex digits are in mixed case and their EIP-55 checksum does not match. One case only carries no checksum.
sub eip55_fails {
    my ($digits) = @_;
    return 0 unless $digits =~ /[a-f]/ && $digits =~ /[A-F]/;
    my $h = to_hex(keccak256(lc $digits));
    for my $i (0 .. length($digits) - 1) {
        my $c = substr $digits, $i, 1;
        next unless $c =~ /[A-Fa-f]/;
        return 1 if (hex(substr $h, $i, 1) >= 8 ? 1 : 0) != ($c =~ /[A-F]/ ? 1 : 0);
    }
    return 0;
}

# Read an address as spec/addresses.md section 3 says; `chain` names the chain (--chain). A node's name (ZNK_) reads as the
# node's own account, type 17: parse_account refuses it. What is refused is refused: there is no second reading.
# Dies with a one-line message.
sub parse_address {
    my ($text, $chain) = @_;
    (my $a = $text // '') =~ s/\A[ \t\r\n]+|[ \t\r\n]+\z//g;
    my $hint = defined $chain && $chain ne '' ? $CHAINS{ lc $chain } : undef;   # a name that is no chain's is no hint
    my $zoobc_hint = defined $hint && ($hint eq 'zbc' || $hint eq 'zbs');
    if ((!defined $hint || $zoobc_hint) && _looks_zbc($a)) {
        my $prefix = substr zbc_significant($a), 0, 3;
        die "ZTX_ is a transaction id, not an account\n" if $prefix eq 'ZTX';
        die "ZBG_ is a gateway's machine key, not an account: pay its owner's ZBC_ address\n" if $prefix eq 'ZBG';
        die "ZBR_ is a relay's machine key, not an account: pay its owner's ZBC_ address\n" if $prefix eq 'ZBR';
        die "the prefix ${prefix}_ names no account (accounts are ZBC_ and ZBQ_, datasets ZBS_, node keys ZNK_)\n" unless $prefix =~ /\A(?:ZBC|ZBQ|ZBS|ZNK)\z/;
        if ($prefix eq 'ZNK') {
            my $p = _hinted($a, $hint);
            return $p->type == ZOOBC ? _p(NODE, $p->payload, $a) : $p;
        }
    }
    if (_hex_n($a, 64)) {
        return _p(ZOOBC, from_hex($a), $a) if defined $hint && $hint eq 'zbc';
        die "64 hex characters are a key or a hash, not an address: write the ZBC_ form, or say the chain is ZooBC "
            . "to pay the account of that key\n" unless defined $hint;
    }
    die "the Ethereum address is in mixed case, so it carries an EIP-55 checksum, and the checksum does not match: "
        . "a character is wrong\n"
        if (!defined $hint || $hint eq 'eth') && length($a) == 42 && _0x($a) && _hex_n(substr($a, 2), 40) && eip55_fails(substr $a, 2);
    return _hinted($a, $hint);
}

use constant NODE_NAME => "this is a node's name, not an account: name its owner's ZBC_ account";
# The node's own words for the two places of an envelope where a node's account may not stand (addresses.md 3).
use constant NODE_RECEIVES_NOTHING   => "a node's own account (type 17) receives nothing: name its owner's account";
use constant NODE_APPROVES_NO_ESCROW => "a node's own account (type 17) approves no escrow";
my %ROLES = (recipient => NODE_RECEIVES_NOTHING, new_recipient => NODE_RECEIVES_NOTHING, receiver => NODE_RECEIVES_NOTHING,
             proposed_sender => NODE_RECEIVES_NOTHING, approver => NODE_APPROVES_NO_ESCROW);

# Whether a text is a node's name (ZNK_) in any spelling; whether typed account bytes are a node's own account (type 17).
sub is_node_name { my ($text) = @_; return zbc_significant($text) =~ /\AZNK/ ? 1 : 0; }
sub is_node_account { my ($account) = @_; return substr($account // '', 0, 4) eq pack('l<', NODE) ? 1 : 0; }

# parse_address for text that names an account to pay, to approve or to write into a body: refuses a node's name (ZNK_).
# parse_address reads such a name as the node's own account (type 17), which receives nothing: the chain refuses a transfer
# to it (spec/node-keys.md 5, addresses.md 3). `role`: the parameter it is for; a recipient and an escrow approver are
# refused in the node's own words. Dies with a ZBC::Address::NodeAccountError for a node, with a text for anything else
# that is no account.
sub parse_account {
    my ($text, $chain, $role) = @_;
    my $why = $ROLES{ $role // '' } // NODE_NAME;
    die ZBC::Address::NodeAccountError->new($why) if is_node_name($text);
    my $p = parse_address($text, $chain);
    die ZBC::Address::NodeAccountError->new($why) if $p->type == NODE;
    return $p;
}

# A registry key parameter: 64 hex (optionally 0x) or a ZNK_/ZBG_/ZBR_ text address; 32 bytes. An account's address is none.
sub parse_key32 {
    my ($text) = @_;
    if (length($text) == 66 && substr($text, 3, 1) eq '_') {
        my $kind = uc substr $text, 0, 3;
        die "a registry key is a ZNK_, ZBG_ or ZBR_ address or 64 hex characters, not a ${kind}_ address\n" unless $kind =~ /\A(?:ZNK|ZBG|ZBR)\z/;
        my ($prefix, $payload) = decode_zbc_address($text);
        die "invalid address checksum\n" unless defined $prefix;
        return $payload;
    }
    my $h = _0x($text) ? substr($text, 2) : $text;
    die "key must be a 64-hex string or a ZNK_/ZBG_/ZBR_ address\n" unless is_hex($h, 64);
    return from_hex($h);
}

1;
