# SPDX-License-Identifier: MIT
# Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
package ZBC::Body;
# Parameter validation and the generic body serialiser driven by spec/transactions (encodings of index.json).
use strict; use warnings;
use Exporter 'import';
use Math::BigInt try => 'GMP,FastCalc';
use ZBC::Address qw(NODE_NAME ZOOBC is_node_name parse_account parse_key32);
use ZBC::Encoding qw(is_hex from_hex);
use ZBC::Error ();
use ZBC::ExitCode qw(usage);
use ZBC::Keys qw(key_pair);
use ZBC::Transaction qw(u32 u64);

our @EXPORT_OK = qw(shown digits_only len8 len16 parse_integer split_list validate_param encode_field build_body percent_to_basis_points);
our %EXPORT_TAGS = (all => \@EXPORT_OK);

my %LIMITS = (int64 => ['-9223372036854775808', '9223372036854775807'], uint64 => ['0', '18446744073709551615'],
              uint32 => ['0', '4294967295'], uint8 => ['0', '255']);

# A refused value as an error text repeats it: never one that may be a private key given in the wrong place.
sub shown {
    my ($value) = @_;
    return 'a text that may be a private key (not repeated here)' if ZBC::Error::may_be_a_key($value);
    return "\"$value\"";
}

# A whole number as it is written (cli-contract.md 7): the digits 0 to 9 and nothing else, `minus`: with a minus in front or
# without. No plus sign, no space or line end before or after, no digit of another script: \d takes those digits in a decoded
# text and $ stands before a last line end too, so neither is used here.
sub digits_only {
    my ($text, $minus) = @_;
    return 0 unless defined $text;
    return ($minus ? $text =~ /\A-?[0-9]+\z/ : $text =~ /\A[0-9]+\z/) ? 1 : 0;
}

# The canonical decimal string of a whole number within the range of `kind`; dies with a usage error otherwise.
sub parse_integer {
    my ($value, $kind, $name) = @_;
    $value //= '';
    die usage(sprintf '%s must be a whole number, got %s', $name, shown($value)) unless digits_only($value, 1);
    # the minus, not the value: -0 too; before the range, which would say less
    die usage("$name must not be negative, got: $value") if substr($value, 0, 1) eq '-' && $kind =~ /\A(?:uint64|uint32|uint8)\z/;
    my $n = Math::BigInt->new($value);
    my $lim = $LIMITS{$kind} // $LIMITS{int64};
    die usage("$name is out of range for $kind") if $n->bcmp($lim->[0]) < 0 || $n->bcmp($lim->[1]) > 0;
    return $n->bstr;
}

# A line end is no space of a list: the entry is refused with it.
sub split_list { my ($s) = @_; return grep { length } map { s/\A[ \t]+|[ \t]+\z//gr } split /,/, $s // ''; }

sub _strip { return ZBC::Error::text($_[0]); }
sub _is_node_error { my ($e) = @_; return ref $e && ref $e eq 'ZBC::Address::NodeAccountError'; }

# Check one parameter value against its kind (spec/transactions/index.json param_kinds); returns the value to keep.
sub validate_param {
    my ($p, $value) = @_;
    my ($kind, $name) = ($p->{kind}, $p->{name});
    my ($size, $least, $most) = (length $value, $p->{min_bytes}, $p->{max_bytes});
    die usage($size ? "$name must be at least $least bytes long" : "$name must not be empty") if defined $least && $size < $least;
    die usage("$name must be at most $most bytes long, got $size") if defined $most && $size > $most;
    if ($kind eq 'privkey') {
        my @keys = $p->{list} ? split_list($value) : ($value);
        die usage($p->{list} ? "$name must be private keys of 64 hex characters, comma separated" : "$name must be 64 hex characters (a 32-byte private key)")
            unless @keys && !grep { !is_hex($_, 64) } @keys;
    } elsif ($kind eq 'address') {
        my $account = eval { parse_account($value, '', $name) };
        unless ($account) {
            my $e = $@;
            die usage(_strip($e)) if _is_node_error($e);
            die usage("invalid $name: " . _strip($e));
        }
        die usage("invalid $name: a ZooBC account (ZBC_...) is needed here") if $p->{zbc_only} && $account->type != ZOOBC;
    } elsif ($kind eq 'address_list') {
        for my $a (split_list($value)) { eval { parse_account($a); 1 } or die usage("invalid $name entry $a: " . _strip($@)); }
    } elsif ($kind eq 'split_list') {   # the shares are read when the body is built; a node's name is refused here
        for my $it (split_list($value)) { die usage("invalid $name entry $it: " . NODE_NAME) if is_node_name($it); }
    } elsif ($kind eq 'key') {
        eval { parse_key32($value); 1 } or die usage("invalid $name: " . _strip($@));
    } elsif (exists $LIMITS{$kind}) {
        my $n = Math::BigInt->new(parse_integer($value, $kind, $name));
        # No number is negative (cli-contract.md 7): the minus is refused, so -0 too. An id may have one: 8 bytes of a hash read
        # with a sign, kind int64 and no `min`.
        die usage("$name must not be negative, got: $value") if substr($value, 0, 1) eq '-' && ($kind ne 'int64' || ($p->{min} // -1) >= 0);
        if ((defined $p->{min} && $n->bcmp($p->{min}) < 0) || (defined $p->{max} && $n->bcmp($p->{max}) > 0)) {
            die usage(defined $p->{max} ? sprintf('%s must be between %s and %s', $name, $p->{min} // 0, $p->{max}) : "$name must be at least $p->{min}");
        }
        die usage("$name must not be 0") if $p->{not_zero} && $n->is_zero;
        return $value;
    } elsif ($kind eq 'hex32') {
        die usage("$name must be 64 hex characters (32 bytes)") unless is_hex($value, 64);
    } elsif ($kind eq 'hexbytes') {
        die usage("$name must be hex") unless is_hex($value);
    }
    return $value;
}

sub _holds {
    my ($when, $params) = @_;
    die "unsupported condition $when\n" unless $when =~ /\A([A-Za-z0-9_]+) != (0|'')\z/;
    my $v = $params->{$1} // '';
    return $2 eq '0' ? (($v eq '' ? 0 : $v) != 0) : ($v ne '');
}

# A length in one or two bytes, then the bytes: more than the length can say is refused, never cut.
sub len8 {
    my ($name, $bytes) = @_;
    die usage("$name is longer than 255 bytes") if length($bytes) > 255;
    return chr(length $bytes) . $bytes;
}
sub len16 {
    my ($name, $bytes) = @_;
    die usage("$name is longer than 65535 bytes") if length($bytes) > 65535;
    return pack('S<', length $bytes) . $bytes;
}

# The bytes of one body field. `files` maps file parameters to their bytes; `computed` holds what custom hooks produced.
# Split policy (type 54): shares are basis points, 1 = 0.01%. Integer arithmetic only — never a
# float — so 29.5 is exactly 2950 here, in every other port, and in the C++ reference.
our $SPLIT_POLICY_MAX_RECIPIENTS = 10;
our $SPLIT_POLICY_SCALE = 10000;

sub percent_to_basis_points {
    my ($pct, $src) = @_;
    $src //= 'share';
    my ($int_part, $frac) = split /\./, $pct, 2;
    $int_part //= ''; $frac //= '';
    die usage("$src: share " . shown($pct) . " takes at most two decimals") if length($frac) > 2;
    $frac .= '0' while length($frac) < 2;
    my $digits = ($int_part eq '' ? '0' : $int_part) . $frac;
    die usage("$src: share " . shown($pct) . " is not a number") unless digits_only($digits);
    my $n = length($digits) > 9 ? 0 : 0 + $digits;
    die usage("$src: share " . shown($pct) . " must be between 0.01 and 100") if length($digits) > 9 || $n < 1 || $n > $SPLIT_POLICY_SCALE;
    return $n;
}

sub encode_field {
    my ($f, $params, $sender, $files, $computed) = @_;
    return $computed->{ $f->{name} } if $computed && exists $computed->{ $f->{name} };
    my ($enc, $src) = ($f->{encoding}, $f->{from});
    my $value = $params->{$src} // '';
    if ($f->{when_zero} && ($value eq '' || (digits_only($value, 1) && Math::BigInt->new($value)->bcmp(0) <= 0))) { $value = $params->{ $f->{when_zero} } // '0'; }
    return chr(parse_integer($value, 'uint8', $f->{name})) if $enc eq 'u8';
    if ($enc eq 'u16le') {
        my $n = parse_integer($value, 'uint32', $f->{name});
        die usage("$f->{name} must be between 0 and 65535") if $n > 65535;   # refused, never cut
        return pack('S<', $n);
    }
    return u32(parse_integer($value, 'uint32', $f->{name})) if $enc eq 'u32le';
    return u64(parse_integer($value, 'int64', $f->{name})) if $enc eq 'u64le';
    if ($enc eq 'hex') {
        my $b = from_hex($value);
        die usage(sprintf '%s must be %d bytes (%d hex)', $src, $f->{size}, 2 * $f->{size}) if defined $f->{size} && length($b) != $f->{size};
        return $b;
    }
    return len16($src, from_hex($value)) if $enc eq 'hex16';
    if ($enc eq 'bytes32') { my $b = ($files && exists $files->{$src}) ? $files->{$src} : from_hex($value); return u32(length $b) . $b; }
    return len8($src, $value) if $enc eq 'str8';
    return len16($src, $value) if $enc eq 'str16';
    return u32(length $value) . $value if $enc eq 'str32';
    return parse_account($value, '', $src)->bytes if $enc eq 'address';
    if ($enc eq 'address32') { my $a = parse_account($value, '', $src)->bytes; return u32(length $a) . $a; }
    return len8($src, parse_account($value, '', $src)->bytes) if $enc eq 'address8';
    return join('', map { parse_account($_)->bytes } split_list($value)) if $enc eq 'address_list';
    if ($enc eq 'address_list8') {
        my @items = split_list($value);
        die usage("$src: at most 255 entries") if @items > 255;
        return chr(scalar @items) . join('', map { parse_account($_)->bytes } @items);
    }
    if ($enc eq 'split_list8') {
        my @items = split_list($value);
        @items = () if @items == 1 && ($items[0] eq 'clear' || $items[0] eq 'none');
        die usage("$src: at most $SPLIT_POLICY_MAX_RECIPIENTS recipients") if @items > $SPLIT_POLICY_MAX_RECIPIENTS;
        my $out = chr(scalar @items);
        my $total = 0;
        for my $it (@items) {
            my $eq = index($it, '=');
            die usage("$src: " . shown($it) . " is not ADDRESS=PERCENT") if $eq < 0;
            my $addr = substr($it, 0, $eq); $addr =~ s/\A[ \t]+|[ \t]+\z//g;
            my $pct  = substr($it, $eq + 1); $pct  =~ s/\A[ \t]+|[ \t]+\z//g;
            my $bp = percent_to_basis_points($pct, $src);
            $total += $bp;
            my $a = parse_account($addr)->bytes;
            $out .= len8($src, $a) . pack('v', $bp);
        }
        die usage("$src: shares add up to more than 100%") if $total > $SPLIT_POLICY_SCALE;
        return $out;
    }
    return $sender->account_bytes if $enc eq 'sender_address';
    if ($enc eq 'pubkey_of_key') {
        die usage("$src must be 64 hex characters (a 32-byte private key)") unless is_hex($value, 64);
        return key_pair($value)->public_key;
    }
    return parse_key32($value) if $enc eq 'key32';
    return from_hex($f->{value} // '') if $enc eq 'literal';
    die "field $f->{name} needs a custom hook\n" if $enc eq 'custom';
    die "unknown encoding $enc\n";
}

# The whole body of a non-custom transaction.
sub build_body {
    my ($spec, $params, $sender, $files, $computed) = @_;
    my $out = '';
    for my $f (@{ $spec->{body} }) {
        next if $f->{when} && !_holds($f->{when}, $params);
        $out .= encode_field($f, $params, $sender, $files, $computed);
    }
    return $out;
}

1;
