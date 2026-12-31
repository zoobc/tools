# SPDX-License-Identifier: MIT
# Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
package ZBC::JSON;
# The one reader of every JSON text this library takes (spec/api.md 1): a node's answer, --json-input, a --request file, the answer
# file of verify-wallet-notice and the notice in it.
#
# JSON as RFC 8259 has it: UTF-8, every text in it whole Unicode (half of a surrogate pair is none), no NaN and no Infinity. The
# kinds stay apart: a text is a scalar of bytes, a whole number that fits 64 bits a number of Perl, a larger one a Math::BigInt with
# all its digits, one with a fraction or an exponent a Math::BigFloat, true and false JSON::PP::Boolean, null undef. JSON::PP is not
# used for reading: it joins the halves of a pair over what stands between them, and makes a float of 2^64.
use strict; use warnings; no warnings 'recursion';   # deep JSON is JSON: no warning of Perl's own on standard error
use B ();
use Exporter 'import';
use JSON::PP ();
use Math::BigFloat ();
use Math::BigInt try => 'GMP,FastCalc';
use Scalar::Util qw(refaddr);

our @EXPORT_OK = qw(DEPTH_PRINTED is_utf8_text json_decode json_int json_uint json_text of_kinds);
use constant DEPTH_PRINTED => 1024;   # for JSON::PP's max_depth: what was read and stands inside an answer is printed whole
use constant { DEPTH_MOST => 512, DIGITS_MOST => 4300, EXPONENT_MOST => 9999 };   # what no node writes, and what would fill the memory

# Whether bytes are UTF-8 as Unicode has it: no overlong form, no half of a surrogate pair, nothing above U+10FFFF.
sub is_utf8_text {
    my ($bytes) = @_;
    return 1 unless $bytes =~ /[^\x00-\x7f]/;
    return 0 if utf8::is_utf8($bytes) && $bytes =~ /[^\x00-\xff]/;
    $bytes =~ s/[\xc2-\xdf][\x80-\xbf]|\xe0[\xa0-\xbf][\x80-\xbf]|[\xe1-\xec\xee\xef][\x80-\xbf]{2}|\xed[\x80-\x9f][\x80-\xbf]|\xf0[\x90-\xbf][\x80-\xbf]{2}|[\xf1-\xf3][\x80-\xbf]{3}|\xf4[\x80-\x8f][\x80-\xbf]{2}//g;
    return $bytes =~ /[^\x00-\x7f]/ ? 0 : 1;
}

# A JSON document (UTF-8 bytes) as Perl data, every text in bytes; dies when it is no JSON. Of two members of one name the last
# counts. `order`, a hash reference: for each object (by Scalar::Util::refaddr) its names as they stand in the document.
sub json_decode {
    my ($raw, $order) = @_;
    die "no JSON\n" unless defined $raw;
    utf8::encode($raw) if utf8::is_utf8($raw);
    die "no JSON: it is no UTF-8\n" unless is_utf8_text($raw);
    pos($raw) = 0;
    my $value = _value(\$raw, $order, 0);
    $raw =~ /\G[ \t\r\n]*/gc;
    die "no JSON: something follows the value\n" if pos($raw) != length $raw;
    return $value;
}

my %WORDS = (true => JSON::PP::true(), false => JSON::PP::false(), null => undef);
my %ESCAPES = ('"' => '"', '\\' => '\\', '/' => '/', b => "\x08", f => "\x0c", n => "\n", r => "\r", t => "\t");

sub _value {
    my ($r, $order, $depth) = @_;
    die "no JSON: nested too deeply\n" if $depth > DEPTH_MOST;
    $$r =~ /\G[ \t\r\n]*/gc;
    return _string($r) if $$r =~ /\G"/gc;
    return _number($1, $2 // '', $3 // '') if $$r =~ /\G(-?(?:0|[1-9][0-9]*))(\.[0-9]+)?([eE][+-]?[0-9]+)?/gc;
    return $WORDS{$1} if $$r =~ /\G(true|false|null)/gc;
    if ($$r =~ /\G\[/gc) {
        my @list;
        return \@list if $$r =~ /\G[ \t\r\n]*\]/gc;
        while (1) {
            push @list, _value($r, $order, $depth + 1);
            next if $$r =~ /\G[ \t\r\n]*,/gc;
            return \@list if $$r =~ /\G[ \t\r\n]*\]/gc;
            die "no JSON: a list is not closed\n";
        }
    }
    if ($$r =~ /\G\{/gc) {
        my (%object, @names);
        $order->{ refaddr \%object } = \@names if $order;
        return \%object if $$r =~ /\G[ \t\r\n]*\}/gc;
        while (1) {
            die "no JSON: an object's member has no name\n" unless $$r =~ /\G[ \t\r\n]*"/gc;
            my $name = _string($r);
            die "no JSON: a name without its value\n" unless $$r =~ /\G[ \t\r\n]*:/gc;
            push @names, $name unless exists $object{$name};
            $object{$name} = _value($r, $order, $depth + 1);
            next if $$r =~ /\G[ \t\r\n]*,/gc;
            return \%object if $$r =~ /\G[ \t\r\n]*\}/gc;
            die "no JSON: an object is not closed\n";
        }
    }
    die "no JSON: no value where one belongs\n";
}

# The text after its opening quote, as UTF-8 bytes.
sub _string {
    my ($r) = @_;
    my $text = '';
    while (1) {
        if ($$r =~ /\G([^"\\\x00-\x1f]+)/gc) { $text .= $1; }
        elsif ($$r =~ /\G"/gc) { return $text; }
        elsif ($$r =~ /\G\\(["\\\/bfnrt])/gc) { $text .= $ESCAPES{$1}; }
        elsif ($$r =~ /\G\\u([0-9a-fA-F]{4})/gc) {
            my $code = hex $1;
            if ($code >= 0xD800 && $code <= 0xDFFF) {
                die "no JSON: half of a surrogate pair\n" unless $code < 0xDC00 && $$r =~ /\G\\u([dD][c-fC-F][0-9a-fA-F]{2})/gc;
                $code = 0x10000 + (($code - 0xD800) << 10) + (hex($1) - 0xDC00);
            }
            my $char = chr $code;
            utf8::encode($char);
            $text .= $char;
        }
        else { die "no JSON: a text is not closed, or holds what a text cannot\n"; }
    }
}

sub _number {
    my ($whole, $fraction, $exponent) = @_;
    die "no JSON a tool can hold: a number of too many digits\n" if length($whole) + length($fraction) > DIGITS_MOST;
    if ($fraction ne '' || $exponent ne '') {
        my ($digits) = $exponent =~ /([0-9]+)\z/;
        die "no JSON a tool can hold: a number of too many digits\n" if defined $digits && (($digits =~ s/\A0+//r) || 0) > EXPONENT_MOST;
        return Math::BigFloat->new($whole . $fraction . $exponent);
    }
    return 0 if $whole eq '-0';
    return 0 + $whole if length($whole) <= 18;
    my $n = Math::BigInt->new($whole);
    return $n->bcmp('-9223372036854775808') >= 0 && $n->bcmp('18446744073709551615') <= 0 ? 0 + $whole : $n;
}

# ---- the kind of a value that was read ---------------------------------------------------------------
# Each looks at a copy: a number that was used as a text once may forget its kind.

# The decimal text of a value that was written as a whole number from -2^63 to 2^64 - 1; undef for anything else: "5", 1e30, 5.5,
# 2.0, true, null and 18446744073709551616 are none.
sub json_int {
    my ($v) = @_;
    return undef if !defined $v || ref $v;
    my $flags = B::svref_2object(\$v)->FLAGS;
    return ($flags & B::SVp_IOK) && !($flags & B::SVp_POK) && !($flags & B::SVp_NOK) ? "$v" : undef;
}

# The same, from 0 up.
sub json_uint { my $n = json_int($_[0]); return defined $n && substr($n, 0, 1) ne '-' ? $n : undef; }

# Whether the value is a text.
sub json_text {
    my ($v) = @_;
    return 0 if !defined $v || ref $v;
    return B::svref_2object(\$v)->FLAGS & B::SVp_POK ? 1 : 0;
}

my %KINDS = (text => \&json_text,
             bool => sub { return ref $_[0] eq 'JSON::PP::Boolean' ? 1 : 0; },
             int  => sub { my $n = json_int($_[0]); return defined $n && $n <= 9223372036854775807 ? 1 : 0; });

# Whether a row of a node's answer is an object whose members are of the kinds the node writes: text, int (a whole number of 64
# bits with a sign) or bool. A member that is not there says nothing; null is none of them. What a command signs or shows is read
# from an answer only when this holds (commands.md, the preface).
sub of_kinds {
    my ($row, %kinds) = @_;
    return 0 unless ref $row eq 'HASH';
    for my $name (keys %kinds) { return 0 if exists $row->{$name} && !$KINDS{ $kinds{$name} }->($row->{$name}); }
    return 1;
}

1;
