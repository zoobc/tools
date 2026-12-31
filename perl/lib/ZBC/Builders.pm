# SPDX-License-Identifier: MIT
# Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
package ZBC::Builders;
# The commands of spec/commands.md whose body, recipient or answer a table row cannot say.
#
# `build` makes one transaction's parts; what a node has to say first is asked through the ZBC::Client given, and offline (no
# client) nothing is asked. The refusals are those of the C++ tools, with their words.
use strict; use warnings;
use Exporter 'import';
use JSON::PP ();
use Math::BigInt ();
use ZBC::SHA3 ();
use ZBC::Ed25519 ();
use ZBC::Address qw(parse_account);
use ZBC::Body qw(parse_integer shown len8 len16);
use ZBC::Client ();
use ZBC::Encoding qw(is_hex from_hex to_hex);
use ZBC::Error;
use ZBC::ExitCode qw(:all);
use ZBC::JSON qw(is_utf8_text json_decode json_int json_text of_kinds);
use ZBC::Keys qw(key_pair);
use ZBC::Transaction qw(SEND_ZBC u32 u64);

our @EXPORT_OK = qw(check_values read_batch batch_body voucher_qr parse_voucher_qr voucher_create_body check_voucher_amount open_vouchers
                    sender_entry list_holder source_host group_consent_digest build is_custom json_int named_fee answered_rows answered_holder
                    BATCH_MAX_LINES VOUCHER_MIN_AMOUNT VOUCHER_CREATE VOUCHER_CLAIM SET_BLOCK_LINES ENTRY_NEEDS_CHAIN);
our %EXPORT_TAGS = (all => \@EXPORT_OK);

use constant { SETUP_ACCOUNT_DATASET => 3, REMOVE_ACCOUNT_DATASET => 259 };

package ZBC::Built;
# One transaction's parts: type, recipient (typed bytes or ''), body, extra (fields of the answer), escrow (a ZBC::Escrow or
# undef), fee: what is paid when the caller gave no fee (undef = the default fee), fee_times: the default fee is paid so many
# times (one per line, payment or voucher).
sub new {
    my ($class, $type, $recipient, $body, %f) = @_;
    return bless { type => $type, recipient => $recipient, body => $body, extra => $f{extra} // {}, escrow => $f{escrow}, fee => $f{fee}, fee_times => $f{fee_times} // 1 }, $class;
}
sub type      { $_[0]->{type} }
sub recipient { $_[0]->{recipient} }
sub body      { $_[0]->{body} }
sub extra     { $_[0]->{extra} }
sub escrow    { $_[0]->{escrow} }
sub fee       { $_[0]->{fee} }
sub fee_times { $_[0]->{fee_times} }

package ZBC::Builders;

# ---- what several commands share -------------------------------------------------------------------

sub _is_error { my ($e) = @_; return ref $e && eval { $e->isa('ZBC::Error') } ? 1 : 0; }

# The typed account of an address in any form; a node's name and anything else are a usage error.
sub _account {
    my ($text, $chain, $refusal, $role) = @_;
    my $p = eval { parse_account($text, $chain // '', $role // '') };
    return $p->bytes if $p;
    die usage(ZBC::Error::text($@)) if ref $@ eq 'ZBC::Address::NodeAccountError';
    die usage($refusal);
}

sub _whole {
    my ($text, $name, $least, $most) = @_;
    $least //= 0; $most //= '9223372036854775807';
    my $n = parse_integer($text, 'int64', $name);
    die usage("$name must not be negative, got: $text") if substr($text, 0, 1) eq '-' && $least >= 0;   # the minus, not the value: -0 too (cli-contract.md 7)
    die usage("$name must be between $least and $most") if $n < $least || $n > $most;
    return $n;
}

sub _str8  { my ($b, $name) = @_; return len8($name // 'an account', $b); }
sub _str16 { my ($b, $name) = @_; return len16($name, $b); }
sub _str32 { my ($b) = @_; return u32(length $b) . $b; }
sub _printable { my ($s) = @_; return $s =~ /\A[\x20-\x7e]*\z/ ? 1 : 0; }

sub _need_genesis {
    my ($ctx, $words) = @_;
    die usage($words) unless $ctx->version == 2 && length($ctx->genesis_hash) == 32;
    return $ctx->genesis_hash;
}

# ---- what a node's answer holds (commands.md, the preface) -----------------------------------------

sub _no_answer { my ($about) = @_; return ZBC::Error->new(INTERNAL, "the node's answer about the $about is not the expected JSON"); }

# The fee a node names for a claim (4.2) or a reply (5): the first of `members` its answer holds, a whole number a fee can be.
# Anything else, and none at all, is no answer, and nothing is signed with it.
sub named_fee {
    my ($answer, $about, @members) = @_;
    my ($member) = grep { exists $answer->{$_} } @members;
    my $fee = defined $member ? json_int($answer->{$member}) : undef;
    die _no_answer($about) if !defined $fee || $fee < 0 || $fee > 9223372036854775807;
    return 0 + $fee;
}

# ---- small checks of generic commands (spec/commands.md 1) -----------------------------------------

# What a row does not say: an order's expiry lies ahead, an on-chain path begins with /, a spending limit has its window.
sub check_values {
    my ($command, $params, $timestamp) = @_;
    if ($command eq 'swap-create' || $command eq 'order-place' || $command eq 'place-stop-order') {
        my $expiry = length($params->{expiry} // '') ? $params->{expiry} : 0;
        # a market order never rests: its expiry does nothing
        my $market = $command eq 'order-place' && ((length($params->{flags} // '') ? $params->{flags} : 0) & 1);
        die usage("expiry $expiry is not after the transaction's time $timestamp: it is a Unix time in seconds (for example now + 3600), 0 = until cancelled")
            if $expiry != 0 && $expiry <= $timestamp && !$market;
    }
    die usage('path must start with /') if $command =~ /\Adfs-(?:create|update|delete)-file\z/ && substr($params->{path} // '', 0, 1) ne '/';
    my $number = sub { my $n = $params->{ $_[0] } // ''; return $n eq '' ? 0 : $n; };
    die usage('period_blocks is required with a spend_limit') if $command eq 'set-member-permissions' && $number->('spend_limit') > 0 && $number->('period_blocks') == 0;
    return;
}

# ---- batches from a file (3) -----------------------------------------------------------------------

our %BATCH_MAX = ('send-zbc-batch' => 25, 'transfer-token-batch' => 32);
use constant BATCH_MAX_LINES => 10000;

# A spreadsheet puts double quotes around a field: one pair is taken off.
sub _unquoted { my ($field) = @_; return $field =~ /\A"(.*)"\z/s ? $1 : $field; }

# A blank parts two fields: a private key with a blank in it (pasted from a wrapped line) is two of them, each too short to be known
# as one. Whether the line holds a run of 48 or more hex characters that only its blanks and tabs break.
sub _blank_breaks_a_key {
    my ($line) = @_;
    return ZBC::Error::longest_hex_run($line =~ s/[ \t]//gr) > ZBC::Error::longest_hex_run($line) ? 1 : 0;
}

# Every line of the file, checked: a list of { line, token, recipient (typed bytes), amount }. A bad line is a usage error that
# names it, and nothing is sent. A line counts as typed: what may be a key in it, in whatever column, is not repeated.
sub read_batch {
    my ($command, $name, $content, $chain) = @_;
    my $tokens = $command eq 'transfer-token-batch';
    my $form = 'expected ' . ($tokens ? 'token_id,recipient,amount' : 'recipient,amount');
    my @acts;
    my $n = 0;
    $content =~ s/\A\xef\xbb\xbf//;   # a spreadsheet's byte-order mark
    for my $raw (split /\n/, $content, -1) {
        $n++;
        (my $line = $raw) =~ s/\r\z//;
        $line =~ s/\A[ \t]+//;
        next if $line eq '' || substr($line, 0, 1) eq '#';
        ZBC::Error::note_typed($line);
        my @f = map { _unquoted($_) } grep { length } split /[,\t ]/, $line;
        my ($token, $recipient, $amount);
        eval {
            die usage(sprintf '%s (%d fields given)', $form, scalar @f) if @f != ($tokens ? 3 : 2);
            $token = $tokens ? parse_integer($f[0], 'int64', 'token_id') : 0;
            die usage('token_id 0 is ZBC: use send-zbc-batch') if $tokens && $token == 0;
            my $to = $tokens ? $f[1] : $f[0];
            $recipient = _account($to, $chain, "invalid recipient $to", 'recipient');
            $amount = _whole($f[-1], 'amount');
            die usage('amount must be > 0') if $amount <= 0;
            1;
        } or do {
            my $e = $@;
            die $e unless _is_error($e);
            my $why = _blank_breaks_a_key($line)
                ? "$form; nothing of the line is repeated: without its blanks it holds 48 or more hex characters in a row, which may be a private key"
                : ZBC::Error::without_typed_keys($e->message);
            die usage("$name line $n: $why");
        };
        push @acts, { line => $n, token => $token, recipient => $recipient, amount => $amount };
        die usage(sprintf '%s: more than %d lines; split the file', $name, BATCH_MAX_LINES) if @acts > BATCH_MAX_LINES;
    }
    die usage(sprintf '%s: no %s in the file', $name, $tokens ? 'transfers' : 'payments') unless @acts;
    return \@acts;
}

sub batch_body {
    my ($command, $acts) = @_;
    die usage("a transaction carries at most $BATCH_MAX{$command} lines") if @$acts > $BATCH_MAX{$command};
    my $out = pack 'S<', scalar @$acts;
    $out .= ($command eq 'transfer-token-batch' ? u64($_->{token}) : '') . _str8($_->{recipient}) . u64($_->{amount}) for @$acts;
    return $out;
}

# ---- vouchers (4) ---------------------------------------------------------------------------------

use constant { VOUCHER_MIN_AMOUNT => 10000000, VOUCHER_CREATE => 63, VOUCHER_CLAIM => 64 };

# A voucher's QR text. Whoever holds it can claim the voucher: it is a private key.
sub voucher_qr { my ($genesis_hash, $seed) = @_; return uc sprintf 'ZBCV1:%s:%s', to_hex(substr $genesis_hash, 0, 4), to_hex($seed); }

# (the first 8 hex digits of the voucher's chain, the claim key's seed); a usage error that repeats nothing of the text.
sub parse_voucher_qr {
    my ($text) = @_;
    die usage("not a voucher's QR text (ZBCV1:<8 hex>:<64 hex>)") unless lc($text // '') =~ /\Azbcv1:([0-9a-f]{8}):([0-9a-f]{64})\z/;
    return ($1, from_hex($2));
}

# `entries`: each voucher's [claim key (32 bytes, public), amount].
sub voucher_create_body {
    my ($lifetime_blocks, $token_id, $entries) = @_;
    return pack('L<S<', $lifetime_blocks, scalar @$entries) . ($token_id != 0 ? u64($token_id) : '') . join('', map { $_->[0] . u64($_->[1]) } @$entries);
}

sub check_voucher_amount {
    my ($amount, $token_id) = @_;
    die usage('amount: a token voucher holds at least one step of its token') if $token_id != 0 && $amount <= 0;
    die usage(sprintf 'amount: a voucher holds at least %d units (0.1 ZBC)', VOUCHER_MIN_AMOUNT) if $token_id == 0 && $amount < VOUCHER_MIN_AMOUNT;
    return;
}

# The vouchers under a claim key a claim can be sent for now, in the node's order (open ones come first).
sub open_vouchers {
    my ($client, $claim_key, $create_tx_id) = @_;
    $create_tx_id //= '';
    my (@found, $past_open);
    my ($why, $listed, $cursor) = ('', 0, '');
    for (1 .. 100) {
        my ($status, $j) = $client->get_json(sprintf '/api/v1/vouchers/%s?limit=1000%s', to_hex($claim_key), $cursor ne '' ? "&cursor=$cursor" : '');
        die ZBC::Error->new(NOT_FOUND, 'no voucher is held under this claim key (never made, or finished and forgotten)') if $status == 404;
        die ZBC::Error->new($status >= 500 ? NODE_BUSY : REJECTED, "the node answered HTTP $status for the voucher") if $status != 200;
        die _no_answer('voucher') unless ref $j eq 'HASH' && ref $j->{vouchers} eq 'ARRAY';
        $past_open = 0;
        for my $c (@{ $j->{vouchers} }) {
            # create_tx_id is signed: a text that holds a whole number of 64 bits, also in a voucher that is passed over
            die _no_answer('voucher') unless of_kinds($c, create_tx_id => 'text', status => 'text', why_not => 'text', claimable => 'bool', blocks_left => 'int', amount => 'int', claim_yield => 'int')
                && eval { parse_integer($c->{create_tx_id}, 'int64', 'create_tx_id'); 1 };
            $listed++;
            $past_open = 1 unless ($c->{status} // '') eq 'open' && ($c->{blocks_left} // 0) > 0;
            next if $create_tx_id ne '' && $c->{create_tx_id} ne $create_tx_id;
            if ($c->{claimable}) { push @found, $c; }
            elsif ($why eq '') { ($why) = grep { length } $c->{why_not} // '', $c->{status} // '', 'not claimable'; }
        }
        last if !json_text($j->{next_cursor}) || ($create_tx_id ne '' ? scalar @found : $past_open);
        $cursor = $j->{next_cursor};
        die ZBC::Error->new(INTERNAL, "the node's page cursor is not the expected text") unless $cursor =~ /\A[0-9a-f.\-]*\z/;
    }
    unless (@found) {
        die ZBC::Error->new(REJECTED, 'the voucher cannot be claimed now: ' . ($why ne '' ? $why : 'no voucher of that creation under this key')) if $create_tx_id ne '';
        die ZBC::Error->new(REJECTED, sprintf 'no voucher under this claim key can be claimed now (%d listed%s)', $listed, $why ne '' ? "; the first: $why" : '');
    }
    return \@found;
}

# ---- sender lists and blocking lines (10, 11) ------------------------------------------------------

# The hash that stands for `sender` on the lists of `holder`, on one chain only.
sub sender_entry { my ($genesis_hash, $holder, $sender) = @_; return ZBC::SHA3::sha3_256('ZBC-SENDERS-1' . $genesis_hash . _str8($holder) . _str8($sender)); }

use constant ENTRY_NEEDS_CHAIN => 'an entry is bound to one chain: it needs its genesis (a node, or --genesis <hex>)';
sub _is_entry { my ($s) = @_; return $s =~ /\A[0-9a-f]{64}\z/ ? 1 : 0; }

# The rows of one page of a list: objects whose members are of these kinds (null, or not there: no rows).
sub answered_rows {
    my ($page, $name, %kinds) = @_;
    my $rows = $page->{$name} // [];
    die _no_answer('list') if ref $rows ne 'ARRAY' || grep { !of_kinds($_, %kinds) } @$rows;
    return @$rows;
}

# The account a node's answer names as the holder of a list, in hex, of 1 to 255 bytes: its length is one byte in the entry's hash.
# An entry made for another holder does nothing and looks as if it did.
sub answered_holder {
    my ($answer, $name) = @_;
    my $holder = $answer->{$name};
    die _no_answer('list') unless json_text($holder) && is_hex($holder) && length($holder) >= 2 && length($holder) <= 510;
    return from_hex($holder);
}

# Whose list the key writes: --holder, else the node's answer for the key's account (its group for a member), else its own.
sub list_holder {
    my ($v, $sender, $chain, $client) = @_;
    return _account($v->{'--holder'}, $chain, '--holder is not an address') if exists $v->{'--holder'};
    return $sender->account_bytes unless $client;
    my $me = to_hex($sender->account_bytes);
    my $answer = $client->get_or_die("/api/v1/sender-list/entry?holder=$me&sender=$me");
    return exists $answer->{list_holder} ? answered_holder($answer, 'list_holder') : $sender->account_bytes;
}

sub _sender_list {
    my ($command, $v, $sender, $ctx, $chain, $client) = @_;
    if ($command eq 'sender-list-mode') {
        my $mode = $v->{mode};
        die usage('the mode is accept, refuse or off') unless $mode =~ /\A(?:accept|refuse|off)\z/;
        my $off = $mode eq 'off';
        return ZBC::Built->new($off ? REMOVE_ACCOUNT_DATASET : SETUP_ACCOUNT_DATASET, '', _str32('senders:mode') . _str32($off ? '' : $mode),
                               extra => { property => 'senders:mode', mode => $mode });
    }
    my ($which, $who) = ($v->{list}, $v->{sender});
    die usage('the list is accept or refuse') unless $which eq 'accept' || $which eq 'refuse';
    my %extra = (list => $which);
    my $entry;
    if ($command eq 'sender-list-remove' && _is_entry($who)) { $entry = $who; }
    else {
        my $account = _account($who, $chain, "not an address (any format the chain holds), nor a 64-hex entry: $who");
        my $holder = list_holder($v, $sender, $chain, $client);
        $entry = to_hex(sender_entry(_need_genesis($ctx, ENTRY_NEEDS_CHAIN), $holder, $account));
        $extra{holder} = to_hex($holder);
    }
    my $prop = "senders:$which:$entry";
    @extra{qw(entry property)} = ($entry, $prop);
    return ZBC::Built->new($command eq 'sender-list-add' ? SETUP_ACCOUNT_DATASET : REMOVE_ACCOUNT_DATASET, '', _str32($prop) . _str32(''), extra => \%extra);
}

our @BLOCK_KINDS = qw(everything funds tokens messages games trading records escrows requests nodes bridge governance);
use constant { BLOCK_MAX_LINES => 32, SET_BLOCK_LINES => 66 };

sub _block_lines {
    my ($command, $v, $sender, $ctx, $chain, $client) = @_;
    my ($setting, $holder) = ($command eq 'block-set' ? 1 : 0, undef);
    my (@lines, @about);
    my %kind_index = map { $BLOCK_KINDS[$_] => $_ } 0 .. $#BLOCK_KINDS;
    for my $part (split /,/, $v->{lines}, -1) {
        my @w = split ' ', $part;
        next unless @w;
        my ($op, $op_name);
        if ($setting) {
            die usage("a line is \"block|allow <kind|everything> <everybody|me|address>\": $part") unless @w == 3 && ($w[0] eq 'block' || $w[0] eq 'allow');
            ($op, $op_name) = ($w[0] eq 'block' ? 1 : 2, $w[0]);
            shift @w;
        } else {
            die usage("a removal is \"<kind|everything> <everybody|me|address|64-hex entry>\": $part") unless @w == 2;
            ($op, $op_name) = (0, 'remove');
        }
        my ($kind_name, $who) = @w;
        die usage("the kind is everything, funds, tokens, messages, games, trading, records, escrows, requests, nodes, bridge or governance: $kind_name")
            unless exists $kind_index{$kind_name};
        my ($code, $entry, $text) = (2, '', '');
        if ($who eq 'everybody') { ($code, $text) = (0, '*'); }
        elsif ($who eq 'me') { ($code, $text) = (1, 'me'); }
        elsif (!$setting && _is_entry($who)) { $entry = from_hex($who); }
        else {
            my $account = _account($who, $chain, sprintf('not everybody, me, an address (any format the chain holds)%s: %s', $setting ? '' : ' nor a 64-hex entry', $who));
            $holder //= list_holder($v, $sender, $chain, $client);
            $entry = sender_entry(_need_genesis($ctx, ENTRY_NEEDS_CHAIN), $holder, $account);
        }
        push @about, { op => $op_name, kind => $kind_name, property => sprintf('block:%s:%s', $kind_name, $text ne '' ? $text : to_hex($entry)) };
        push @lines, [$op, $kind_index{$kind_name}, $code, $entry];
    }
    my $refuse = sub { return usage("SetBlockLines: $_[0] (rule block_lines)"); };
    die $refuse->(sprintf 'a body carries 1 to %d lines, not %d', BLOCK_MAX_LINES, scalar @lines) unless @lines >= 1 && @lines <= BLOCK_MAX_LINES;
    my %seen;
    for my $i (0 .. $#lines) {
        my ($op, $kind, $code, $entry) = @{ $lines[$i] };
        die $refuse->("line $i: an account cannot block itself from sending everything") if $code == 1 && $kind == 0;
        die $refuse->("line $i: a line about the account's own sending only blocks") if $code == 1 && $op == 2;
        die $refuse->("line $i: the body already names this line") if $seen{"$kind:$code:$entry"}++;
    }
    my $body = chr(scalar @lines) . join('', map { pack('C3', @$_[0 .. 2]) . $_->[3] } @lines);
    return ZBC::Built->new(SET_BLOCK_LINES, '', $body, extra => { lines => \@about }, fee_times => scalar @lines);
}

# ---- escrow requests (6) ---------------------------------------------------------------------------

use constant DECLINE_REASON_MAX => 512;

sub _typed { my ($who) = @_; return length($who) == 32 ? ("\0" x 4) . $who : $who; }   # a bare legacy key is the ZBC account with that key
sub _hex { my ($value) = @_; return json_text($value) && is_hex($value) ? from_hex($value) : ''; }

# The other side of a decline, read from the node: an open request's row, else the sender of the transaction named.
sub _counterparty {
    my ($client, $target_id, $target, $me) = @_;
    my $ask = $target eq 'escrow'
        ? "name the counterparty as the 5th argument: the address of the escrowed transaction's sender (or '-' to leave it empty: it is then not told)"
        : "name the counterparty as the 5th argument: the requester's address, the account that sent escrow request $target_id (its requester_address on "
          . "/api/v1/escrow_requests?address=<you>), or '-' to leave it empty: it is then not told";
    if ($target eq 'request') {
        my ($status, $j) = $client->get_json('/api/v1/escrow_requests?address=' . to_hex($me), 1);
        for my $row ($status == 200 && ref $j eq 'HASH' && ref $j->{escrow_requests} eq 'ARRAY' ? @{ $j->{escrow_requests} } : ()) {
            next unless ref $row eq 'HASH' && json_text($row->{id_str}) && $row->{id_str} eq "$target_id";
            my $who = _typed(_hex($row->{requester_address}));
            return $who if length($who) == 36;
        }
    }
    my ($status, $j) = $client->get_json("/api/v1/transactions/$target_id", 1);
    die usage(sprintf 'cannot reach the node at %s to read %s %s (who to tell): %s', $client->api, $target, $target_id, $ask) if $status == 0;
    die usage("the node lists no open escrow request $target_id of yours and answered HTTP $status for its transaction (a node keeps a transaction for about a day): $ask")
        if $status != 200;
    die usage(sprintf 'transaction %s on the node is not %s: %s', $target_id, $target eq 'escrow' ? 'an escrowed transaction' : 'an escrow request', $ask)
        if ref $j ne 'HASH' || !exists $j->{sender_account_address} || ($target eq 'request' && (json_int($j->{transaction_type}) // '') ne '260');
    my $who = _typed(_hex($j->{sender_account_address}));
    die usage("the node's transaction $target_id names no sender: $ask") if length($who) != 36;
    return $who;
}

sub _refuses_escrow {
    my ($client, $who) = @_;
    my ($status, $j) = $client->get_json('/api/v1/accounts/' . to_hex($who), 1);
    my $policy = $status == 200 && ref $j eq 'HASH' ? json_int($j->{transact_policy}) : undef;
    return defined $policy && $policy >= 0 && (($policy >> 5) & 1) ? 1 : 0;
}

sub _decline {
    my ($v, $sender, $chain, $client) = @_;
    my $target_id = parse_integer($v->{target_id}, 'int64', 'target_id');
    my ($reason, $target, $who) = ($v->{reason} // '', length($v->{target} // '') ? $v->{target} : 'request', $v->{counterparty} // '');
    die usage("target must be 'request' or 'escrow'") unless $target eq 'request' || $target eq 'escrow';
    die usage(sprintf 'reason is longer than %d bytes', DECLINE_REASON_MAX) if length($reason) > DECLINE_REASON_MAX;
    my $body = u64($target_id) . _str16($reason, 'reason') . ($target eq 'escrow' ? "\x01" : '');
    my ($recipient, $note) = ('', '');
    if ($who eq '-') { $note = 'left empty on purpose: the other side is not told'; }
    elsif ($who ne '') { $recipient = _account($who, $chain, 'invalid counterparty address', 'recipient'); }
    elsif (!$client) { $note = '--offline: the other side is not told; name it as the counterparty to tell it'; }
    else {
        $recipient = _counterparty($client, $target_id, $target, $sender->account_bytes);
        if (_refuses_escrow($client, $recipient)) {
            $note = sprintf 'left empty: %s refuses escrow transactions (its transact policy, bit 5), and a decline naming it would be refused', to_hex($recipient);
            $recipient = '';
        }
    }
    my %extra = (target_id => "$target_id", target => $target, recipient => to_hex($recipient));
    $extra{recipient_note} = $note if $note ne '';
    return ZBC::Built->new(516, $recipient, $body, extra => \%extra);
}


sub _fund_request {
    my ($v, $sender, $client, $escrow_given) = @_;
    my ($request_id, $me) = (parse_integer($v->{request_id}, 'int64', 'request_id'), $sender->address);
    die usage('--escrow-* options are not used: the request fixes the escrow terms') if $escrow_given;
    my $route = "/api/v1/escrow_requests?address=$me";
    my $j;
    if (exists $v->{'--request'}) {   # the node's answer, or one row of it, saved to a file
        my $name = $v->{'--request'};
        open my $fh, '<:raw', $name or die usage("--request: cannot read $name");
        my $text = do { local $/; <$fh> };
        close $fh;
        die usage("--request: cannot read $name") unless defined $text;
        $j = eval { json_decode($text) };
        if (ref $j eq 'HASH' && !exists $j->{escrow_requests}) { $j = { escrow_requests => [$j] }; }
        elsif (ref $j eq 'ARRAY') { $j = { escrow_requests => $j }; }
        die usage("--request: $name holds no escrow request (GET $route)") unless ref $j eq 'HASH' && ref $j->{escrow_requests} eq 'ARRAY';
    } elsif (!$client) {
        die usage("fund-escrow-request --offline: the request's terms come from a node; pass --request <file> holding its answer to GET $route (or run it without --offline)");
    } else {
        (my $status, $j) = $client->get_json($route);
        die ZBC::Error->new($status >= 500 ? NODE_BUSY : REJECTED, "the node answered HTTP $status for the escrow requests") if $status != 200;
        die ZBC::Error->new(INTERNAL, 'unexpected escrow_requests answer from the node') unless ref $j eq 'HASH' && ref $j->{escrow_requests} eq 'ARRAY';
    }
    my ($row) = grep { ref $_ eq 'HASH' && json_text($_->{id_str}) && $_->{id_str} eq "$request_id" } @{ $j->{escrow_requests} };
    die ZBC::Error->new(NOT_FOUND, "no escrow request $request_id names $me as the payer") unless $row;
    my $incomplete = ZBC::Error->new(INTERNAL, "the node's escrow request $request_id is incomplete");
    die $incomplete unless of_kinds($row, status_name => 'text', requester_address => 'text', approver_address => 'text', proposed_amount => 'int',
                                    commission => 'int', timeout => 'int', instruction_hex => 'text', instruction => 'text');
    die ZBC::Error->new(REJECTED, sprintf 'escrow request %s is %s, not pending', $request_id, $row->{status_name} // '') if ($row->{status_name} // '') ne 'pending';
    my ($requester, $approver) = (_typed(_hex($row->{requester_address})), _hex($row->{approver_address}));
    my ($amount, $commission, $timeout) = map { 0 + ($row->{$_} // 0) } qw(proposed_amount commission timeout);
    my $sealed = $row->{instruction_hex} // '';
    die $incomplete if $requester eq '' || $approver eq '' || $amount <= 0 || $commission < 0 || $timeout < 0 || !is_hex($sealed);
    my $instruction = $sealed ne '' ? from_hex($sealed) : $row->{instruction} // '';
    die $incomplete unless is_utf8_text($instruction);   # a payload cannot carry it
    my $escrow = ZBC::Escrow->new(approver => '', commission => $commission, timeout => $timeout, instruction => $instruction,
                                  approver_bytes => $approver, escrow_request_id => $request_id);
    return ZBC::Built->new(SEND_ZBC, $requester, u64($amount),
                           extra => { escrow_request_id => "$request_id", amount => 0 + $amount, requester => $row->{requester_address} }, escrow => $escrow);
}

# ---- an escrow approved by a fact (7) ----------------------------------------------------------------

sub _escrow_fact {
    my ($v, $chain) = @_;
    my $refuse = sub { return usage("ApproveEscrowWhen: $_[0]"); };
    my ($escrow_hash, $until) = (from_hex($v->{escrow_hash}), parse_integer($v->{until_height}, 'uint32', 'until_height'));
    my ($fact, $a, $b, $c, $d) = ($v->{fact}, $v->{a}, $v->{b} // '', $v->{c} // '', $v->{d} // '');
    my ($code, $fields, $height, $least);
    if ($fact eq 'height') { $code = 1; $height = _whole($a, 'height', 0, 4294967295); $fields = u32($height); }
    elsif ($fact eq 'event') { ($code, $fields) = (2, ''); }
    elsif ($fact eq 'app') { $code = 3; $fields = u64(parse_integer($a, 'int64', 'app_id')) . _str8($b ne '' ? _account($b, $chain, 'invalid winner') : ''); }
    elsif ($fact eq 'payment') {
        $code = 4;
        my $token = parse_integer($a, 'int64', 'token_id');   # of two parts that are wrong the earlier one is named
        $least = _whole($b, 'b');
        $fields = u64($token) . u64($least) . _str8(_account($c, $chain, 'invalid payer')) . _str8(_account($d, $chain, 'invalid payee'));
    }
    elsif ($fact eq 'escrow') {
        $code = 5;
        die usage("the other escrow's hash must be 64 hex characters") unless is_hex($a, 64);
        $fields = from_hex($a);
    }
    else { die usage('fact must be height, event, app, payment or escrow'); }
    die $refuse->('until_height is the last block the trigger waits in, above 0') if $until == 0;
    die $refuse->('fact 1 names a height above 0') if $fact eq 'height' && $height == 0;
    if ($fact eq 'event') {
        die $refuse->('fact 2: the event id is 1 to 128 bytes') unless length($a) >= 1 && length($a) <= 128;
        die $refuse->('fact 2: the value is at most 128 bytes') if length($b) > 128;
        die $refuse->('fact 2: the event id and the value are printable ASCII (0x20-0x7e)') unless _printable($a) && _printable($b);
        $fields = _str8($a, 'the event id') . _str8($b, 'the value');
    }
    die $refuse->("fact 4: the payment's least amount is above 0") if $fact eq 'payment' && $least == 0;
    die $refuse->('fact 5 names another escrow, not this one') if $fact eq 'escrow' && $fields eq $escrow_hash;
    my $body = $escrow_hash . u32($until) . chr($code) . $fields;
    return ZBC::Built->new(68, '', $body, extra => { escrow_hash => $v->{escrow_hash}, until_height => 0 + $until, fact => $fact, body_hex => to_hex($body) });
}

# ---- an outside source (8) -------------------------------------------------------------------------

# The host a source's URL names, or '' when the URL is not one the chain takes.
sub source_host {
    my ($url) = @_;
    return '' unless substr($url, 0, 8) eq 'https://';
    my $rest = substr $url, 8;
    my $cut = index $rest, '/';
    my ($host, $path) = $cut < 0 ? ($rest, '') : (substr($rest, 0, $cut), substr($rest, $cut + 1));
    my @labels = split /\./, $host, -1;
    return '' if length($host) > 253 || @labels < 2 || (grep { !/\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z/ } @labels) || $labels[-1] =~ /\A[0-9]+\z/;
    return $path =~ /[^\x21-\x7e]|[#\\]/ ? '' : $host;
}

sub _outside_source {
    my ($v) = @_;
    my $refuse = sub { return usage("DeclareSource: $_[0]"); };
    my ($url, $pointer) = ($v->{url}, $v->{pointer});
    my ($first, $interval, $rounds) = map { parse_integer($v->{$_}, 'uint32', $_) } qw(first_height interval rounds);
    die usage('rounds must be between 1 and 1000') if $rounds > 65535;
    my $decimals = parse_integer(length($v->{decimals} // '') ? $v->{decimals} : '0', 'uint8', 'decimals');
    die usage('form must be number or text') unless $v->{form} eq 'number' || $v->{form} eq 'text';
    die $refuse->('the URL is 1 to 256 bytes') unless length($url) >= 1 && length($url) <= 256;
    die $refuse->("the URL is https:// and a host name (lower-case letters, digits, '-', '.'; two labels or more, the last not all digits; no IP address, "
                  . "no port, no user part), then nothing or a path from '/' of printable ASCII without space or '#'") if source_host($url) eq '';
    die $refuse->('the JSON pointer is at most 128 bytes') if length($pointer) > 128;
    die $refuse->("the JSON pointer is empty (the whole document) or begins with '/', in printable ASCII") if !_printable($pointer) || ($pointer ne '' && substr($pointer, 0, 1) ne '/');
    die $refuse->('rounds is 1 to 1000') unless $rounds >= 1 && $rounds <= 1000;
    die $refuse->("the first round's height is above 0") if $first == 0;
    die $refuse->('one round has interval 0') if $rounds == 1 && $interval != 0;
    die $refuse->('the rounds are at least 4 blocks apart') if $rounds > 1 && $interval < 4;
    die $refuse->("the last round's height does not fit 4 bytes") if $first + $interval * ($rounds - 1) > 0xFFFFFFFF;
    die $refuse->('a number is rounded to 0 to 18 decimals') if $v->{form} eq 'number' && $decimals > 18;
    die $refuse->('a text source has decimals 0') if $v->{form} eq 'text' && $decimals != 0;
    my $body = _str16($url, 'url') . _str8($pointer, 'pointer') . pack('L<L<S<', $first, $interval, $rounds) . pack('CC', $v->{form} eq 'number' ? 0 : 1, $decimals);
    return ZBC::Built->new(69, '', $body, extra => { url => $url, pointer => $pointer, first_height => 0 + $first, interval => 0 + $interval, rounds => 0 + $rounds,
                                                    form => $v->{form}, decimals => 0 + $decimals, body_hex => to_hex($body) });
}

# ---- account groups (9) ----------------------------------------------------------------------------

our %GROUP_CONSENT = ('link-account' => ['member', 'ZBC-GROUP-LINK', 55], 'transfer-group-control' => ['new_controller', 'ZBC-GROUP-CONTROL', 58]);

# What the address that joins a group, or takes its control, signs.
sub group_consent_digest {
    my ($tag, $genesis_hash, $controller, $second, $valid_until_height, $link_seq) = @_;
    return ZBC::SHA3::sha3_256($tag . $genesis_hash . _str8($controller) . _str8($second) . pack('L<L<', $valid_until_height, $link_seq));
}

sub _group_consent {
    my ($command, $v, $sender, $ctx) = @_;
    my ($who, $tag, $tx_type) = @{ $GROUP_CONSENT{$command} };
    my $other = key_pair($v->{"${who}_privkey"});
    my ($until, $seq) = (parse_integer($v->{valid_until_height}, 'uint32', 'valid_until_height'), parse_integer(length($v->{link_seq} // '') ? $v->{link_seq} : '0', 'uint32', 'link_seq'));
    my $genesis = _need_genesis($ctx, "a group consent is bound to one chain: it needs the chain's genesis (a node, or --genesis <hex>)");
    my $signature = ZBC::Ed25519::sign(group_consent_digest($tag, $genesis, $sender->account_bytes, $other->account_bytes, $until, $seq), $other->seed);
    my $body = "\x01" . _str8($other->account_bytes) . pack('L<L<', $until, $seq) . "\x00" . _str16($signature, 'the signature');
    return ZBC::Built->new($tx_type, '', $body, extra => { $who => $other->address, valid_until_height => 0 + $until, link_seq => 0 + $seq });
}

# ---- the rest --------------------------------------------------------------------------------------

our @POLICY_CATEGORIES = qw(payments apps tokens exchange data escrow node bridge governance);

sub _transact_policy {
    my ($v) = @_;
    my ($mask, @refused) = (0);
    for my $c (map { s/\A[ \t]+|[ \t]+\z//gr } split /,/, $v->{categories}, -1) {
        next if $c eq '' || $c eq 'none' || $c eq '0';
        my ($i) = grep { $POLICY_CATEGORIES[$_] eq $c } 0 .. $#POLICY_CATEGORIES;
        die usage(sprintf "unknown category '%s' (%s)", $c, join ',', @POLICY_CATEGORIES) unless defined $i;
        $mask |= 1 << $i;
        push @refused, $c;
    }
    return ZBC::Built->new(50, '', pack('S<', $mask), extra => { mask => $mask, refused => \@refused });
}

sub _allowance_reply {
    my ($v, $client, $message_bytes, $fee_given) = @_;
    my $offer = parse_integer($v->{offer_tx_id}, 'int64', 'offer_tx_id');
    die usage('allowance-reply asks the node for the allowance; it does not run --offline') unless $client;
    my ($status, $a) = $client->get_json("/api/v1/allowances/$offer?message_bytes=$message_bytes");
    die ZBC::Error->new(NOT_FOUND, 'no reply allowance of this offer (never offered, or finished and forgotten)') if $status == 404;
    die ZBC::Error->new($status >= 500 ? NODE_BUSY : REJECTED, "the node answered HTTP $status for the allowance") if $status != 200;
    die _no_answer('allowance') unless of_kinds($a, giver => 'text', can_reply => 'bool', why_not => 'text', left => 'int', replies_left => 'int') && _hex($a->{giver}) ne '';
    die ZBC::Error->new(REJECTED, 'the allowance cannot pay a reply now: ' . (length($a->{why_not} // '') ? $a->{why_not} : 'unknown')) unless $a->{can_reply};
    return ZBC::Built->new(71, _hex($a->{giver}), u64($offer),
                           extra => { offer_tx_id => "$offer", left => exists $a->{left} ? $a->{left} : 0, replies_left => exists $a->{replies_left} ? $a->{replies_left} : 0 },
                           fee => $fee_given ? undef : named_fee($a, 'allowance', 'reply_minimum_fee'));   # a fee that was given stands: the node's is not looked at
}

# The labels of `custom` this module builds. batch, voucher_create and voucher_claim have their own run (ZBC::CLI).
my %CUSTOM = map { $_ => 1 } qw(send_message sender_list block_lines transact_policy decline fund_escrow_request escrow_fact outside_source group_consent allowance_reply);
sub is_custom { my ($label) = @_; return defined $label && $CUSTOM{$label} ? 1 : 0; }

# The parts of one transaction whose description has a `custom` label of this module: a ZBC::Built. `client` undef: nothing is
# asked of a node. `message_bytes`: the length of the message the envelope will carry; `escrow_given`: --escrow-* was given;
# `fee_given`: the caller gave a fee.
sub build {
    my ($spec, $v, $sender, $ctx, $chain, $client, $message_bytes, $escrow_given, $fee_given) = @_;
    my ($label, $command) = ($spec->{custom} // '', $spec->{command});
    $chain //= ''; $message_bytes //= 0;
    if ($label eq 'send_message') {
        die usage('send-message carries only its message: give --message <text> (--encrypt seals it to the recipient)') if $message_bytes == 0;
        return ZBC::Built->new(0, _account($v->{recipient}, $chain, 'invalid recipient address: ' . shown($v->{recipient}), 'recipient'), '');
    }
    return _sender_list($command, $v, $sender, $ctx, $chain, $client) if $label eq 'sender_list';
    return _block_lines($command, $v, $sender, $ctx, $chain, $client) if $label eq 'block_lines';
    return _transact_policy($v) if $label eq 'transact_policy';
    return _decline($v, $sender, $chain, $client) if $label eq 'decline';
    return _fund_request($v, $sender, $client, $escrow_given) if $label eq 'fund_escrow_request';
    return _escrow_fact($v, $chain) if $label eq 'escrow_fact';
    return _outside_source($v) if $label eq 'outside_source';
    return _group_consent($command, $v, $sender, $ctx) if $label eq 'group_consent';
    return _allowance_reply($v, $client, $message_bytes, $fee_given) if $label eq 'allowance_reply';
    die "no builder for $command\n";
}

1;
