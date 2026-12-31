# SPDX-License-Identifier: MIT
# Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
package ZBC::Helpers;
# The commands that send no transaction (spec/helpers.json; what each does: spec/commands.md 12).
use strict; use warnings;
use Exporter 'import';
use JSON::PP ();
use ZBC::SHA3 ();
use ZBC::Ed25519 ();
use ZBC::Address qw(parse_account parse_key32);
use ZBC::Body qw(encode_field);
use ZBC::Builders qw(sender_entry answered_holder answered_rows ENTRY_NEEDS_CHAIN);
use ZBC::Client ();
use ZBC::Commands ();
use ZBC::Custom qw(registry_key_proof_kind registry_key_proof_message);
use ZBC::Encoding qw(is_hex from_hex to_hex);
use ZBC::Error;
use ZBC::ExitCode qw(:all);
use ZBC::JSON qw(DEPTH_PRINTED json_decode json_int);
use ZBC::Keys qw(key_pair);
use ZBC::Message qw(public_key_of_address);
use ZBC::Transaction qw(u64);

our @EXPORT_OK = qw(run cancel_pending_digest check_wallet_notice CANCEL_AT_A_GATEWAY);
our %EXPORT_TAGS = (all => \@EXPORT_OK);

my $JSON_PRETTY = JSON::PP->new->utf8->canonical->indent->space_after->indent_length(2)->allow_nonref->allow_bignum->max_depth(DEPTH_PRINTED);
sub _pretty { my ($v) = @_; return $JSON_PRETTY->encode(ZBC::Client::_chars($v)); }
sub _text { return ZBC::Client::json_text($_[0]); }
sub _is_true { my ($v) = @_; return ref $v eq 'JSON::PP::Boolean' && $v ? 1 : 0; }
sub _bool { return $_[0] ? JSON::PP::true() : JSON::PP::false(); }
# A member of a node's answer inside a sentence: the text, or '' when it is not there.
sub _word { my ($j, $k) = @_; my $v = $j->{$k}; return !defined $v ? (exists $j->{$k} ? 'None' : '') : ref $v ? ZBC::Client::json_line($v) : "$v"; }
# JSON read from a file's bytes, texts as bytes; undef when it is none.
sub _json_of { my ($bytes) = @_; return scalar eval { json_decode($bytes) }; }
sub _read_file { my ($name) = @_; open my $fh, '<:raw', $name or return undef; my $text = do { local $/; <$fh> }; close $fh; return $text; }

# Each answer: (exit code, the JSON answer, the text of --verbose).

sub _two {
    my ($v, $a, $b, $chain) = @_;
    return (ZBC::Builders::_account($v->{$a}, $chain, "not an address: $v->{$a}"), ZBC::Builders::_account($v->{$b}, $chain, "not an address: $v->{$b}"));
}

sub _entry {
    my ($command, $v, $ctx, $chain, $holder, $sender) = @_;
    my $genesis = ZBC::Builders::_need_genesis($ctx, ENTRY_NEEDS_CHAIN);
    my $entry = to_hex(sender_entry($genesis, $holder, $sender));
    my %out = (holder => to_hex($holder), sender => to_hex($sender), genesis_hash => to_hex($genesis), entry => $entry);
    if ($command eq 'block-entry') {
        $out{property} = "block:funds:$entry";
        return (OK, \%out, "Entry:    $entry\nProperty: block:<kind>:$entry\n");
    }
    @out{qw(accept_property refuse_property)} = ("senders:accept:$entry", "senders:refuse:$entry");
    return (OK, \%out, "Entry:   $entry\nAccept:  $out{accept_property}\nRefuse:  $out{refuse_property}\n");
}

sub _check {
    my ($command, $v, $client, $chain) = @_;
    my ($recipient, $sender) = _two($v, 'recipient', 'sender', $chain);
    if ($command eq 'sender-list-check') {
        my $j = $client->get_or_die(sprintf '/api/v1/accounts/%s/sender-list/check?sender=%s', to_hex($recipient), to_hex($sender));
        my $ok = _is_true($j->{accepted});
        return ($ok ? OK : REJECTED, $j, sprintf "%s (%s): %s\n", $ok ? 'ACCEPTED' : 'REFUSED', _word($j, 'mode'), _word($j, 'reason'));
    }
    my $kind = length($v->{type} // '') ? $v->{type} : '1';
    die usage('the type is a transaction type number') unless $kind =~ /\A[0-9]+\z/;
    my $j = $client->get_or_die(sprintf '/api/v1/accounts/%s/block-lines/check?sender=%s&type=%s', to_hex($recipient), to_hex($sender), $kind);
    my $blocked = _is_true($j->{blocked});
    return ($blocked ? REJECTED : OK, $j, ($blocked ? 'BLOCKED: ' : 'ARRIVES: ') . _word($j, 'reason') . "\n");
}

sub _show {
    my ($command, $v, $client, $context, $chain) = @_;
    my $lists = $command eq 'sender-list-show';
    my $account = ZBC::Builders::_account($v->{account}, $chain, "not an address: $v->{account}");
    my ($route, $member) = $lists ? ('sender-list?limit=2001', 'entries') : ('block-lines?limit=2000', 'lines');
    my (@rows, $out);
    my $after = '';
    for (1 .. 10) {
        my $page = $client->get_or_die(sprintf '/api/v1/accounts/%s/%s%s', to_hex($account), $route, $after ne '' ? "&after=$after" : '');
        push @rows, answered_rows($page, $member, $lists ? (list => 'text', entry => 'text') : (action => 'text', kind => 'text', who => 'text'));
        $out = {%$page} unless $out && %$out;
        last unless _text($page->{next});
        $after = $page->{next};
    }
    $out->{$member} = \@rows;
    delete $out->{next};
    if (exists $v->{'--test'}) {
        my $genesis = ZBC::Builders::_need_genesis($context->(), ENTRY_NEEDS_CHAIN);
        my $text = _read_file($v->{'--test'});
        die usage("--test: cannot read $v->{'--test'}") unless defined $text;
        my @addresses = map { s/\A[ \t\r]+|[ \t\r]+\z//gr } split /\n/, $text, -1;
        my $holder = answered_holder($out, 'holder');
        $out->{tested} = [];
        for my $address (grep { $_ ne '' && substr($_, 0, 1) ne '#' } @addresses) {
            my $p = eval { parse_account($address, $chain) };
            unless ($p) { push @{ $out->{tested} }, { address => $address, error => 'not an address' }; next; }
            my $entry = to_hex(sender_entry($genesis, $holder, $p->bytes));
            my %row = (address => $address, entry => $entry);
            if ($lists) {
                my @on = map { $_->{list} } grep { ref $_ eq 'HASH' && _text($_->{entry}) && $_->{entry} eq $entry } @rows;
                $row{on_accept_list} = _bool(scalar grep { _text($_) && $_ eq 'accept' } @on);
                $row{on_refuse_list} = _bool(scalar grep { !(_text($_) && $_ eq 'accept') } @on);
            } else {
                $row{lines} = [map { _word($_, 'action') . ' ' . _word($_, 'kind') } grep { ref $_ eq 'HASH' && _text($_->{who}) && $_->{who} eq $entry } @rows];
            }
            push @{ $out->{tested} }, \%row;
        }
    }
    return (OK, $out, _pretty($out));
}

sub _storage_duty {
    my ($v, $client) = @_;
    my $node = $v->{node} // '';
    if (exists $v->{'--node'}) {
        die usage('the node is named twice (an argument and --node)') if $node ne '' && $node ne $v->{'--node'};
        $node = $v->{'--node'};
    }
    if (substr($node, 0, 4) eq 'ZNK_') {
        my $key = eval { parse_key32($node) };
        die usage('--node: ' . ZBC::Error::text($@)) unless defined $key;
        $node = to_hex($key);
    }
    die usage("--node must be a node id, its ZNK_ name or its key hash (64 hex): $node") if $node ne '' && $node !~ /\A[0-9]+\z/ && !is_hex($node, 64);
    my $j = $client->get_or_die('/api/v1/storage/duty' . ($node ne '' ? "?node=$node" : ''));
    return (OK, $j, _pretty($j));
}

use constant CANCEL_AT_A_GATEWAY => 'this address takes no cancel (a gateway passes only GET and POST): give the API of the node that holds the transaction, --api http://<node>:8080';

# What the sender of a pending transaction signs to have one node drop it.
sub cancel_pending_digest {
    my ($genesis_hash, $transaction_hash, $timestamp) = @_;
    return ZBC::SHA3::sha3_256('ZBC-CANCEL-v2' . $genesis_hash . $transaction_hash . u64($timestamp));
}

sub _cancel_pending {
    my ($v, $client, $context, $offline, $timestamp) = @_;
    die usage('sender_privkey must be 64 hex characters (a 32-byte private key)') unless is_hex($v->{sender_privkey}, 64);
    my $kp = key_pair($v->{sender_privkey});
    die usage('transaction hash must be 64 hex characters') unless is_hex($v->{transaction_hash}, 64);
    die usage('cancel-pending asks a node to drop a transaction it holds, so it does not run --offline: run it without --offline, against the node that holds the transaction')
        if $offline;
    my $genesis = ZBC::Builders::_need_genesis($context->(), "the cancel request is bound to one chain: it needs the chain's genesis (a node, or --genesis <hex>)");
    my $tx_hash = lc $v->{transaction_hash};
    my $digest = cancel_pending_digest($genesis, from_hex($tx_hash), $timestamp);
    my $signature = ZBC::Ed25519::sign($digest, $kp->seed);
    my ($status, $answer) = $client->cancel_pending($tx_hash, $signature, $timestamp);
    my $code = $status == 200 ? OK : $status == 404 ? NOT_FOUND : $status == 403 ? VERIFY_FAILED : $status >= 500 ? NODE_BUSY : REJECTED;
    my %out = ref $answer eq 'HASH' ? %$answer : (raw => $answer);
    @out{qw(http_code timestamp digest signature)} = ($status, 0 + $timestamp, to_hex($digest), to_hex($signature));
    $out{hint} = CANCEL_AT_A_GATEWAY if $status == 405;   # a gateway: the way out is named, in the answer and for a person on standard error
    return ($code, \%out, sprintf "Signed at: %d\nDigest:    %s\n%s\n", $timestamp, to_hex($digest), ZBC::Client::json_line($answer));
}

sub _registration_proof {
    my ($v, $context) = @_;
    my $kind = $v->{kind};
    die usage("kind must be gateway or relay, got \"$kind\"") unless $kind eq 'gateway' || $kind eq 'relay';
    my $owner = eval { parse_account($v->{owner}) };
    die usage('owner: ' . ZBC::Error::text($@)) unless $owner;
    my ($domain, $url, $gateway) = ($v->{domain}, $v->{url}, $v->{gateway_key} // '');
    die usage('domain length must be 1-256') unless length($domain) >= 1 && length($domain) <= 256;
    die usage('url length must be 1-1024') unless length($url) >= 1 && length($url) <= 1024;
    die usage("a gateway's registration names no gateway key: leave gateway_key empty") if $kind eq 'gateway' && $gateway ne '';
    die usage("a relay's registration names the gateway it serves: give gateway_key") if $kind eq 'relay' && $gateway eq '';
    if ($kind eq 'relay') {
        my $key = eval { parse_key32($gateway) };
        die usage('gateway_key: ' . ZBC::Error::text($@)) unless defined $key;
        $gateway = to_hex($key);
    }
    die usage("the $kind key's private key signs the proof: set ZBC_REGISTERED_KEY or pass - to read it from stdin") unless length($v->{registered_privkey} // '');
    die usage('registered_privkey: Private key must be 64 hex characters (32 bytes)') unless is_hex($v->{registered_privkey}, 64);
    my $kp = key_pair($v->{registered_privkey});
    my $genesis = ZBC::Builders::_need_genesis($context->(), "the key proof binds the chain's genesis hash: name the chain (--genesis <hex>, or a node), not v1");
    my %registration = ("${kind}_key" => to_hex($kp->public_key), domain => $domain, url => $url);
    $registration{gateway_key} = $gateway if $kind eq 'relay';
    my $spec = ZBC::Commands::by_name("register-$kind");
    my (undef, $tag) = registry_key_proof_kind($spec->{command});
    my $body = join '', map { encode_field($_, \%registration, $kp) } grep { $_->{name} ne 'key_proof' } @{ $spec->{body} };
    my $message = registry_key_proof_message($tag, $genesis, $owner->bytes, $body);
    my $proof = to_hex(ZBC::Ed25519::sign($message, $kp->seed));
    $registration{key_proof} = $proof;
    my %out = (success => JSON::PP::true(), kind => $kind, tag => $tag, genesis_hash => to_hex($genesis), owner => $owner->display, owner_account_hex => to_hex($owner->bytes),
               registered_key => to_hex($kp->public_key), signed_message_bytes => length($message), proof => $proof, registration => \%registration);
    return (OK, \%out, sprintf "Key proof:    %s\nRegistration: %s\n(the owner adds sender_privkey and sends it: zbc-cli register-%s --json-input)\n",
                              $proof, ZBC::Client::json_line(\%registration), $kind);
}

# ---- the wallet's update notice --------------------------------------------------------------------

use constant { NOTICE_FUTURE_SLACK => 600, MILLISECONDS_FROM => 100000000000 };

# An account as its 64-hex key, from ZBC_..., 64 hex or 72 hex; '' when it is none of those.
sub _publisher_key {
    my ($text) = @_;
    return '' unless _text($text);
    if (substr($text, 0, 4) eq 'ZBC_') { my $key = public_key_of_address($text); return defined $key ? to_hex($key) : ''; }
    my $h = lc $text;
    $h = substr $h, 8 if length($h) == 72 && substr($h, 0, 8) eq '00000000';
    return is_hex($h, 64) ? $h : '';
}

sub _https_address {
    my ($u) = @_;
    return 0 if length($u) > 512 || substr($u, 0, 8) ne 'https://' || $u =~ /[^\x21-\x7e]|["'\\<>`]/;
    my $rest = substr $u, 8;
    my ($host) = split /[\/?#]/, $rest, 2;
    $host //= '';
    return $rest ne '' && substr($rest, 0, 1) !~ /\A[\/:\@]\z/ && $host ne '' && index($host, '@') < 0 ? 1 : 0;
}

# ('ok', the notice's fields), ('none', why) or ('refused', why): the newest wallet.release the publisher set on itself.
# `answer` is the node's answer as read from JSON, `now` the clock in Unix seconds.
sub check_wallet_notice {
    my ($answer, $publisher, $now) = @_;
    my $refused = sub { return ('refused', { reason => $_[0] }); };
    my $key = _publisher_key($publisher);
    return $refused->('the publisher is not an account address') if $key eq '';
    if (ref $answer eq 'HASH' && exists $answer->{found} && !exists $answer->{datasets}) {
        return $refused->("the node's answer is not one row") unless ref $answer->{found} eq 'JSON::PP::Boolean';
        if ($answer->{found} && !(_publisher_key($answer->{setter}) eq $key && $key eq _publisher_key($answer->{recipient}))) {
            my $setter = $answer->{setter};
            $setter = !defined $setter || (ref $setter eq 'JSON::PP::Boolean' && !$setter) ? '' : ref $setter ? ZBC::Client::json_line($setter) : "$setter";
            return $refused->(sprintf "the node answered a row the publisher did not set on itself (setter %s\xE2\x80\xA6): not the publisher's notice", ZBC::Client::_cut($setter, 16));
        }
        $answer = { datasets => $answer->{found} ? [$answer] : [] };
    }
    return $refused->("the node's answer holds no datasets list") unless ref $answer eq 'HASH' && ref $answer->{datasets} eq 'ARRAY';
    my ($newest, $tie, $others) = (undef, 0, 0);
    my $value_of = sub { my ($row) = @_; return exists $row->{value} ? ZBC::Client::json_line($row->{value}) : '""'; };
    for my $row (@{ $answer->{datasets} }) {
        next unless ref $row eq 'HASH' && _text($row->{property}) && $row->{property} eq 'wallet.release';
        if (_publisher_key($row->{setter}) ne $key) { $others++; next; }
        my $height = json_int($row->{height});
        next if !defined $height || $height < 0 || $height > 9223372036854775807;   # as if the row were not there
        if (!$newest || $height > $newest->{height}) { ($newest, $tie) = ($row, 0); }
        elsif ($height == $newest->{height} && $value_of->($row) ne $value_of->($newest)) { $tie = 1; }
    }
    return ('none', { reason => 'no wallet.release set by the publisher' . ($others ? " ($others row(s) set by other accounts ignored)" : '') }) unless $newest;
    return $refused->('two different notices set at one height') if $tie;
    my $n = _text($newest->{value}) ? _json_of($newest->{value}) : undef;
    return $refused->('the notice is not a JSON object') unless ref $n eq 'HASH';
    my ($version, $sha256, $url, $sig) = map { _text($n->{$_}) ? $n->{$_} : "\x01" } qw(version sha256 url sig);
    my $published = json_int($n->{published});
    return $refused->("the notice's version is not a version") unless $version =~ /\A[A-Za-z0-9][A-Za-z0-9._-]{0,31}\z/;
    return $refused->("the notice's sha256 is not 64 hex") unless is_hex($sha256, 64);
    return $refused->("the notice's url is not an https address") unless _https_address($url);
    return $refused->("the notice's published is not a time") if !defined $published || $published <= 0;
    return $refused->("the notice's published time reads as milliseconds, not seconds") if $published >= MILLISECONDS_FROM;
    return $refused->(sprintf "the notice is published %d s after this box's clock (more than 10 minutes ahead)", $published - $now) if $published > $now + NOTICE_FUTURE_SLACK;
    return $refused->('the notice carries no signature') unless is_hex($sig, 128);
    my $text = sprintf 'ZBC-UPDATE-NOTICE-v1|%s|%s|%s|%d', $version, lc $sha256, $url, $published;
    return $refused->("the notice's signature is not the publisher's") unless ZBC::Ed25519::verify($text, from_hex($sig), from_hex($key));
    return ('ok', { version => $version, sha256 => lc $sha256, url => $url, published => 0 + $published, height => 0 + $newest->{height} });
}

sub _verify_wallet_notice {
    my ($v) = @_;
    my $name = $v->{answer_file};
    my $text = _read_file($name);
    die usage("cannot read the answer file $name") unless defined $text;
    die usage('the answer file is larger than 16 MiB') if length($text) > 16 * 1024 * 1024;
    my ($verdict, $fields) = check_wallet_notice(_json_of($text), $v->{publisher}, time);
    my $code = { ok => OK, none => NOT_FOUND, refused => VERIFY_FAILED }->{$verdict};
    my %out = (success => _bool($verdict eq 'ok'), verdict => $verdict, exit_code => 0 + $code, error_class => error_class($code), %$fields);
    my $line = $verdict eq 'ok' ? "ok $fields->{version} $fields->{sha256} $fields->{published} $fields->{height} $fields->{url}" : "$verdict $fields->{reason}";
    return ($code, \%out, "$line\n");
}

# Run one helper: (exit code, the JSON answer, the text of --verbose). `context` is a code reference that gives the chain to sign
# for (a ZBC::SigningContext), asked only when the helper needs it.
sub run {
    my ($command, $v, $client, $context, $offline, $chain, $timestamp) = @_;
    if ($command eq 'sender-list-entry' || $command eq 'block-entry') {
        my ($holder, $sender) = _two($v, 'holder', 'sender', $chain);
        return _entry($command, $v, $context->(), $chain, $holder, $sender);
    }
    return _registration_proof($v, $context) if $command eq 'registration-proof';
    return _verify_wallet_notice($v) if $command eq 'verify-wallet-notice';
    return _cancel_pending($v, $client, $context, $offline, $timestamp) if $command eq 'cancel-pending';
    die usage("$command reads the node; it does not run --offline") if $offline;
    return _check($command, $v, $client, $chain) if $command eq 'sender-list-check' || $command eq 'block-check';
    return _show($command, $v, $client, $context, $chain) if $command eq 'sender-list-show' || $command eq 'block-show';
    return _storage_duty($v, $client) if $command eq 'storage-duty';
    die "no such helper: $command\n";
}

1;
