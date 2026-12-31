# SPDX-License-Identifier: MIT
# Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
package ZBC::Client;
# The node/gateway HTTP client (spec/api.md), on HTTP::Tiny: node info, submit, status, transaction, account, latest block.
# Every text it takes and returns is bytes (UTF-8), as everywhere in this library; a failure dies with a ZBC::Error.
use strict; use warnings; no warnings 'recursion';   # an answer may be nested deeply
use Encode ();
use Exporter 'import';
use HTTP::Tiny;
use JSON::PP ();
use ZBC::Encoding qw(is_hex from_hex to_hex);
use ZBC::Error;
use ZBC::ExitCode qw(:all);
use ZBC::JSON qw(is_utf8_text json_decode json_text json_uint);
use ZBC::NodeKeys ();
use ZBC::Transaction ();

our @EXPORT_OK = qw(ANSWER_LIMIT NO_MACHINE node_url url_may_be_a_key judge_post json_uint json_text json_line json_decode);

# An answer of a node is read up to 4 MiB; a longer one is no answer of a node (api.md).
use constant ANSWER_LIMIT => 4 * 1024 * 1024;

# A host that is nothing but hex characters, 48 or more, with or without 0x before them, names no machine: it is a value from
# another place, and asking it would carry it to a name server (cli-contract.md 2).
use constant NO_MACHINE => "the node URL is refused: it is nothing but %d hex characters, which names no machine. They are not repeated: they may be a key "
    . "given in the wrong place. Nothing was asked of it";

@ZBC::Error::NoChainNamed::ISA  = ('ZBC::Error');   # the API answered node/info and named no chain to sign for
@ZBC::Error::AnswerTooLong::ISA = ('ZBC::Error');   # the API's answer is longer than ANSWER_LIMIT: it was not read to its end

# JSON is read by ZBC::JSON; json_decode, json_uint and json_text can be had from here too.
my $JSON_ASCII = JSON::PP->new->ascii->canonical->allow_nonref->allow_bignum;

sub _chars {
    my ($v) = @_;
    return $v unless defined $v;
    return { map { _chars($_) => _chars($v->{$_}) } keys %$v } if ref $v eq 'HASH';
    return [map { _chars($_) } @$v] if ref $v eq 'ARRAY';
    return $v if !json_text($v) || utf8::is_utf8($v) || $v !~ /[^\x00-\x7F]/;   # a number is not looked into: it stays one
    return Encode::decode('UTF-8', my $copy = $v);   # what is no UTF-8 is replaced
}
sub _bytes {
    my ($v) = @_;
    return $v unless defined $v;
    return { map { _bytes($_) => _bytes($v->{$_}) } keys %$v } if ref $v eq 'HASH';
    return [map { _bytes($_) } @$v] if ref $v eq 'ARRAY';
    utf8::encode($v) if !ref $v && utf8::is_utf8($v);   # $v is this call's own copy
    return $v;
}

# A value as one line of JSON, in ASCII (bytes), with a space after each comma and colon; the names of an object in order.
sub json_line {
    my ($v) = @_;
    return '{' . join(', ', map { $JSON_ASCII->encode(_chars("$_")) . ': ' . json_line($v->{$_}) } sort keys %$v) . '}' if ref $v eq 'HASH';
    return '[' . join(', ', map { json_line($_) } @$v) . ']' if ref $v eq 'ARRAY';
    return $JSON_ASCII->encode(_chars($v));
}

# The URL is refused because its host is nothing but hex characters: so also when nothing would be asked of it (--offline).
sub url_may_be_a_key {
    my ($url) = @_;
    my (undef, $why) = node_url($url);
    my $start = substr NO_MACHINE, 0, index(NO_MACHINE, '%d');
    return index($why, $start) == 0 ? 1 : 0;
}

# A node's URL as every tool reads it (cli-contract.md 2): (the URL that is asked, '') or ('', why it is refused, in the C++
# tools' words). http or https, and http when the text has no scheme; a host; a port from 1 to 65535 in digits, else the
# scheme's; a path, kept as the API's prefix. Refused: another scheme, no host, '@', '?', '#', a backslash, a space or a control
# character, a port that is no number, an IPv6 address without its closing bracket, and a host that is nothing but 48 or more
# hex characters (a key in the place of the address: it is never looked up, and the refusal does not repeat it).
sub node_url {
    my ($url) = @_;
    $url //= '';
    my $refused = sub { return ('', "the node URL $url $_[0]"); };
    return ('', 'the node URL is refused: it is no UTF-8 text, and it is not repeated') unless is_utf8_text($url);
    my ($scheme, $rest) = ('http', $url);
    if (lc(substr $url, 0, 8) eq 'https://') { ($scheme, $rest) = ('https', substr $url, 8); }
    elsif (lc(substr $url, 0, 7) eq 'http://') { $rest = substr $url, 7; }
    elsif (index($url, '://') >= 0) { return $refused->('is neither http:// nor https://'); }
    my $cut = index $rest, '/';
    my ($authority, $path) = $cut < 0 ? ($rest, '') : (substr($rest, 0, $cut), substr($rest, $cut));
    return $refused->("is refused: its host part holds '\@', '?', '#', a backslash, a space or a control character") if $authority =~ /[\x00-\x20\x7f\\\@?#]/;
    return $refused->("is refused: its path holds '?', '#', a backslash, a space or a control character") if $path =~ /[\x00-\x20\x7f\\?#]/;
    my ($host, $named, $port);
    if (substr($authority, 0, 1) eq '[') {
        my $close = index $authority, ']';
        return $refused->("opens an IPv6 address with '[' and does not close it") if $close < 0;
        $host = substr $authority, 1, $close - 1;
        my $after = substr $authority, $close + 1;
        if (length $after) {
            return $refused->('has something after its IPv6 address that is not a port') if substr($after, 0, 1) ne ':';
            $port = substr $after, 1;
        }
        return $refused->('has a malformed IPv6 address') unless $host =~ /\A[0-9a-fA-F:.]*\z/;
        $named = '[' . lc($host) . ']';
    } else {
        my $colon = index $authority, ':';
        if ($colon >= 0) {
            ($host, $port) = (substr($authority, 0, $colon), substr($authority, $colon + 1));
            return $refused->("has more than one ':' (an IPv6 address goes in brackets)") if index($port, ':') >= 0;
        } else { $host = $authority; }
        $named = lc $host;
    }
    return $refused->('names no host') if $host eq '';
    return ('', sprintf NO_MACHINE, length $host) if $host =~ /\A(?:0[xX])?[0-9a-fA-F]{48,}\z/;
    return $refused->('has a port that is not a number from 1 to 65535') if defined $port && !($port =~ /\A[0-9]{1,5}\z/ && $port >= 1 && $port <= 65535);
    $path =~ s{/+\z}{};
    return (sprintf('%s://%s%s%s', $scheme, $named, defined $port ? ':' . (0 + $port) : '', $path), '');
}

# The upper-case code of a gateway's own refusal, made before it forwards anything; '' for anything else.
sub _gateway_code {
    my ($answer) = @_;
    return '' unless ref $answer eq 'HASH' && !exists $answer->{success} && !exists $answer->{code};
    my $code = $answer->{error};
    return json_text($code) && $code =~ /\A[A-Z][A-Z0-9_]{0,63}\z/ ? $code : '';
}

# What a text or a number read from JSON looks like inside a sentence (Python's str()).
sub _said { my ($v) = @_; return !defined $v ? 'None' : ref $v eq 'HASH' || ref $v eq 'ARRAY' ? json_line($v) : ref $v eq 'JSON::PP::Boolean' ? ($v ? 'True' : 'False') : "$v"; }

# What the answer to a submission says (api.md 2a): (outcome, exit code, words). `answer` is the parsed JSON, or the text;
# `api` the address the submission went to and `location` the header of a redirect, for the words.
sub judge_post {
    my ($status, $answer, $tx_hash, $api, $location) = @_;
    $tx_hash //= ''; $api //= ''; $location //= '';
    my $is_text = defined $answer && !ref $answer && json_text($answer);
    my $said = ref $answer eq 'HASH' && json_text($answer->{error}) ? $answer->{error} : '';
    my $code = _gateway_code($answer);
    if ($status >= 200 && $status < 300) {
        return ('accepted', OK, '') if $tx_hash eq '' || (ref $answer eq 'HASH' && lc(_said($answer->{transaction_hash} // '')) eq $tx_hash);
        return ('unknown', REJECTED, "the API answered HTTP $status without naming this transaction (no matching transaction_hash): it may not be a ZooBC node");
    }
    my $text = $said ne '' ? $said : $is_text ? $answer : json_line($answer);
    return ('not_sent', NODE_UNREACHABLE, sprintf('the API at %s answered a redirect (HTTP %d to %s) and took nothing; give the address it names as --api',
                                                 $api, $status, $location ne '' ? $location : 'no Location')) if $status >= 300 && $status < 400;
    return ($status == 503 && $said ne '' && $code eq '' ? 'not_sent' : 'unknown', NODE_BUSY, $text) if $status >= 500;
    return ('not_sent', NODE_BUSY, $text) if $status == 429;
    return ('not_sent', NODE_UNREACHABLE, sprintf('the gateway did not forward it (HTTP %d %s: %s): no node received it from this request',
                                                 $status, $code, exists $answer->{message} ? _said($answer->{message}) : '')) if $code ne '';
    return ('refused', classify_node_error($status, $said), $said) if $said ne '';
    return ('unknown', NODE_UNREACHABLE, sprintf('the API answered HTTP %d in no node\'s words (%s): whether a node received it is unknown', $status, _cut($text, 200)));
}

# The first `n` characters of a UTF-8 text, as bytes.
sub _cut {
    my ($text, $n) = @_;
    my $copy = $text;
    return substr($text, 0, $n) unless utf8::decode($copy);
    $copy = substr $copy, 0, $n; utf8::encode($copy);
    return $copy;
}

sub new {
    my ($class, $api, $timeout_seconds) = @_;
    $api = 'http://localhost:8080' unless defined $api;
    my ($asked, $refused) = node_url($api);
    # given_api: as it was given: the words of an error name it so. location: the header Location of the last answer: where a
    # redirect points, which is reported and never followed. api: the URL that is asked; refused: no request is ever made.
    return bless { given_api => $api, api => $asked, refused => $refused, location => '', timeout => $timeout_seconds // 20 }, $class;
}
sub api       { $_[0]->{api} }
sub given_api { $_[0]->{given_api} }
sub refused   { $_[0]->{refused} }
sub location  { $_[0]->{location} }
sub timeout   { $_[0]->{timeout} }

# The one HTTP client of a call. verify_SSL is said, not left to the default: HTTP::Tiny before 0.083 (Perl before 5.38) checks
# no certificate unless told to, and whoever sat on the path would name the chain to sign for, the price and the acceptance.
sub _http {
    my ($self) = @_;
    return HTTP::Tiny->new(timeout => $self->{timeout}, max_redirect => 0, agent => 'zbc-cli/1.0', max_size => ANSWER_LIMIT, verify_SSL => 1);
}

# (HTTP status, the body as text, the JSON or undef). A redirect is an answer, not a place to go, whatever the method (api.md):
# the chain to sign for and the price are learned from the address that was given, never from one a Location names, and a
# submission is not sent on. The timeout bounds each wait on the node (to connect, to send, for the next part of its answer),
# not the whole call.
sub _call {
    my ($self, $method, $path, $body) = @_;
    die ZBC::Error->new(USAGE, "--api: $self->{refused}", outcome => 'not_sent') if $self->{refused} ne '';
    my $http = $self->_http;
    my %args = (headers => { Accept => 'application/json' });
    if (defined $body) { $args{headers}{'Content-Type'} = 'application/json'; $args{content} = $body; }
    # One request, once: HTTP::Tiny's request() asks a second time when a GET's connection closes without an answer, and a node is
    # asked each thing once (the step below it, _request, is the same call without that second try).
    my $direct = $http->can('_request') ? 1 : 0;
    my $res = eval { $direct ? $http->_request($method, $self->{api} . $path, \%args) : $http->request($method, $self->{api} . $path, \%args) };
    $res = $@ if !defined $res && ref $@ eq 'HASH' && exists $@->{status};
    # No answer came: marked here, where the library's own failure is seen. HTTP::Tiny calls it status 599, which a server can
    # send too, so the status does not say it: an answer 599 is a 5xx like another, and its body chooses nothing (api.md 2a).
    my $none = 0;
    if (ref $res ne 'HASH') { ($none, $res) = (1, { status => 599, content => ZBC::Error::text($@) }); }   # _request dies with the reason
    elsif (!$direct && $res->{status} == 599 && ($res->{reason} // '') eq 'Internal Exception') { $none = 1; }   # request() catches it itself
    if ($none) {   # HTTP::Tiny's own words say why
        (my $why = $res->{content} // '') =~ s/\s+\z//;
        (my $route = $path) =~ s/\?.*\z//s;
        # whether a node took what was sent is not known
        die bless(ZBC::Error->new(NODE_UNREACHABLE, sprintf("the answer of %s to %s is longer than 4 MiB (%d bytes) and was not read to its end: "
            . "that is no answer of a ZooBC node", $self->{given_api}, $route, ANSWER_LIMIT)), 'ZBC::Error::AnswerTooLong') if $why =~ /exceeds the maximum allowed/;
        die ZBC::Error->new(TIMEOUT, "Timed out: $path on $self->{api}") if $why =~ /timed out/i;
        my $never = $why =~ /Could not connect|SSL|IO::Socket::IP|Unsupported URL scheme|Cannot parse URL|must be installed/ ? 1 : 0;
        die ZBC::Error->new(NODE_UNREACHABLE, "Connection failed: $path on $self->{api}: $why", ($never ? (outcome => 'not_sent') : ()));
    }
    # a body in a transfer coding that is not chunked was not read: its bytes are no answer (api.md 1)
    my $coding = $res->{headers}{'transfer-encoding'} // '';
    die ZBC::Error->new(NODE_UNREACHABLE, "Connection failed: $path on $self->{api}: the answer has a Transfer-Encoding other than chunked")
        if ref $coding || $coding !~ /\A[ \t]*(?:chunked[ \t]*)?\z/i;
    my $status = 0 + $res->{status};
    my $location = $res->{headers}{location};
    $location = $location->[0] if ref $location eq 'ARRAY';
    $self->{location} = $status >= 300 && $status < 400 ? $location // '' : '';
    my $raw = $res->{content} // '';
    # a body that is not wholly JSON (api.md 1) is read as one that is no JSON at all
    my ($text, $parsed) = ($raw, undef);
    my $ok = eval { $parsed = json_decode($raw); 1 };
    unless ($ok) {
        $parsed = undef;
        my $copy = $raw; $text = Encode::encode('UTF-8', Encode::decode('UTF-8', $copy));   # what is no UTF-8 is replaced
    }
    return ($status, $text, $parsed);
}

# GET a route: (HTTP status, the JSON or undef). `quiet`: no answer at all is status 0 instead of an error.
sub get_json {
    my ($self, $path, $quiet) = @_;
    my ($status, undef, $j) = eval { $self->_call('GET', $path) };
    if (!defined $status) {
        return (0, undef) if $quiet;
        die $@;
    }
    return ($status, $j);
}

# GET a route whose answer is a JSON object; any other answer is an error with the contract's exit code.
sub get_or_die {
    my ($self, $path) = @_;
    my ($status, $text, $j) = $self->_call('GET', $path);
    if ($status != 200 || ref $j ne 'HASH') {
        my $why = ref $j eq 'HASH' && exists $j->{error} ? json_line($j->{error}) : _cut($text, 200);
        die ZBC::Error->new($status >= 500 ? NODE_BUSY : $status == 404 ? NOT_FOUND : REJECTED, "the node answered HTTP $status: $why", http_code => $status);
    }
    return $j;
}

# DELETE /api/v1/transactions/pending/<hash> (commands.md 12.6): (HTTP status, the JSON or the text).
sub cancel_pending {
    my ($self, $tx_hash, $signature, $timestamp) = @_;
    my ($status, $text, $j) = $self->_call('DELETE', "/api/v1/transactions/pending/$tx_hash",
                                           JSON::PP->new->canonical->encode({ signature => to_hex($signature), timestamp => 0 + $timestamp }));
    return ($status, defined $j ? $j : $text);
}

# GET /api/v1/node/info: the JSON as the node gave it ({} when it is none).
sub node_info {
    my ($self) = @_;
    my ($status, $text, $j) = $self->_call('GET', '/api/v1/node/info');
    die ZBC::Error->new($status >= 500 ? NODE_BUSY : NODE_UNREACHABLE,
                        "cannot read /api/v1/node/info from $self->{given_api} (HTTP $status) to learn which chain to sign for; pass --genesis <hex> to sign for a known chain",
                        http_code => $status) if $status != 200;
    return defined $j ? $j : {};
}

# GET /api/v1/blockchain/fee-params: which node keys the chain has (ZBC::NodeKeys::typed_node_keys); undef when it cannot be read.
sub fee_params {
    my ($self) = @_;
    my ($status, undef, $j) = eval { $self->_call('GET', '/api/v1/blockchain/fee-params') };
    return defined $status && $status == 200 && ref $j eq 'HASH' ? $j : undef;
}

# GET /api/v1/blockchain/estimate-fee: the least fee of a transaction of these sizes (api.md 3c), as a decimal text; undef when
# it cannot be read. `query`: name, value, name, value ... in the order they are asked. A price is a whole number from 0 up that
# fits 64 bits: -1, "5", 1e30, 5.5, true are no answer, never a low price.
sub estimate_fee {
    my ($self, @query) = @_;
    my @parts;
    while (@query) { my ($k, $v) = splice @query, 0, 2; push @parts, _quote($k) . '=' . _quote($v); }
    my ($status, undef, $j) = eval { $self->_call('GET', '/api/v1/blockchain/estimate-fee?' . join '&', @parts) };
    return undef unless defined $status && $status == 200 && ref $j eq 'HASH';
    return json_uint($j->{minimum_fee});
}

# The chain to sign for, as the node names it (api.md 1): `signing_version`, a JSON integer of 2 or more that fits 64 bits (read
# at its full width, never cut to 32 bits), and a genesis hash of 64 hex characters. Any other answer names no chain: a
# ZBC::Error::NoChainNamed, exit 3. Never the legacy digest: a signature over it is valid on no chain of today, and an answer
# without signing_version 2 is not a node of one (`--genesis v1` asks for it by name).
sub signing_rule {
    my ($self) = @_;
    my $info = $self->node_info;
    my ($version, $g) = ref $info eq 'HASH' ? (json_uint($info->{signing_version}), $info->{genesis_hash}) : (undef, undef);
    die bless(ZBC::Error->new(NODE_UNREACHABLE, "the API at $self->{given_api} does not name a chain to sign for (no signing_version 2 and genesis hash in "
        . "/api/v1/node/info); pass --genesis <hex> to sign for a known chain"), 'ZBC::Error::NoChainNamed')
        unless defined $version && (length($version) > 1 || $version >= 2) && json_text($g) && is_hex($g, 64);
    return ZBC::SigningContext->new(2, from_hex($g), ZBC::NodeKeys::typed_node_keys($info));
}

# POST /api/v1/transactions -> (http code, the JSON or the text); judge_post says what it means. Dies without an answer.
sub submit {
    my ($self, $payload) = @_;
    my ($status, $text, $j) = $self->_call('POST', '/api/v1/transactions', JSON::PP->new->utf8->canonical->allow_bignum->encode(_chars($payload)));
    return ($status, defined $j ? $j : $text);
}

# The node's answer to an accepted transaction. Give its hash (hex): an answer that does not name it is no acceptance.
sub submit_or_die {
    my ($self, $payload, $tx_hash) = @_;
    my ($status, $body) = $self->submit($payload);
    my ($outcome, $code, $words) = judge_post($status, $body, $tx_hash // '', $self->{given_api}, $self->{location});
    die ZBC::Error->new($code, $words, http_code => $status, api_response => $body, outcome => $outcome) if $outcome ne 'accepted';
    return $body;
}

# GET /api/v1/transactions/<hash>/status; a 404 answers status not_found rather than dying.
sub status {
    my ($self, $tx_hash) = @_;
    my ($status, $text, $j) = $self->_call('GET', "/api/v1/transactions/$tx_hash/status");
    die ZBC::Error->new(classify_node_error($status, $text), $text, http_code => $status, api_response => defined $j ? $j : $text) if $status != 200 && $status != 404;
    my %out = (transaction_hash => $tx_hash, status => $status == 404 ? 'not_found' : 'unknown');
    %out = (%out, %$j) if ref $j eq 'HASH';
    $out{http_code} = $status;
    return \%out;
}

sub transaction {
    my ($self, $tx_hash) = @_;
    my ($status, $text, $j) = $self->_call('GET', "/api/v1/transactions/$tx_hash");
    die ZBC::Error->new($status == 404 ? NOT_FOUND : classify_node_error($status, $text), $status == 404 ? 'Transaction not found' : $text,
                        http_code => $status, api_response => defined $j ? $j : $text) if $status != 200;
    return $j;
}

sub _quote { my ($s) = @_; $s =~ s/([^A-Za-z0-9_.~-])/sprintf '%%%02X', ord $1/ge; return $s; }

sub account {
    my ($self, $address) = @_;
    my ($status, $text, $j) = $self->_call('GET', '/api/v1/accounts/' . _quote($address));
    die ZBC::Error->new($status == 404 ? NOT_FOUND : classify_node_error($status, $text), $status == 404 ? 'Account not found' : $text,
                        http_code => $status, api_response => defined $j ? $j : $text) if $status != 200;
    return $j;
}

# GET /api/v1/nodes: the node registry, each node with its node_public_key (the key hash on a chain with typed node keys) and
# owner account_address (hex).
sub nodes {
    my ($self) = @_;
    my ($status, $text, $j) = $self->_call('GET', '/api/v1/nodes');
    die ZBC::Error->new(INTERNAL, "Failed to fetch the registered node owner from $self->{api}", http_code => $status) if $status != 200;
    die ZBC::Error->new(INTERNAL, 'Cannot read the registered node owner: the reply is not JSON') unless defined $j;
    return $j;
}

# (hash, height) of the latest block, from `block_hash` (node) or `hash` (gateway). Both are signed: 32 bytes and a whole number of
# 32 bits, or it is no answer (api.md 3).
sub latest_block {
    my ($self) = @_;
    my ($status, undef, $j) = $self->_call('GET', '/api/v1/blocks/latest');
    $j = {} unless ref $j eq 'HASH';
    my $h = defined $j->{block_hash} && (ref $j->{block_hash} || length $j->{block_hash}) ? $j->{block_hash} : $j->{hash};
    my $height = json_uint($j->{height});
    die ZBC::Error->new(INTERNAL, "Failed to fetch latest block from $self->{api}", http_code => $status)
        if $status != 200 || !json_text($h) || !is_hex($h, 64) || !defined $height || $height > 4294967295;
    return (from_hex($h), 0 + $height);
}

1;
