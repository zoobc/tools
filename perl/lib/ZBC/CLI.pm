# SPDX-License-Identifier: MIT
# Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
package ZBC::CLI;
# zbc-cli: every transaction as a subcommand, plus sign-message and verify-message (spec/cli-contract.md).
# run(\@argv, %io) returns the exit code; %io may replace stdin/stdout/stderr/env so tests run it in-process.
use strict; use warnings;
use Encode ();
use Fcntl qw(O_WRONLY O_CREAT O_EXCL O_RDONLY);
use File::Basename ();
use IO::Handle ();
use JSON::PP;
use Math::BigInt try => 'GMP,FastCalc';
use POSIX ();
use Scalar::Util qw(refaddr);
use ZBC::Address qw(parse_account encode_zbc_address);
use ZBC::Body qw(build_body validate_param digits_only parse_integer shown);
use ZBC::Builders ();
use ZBC::Client qw(judge_post node_url url_may_be_a_key);
use ZBC::Commands;
use ZBC::Custom qw(compute_fields custom_body claim_notice);
use ZBC::Encoding qw(is_hex from_hex to_hex);
use ZBC::Encryption qw(is_sealed open_sealed seal);
use ZBC::Error;
use ZBC::ExitCode qw(:all);
use ZBC::JSON qw(DEPTH_PRINTED is_utf8_text json_decode json_int json_text);
use ZBC::Helpers ();
use ZBC::Keys qw(key_pair);
use ZBC::Message qw(SCHEME SCHEME_V1 message_digest message_digest_v2 public_key_of_address sign_message verify_message);
use ZBC::NodeKeys qw(check_layout check_node_args is_node_command is_node_key_text needs_reference_block node_arg node_key_pair paid_by_the_node sends_duty
                     typed_node_keys typed_node_layout);
use ZBC::Transaction qw(sign_transaction transaction_id);

use constant DEFAULT_FEE => 5000000;
# ZBC_KEY with one positional short and a 64-hex first positional: a typed key with a later argument missing would
# shift into the recipient (or the body) and be published on chain, so the tool refuses (cli-contract.md section 1).
use constant KEY_GIVEN_TWICE => 'ZBC_KEY is set and the first argument looks like a private key: give the key one way';
my %CATEGORY = (
    'send-zbc' => 'value', 'liquid-payment' => 'value', 'liquid-payment-stop' => 'value',
    'transfer-token' => 'tokens', 'issue-token' => 'tokens', 'mint-token' => 'tokens', 'burn-token' => 'tokens', 'finance-token' => 'tokens',
    'swap-create' => 'exchange', 'swap-accept' => 'exchange', 'swap-cancel' => 'exchange', 'market-create' => 'exchange', 'order-place' => 'exchange', 'order-cancel' => 'exchange',
    'app-create' => 'apps', 'app-join' => 'apps', 'app-move' => 'apps', 'app-resign' => 'apps', 'app-claim' => 'apps', 'app-settle' => 'apps',
    'store-file' => 'storage', 'add-prepaid-storage' => 'storage', 'dfs-create-file' => 'storage',
    'register-node' => 'node', 'update-node' => 'node', 'remove-node' => 'node', 'claim-node' => 'node', 'governance-vote' => 'node',
    'register-gateway' => 'gateway', 'unregister-gateway' => 'gateway', 'gateway-heartbeat' => 'gateway', 'archival-register' => 'gateway',
    'archival-unregister' => 'gateway', 'register-relay' => 'gateway', 'relay-unregister' => 'gateway',
    'register-release' => 'governance', 'revoke-release' => 'governance', 'release-authority-propose' => 'governance', 'release-authority-accept' => 'governance',
    'sign-message' => 'keys', 'verify-message' => 'keys', 'decrypt-message' => 'keys',
    'send-zbc-batch' => 'value', 'send-message' => 'value', 'voucher-create' => 'value', 'voucher-claim' => 'value', 'voucher-extend' => 'value',
    'allowance-offer' => 'value', 'allowance-reply' => 'value', 'transfer-token-batch' => 'tokens', 'place-stop-order' => 'exchange',
    'dfs-update-file' => 'storage', 'dfs-delete-file' => 'storage', 'fund-stored-file' => 'storage', 'queue-attendance' => 'node', 'storage-duty' => 'node',
    'registration-proof' => 'gateway', 'link-account' => 'account', 'unlink-account' => 'account', 'transfer-group-control' => 'account',
    'set-member-permissions' => 'account', 'set-transact-policy' => 'account', 'set-split-policy' => 'account',
    'sender-list-mode' => 'account', 'sender-list-add' => 'account', 'sender-list-remove' => 'account', 'sender-list-show' => 'account',
    'sender-list-check' => 'account', 'sender-list-entry' => 'account', 'block-set' => 'account', 'block-remove' => 'account', 'block-show' => 'account',
    'block-check' => 'account', 'block-entry' => 'account',
);
my %MESSAGE_COMMANDS = (
    'sign-message' => ['Sign a message with a private key (ZBC-MSG-v2: bound to one chain, needs --genesis <hex> or a node)', [
        { name => 'sender_privkey', kind => 'privkey', required => 1, help => 'Sender private key (64 hex)' },
        { name => 'message', kind => 'string', required => 1, help => 'text to sign (hex bytes with --hex)' } ]],
    'verify-message' => ['Verify a message signature against a ZBC_ address (ZBC-MSG-v2 with the chain genesis; v1 accepted until 2026-12-01)', [
        { name => 'address', kind => 'string', required => 1, help => "signer's ZBC_ address (or 64-hex public key)" },
        { name => 'message', kind => 'string', required => 1, help => 'the signed text (hex bytes with --hex)' },
        { name => 'signature', kind => 'string', required => 1, help => '64-byte Ed25519 signature, 128 hex' } ]],
    'decrypt-message' => ["Decrypt a transaction message sealed with --encrypt, with the recipient's private key (off-chain)", [
        { name => 'sender_privkey', kind => 'privkey', required => 1, help => "the recipient's private key (64 hex); '-' or omitted = ZBC_KEY" },
        { name => 'message_hex', kind => 'string', required => 1, help => "the transaction's message field as hex: ZBE1 then the sealed box" } ]],
);

# Options that belong to single commands: a description lists the ones it takes in `options`, any other command refuses them.
my %COMMAND_FLAGS = map { $_ => 1 } qw(--private);
my %COMMAND_OPTIONS = map { $_ => 1 } qw(--allow --holder --request --qr-file --create-tx-id --test --node);
use constant VOUCHER_ON_THE_COMMAND_LINE => 'voucher_qr is a private key: it is never given on the command line, where the process list and the shell history show it; set '
    . 'ZBC_VOUCHER (and give @env, or nothing, in its place), pass - to read it from stdin, or give it in --json-input';
# The environment's values this tool reads count as typed (cli-contract.md 4). ZBC_KEY and the other variables that are the place
# FOR a secret are not among them: nothing prints those.
my @TYPED_VARIABLES = qw(ZBC_API ZBC_TIMEOUT ZOOBC_GENESIS_HASH);
use constant TIMEOUT_MOST => 86400;   # --timeout bounds each wait on the node, and no wait is longer than a day (cli-contract.md 2)
use constant PROOF_NOT_CHECKED => "the proof's ML-DSA-44 signature was not checked here: check the line with the C++ zbc-cli before sending";
use constant RULE_OFF => 'this tool builds the form of rule %s in force (the chains of 0.7.2): --rule %s=off asks for the form before it, '
    . 'which it does not build; nothing was signed';
use constant NEW_KEY_NOT_NAMED => "ZBC_NEW_NODE_KEY is set, but the command names no new key: give \@env to change the node's key, "
    . 'or unset the variable to change the stake only';
use constant NEEDS_GENESIS_OFFLINE => '--offline needs --genesis <hex|v1> (or ZOOBC_GENESIS_HASH): nothing is asked of a node';

# Printed JSON: two spaces a level, the names of an object in order; a whole number stays one at any size.
my $JSON_OUT = JSON::PP->new->utf8->canonical->indent->space_after->indent_length(2)->allow_nonref->allow_bignum->max_depth(DEPTH_PRINTED);

# ---- the I/O of one run ------------------------------------------------------------------------------------------

our $IO;
sub _env { my ($k) = @_; return $IO->{env}{$k} // ''; }
sub _print { my ($fh, $text) = @_; utf8::encode($text) if utf8::is_utf8($text); print {$fh} $text; }
sub _out_text { _print($IO->{out}, $_[0]); }
# No line on standard error repeats a typed value that may be a key (cli-contract.md 4).
sub _err_text { _print($IO->{err}, ZBC::Error::without_typed_keys($_[0])); }
sub _chars { return ZBC::Client::_chars($_[0]); }
sub _bytes { return ZBC::Client::_bytes($_[0]); }
sub _out_json { _print($IO->{out}, $JSON_OUT->encode(_chars($_[0]))); }
sub _dumps { return ZBC::Client::json_line($_[0]); }
sub _true  { return JSON::PP::true(); }
sub _bool  { return $_[0] ? JSON::PP::true() : JSON::PP::false(); }

# Every error leaves through here, so no sentence that quotes what it refuses need know of typed keys.
sub _emit_error {
    my ($e, $verbose) = @_;
    if ($verbose) { _err_text('Error: ' . $e->message . "\n"); }
    else {
        my $j = $e->to_json;
        for my $k (qw(error hint)) { $j->{$k} = ZBC::Error::without_typed_keys($j->{$k}) if defined $j->{$k} && !ref $j->{$k}; }
        _out_json($j);
    }
    return $e->code;
}

sub _strip { return ZBC::Error::text($_[0]); }
sub _is_error { my ($e) = @_; return ref $e && eval { $e->isa('ZBC::Error') } ? 1 : 0; }
sub _is_node_error { my ($e) = @_; return ref $e eq 'ZBC::Address::NodeAccountError'; }
sub _has_default { my ($p) = @_; return defined $p->{default} && length $p->{default}; }
sub _fits_i64 { my ($s) = @_; my $n = Math::BigInt->new($s); return $n->bcmp('-9223372036854775808') >= 0 && $n->bcmp('9223372036854775807') <= 0; }

# The text of standard input: all of it, or its next line (undef at its end).
sub _stdin_all {
    if (defined $IO->{stdin}) { my $text = $IO->{stdin}; $IO->{stdin} = ''; return $text; }
    my $fh = $IO->{in};
    local $/;
    my $text = <$fh>;
    return $text // '';
}
sub _stdin_line {
    if (defined $IO->{stdin}) { return $IO->{stdin} =~ s/\A([^\n]*\n?)//s && length $1 ? "$1" : undef; }
    my $fh = $IO->{in};
    return scalar <$fh>;
}
sub _is_tty { return !defined $IO->{stdin} && -t $IO->{in} ? 1 : 0; }
sub _trim { my ($s) = @_; $s //= ''; $s =~ s/\A[\s\x0b]+|[\s\x0b]+\z//g; return $s; }
# The kinds of parameter that are secrets: neither is shown while it is typed.
sub _is_secret_kind { my ($kind) = @_; return $kind eq 'privkey' || $kind eq 'voucher' ? 1 : 0; }

# One line typed at the terminal; a secret is not shown while it is typed. The terminal is told so before the prompt asks for it. An
# interrupt while it is typed makes the terminal show again what is typed, then ends the run as it would have; the watch for one is
# set before the terminal is changed, or one that came between the two would leave the user's terminal mute.
sub _prompt {
    my ($prompt, $secret) = @_;
    my $fd = fileno $IO->{in};
    my $terminal = $secret && defined $fd && $fd >= 0 ? eval { POSIX::Termios->new } : undef;   # none on a system without termios
    unless ($terminal && defined $terminal->getattr($fd)) { _print($IO->{err}, $prompt); return _trim(_stdin_line()); }
    my $flags = $terminal->getlflag;
    my $shown = sub { $terminal->setlflag($flags); $terminal->setattr($fd, POSIX::TCSADRAIN()); _print($IO->{err}, "\n"); };
    my $ended = sub { my ($name) = @_; $shown->(); $SIG{$name} = 'DEFAULT'; kill $name, $$; };
    local @SIG{qw(INT TERM HUP QUIT)} = ($ended) x 4;
    $terminal->setlflag($flags & ~POSIX::ECHO());
    $terminal->setattr($fd, POSIX::TCSADRAIN());
    _print($IO->{err}, $prompt);
    my $line = _stdin_line();
    $shown->();
    return _trim($line);
}

# ---- options -------------------------------------------------------------------------------------------------------

sub _options {
    # fee undef = not given: DEFAULT_FEE, or 0 when a node's own account sends. rules: --rule <name>=on|off, as given.
    # token_named: the parameter token_id was given as well, and is not empty.
    # opts: a command's own options (--private, --allow ...): the description names them; opts_order: as they were given.
    my %o = (api => _env('ZBC_API') ne '' ? _env('ZBC_API') : 'http://localhost:8080', api_given => 0, fee_given => 0, fee => undef, timeout => 20, genesis => '',
             json_input => 0, verbose => 0, encrypt => 0, hex => 0, offline => 0, help => 0, message => undef, chain => '', escrow => undef, timestamp => undef,
             token => undef, token_named => 0, rules => {}, opts => {}, opts_order => []);
    my $env_to = _env('ZBC_TIMEOUT');
    $o{timeout} = 0 + $env_to if digits_only($env_to) && length($env_to) <= 9 && $env_to > 0 && $env_to <= TIMEOUT_MOST;   # anything else is not used, without a word
    return \%o;
}

# Refuse a command option the command does not take, and a rule stated as off (cli-contract.md 9).
sub check_command_options {
    my ($spec, $o) = @_;
    my %takes = map { $_ => 1 } @{ $spec->{options} // [] };
    for my $name (@{ $o->{opts_order} }) { die usage("$name does not apply to $spec->{command}") unless $takes{ substr $name, 2 }; }
    die usage("$spec->{command} carries no message") if defined $o->{message} && $o->{message} ne '' && !$takes{message};
    my %ruled = map { $_ => 1 } @{ $spec->{rules} // [] };
    for my $name (sort keys %{ $o->{rules} }) { die usage(sprintf RULE_OFF, $name, $name) if !$o->{rules}{$name} && $ruled{$name}; }
    return;
}

sub _check_escrow {
    my ($e) = @_;
    die usage('Escrow requires --escrow-approver') unless defined $e->{approver} && length $e->{approver};
    eval { parse_account($e->{approver}, '', 'approver'); 1 } or do {
        my $x = $@;
        die usage(_strip($x)) if _is_node_error($x);
        die usage('invalid escrow approver: ' . _strip($x));
    };
    die usage('Escrow requires --escrow-timeout > 0') unless defined $e->{timeout} && $e->{timeout} > 0;
    die usage('Escrow commission cannot be negative') if defined $e->{commission} && $e->{commission} < 0;
    $e->{commission} //= 0;
    $e->{instruction} //= '';
    return $e;
}

# (positional arguments, options) of the command line after the command name.
sub parse_args {
    my ($argv) = @_;
    my ($o, @positional, %escrow) = (_options());
    my $i = 0;
    my $need = sub { my ($what) = @_; die usage("$argv->[$i] requires a value" . ($what // '')) if $i + 1 >= @$argv; return $argv->[++$i]; };
    my $integer = sub {
        my ($s, $what, $name) = @_;
        die usage($what) unless digits_only($s, 1) && _fits_i64($s);
        die usage("$name must not be negative, got: $s") if substr($s, 0, 1) eq '-';   # no number is negative (cli-contract.md 1)
        return 0 + $s;
    };
    while ($i < @$argv) {
        my $a = $argv->[$i];
        if ($a eq '-v' || $a eq '--verbose') { $o->{verbose} = 1; }
        elsif ($a eq '--json') { $o->{verbose} = 0; }
        elsif ($a eq '--json-input') { $o->{json_input} = 1; }
        elsif ($a eq '--encrypt') { $o->{encrypt} = 1; }
        elsif ($a eq '--hex') { $o->{hex} = 1; }
        elsif ($a eq '--offline') { $o->{offline} = 1; }
        elsif ($a eq '-h' || $a eq '--help') { $o->{help} = 1; }
        elsif ($a eq '--message') { $o->{message} = $need->(); }
        elsif ($a eq '--fee') { $o->{fee} = $integer->($need->(), '--fee must be a whole number of atomic units', $a); }
        elsif ($a eq '--api') { $o->{api} = $need->(); $o->{api_given} = 1; }
        elsif ($a eq '--timeout' || $a eq '--timeout-seconds') {
            my $v = $need->(' (seconds)');
            die usage("$a must be a whole number of seconds") unless digits_only($v);
            die usage(sprintf '%s (seconds) is out of range (at most %d), got: %s', $a, TIMEOUT_MOST, $v) if length($v =~ s/\A0+//r) > 5 || $v > TIMEOUT_MOST;
            die usage("$a must be > 0") unless $v > 0;
            $o->{timeout} = 0 + $v;
        }
        elsif ($a eq '--genesis') { $o->{genesis} = $need->(); }
        elsif ($a eq '--chain') { $o->{chain} = $need->(); }
        elsif ($a eq '--token') { $o->{token} = $need->(); }
        elsif ($a eq '--rule') {
            my $v = $need->(' (<name>=on|off)');
            my $eq = index $v, '=';
            my ($name, $state) = $eq < 0 ? ($v, '') : (substr($v, 0, $eq), substr($v, $eq + 1));
            die usage('--rule takes <name>=on or <name>=off') unless $name ne '' && ($state eq 'on' || $state eq 'off');
            die usage("--rule $name is given twice") if exists $o->{rules}{$name};
            $o->{rules}{$name} = $state eq 'on' ? 1 : 0;
        }
        elsif ($COMMAND_FLAGS{$a}) { push @{ $o->{opts_order} }, $a unless exists $o->{opts}{$a}; $o->{opts}{$a} = ''; }
        elsif ($COMMAND_OPTIONS{$a}) { my $v = $need->(); push @{ $o->{opts_order} }, $a unless exists $o->{opts}{$a}; $o->{opts}{$a} = $v; }
        elsif ($a eq '--timestamp') {
            my $v = $need->(' (Unix seconds)');
            $o->{timestamp} = $integer->($v, '--timestamp must be a whole number of Unix seconds', '--timestamp (Unix seconds)');
            die usage('--timestamp must be > 0') unless $o->{timestamp} > 0;
        }
        elsif ($a eq '--escrow-approver') { $escrow{approver} = $need->(); }
        elsif ($a eq '--escrow-commission') { $escrow{commission} = $integer->($need->(), '--escrow-commission must be a whole number of atomic units', $a); }
        elsif ($a eq '--escrow-timeout') { $escrow{timeout} = $integer->($need->(), '--escrow-timeout must be a Unix timestamp in seconds', '--escrow-timeout (a Unix timestamp in seconds)'); }
        elsif ($a eq '--escrow-instruction') { $escrow{instruction} = $need->(); }
        elsif (length($a) > 1 && substr($a, 0, 1) eq '-' && substr($a, 1, 1) !~ /\A[0-9.]\z/) { die usage("Unknown option: $a"); }
        else { push @positional, $a; }
        $i++;
    }
    die usage(NEEDS_GENESIS_OFFLINE) if $o->{offline} && $o->{genesis} eq '' && _env('ZOOBC_GENESIS_HASH') eq '';
    $o->{escrow} = _check_escrow(\%escrow) if %escrow;
    return (\@positional, $o);
}

# A value of --json-input as the text a parameter holds: a text as it is, anything else as its JSON.
sub _json_value_text {
    my ($v) = @_;
    return $v if ZBC::Client::json_text($v);
    return 'null' unless defined $v;
    return $v ? 'true' : 'false' if ref $v eq 'JSON::PP::Boolean';
    return $v->is_int ? $v->bstr . '.0' : $v->bstr if ref $v && eval { $v->isa('Math::BigFloat') };
    return _dumps($v) if ref $v;
    return "$v";
}

# A value of the JSON in a refusal: its kind, or how it is written.
sub _named { my ($v) = @_; return ref $v eq 'HASH' ? 'an object' : ref $v eq 'ARRAY' ? 'a list' : json_text($v) ? 'a text' : _json_value_text($v); }

# A whole number of --json-input: a JSON integer, or a text of digits only. Never negative (cli-contract.md 7); no sign, no
# space, no fraction, no exponent, and no true or null read as a number.
sub _whole {
    my ($value, $field) = @_;
    my $s = json_int($value);
    $s = $value if !defined $s && json_text($value);
    $s = $value->bstr if !defined $s && ref $value eq 'Math::BigInt';   # beyond 64 bits: refused below, a leading minus as that
    die usage("$field must be a whole number (a JSON integer or a text of digits), got: " . _named($value)) unless defined $s;
    die usage("$field must not be negative, got: $s") if substr($s, 0, 1) eq '-' && digits_only(substr $s, 1);
    die usage("$field must be a whole number (a JSON integer or a text of digits), got: " . shown($s)) unless digits_only($s) && _fits_i64($s);
    return 0 + $s;
}

sub _is_placeholder { my ($s) = @_; return defined $s && ($s eq '-' || $s eq '@env' || $s eq 'env:ZBC_KEY'); }

# The private keys besides the sender's: '-' is one line of standard input, '@env' or nothing the variable the description
# names (cli-contract.md 1), but for update-node's new key, which has to be named. So no key has to stand on the command line,
# where every user of the machine can read it.
sub read_secrets {
    my ($params, $values) = @_;
    for my $p (@$params) {
        next if $p->{name} eq 'sender_privkey' || ($p->{kind} ne 'privkey' && !$p->{env});
        my ($name, $var) = ($p->{name}, $p->{env});
        my $v = $values->{$name} // '';
        if ($v eq '-') {
            $v = _is_tty() ? _prompt("$p->{help}: ", 1) : _trim(_stdin_line());
            die usage("$name is '-' but nothing was read from standard input") if $v eq '';
        } elsif ($v eq '@env') {
            $v = $var ? _env($var) : '';
            die usage("$name is \@env but " . ($var ? "$var is not set" : 'no variable holds it: pass - and give it on standard input')) if $v eq '';
        } elsif ($v eq '' && $name eq 'new_node_privkey') {   # a variable left in the environment must not make a stake update a key change
            die usage(NEW_KEY_NOT_NAMED) if $var && _env($var) ne '';
        } elsif ($v eq '' && $var) {
            $v = _env($var);
            die usage("$name is required: set $var, pass - to give it on standard input, or use --json-input") if $v eq '' && $p->{required};
        }
        $values->{$name} = $v;
    }
    return;
}

# Every member of the object of --json-input is read or refused, never passed over (cli-contract.md 1): a payment whose "escrow" is a
# text must not go out without its escrow, nor what says "offline": "true" to a node. The kinds are looked at here, on what was read,
# before anything becomes a text. `order`: the names of each object as the JSON has them (ZBC::JSON::json_decode).
sub _check_json {
    my ($j, $params, $order) = @_;
    my %is_param = map { $_->{name} => 1 } @$params;
    my $fault = sub { my ($name, $what, $v) = @_; return usage("$name must be $what, got: " . _named($v)); };
    for my $name (@{ $order->{ refaddr $j } }) {
        my $v = $j->{$name};
        if ($is_param{$name}) { die $fault->($name, 'a whole number or a text (in quotes)', $v) unless json_text($v) || defined json_int($v); }
        elsif ($name =~ /\A(?:offline|hex|verbose)\z/) { die $fault->($name, 'true or false', $v) unless ref $v eq 'JSON::PP::Boolean'; }
        elsif ($name eq 'api_url' || $name eq 'message') { die $fault->($name, 'a text (in quotes)', $v) unless json_text($v); }
        elsif ($name eq 'escrow') {
            die $fault->($name, 'an object with approver, commission, timeout and instruction', $v) unless ref $v eq 'HASH';
            for my $part (@{ $order->{ refaddr $v } }) {
                die usage("unknown field in the JSON: escrow.$part") unless $part =~ /\A(?:approver|commission|timeout|instruction)\z/;
                die $fault->("escrow.$part", 'a text (in quotes)', $v->{$part}) if $part =~ /\A(?:approver|instruction)\z/ && !json_text($v->{$part});
            }
        }
        elsif ($name !~ /\A(?:fee|timeout_seconds|timestamp)\z/) {
            die usage("unknown field in the JSON: $name (an option such as --encrypt, --chain or --genesis is typed on the command line)");
        }
    }
    return;
}

# What the JSON says counts as typed, not only how it is written: \u0063 in the middle of a key is the character c.
sub _note_said {
    no warnings 'recursion';   # as deep as the JSON is nested
    my ($v) = @_;
    if (ref $v eq 'HASH') { ZBC::Error::note_typed(keys %$v); _note_said($_) for values %$v; }
    elsif (ref $v eq 'ARRAY') { _note_said($_) for @$v; }
    elsif (json_text($v)) { ZBC::Error::note_typed($v); }
    return;
}

# An empty text in the place of a parameter that has a default is the default (cli-contract.md 1). One with min_bytes is never read
# so: a multisig's empty nonce would be the nonce 0, another account's.
sub _or_default { my ($p, $value) = @_; return $value eq '' && _has_default($p) && !defined $p->{min_bytes} ? $p->{default} : $value; }

# The parameter values (name => text) from JSON on stdin, interactive prompts, or the positional arguments.
sub resolve_params {
    my ($params, $positional, $o) = @_;
    my %values;
    my $key_is_first = @$params && $params->[0]{name} eq 'sender_privkey';
    my $env_key = $key_is_first ? _env('ZBC_KEY') : '';
    if ($o->{json_input}) {
        my $text = _trim(_stdin_all());
        ZBC::Error::note_typed($text);
        die usage('No JSON input received on stdin') if $text eq '';
        my %order;
        my $j = eval { json_decode($text, \%order) };
        die usage('Invalid JSON input') unless ref $j eq 'HASH';
        _note_said($j);
        _check_json($j, $params, \%order);
        for my $p (@$params) {
            my $name = $p->{name};
            if (exists $j->{$name}) {
                my $given = _json_value_text($j->{$name});
                $values{$name} = _or_default($p, $given);
                $o->{token_named} = 1 if $name eq 'token_id' && $given ne '';
            }
            elsif (_has_default($p)) { $values{$name} = $p->{default}; }
            elsif ($name eq 'sender_privkey' && $env_key ne '') { $values{$name} = $env_key; }
            elsif ($p->{required} && !($p->{env} && _env($p->{env}) ne '')) { die usage("Missing required field: $name"); }
            else { $values{$name} = ''; }
            if ($key_is_first && $name eq 'sender_privkey' && _is_placeholder($values{$name})) {
                die usage("sender_privkey is '-' but ZBC_KEY is not set") if $env_key eq '';
                $values{$name} = $env_key;
            }
        }
        my $num = sub { my ($k, $what) = @_; return exists $j->{$k} ? _whole($j->{$k}, $what) : undef; };
        my $fee = $num->('fee', 'fee');
        $o->{fee} = $fee if defined $fee;
        my $to = $num->('timeout_seconds', 'timeout_seconds');
        if (defined $to) {
            die usage(sprintf 'timeout_seconds must be 1 .. %d', TIMEOUT_MOST) if $to <= 0 || $to > TIMEOUT_MOST;
            $o->{timeout} = $to;
        }
        my $ts = $num->('timestamp', 'timestamp');
        if (defined $ts) {
            die usage('timestamp must be > 0') if $ts <= 0;
            $o->{timestamp} = $ts;
        }
        my %is_param = map { $_->{name} => 1 } @$params;   # a parameter of the same name is that parameter: sign-message's message
        for my $k (qw(offline hex verbose)) { $o->{$k} = 1 if !$is_param{$k} && $j->{$k}; }   # what was typed is never taken back
        $o->{api} = $j->{api_url} if exists $j->{api_url};
        $o->{message} = $j->{message} if exists $j->{message} && !$is_param{message};
        if (exists $j->{escrow}) {
            my %e = %{ $j->{escrow} };
            for my $k (qw(commission timeout)) { $e{$k} = _whole($e{$k}, "escrow.$k") if exists $e{$k}; }
            $o->{escrow} = _check_escrow(\%e);
        }
        die usage(NEEDS_GENESIS_OFFLINE) if $o->{offline} && $o->{genesis} eq '' && _env('ZOOBC_GENESIS_HASH') eq '';
        read_secrets($params, \%values);
        return \%values;
    }
    if (!@$positional && $o->{verbose} && _is_tty()) {
        for my $p (@$params) {
            my $name = $p->{name};
            my $answer = _prompt(sprintf('  %s%s: ', $p->{help}, _has_default($p) ? " [$p->{default}]" : ''), _is_secret_kind($p->{kind}));
            die usage('a line of standard input is no UTF-8: nothing was signed') unless is_utf8_text($answer);   # it cannot be shown or sent as it is
            $values{$name} = $answer ne '' ? $answer : ($p->{default} // '');
            $values{$name} = $env_key if $name eq 'sender_privkey' && ($values{$name} eq '' || _is_placeholder($values{$name}));
            die usage("Missing required argument: $name") if $p->{required} && $values{$name} eq '';
        }
        return \%values;
    }
    my @pos = @$positional;
    if ($key_is_first) {
        my $required = grep { $_->{required} && !_has_default($_) } @$params;
        if (@pos && _is_placeholder($pos[0])) {
            die usage("key argument is '-' but ZBC_KEY is not set") if $env_key eq '';
            $pos[0] = $env_key;
        } elsif ($env_key ne '' && @pos + 1 == $required) {
            die usage(KEY_GIVEN_TWICE) if @pos && (is_hex($pos[0], 64) || is_node_key_text($pos[0]));
            unshift @pos, $env_key;
        }
    }
    for my $i (0 .. $#$params) {
        my $p = $params->[$i];
        if ($i < @pos) {
            $values{ $p->{name} } = _or_default($p, $pos[$i]);
            $o->{token_named} = 1 if $p->{name} eq 'token_id' && $pos[$i] ne '';
            die usage(VOUCHER_ON_THE_COMMAND_LINE) if $p->{kind} eq 'voucher' && $pos[$i] ne '' && $pos[$i] ne '-' && $pos[$i] ne '@env';
        }
        elsif (_has_default($p)) { $values{ $p->{name} } = $p->{default}; }
        elsif ($p->{required}) { die usage("Missing required argument: $p->{name}" . ($i == 0 && $key_is_first ? ' (pass it, or set ZBC_KEY)' : '')); }
        else { $values{ $p->{name} } = ''; }
    }
    my @extra = @pos > @$params ? @pos[scalar(@$params) .. $#pos] : ();
    die usage(sprintf 'Unexpected extra argument %s: this command takes %d arguments, then optionally [fee] [api_url]', shown($extra[2]), scalar @$params) if @extra > 2;
    die usage(sprintf 'The fee is given twice (--fee and the positional %s); give it once. If that value was meant as another field, this command '
                      . 'does not take it.', shown($extra[0])) if @extra && defined $o->{fee};
    die usage(sprintf 'The node URL is given twice (--api and the positional %s); give it once.', shown($extra[1])) if @extra > 1 && $o->{api_given};
    if (@extra) {
        die usage(sprintf 'Fee must be a whole number of atomic units, got %s. The API endpoint is passed with --api URL, not as a positional argument.', shown($extra[0]))
            unless digits_only($extra[0]) && _fits_i64($extra[0]);   # a negative one too
        $o->{fee} = 0 + $extra[0];
    }
    $o->{api} = $extra[1] if @extra > 1;
    read_secrets($params, \%values);
    return \%values;
}

sub _command {
    my ($cmd) = @_;
    return ($MESSAGE_COMMANDS{$cmd}[0], $MESSAGE_COMMANDS{$cmd}[1], 0) if $MESSAGE_COMMANDS{$cmd};
    my $h = ZBC::Commands::helper($cmd);
    return ($h->{description}, $h->{params}, 0) if $h;
    my $d = ZBC::Commands::by_name($cmd);
    return $d ? ($d->{description}, $d->{params}, $d->{type}) : ();
}

sub print_list {
    my %groups;
    my @entries = ((map { [$_->{command}, $_->{description}] } ZBC::Commands::all()), (map { [$_, $MESSAGE_COMMANDS{$_}[0]] } keys %MESSAGE_COMMANDS),
                   (map { [$_->{command}, $_->{description}] } ZBC::Commands::helpers()));
    for my $e (sort { $a->[0] cmp $b->[0] } @entries) { push @{ $groups{ $CATEGORY{ $e->[0] } // 'other' } }, sprintf "  %-26s%s", @$e; }
    my @out = (sprintf("ZooBC unified transaction CLI \xE2\x80\x94 %d commands.", scalar @entries), "  Default: JSON in, JSON out.   --verbose: prompt each field + text output.",
               "  echo '{...}' | zbc-cli <cmd> --json-input     zbc-cli help <cmd>  (fields for one tx)", "");
    for my $g (qw(value tokens exchange apps storage account node gateway governance keys other)) { push @out, "[$g]", @{ $groups{$g} }, "" if $groups{$g}; }
    push @out, "First param is the sender private key (or set ZBC_KEY and omit it / pass '-'); verify-message takes an address.",
               "`zbc-cli help <cmd>` shows a command's JSON fields; `zbc-cli <cmd> --help` the options, env vars and exit codes.";
    _out_text(join("\n", @out) . "\n");
}

sub print_help {
    my ($cmd) = @_;
    my ($desc, $params, $tx_type) = _command($cmd);
    unless (defined $desc) { _err_text("Unknown command: $cmd (try `zbc-cli list`)\n"); return USAGE; }
    my @lines = (sprintf("%s \xE2\x80\x94 %s  (tx type %d)", $cmd, $desc, $tx_type), "JSON fields (default: JSON in/out; --json-input reads them on stdin; positional order matches):");
    my %sample;
    for my $p (@$params) {
        push @lines, sprintf "  %-18s%s%s%s", $p->{name}, $p->{required} ? '(required) ' : '(optional) ', $p->{help}, _has_default($p) ? "  [default: $p->{default}]" : '';
        $sample{ $p->{name} } = _has_default($p) ? $p->{default} : '...';
    }
    push @lines, "Sample: " . _dumps(\%sample), "Run with --verbose to be prompted for each field and get human-readable output.";
    _out_text(join("\n", @lines) . "\n");
    return 0;
}

my $USAGE_TEXT = <<'END';
Options:
  -v, --verbose         Verbose output (default is JSON)
  --json-input          Read parameters from JSON on stdin
  --chain <name>        Read the recipient as this chain: zbc, btc, eth, sol, dot, ada, xrp, trx, xtz
  --message <text>      Optional transaction message
  --encrypt             Encrypt --message to the recipient (ZBC only)
  --genesis <hex|v1>    Sign for this chain (its genesis block hash) without asking the node; 'v1' = legacy unbound digest (transactions only: sign-message needs the hash). Default: ask --api.
  --escrow-approver <addr>   Escrow approver address
  --escrow-commission <n>    Escrow commission (atomic units)
  --escrow-timeout <n>       Escrow timeout as a FUTURE Unix timestamp (seconds)
  --escrow-instruction <s>   Escrow instruction
  --fee <n>             Transaction fee (default: 5000000 = 0.05 ZBC, or what the node says a long transaction costs; 0 for a node's typed key)
  --api <url>           API endpoint (default: $ZBC_API, else http://localhost:8080)
  --timeout <s>         Bound for each wait on the node, seconds: to connect, to send, for the next part of
                        its answer, 1 to 86400 (default: $ZBC_TIMEOUT, else 20; also --timeout-seconds). It is no bound for
                        the whole command, which makes several calls: the chain's identity, the price when no
                        --fee is given, the transaction itself. An answer is read up to 4 MiB.
  --hex                 sign-message/verify-message: the message is hex bytes, not text
  --offline             Build, sign and hash, print unsigned_bytes, digest, signature, transaction_bytes and transaction_hash, exit 0 without submitting. Needs --genesis.
  --timestamp <n>       Transaction timestamp, Unix seconds (default: now)

Environment:
  ZBC_KEY               Sender private key (64 hex), used when the key argument is omitted or '-'
  ZBC_NODE_KEY          A node's private key, for a node_privkey given as '@env' (ZBC_NEW_NODE_KEY: new_node_privkey, only as '@env')
  ZBC_REGISTERED_KEY    The gateway's or relay's private key, for a gateway_privkey or relay_privkey given as '@env' or left out
                        ('-' reads any private key but the sender's from standard input, one line each)
  ZBC_API, ZBC_TIMEOUT  Defaults for --api and --timeout
  ZOOBC_GENESIS_HASH    Default for --genesis

Exit codes:
  0 ok  1 internal  2 usage  3 node unreachable  4 insufficient balance  5 fee too low
  6 rejected by node  7 not found  8 timeout  9 node busy (5xx)  10 signature invalid
  JSON errors carry the same code as "exit_code" and its name as "error_class".
END

sub print_usage {
    my ($cmd, $params) = @_;
    my $args = join '', map { $_->{required} ? " <$_->{name}>" : " [$_->{name}]" } @$params;
    _out_text(sprintf "zbc-cli %s\n\nUsage:\n  zbc-cli %s [options]%s [fee] [api_url]\n\n%s\nParameters:\n%s\n", $cmd, $cmd, $args, $USAGE_TEXT,
              join("\n", map { sprintf "  %-22s%s", $_->{name}, $_->{help} } @$params));
}

# ---- the commands -------------------------------------------------------------------------------------------------

sub _message_bytes {
    my ($text, $hex_input) = @_;
    return $text unless $hex_input;
    die usage("--hex message is not valid hex") unless is_hex($text);
    return from_hex($text);
}

sub run_sign_message {
    my ($v, $o) = @_;
    die usage("Private key must be 64 hex characters (32 bytes)") unless is_hex($v->{sender_privkey}, 64);
    my $msg = _message_bytes($v->{message}, $o->{hex});
    # ZBC-MSG-v2 binds the signature to one chain: the genesis comes from --genesis (or ZOOBC_GENESIS_HASH) or the node.
    my $ctx = _signing_context($o, ZBC::Client->new($o->{api}, $o->{timeout}));
    die usage("ZBC-MSG-v2 binds the signature to one chain: it needs the chain's genesis (a node, or --genesis <hex>)") unless length($ctx->genesis_hash) == 32;
    my $s = sign_message($v->{sender_privkey}, $msg, $ctx->genesis_hash);
    if ($o->{verbose}) { _out_text("Address:   $s->{address}\nDigest:    $s->{digest}\nSignature: $s->{signature}\n"); }
    else {
        my %out = (success => JSON::PP::true, %$s);
        $out{message} = $v->{message} unless $o->{hex};
        _out_json(\%out);
    }
    return 0;
}

sub run_verify_message {
    my ($v, $o) = @_;
    my $pub = public_key_of_address($v->{address});
    die usage("address must be a ZBC_ account (Ed25519) address") unless defined $pub;
    my $msg = _message_bytes($v->{message}, $o->{hex});
    die usage("signature must be hex") unless is_hex($v->{signature});
    die usage("signature must be 64 bytes (128 hex characters)") unless length($v->{signature}) == 128;
    # v2 first, when the chain genesis is known (--genesis, ZOOBC_GENESIS_HASH, or a node that answers); v1 only until its sunset.
    my $ctx = eval { _signing_context($o, ZBC::Client->new($o->{api}, $o->{timeout})) };
    my $genesis = $ctx && length($ctx->genesis_hash) == 32 ? $ctx->genesis_hash : undef;
    my $accepted = verify_message($v->{address}, $msg, $v->{signature}, $genesis);    # 'ZBC-MSG-v2', 'ZBC-MSG-v1' or 0
    my $valid = $accepted ? 1 : 0;
    my $scheme = $accepted eq SCHEME_V1 ? SCHEME_V1 . ' (accepted until 2026-12-01)' : SCHEME;
    my $digest = ($accepted eq SCHEME_V1 || !defined $genesis) ? message_digest($msg) : message_digest_v2($msg, $genesis);
    my $address = encode_zbc_address($pub);
    my $code = $valid ? OK : VERIFY_FAILED;
    if ($o->{verbose}) { _out_text(($valid ? 'VALID' : 'INVALID') . " signature for $address\n"); }
    else {
        _out_json({ success => _true(), valid => _bool($valid), scheme => $scheme, address => $address,
                    digest => to_hex($digest), exit_code => 0 + $code, error_class => $valid ? 'ok' : 'verify_failed' });
    }
    return $code;
}

sub run_decrypt_message {
    my ($v, $o) = @_;
    die usage("Private key must be 64 hex characters (32 bytes)") unless is_hex($v->{sender_privkey}, 64);
    die usage("message_hex must be hex") unless is_hex($v->{message_hex});
    my $field = from_hex($v->{message_hex});
    die usage("message is not encrypted (no ZBE1 prefix)") unless is_sealed($field);
    my $plaintext = open_sealed($field, from_hex($v->{sender_privkey}));
    die ZBC::Error->new(VERIFY_FAILED, "decryption failed: the key does not open this message, or it is corrupted") unless defined $plaintext;
    my $text = do { my $copy = $plaintext; Encode::encode('UTF-8', Encode::decode('UTF-8', $copy)) };   # what is no UTF-8 is replaced
    if ($o->{verbose}) { _out_text($text . "\n"); }
    else { _out_json({ success => _true(), recipient => key_pair($v->{sender_privkey})->address, message => $text, message_hex => to_hex($plaintext) }); }
    return 0;
}

# Refuse what is wrong for the kind of node keys the chain has; asks the node when it matters and no genesis was given.
sub _signing_context {
    my ($o, $client) = @_;
    my $g = $o->{genesis} ne '' ? $o->{genesis} : _env('ZOOBC_GENESIS_HASH');
    if ($g ne '') {
        my $ctx = eval { ZBC::SigningContext->of_text($g) };
        die usage(_strip($@)) unless $ctx;
        return $ctx;
    }
    my $ctx = eval { $client->signing_rule };
    return $ctx if $ctx;
    my $e = $@;
    # it answered, and is no node of a chain: the words are its own
    die $e if ref $e eq 'ZBC::Error::NoChainNamed' || ref $e eq 'ZBC::Error::AnswerTooLong';
    # no answer; an answer's status is named in its own words
    if (_is_error($e) && ($e->code == NODE_UNREACHABLE || $e->code == TIMEOUT) && !exists $e->extra->{http_code}) {
        die ZBC::Error->new($e->code, sprintf('%s /api/v1/node/info from %s to learn which chain to sign for; pass --genesis <hex> to sign for a known chain',
                                               $e->code == TIMEOUT ? 'timed out reading' : 'cannot read', $o->{api}));
    }
    die $e;
}

# Refuse what is wrong for the kind of node keys the chain has; a command that signs for a node asks, unless --genesis or
# --offline says not to. ZOOBC_GENESIS_HASH alone names the chain to sign for and does not stop the question (node-keys.md 7).
sub _check_chain {
    my ($spec, $v, $o, $client, $ctx) = @_;
    return if $o->{genesis} ne '' || $o->{offline} || !is_node_command($spec->{command});
    my $known = $ctx->typed_node_keys;
    if (_env('ZOOBC_GENESIS_HASH') ne '') {   # the chain to sign for came from the environment: node/info was not read yet
        my $info = $client->node_info;
        $known = typed_node_keys(ref $info eq 'HASH' ? $info : {});
    }
    my $typed = defined $known ? $known : typed_node_keys({}, $client->fee_params);
    die ZBC::Error->new(NODE_UNREACHABLE, "cannot read /api/v1/blockchain/fee-params from $o->{api} to learn how this chain names a node's key; pass --genesis <hex> to sign for a known chain")
        unless defined $typed;
    check_layout($spec, $v, $typed);
    return;
}

# The signing key pair; a typed node key makes it the node's own account, which pays no fee and takes no escrow.
sub _sender {
    my ($spec, $v, $o) = @_;
    my $text = $v->{ $spec->{sender_key} };
    $o->{fee_given} = defined $o->{fee} ? 1 : 0;
    if (!sends_duty($spec->{command}) || !is_node_key_text($text)) {
        $o->{fee} //= DEFAULT_FEE;
        return key_pair($text);
    }
    my $sender = eval { node_key_pair($text) };
    die usage("$spec->{sender_key}: " . _strip($@)) unless $sender;
    die usage("a node's own account cannot send an escrow") if $o->{escrow};
    if (paid_by_the_node($spec->{command})) {
        $o->{fee} //= DEFAULT_FEE;
        return $sender;
    }
    die usage("a node's own account pays nothing: leave the fee out (0)") if $o->{fee};
    $o->{fee} = 0;
    return $sender;
}

# The question what a transaction costs (api.md 3c).
use constant { FEE_DOUBT_BYTES => 256,          # body, message and escrow part above this may well cost more than the default fee
               FEE_CEILING => 500000000,        # 5 ZBC: the most that is paid because a node says so
               SEND_ZBC_TYPE => 1, ATTEST_EVENT => 17, SCHEDULED_TRANSFER => 29,
               TRANSACTION_EXPIRATION_SECONDS => 3600,   # a block can carry a transaction for an hour after its timestamp
               INNER_FEE => 10000000 };         # 0.1 ZBC: the least a multisig's inner payment is signed with when its fee is left empty

# The default fee, raised to what the node says the transaction costs at least (api.md 3c). A fee the caller gave, and a duty's
# 0, are never changed. Without an answer the default stays, and standard error says so where it may well be too little: a long
# transaction, a schedule of several fires, a node's own that pays. Dies above the ceiling, before anything is signed.
sub _fee_of_size {
    my ($tx_type, $o, $client, $sender, $body, $message, $timestamp, $escrow, $fee, $actions) = @_;
    return $fee if $o->{fee_given} || $fee <= 0;
    my $of_node = $sender->isa('ZBC::NodeKeyPair');
    my $fires = $tx_type == SCHEDULED_TRANSFER ? unpack('V', substr($body, 24, 4) . "\0\0\0\0") : 0;   # after three 8-byte fields
    my $size = length($body) + length($message) + ($escrow ? length $escrow->to_bytes : 0);
    my $doubtful = $size > FEE_DOUBT_BYTES || $fires > 1 || $of_node;
    my @query = (type => $tx_type, body_length => length $body, message_length => length $message);
    push @query, sender => to_hex($sender->account_bytes) if $tx_type == ATTEST_EVENT || $of_node;   # who sends decides whether it pays
    push @query, fires => $fires if $fires;                                                          # the node prices a schedule once per fire
    push @query, body => to_hex($body) if $tx_type == ZBC::Builders::SET_BLOCK_LINES;                # its price is that of its lines
    push @query, actions => $actions if $actions;
    if ($escrow) {
        my $lock = $escrow->timeout - $timestamp;
        push @query, escrow => 1, escrow_instruction_length => length $escrow->instruction, escrow_lock_seconds => $lock > 0 ? $lock : 0,
                     escrow_approver_length => length $escrow->approver_account, escrow_kind => $escrow->_has_request ? 'request' : 'single';
    }
    my $asked = $o->{offline} ? undef : $client->estimate_fee(@query);
    if (!defined $asked) {
        _err_text(sprintf "fee: %s, so the default of %d atomic units is assumed; this transaction can cost more: give --fee <n>\n",
                          $o->{offline} ? 'no node is asked (--offline)' : 'the node did not name one', $fee) if $doubtful;
        return $fee;
    }
    return $fee if $asked <= $fee;
    die usage("the node at $o->{api} names a fee of $asked atomic units for this transaction of $size bytes, above the 5 ZBC this tool pays without being told: "
              . 'ask another node, or give --fee if it is meant; nothing was signed') if $asked > FEE_CEILING;
    _err_text("fee: $asked atomic units, the minimum the node names for this transaction (the default, $fee, is below it)\n");
    return 0 + $asked;
}

# The fee of the SendZBC inside a multisig when none was typed (api.md 3c): the node's price for it, at least INNER_FEE. Every
# participant signs it, so nobody can raise it afterwards: too little where the voted fee scale is high, and the inner payment
# stays pending for ever. --offline, or no answer: INNER_FEE, and standard error says that it is assumed. Dies above the ceiling,
# before anything is signed.
sub _inner_fee {
    my ($o, $client) = @_;
    my $query = sprintf 'type=%d&body_length=8&message_length=0', SEND_ZBC_TYPE;   # the outer escrow is not its
    my $asked = $o->{offline} ? undef : $client->estimate_fee(type => SEND_ZBC_TYPE, body_length => 8, message_length => 0);
    if (!defined $asked) {
        _err_text(sprintf "inner fee: none was given and %s, so %d atomic units (0.1 ZBC) is assumed. This inner transaction can cost more: ask a node "
                          . "GET /api/v1/blockchain/estimate-fee?%s and give it as inner_fee.\n",
                          $o->{offline} ? 'no node is asked (--offline)' : "the node at $o->{api} did not name one", INNER_FEE, $query);
        return INNER_FEE;
    }
    return INNER_FEE if $asked <= INNER_FEE;
    die usage("the node at $o->{api} names a fee of $asked atomic units for this transaction of 8 bytes, above the 5 ZBC this tool pays without being told: "
              . 'ask another node, or give the inner fee if it is meant; nothing was signed') if $asked > FEE_CEILING;
    _err_text(sprintf "the inner fee: %s atomic units, the minimum the node names for this transaction (the default, %d, is below it)\n", $asked, INNER_FEE);
    return 0 + $asked;
}

# The --escrow-* options as the envelope's escrow block, for whatever command they were given.
sub _escrow_of {
    my ($o) = @_;
    my $e = $o->{escrow} or return undef;
    return ZBC::Escrow->new(approver => $e->{approver}, commission => $e->{commission}, timeout => $e->{timeout}, instruction => $e->{instruction});
}

# The bytes of --message; with --encrypt sealed to the recipient's key (signing.md 8).
sub _message {
    my ($o, $recipient) = @_;
    my $message = $o->{message} // '';
    if ($o->{encrypt} && $message ne '') {
        die usage('--encrypt is only supported for ZBC recipients') unless length($recipient) == 36 && substr($recipient, 0, 4) eq "\0\0\0\0";
        $message = seal($message, substr $recipient, 4);
    }
    return $message;
}

# Sign one transaction and, unless --offline, send it: (exit code, the answer). `held` is told the outcome and the signed
# transaction first (offline, accepted, refused, not_sent, unknown) and may add fields to the answer. `own_fee`: the fee is the
# chain's own figure for this command (a voucher's, an allowance's) and no price by size replaces it.
sub _send {
    my ($command, $o, $client, $ctx, $sender, $built, $timestamp, $common, $fee, %opt) = @_;
    my $message = _message($o, $built->recipient);
    my $signed = eval {
        $fee = _fee_of_size($built->type, $o, $client, $sender, $built->body, $message, $timestamp, $built->escrow, $fee, $opt{actions} // 0) unless $opt{own_fee};
        sign_transaction($built->type, $timestamp, $sender, $built->recipient, $fee, $built->body, $ctx, $built->escrow, $message);
    };
    unless ($signed) {
        my $e = $@;
        die $e if _is_error($e);
        die usage(_strip($e)) if _is_node_error($e);   # a node's account that came from a node's answer or a file
        die usage('Invalid escrow approver: ' . _strip($e));
    }
    my $payload = $signed->payload;
    my $hash = to_hex($signed->hash);
    my %fields = (transaction_hash => $hash, transaction_type => 0 + $built->type, sender_account_address => $payload->{sender_account_address},
                  recipient_account_address => $payload->{recipient_account_address}, fee => 0 + $fee, timestamp => 0 + $timestamp);
    my %more;
    $more{message} = $o->{message} if defined $o->{message} && $o->{message} ne '';
    $more{escrow} = $payload->{escrow} if exists $payload->{escrow};
    %more = (%more, %$common);
    my $tell = sub { my ($outcome) = @_; return $opt{held} ? %{ $opt{held}->($outcome, $signed) } : (); };
    if ($o->{offline}) {
        my %out = (success => _true(), offline => _true(), %fields, signing_version => 0 + $signed->signing_version);
        $out{genesis_hash} = to_hex($signed->genesis_hash) if length $signed->genesis_hash;
        %out = (%out, unsigned_bytes => to_hex($signed->unsigned), digest => to_hex($signed->digest), signature => to_hex($signed->signature),
                transaction_bytes => to_hex($signed->bytes), payload => $payload, %more, $tell->('offline'));
        return (OK, \%out);
    }
    my ($status, $answer) = eval { $client->submit($payload) };
    if (!defined $status) {
        my $e = $@;
        die $e unless _is_error($e);
        my $outcome = $e->extra->{outcome} // 'unknown';
        # this error leaves in the answer, not through _emit_error: it names --api, which was typed
        my $err = ZBC::Error->new($e->code, ZBC::Error::without_typed_keys($e->message), %{ $e->extra }, outcome => $outcome, transaction_hash => $hash,
                                  transaction_bytes => to_hex($signed->bytes), %$common, $tell->($outcome));
        return ($err->code, $err->to_json);
    }
    my ($outcome, $code, $words) = judge_post($status, $answer, $hash, $o->{api}, $client->location);
    if ($outcome ne 'accepted') {
        my $err = ZBC::Error->new($code, ZBC::Error::without_typed_keys($words), http_code => $status, api_response => $answer, outcome => $outcome,
                                  transaction_hash => $hash, transaction_bytes => to_hex($signed->bytes), %$common, $tell->($outcome));
        return ($err->code, $err->to_json);
    }
    return (OK, { success => _true(), %fields, api_response => $answer, %more, $tell->('accepted') });
}

sub _print_answer {
    my ($command, $o, $code, $out) = @_;
    if (!$o->{verbose}) { _out_json($out); }
    elsif ($code != OK) {
        _err_text(sprintf "FAILED: %s (%s)\n%sTransaction hash:  %s\nTransaction bytes: %s\n", $out->{error}, error_class($code),
                          $out->{http_code} ? "HTTP $out->{http_code}\n" : '', $out->{transaction_hash} // '', $out->{transaction_bytes} // '');
    }
    elsif ($out->{offline}) {
        _out_text(sprintf "OFFLINE: transaction built and signed, not submitted\n\nTransaction hash:  %s\nSigning version:   %d%s\nTimestamp:         %s\n"
                          . "Unsigned bytes:    %s\nDigest:            %s\nSignature:         %s\nTransaction bytes: %s\nPayload:           %s\n",
                          $out->{transaction_hash}, $out->{signing_version}, $out->{genesis_hash} ? " (genesis $out->{genesis_hash})" : '', $out->{timestamp},
                          $out->{unsigned_bytes}, $out->{digest}, $out->{signature}, $out->{transaction_bytes}, _dumps($out->{payload}));
    }
    else { _out_text("SUCCESS: $command submitted!\n\nTransaction Hash: $out->{transaction_hash}\n"); }
    return $code;
}

# A whole number (digits, a Math::BigInt) as the answer prints it: the number itself, in all its digits. One that fits 64 bits is
# a number of Perl; a larger one stays a Math::BigInt, because Perl's own arithmetic would make a float of it.
sub _number {
    my ($n) = @_;
    $n = Math::BigInt->new("$n");
    return $n->bcmp('-9223372036854775808') >= 0 && $n->bcmp('18446744073709551615') <= 0 ? 0 + $n->bstr : $n;
}

sub _is_number_kind { my ($kind) = @_; return $kind =~ /\A(?:int64|uint64|uint32|uint8)\z/ ? 1 : 0; }

sub run_transaction {
    my ($spec, $v, $o) = @_;
    my ($command, $custom) = ($spec->{command}, $spec->{custom} // '');
    my %typed_keys;
    $typed_keys{ $spec->{sender_key} } = 1 if sends_duty($command) && is_node_key_text($v->{ $spec->{sender_key} } // '');
    @typed_keys{qw(node_privkey new_node_privkey)} = (1, 1) if typed_node_layout($command, $v);   # read as a node's key, proof line or name below
    die usage("node_privkey: a queue attendance is signed by the node's typed key: ed25519:<64 hex characters>") if $command eq 'queue-attendance' && !%typed_keys;
    for my $p (@{ $spec->{params} }) {
        next if ($p->{name} eq 'recipient' && $spec->{recipient} eq 'required') || $p->{name} eq 'receiver';   # the envelope's recipient is read below, with --chain
        next if $typed_keys{ $p->{name} };                                                                       # read as a node's typed key below
        $v->{ $p->{name} } = validate_param($p, $v->{ $p->{name} } // '') if ($v->{ $p->{name} } // '') ne '' || $p->{required} || defined $p->{min_bytes};
    }
    check_command_options($spec, $o);
    $v->{$_} = $o->{opts}{$_} for keys %{ $o->{opts} };   # a command's own options, under their names with the two dashes
    my $timestamp = $o->{timestamp} // time;
    ZBC::Builders::check_values($command, $v, $timestamp);
    return run_voucher_claim($spec, $v, $o, $timestamp) if $custom eq 'voucher_claim';
    my $sender = _sender($spec, $v, $o);
    check_node_args($spec, $v, $sender);
    my ($recipient, %extra) = ('');
    if ($spec->{recipient} eq 'required' || $spec->{recipient} =~ /\Afrom:/) {   # before anything is asked of the node
        # the envelope's recipient: the parameter `recipient`, read with --chain; or another parameter, read without it
        my $named = $spec->{recipient} =~ /\Afrom:(.*)\z/s ? $1 : 'recipient';
        my $r = eval { parse_account($v->{$named}, $named eq 'recipient' ? $o->{chain} : '', $named) };
        unless ($r) {
            my $e = $@;
            die usage(_strip($e)) if _is_node_error($e);
            die usage("invalid $named address: " . _strip($e));
        }
        $recipient = $r->bytes;
        @extra{qw(recipient recipient_type)} = ($r->display, $r->type_name) if $named eq 'recipient';
    }
    my %files;
    for my $p (@{ $spec->{params} }) {
        next unless $p->{kind} eq 'file';
        my $name = $v->{ $p->{name} };
        my $content;
        if (!-d $name && open my $fh, '<:raw', $name) { local $/; $content = <$fh>; close $fh; }
        die usage("cannot read the file $name") unless defined $content;
        $files{ $p->{name} } = $content;
    }
    my $actions = $custom eq 'batch' ? ZBC::Builders::read_batch($command, $v->{file}, $files{file}, $o->{chain}) : [];
    if ($custom eq 'batch') {   # a transaction's fee is the fee of a line times its lines: before anything is asked or signed
        my $per = $ZBC::Builders::BATCH_MAX{$command};
        my $lines = @$actions < $per ? scalar @$actions : $per;
        die usage(sprintf '--fee %s for each of the %d lines of a transaction is more than 9223372036854775807, the most a fee can be: nothing was signed', $o->{fee}, $lines)
            if Math::BigInt->new("$o->{fee}")->bmul($lines)->bcmp('9223372036854775807') > 0;
    }
    if (defined $o->{token}) {
        die usage('--token applies to liquid-payment only') if $command ne 'liquid-payment';
        my $token = parse_integer($o->{token}, 'int64', '--token');
        die usage('token_id and --token disagree; give it once') if $o->{token_named} && parse_integer($v->{token_id}, 'int64', 'token_id') ne $token;
        $v->{token_id} = $token;
    }
    my $client = ZBC::Client->new($o->{api}, $o->{timeout});
    die usage('allowance-reply asks the node for the allowance; it does not run --offline') if $custom eq 'allowance_reply' && $o->{offline};
    my $ctx = _signing_context($o, $client);
    _check_chain($spec, $v, $o, $client, $ctx);
    return run_batch($spec, $actions, $o, $client, $ctx, $sender, $timestamp) if $custom eq 'batch';
    return run_voucher_create($spec, $v, $o, $client, $ctx, $sender, $timestamp) if $custom eq 'voucher_create';
    my $escrow = _escrow_of($o);
    my $built = ZBC::Built->new($spec->{type}, $recipient, '', escrow => $escrow);
    if (ZBC::Builders::is_custom($custom)) {
        my $size = length($o->{message} // '');
        $built = ZBC::Builders::build($spec, $v, $sender, $ctx, $o->{chain}, $o->{offline} ? undef : $client,
                                      $size + ($o->{encrypt} && $size ? ZBC::Encryption::SEALED_OVERHEAD : 0), $o->{escrow} ? 1 : 0, $o->{fee_given});
        $built->{escrow} ||= $escrow;
        %extra = (%extra, %{ $built->extra });
    }
    elsif ($custom eq 'multisig' || $custom eq 'settle') {
        # after the chain is known: nothing is asked for a chain that is not signed for
        $v->{inner_fee} = _inner_fee($o, $client) if $custom eq 'multisig' && ($v->{inner_fee} // '') eq '';
        (my $body, my $more) = custom_body($spec, $v, $sender, $ctx, $timestamp);
        $built->{body} = $body;
        %extra = (%extra, %$more);
    }
    else {
        # a proof line names its own block: offline nothing is asked then; online the latest block says whether the line is too old
        my $reference = needs_reference_block($spec, $v) || ($spec->{needs_node} && !$o->{offline}) ? [$client->latest_block] : undef;
        my %computed;
        %extra = (%extra, %{ compute_fields($spec, $v, $sender, \%computed, $reference, $ctx) });
        $built->{body} = build_body($spec, $v, $sender, \%files, \%computed);
    }
    if ($command eq 'claim-node') {
        my $node_name = $typed_keys{node_privkey} ? node_arg($v->{node_privkey})->{hash} : key_pair($v->{node_privkey})->public_key;
        # the node's owner is the recipient; another claimer's claim carries the notice as its message (it replaces --message)
        my $registry = $client->nodes;
        my @notice = eval { claim_notice($registry, $node_name, $sender->account_bytes) };
        die ZBC::Error->new(INTERNAL, _strip($@)) unless @notice;
        ($built->{recipient}, $o->{message}) = @notice;
        if ($o->{message} ne '') {   # someone else's claim: the notice states the chain's own wait, asked of the node only now
            my $delay = ZBC::Client::json_uint(($client->fee_params // {})->{node_claim_delay_blocks});
            ($built->{recipient}, $o->{message}) = claim_notice($registry, $node_name, $sender->account_bytes, $delay) if defined $delay && $delay > 0;
        }
    }
    for my $p (@{ $spec->{params} }) {
        # never a private key: kind privkey, and by name too, should a description ever mis-declare one
        my $name = $p->{name};
        next if $custom eq 'escrow_fact' && $name =~ /\A[abcd]\z/;   # what the fact is made of is in body_hex (commands.md 7)
        next if $p->{kind} =~ /\A(?:privkey|voucher|file)\z/ || $name =~ /privkeys?\z/ || exists $extra{$name} || $name eq 'recipient';
        my $val = $v->{$name} // '';
        $extra{$name} = _is_number_kind($p->{kind}) && digits_only($val, 1) ? _number($val) : $val;
    }
    $extra{lines} = $built->extra->{lines} if $command eq 'block-set' || $command eq 'block-remove';
    if ($command eq 'approve-escrow') {
        $extra{escrowed_transaction_hash} = $v->{transaction_hash};
        $extra{transaction_id} = transaction_id(from_hex($v->{transaction_hash}));
        delete $extra{transaction_hash};
    }
    $extra{sender} = $custom ne 'sender_list' ? $sender->address : ($v->{sender} // '');
    _err_text(PROOF_NOT_CHECKED . "\n") if ref $extra{proof_verified} eq 'JSON::PP::Boolean' && !$extra{proof_verified};
    my $fee = $o->{fee_given} || !defined $built->fee ? $o->{fee} : $built->fee;
    $fee *= $built->fee_times unless $o->{fee_given};
    return _print_answer($command, $o, _send($command, $o, $client, $ctx, $sender, $built, $timestamp, \%extra, $fee, own_fee => defined $built->fee ? 1 : 0));
}

# commands.md 3: one transaction after the other; the first that is not taken stops the run. One answer for all of them.
sub run_batch {
    my ($spec, $actions, $o, $client, $ctx, $sender, $timestamp) = @_;
    my ($command, $per) = ($spec->{command}, $ZBC::Builders::BATCH_MAX{ $spec->{command} });
    my (@rows, $sent);
    my $code = OK; $sent = 0;
    for (my $start = 0; $start < @$actions; $start += $per) {
        my $end = $start + $per - 1; $end = $#$actions if $end > $#$actions;
        my @part = @$actions[$start .. $end];
        my $total = Math::BigInt->bzero; $total->badd("$_->{amount}") for @part;   # 25 amounts of 64 bits can pass 64 bits
        my %row = (index => @rows + 1, first_line => $part[0]{line}, last_line => $part[-1]{line}, actions => scalar @part);
        $row{total_amount} = _number($total) if $total->bcmp('9223372036854775807') <= 0;   # a greater sum is said by its absence, the same in every tool
        push @rows, \%row;
        if ($code != OK) { $row{status} = 'not sent'; next; }
        my $built = ZBC::Built->new($spec->{type}, '', ZBC::Builders::batch_body($command, \@part), escrow => _escrow_of($o));
        my ($rc, $out) = eval { _send($command, $o, $client, $ctx, $sender, $built, $timestamp, {}, $o->{fee} * @part, actions => scalar @part) };
        if (!defined $rc) {   # stopped before anything was signed: the rows before it stand, so the answer is still the summary
            my $e = $@;
            die $e unless _is_error($e);
            ($rc, $out) = ($e->code, { %{ $e->to_json }, outcome => 'not_sent' });
            $out->{error} = ZBC::Error::without_typed_keys($out->{error});
        }
        $row{fee} = exists $out->{fee} ? $out->{fee} : $o->{fee} * @part;
        $row{transaction_hash} = $out->{transaction_hash} if exists $out->{transaction_hash};
        if ($rc == OK) {
            $row{status} = $o->{offline} ? 'signed (offline)' : 'submitted';
            $sent += @part;
            $row{transaction_bytes} = $out->{transaction_bytes} if $o->{offline};
            next;
        }
        ($code, my $outcome) = ($rc, $out->{outcome});
        @row{qw(status exit_code error_class error)} = ($outcome eq 'unknown' ? 'unknown (check /status)' : $outcome eq 'refused' ? 'refused' : 'not sent',
                                                       0 + $rc, error_class($rc), $out->{error});
        $row{transaction_bytes} = $out->{transaction_bytes} if $outcome eq 'unknown';
    }
    if (!$o->{verbose}) {
        my %out = (success => _bool($code == OK), command => $command, lines => scalar @$actions, lines_sent => $sent, transactions => \@rows);
        @out{qw(exit_code error_class)} = (0 + $code, error_class($code)) if $code != OK;
        _out_json(\%out);
        return $code;
    }
    _out_text(sprintf "%s: %d lines, %d transaction(s)\n\n  #  lines        actions  total amount        fee         status            transaction hash\n", $command, scalar @$actions, scalar @rows);
    for my $r (@rows) {
        _out_text(sprintf "%3d  %-11s  %7d  %18s  %10s  %-16s  %s\n", $r->{index}, "$r->{first_line}-$r->{last_line}", $r->{actions}, $r->{total_amount} // '-',
                          $r->{fee} // 0, $r->{status}, $r->{transaction_hash} // '-');
        _out_text("     $r->{error}\n") if exists $r->{error};
    }
    _out_text(sprintf "\n%d of %d lines %s%s\n", $sent, scalar @$actions, $o->{offline} ? 'signed' : 'submitted', $code == OK ? '' : '; stopped: ' . error_class($code));
    return $code;
}

package ZBC::CLI::VoucherFile;
# commands.md 4.1: the QR texts, written before anything is signed, owner-only, as <path>.unconfirmed; the node's answer names it.
use Fcntl qw(O_WRONLY O_CREAT O_EXCL);

sub new {
    my ($class, $path, $lines) = @_;
    my $self = bless { final => $path, path => "$path.unconfirmed" }, $class;
    die ZBC::ExitCode::usage("cannot write the vouchers' QR texts: $path is there already (never overwritten): nothing was signed; name another place with --qr-file")
        if -e $path || -l $path;
    my $made = 0;
    my $ok = eval {
        sysopen(my $fh, $self->{path}, O_WRONLY | O_CREAT | O_EXCL, 0600) or die "open\n";
        $made = 1;
        chmod 0600, $fh;
        binmode $fh;
        print {$fh} $lines or die "write\n";
        $fh->flush or die "flush\n";
        $fh->sync or die "sync\n";
        close $fh or die "close\n";
        $self->_sync_folder;
        1;
    };
    unless ($ok) {
        unlink $self->{path} if $made;
        die ZBC::ExitCode::usage("cannot write the vouchers' QR texts to $self->{path} (a new file, owner-only): nothing was signed; name another place with --qr-file");
    }
    return $self;
}

# The name too, not only the bytes, has to be on the disk.
sub _sync_folder {
    my ($self) = @_;
    return if $^O eq 'MSWin32';
    my $dir = File::Basename::dirname($self->{final});
    open my $dh, '<', $dir or die "folder\n";
    $dh->sync or die "folder sync\n";
    close $dh;
    return;
}

# Link and unlink, never rename: a rename would replace a file that is there.
sub _name {
    my ($self, $to) = @_;
    return 0 unless link $self->{path}, $to;
    return 0 unless unlink $self->{path};
    return 0 unless eval { $self->_sync_folder; 1 };
    $self->{path} = $to;
    return 1;
}

sub settle {
    my ($self, $outcome) = @_;
    my $state;
    if ($outcome eq 'accepted') { $state = $self->_name($self->{final}) ? 'accepted' : 'accepted, not renamed'; }
    elsif ($outcome eq 'refused') {
        $self->_name("$self->{final}.refused");
        $state = 'refused: not created; the keys of this refused attempt are kept in case the same signed transaction is sent again';
    }
    else { $state = 'unconfirmed'; }
    return { qr_file => $self->{path}, qr_file_state => $state };
}

sub remove { my ($self) = @_; unlink $self->{path}; return; }

package ZBC::CLI;

# A Unix time as a date; undef when no calendar holds it.
sub _calendar {
    my ($time) = @_;
    no warnings;
    my @parts = gmtime $time;
    return @parts == 9 && defined $parts[5] ? POSIX::strftime('%Y-%m-%d %H:%M:%S UTC', @parts) : undef;
}

sub run_voucher_create {
    my ($spec, $v, $o, $client, $ctx, $sender, $timestamp) = @_;
    my ($count, $amount, $life, $token_id) = (0 + $v->{count}, 0 + $v->{amount}, 0 + $v->{lifetime_blocks}, 0 + (($v->{token_id} // '') ne '' ? $v->{token_id} : 0));
    ZBC::Builders::check_voucher_amount($amount, $token_id);
    die usage("a voucher's QR text names its chain: it needs the chain's genesis (a node, or --genesis <hex>)") unless $ctx->version == 2 && length($ctx->genesis_hash) == 32;
    my @pairs = map { key_pair(to_hex(ZBC::Keys::random_seed())) } 1 .. $count;
    my $first = to_hex($pairs[0]->public_key);
    my $path = ($v->{'--qr-file'} // '') ne '' ? $v->{'--qr-file'} : sprintf('vouchers-%s-%s.txt', POSIX::strftime('%Y%m%d-%H%M%S', gmtime), substr $first, 0, 8);
    # Before anything is signed: a creation never reaches a chain under keys nobody holds.
    my $kept = ZBC::CLI::VoucherFile->new($path, join '', map { sprintf "%s\t%s\t%s\n", ZBC::Builders::voucher_qr($ctx->genesis_hash, $_->seed), $amount, to_hex($_->public_key) } @pairs);
    my $held = sub {
        my ($outcome, $signed) = @_;
        my $fields = $kept->settle($outcome);
        my $expires = $outcome eq 'refused' ? _calendar($timestamp + TRANSACTION_EXPIRATION_SECONDS) : undef;
        $fields->{qr_file_expires} = $expires if defined $expires;
        _err_text("$fields->{qr_file_state}: the QR texts are in $fields->{qr_file} (readable by you only). Each is its voucher's money: keep the file secret.\n");
        return $fields;
    };
    my ($code, $out) = eval {
        my $body = ZBC::Builders::voucher_create_body($life, $token_id, [map { [$_->public_key, $amount] } @pairs]);
        my %extra = (lifetime_blocks => $life, token_id => "$token_id", vouchers => [map { { claim_key => to_hex($_->public_key), amount => $amount } } @pairs]);
        my $built = ZBC::Built->new($spec->{type}, '', $body, escrow => _escrow_of($o));
        _send($spec->{command}, $o, $client, $ctx, $sender, $built, $timestamp, \%extra, $o->{fee_given} ? $o->{fee} : $o->{fee} * $count, held => $held);
    };
    if (!defined $code) {   # died before anything was signed (a failed submission is returned): no creation can use these keys
        my $e = $@;
        $kept->remove;
        die $e;
    }
    # anything else that ends the run (an interrupt while the node is asked) leaves the file: the creation may be on its way
    return _print_answer($spec->{command}, $o, $code, $out);
}

sub run_voucher_claim {
    my ($spec, $v, $o, $timestamp) = @_;
    my ($prefix, $seed) = ZBC::Builders::parse_voucher_qr($v->{voucher_qr});
    my $sender = key_pair(to_hex($seed));
    die usage('voucher-claim asks the node for the voucher; it does not run --offline') if $o->{offline};
    my $r = eval { parse_account($v->{receiver}, $o->{chain}, 'receiver') };
    unless ($r) {
        my $e = $@;
        die usage(_strip($e)) if _is_node_error($e);
        die usage('invalid receiver address: ' . _strip($e));
    }
    my $receiver = $r->bytes;
    my $client = ZBC::Client->new($o->{api}, $o->{timeout});
    my $ctx = _signing_context($o, $client);
    die usage("this voucher is for another network (its chain's genesis begins $prefix)") unless length($ctx->genesis_hash) == 32 && to_hex(substr $ctx->genesis_hash, 0, 4) eq $prefix;
    my $found = ZBC::Builders::open_vouchers($client, $sender->public_key, $v->{'--create-tx-id'} // '');
    my @tried;
    $o->{fee_given} = defined $o->{fee} ? 1 : 0;
    my ($code, $out, $i);
    for ($i = 0; $i < @$found; $i++) {
        my $voucher = $found->[$i];
        my $create_tx_id = parse_integer($voucher->{create_tx_id}, 'int64', 'create_tx_id');   # open_vouchers has read it
        my $fee = $o->{fee_given} ? $o->{fee} : ZBC::Builders::named_fee($voucher, 'voucher', qw(claim_declare_fee claim_allowance));
        my %extra = (claim_key => to_hex($sender->public_key), create_tx_id => "$create_tx_id", amount => exists $voucher->{amount} ? $voucher->{amount} : 0,
                     yield => exists $voucher->{claim_yield} ? $voucher->{claim_yield} : 0, receiver => $v->{receiver}, open_vouchers => scalar @$found, tried => [@tried]);
        my $built = ZBC::Built->new($spec->{type}, $receiver, pack('q<', $create_tx_id), escrow => _escrow_of($o));
        ($code, $out) = _send($spec->{command}, $o, $client, $ctx, $sender, $built, $timestamp, \%extra, $fee, own_fee => 1);
        last if $code == OK || ($out->{outcome} // '') ne 'refused' || $i + 1 == @$found;   # only a refusal moves on to the next open voucher
        push @tried, { create_tx_id => "$create_tx_id", transaction_hash => $out->{transaction_hash}, refused => $out->{error} };
    }
    _err_text(sprintf "%d more open voucher(s) under this key, yours too: run voucher-claim again for the next\n", @$found - $i - 1) if $code == OK && $i + 1 < @$found;
    return _print_answer($spec->{command}, $o, $code, $out);
}

# A command of spec/helpers.json: nothing is sent to the chain (cancel-pending asks one node to forget a transaction).
sub run_helper {
    my ($spec, $v, $o) = @_;
    my %takes = map { $_ => 1 } @{ $spec->{options} // [] };
    for my $name (@{ $o->{opts_order} }) { die usage("$name does not apply to $spec->{command}") unless $takes{ substr $name, 2 }; }
    $v->{$_} = $o->{opts}{$_} for keys %{ $o->{opts} };
    my $client = ZBC::Client->new($o->{api}, $o->{timeout});
    my $timestamp = $o->{timestamp} // time;
    my ($code, $out, $text) = ZBC::Helpers::run($spec->{command}, $v, $client, sub { _signing_context($o, $client) }, $o->{offline}, $o->{chain}, $timestamp);
    if ($o->{verbose}) {
        _out_text($text);
        _err_text("Hint: $out->{hint}\n") if ZBC::Client::json_text($out->{hint});
    }
    else { _out_json($out); }
    return $code;
}

sub run {
    my ($argv, %io) = @_;
    local $IO = { in => $io{in} // \*STDIN, out => $io{out} // \*STDOUT, err => $io{err} // \*STDERR, env => $io{env} // \%ENV, stdin => $io{stdin} };
    ZBC::Error::forget_typed();
    ZBC::Error::note_typed(@$argv);
    ZBC::Error::note_typed(map { _env($_) } @TYPED_VARIABLES);
    unless (@$argv) {
        _out_text("ZooBC unified transaction CLI\nUsage: zbc-cli <command> <params...> [--api URL] [--fee N] [--timeout S] [--verbose] [--json-input]\n"
                  . "       zbc-cli list   (show all commands)      zbc-cli <command> --help  (options, env vars, exit codes)\n");
        return USAGE;
    }
    my $cmd = $argv->[0];
    return print_help($argv->[1]) if $cmd eq 'help' && @$argv >= 2;
    if ($cmd eq 'list' || $cmd eq '--help' || $cmd eq '-h' || $cmd eq 'help') { print_list(); return 0; }
    my ($desc, $params) = _command($cmd);
    unless (defined $desc) { _err_text("Unknown command: $cmd (try `zbc-cli list`)\n"); return USAGE; }
    my $verbose = 0;
    my $code = eval {
        # Perl takes any bytes; what is no text would be signed as one thing and shown as another (cli-contract.md 1)
        for my $i (1 .. $#$argv) { die usage("argument $i of the command line is no UTF-8 text") unless is_utf8_text($argv->[$i]); }
        my ($positional, $o) = parse_args([@$argv[1 .. $#$argv]]);
        $verbose = $o->{verbose};
        if ($o->{help}) { print_usage($cmd, $params); return 0; }
        my $values = resolve_params($params, $positional, $o);
        $verbose = $o->{verbose};
        # The node's URL is read once, before anything is asked (cli-contract.md 2). With --offline it is not looked at, but for the
        # one refusal that holds there too: a URL that is nothing but hex characters is a key in the wrong place.
        my (undef, $refused) = node_url($o->{api});
        die usage("--api: $refused") if $refused ne '' && (!$o->{offline} || url_may_be_a_key($o->{api}));
        return run_sign_message($values, $o) if $cmd eq 'sign-message';
        return run_verify_message($values, $o) if $cmd eq 'verify-message';
        return run_decrypt_message($values, $o) if $cmd eq 'decrypt-message';
        return run_helper(ZBC::Commands::helper($cmd), $values, $o) if ZBC::Commands::helper($cmd);
        return run_transaction(ZBC::Commands::by_name($cmd), $values, $o);
    };
    return $code if defined $code;
    my $e = $@;
    return _emit_error($e, $verbose) if _is_error($e);
    return _emit_error(ZBC::Error->new(INTERNAL, _strip($e)), $verbose);
}

1;
