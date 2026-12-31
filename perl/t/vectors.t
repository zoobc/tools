# SPDX-License-Identifier: MIT
# Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
# Every file in spec/vectors, run through the library and in-process through zbc-cli, and the rules of the contract that no
# vector holds, against a stand-in node on the loopback.  prove -l t  (from perl/)
use strict; use warnings;
use Test::More;
use FindBin;
use JSON::PP;
use File::Temp ();
use IO::Socket::INET;
use POSIX ();
use Scalar::Util ();
use lib "$FindBin::Bin/../lib";
use ZBC::Address qw(parse_account parse_address NODE_RECEIVES_NOTHING NODE_APPROVES_NO_ESCROW);
use ZBC::Body qw(build_body validate_param);
use ZBC::Builders ();
use ZBC::CLI;
use ZBC::Client qw(ANSWER_LIMIT node_url url_may_be_a_key);
use ZBC::Commands;
use ZBC::Custom qw(compute_fields custom_body claim_notice registry_key_proof_kind registry_key_proof_message);
use ZBC::Ed25519 ();
use ZBC::Encoding qw(from_hex to_hex is_hex);
use ZBC::Encryption qw(:all);
use ZBC::Error ();
use ZBC::ExitCode qw(USAGE VERIFY_FAILED);
use ZBC::Helpers ();
use ZBC::JSON qw(json_decode json_int json_text);
use ZBC::Keys qw(key_pair validate_mnemonic wallet_account);
use ZBC::Message qw(sign_message verify_message);
use ZBC::NodeKeys qw(:all);
use ZBC::Transaction qw(sign_transaction send_zbc_body approval_escrow_body transaction_id unsigned_bytes transaction_hash SEND_ZBC);

my $V = "$FindBin::Bin/../../spec/vectors";
plan skip_all => "spec/vectors is not in this tree (a CPAN tarball carries the code, the vectors live in the repository)" unless -d $V;
my $JSON = JSON::PP->new->utf8->canonical;
my %ENV_CLEAN = map { $_ => $ENV{$_} }
    grep { !/^(ZBC_KEY|ZBC_API|ZBC_TIMEOUT|ZOOBC_GENESIS_HASH|ZBC_NODE_KEY|ZBC_NEW_NODE_KEY|ZBC_REGISTERED_KEY|ZBC_VOUCHER|ZBC_KNOWN_CHAINS)$/ } keys %ENV;

sub load { my ($name) = @_; open my $fh, '<:raw', "$V/$name" or die "$V/$name: $!"; return $JSON->decode(do { local $/; <$fh> }); }
sub bytes_of { my ($s) = @_; return $s unless defined $s; utf8::encode($s) if utf8::is_utf8($s); return $s; }
sub bytes_deep { my ($h) = @_; return { map { $_ => bytes_of($h->{$_}) } keys %$h }; }
sub words { return ZBC::Error::text($_[0]); }
sub code_of { my ($e) = @_; return ref $e && eval { $e->isa('ZBC::Error') } ? $e->code : 'no ZBC::Error: ' . words($e); }
sub json_of { my ($out) = @_; my $j = eval { $JSON->decode($out) }; return ref $j eq 'HASH' ? $j : {}; }
sub same { my ($got, $want, $name) = @_; return is($JSON->encode([$got]), $JSON->encode([$want]), $name); }

# (exit code, stdout, stderr) of zbc-cli run in-process with byte-string arguments.
sub run_cli {
    my ($args, %opt) = @_;
    my ($out, $err) = ('', '');
    open my $ofh, '>', \$out or die $!;
    open my $efh, '>', \$err or die $!;
    my $code = ZBC::CLI::run([map { bytes_of($_) } @$args], out => $ofh, err => $efh, env => $opt{env} // \%ENV_CLEAN, stdin => bytes_of($opt{stdin} // ''));
    close $ofh; close $efh;
    return ($code, $out, $err);
}

# A stand-in node on the loopback, in a process of its own. `answer`: called there with (method, path, body) for every request,
# returns (status, body bytes, bytes the Content-Length header names more than are sent, a header in the place of Content-Length). The parent reads what was asked.
package StandIn {
    sub new {
        my ($class, $answer, %tls) = @_;   # tls: cert and key (IO::Socket::SSL's), and the stand-in speaks https
        my $server = IO::Socket::INET->new(Listen => 16, LocalAddr => '127.0.0.1', LocalPort => 0, Proto => 'tcp', ReuseAddr => 1) or die "no loopback: $!";
        my $log = File::Temp->new;
        my $pid = fork;
        die "fork: $!" unless defined $pid;
        if (!$pid) {
            $SIG{PIPE} = 'IGNORE';
            while (my $c = $server->accept) {
                if (%tls) { IO::Socket::SSL->start_SSL($c, SSL_server => 1, SSL_cert => $tls{cert}, SSL_key => $tls{key}) or do { close $c; next; }; }
                my $head = '';
                while ($head !~ /\r\n\r\n/) { last unless sysread $c, $head, 65536, length $head; }
                my ($top, $body) = split /\r\n\r\n/, $head, 2;
                $body //= '';
                my ($method, $path) = ($top // '') =~ /\A(\S+) (\S+)/;
                my ($length) = ($top // '') =~ /^Content-Length:\s*([0-9]+)/mi;
                while (length($body) < ($length // 0)) { last unless sysread $c, $body, 65536, length $body; }
                if (defined $method) {
                    open my $l, '>>', $log->filename or die $!;
                    print {$l} "$method $path " . unpack('H*', $body) . "\n";
                    close $l;
                    my ($status, $data, $more, $header) = $answer->($method, $path, $body);
                    my $out = "HTTP/1.1 $status Answer\r\nContent-Type: application/json\r\n" . ($header // 'Content-Length: ' . (length($data) + ($more // 0))) . "\r\nConnection: close\r\n\r\n$data";
                    my $at = 0;
                    while ($at < length $out) { my $n = syswrite $c, $out, 65536, $at; last unless $n; $at += $n; }
                }
                close $c;
            }
            POSIX::_exit(0);
        }
        my $self = bless { pid => $pid, log => $log, url => (%tls ? 'https' : 'http') . '://127.0.0.1:' . $server->sockport }, $class;
        close $server;
        return $self;
    }
    sub url { $_[0]->{url} }
    sub port { ($_[0]->{url} =~ /:([0-9]+)\z/)[0] }
    # every request that arrived since the last forget: [method, path, body]
    sub asked { my ($self) = @_; open my $l, '<', $self->{log}->filename or die $!; return map { my ($m, $p, $b) = split / /; chomp($b //= ''); [$m, $p, pack 'H*', $b] } <$l>; }
    sub posted { my ($self) = @_; return map { $JSON->decode($_->[2] eq '' ? 'null' : $_->[2]) } grep { $_->[0] eq 'POST' } $self->asked; }
    sub forget { my ($self) = @_; open my $l, '>', $self->{log}->filename or die $!; close $l; return; }
    sub close { my ($self) = @_; if (my $pid = delete $self->{pid}) { kill 'TERM', $pid; waitpid $pid, 0; } return; }
    sub DESTROY { $_[0]->close }
}

# The hash a node names for a payload it took.
sub hash_of {
    my ($p) = @_;
    my $unsigned = unsigned_bytes($p->{transaction_type}, $p->{timestamp}, from_hex($p->{sender_account_address}), from_hex($p->{recipient_account_address}),
                                  $p->{fee}, from_hex($p->{transaction_body_bytes}), undef, '', $p->{version});
    return to_hex(transaction_hash($unsigned, from_hex($p->{signature})));
}

# The tool's surroundings for a call of one of its functions: an environment, and an output nobody reads.
sub quiet_io { my (%env) = @_; open my $o, '>', \my $out or die $!; open my $e, '>', \my $err or die $!; return { env => {%env}, out => $o, err => $e, stdin => '' }; }

sub key_of { my ($text) = @_; return is_node_key_text($text) ? node_key_pair($text) : key_pair($text); }

# The parameters with the command's own options beside them, under their names with the two dashes, as the CLI passes them.
sub params_of {
    my ($v) = @_;
    my %o = %{ $v->{options} // {} };
    return { %{ bytes_deep($v->{params}) }, map { ("--$_" => JSON::PP::is_bool($o{$_}) ? '' : bytes_of("$o{$_}")) } keys %o };
}

# What a vector adds to the command line: the rules of its description stated as on, --chain, the command's own options.
sub option_args {
    my ($v, $spec) = @_;
    my @args = map { ('--rule', "$_=on") } @{ $spec->{rules} // [] };
    push @args, '--chain', $v->{chain} if defined $v->{chain} && length $v->{chain};
    my %o = %{ $v->{options} // {} };
    push @args, "--$_", (JSON::PP::is_bool($o{$_}) ? () : ("$o{$_}")) for sort keys %o;
    return @args;
}

sub envelope {
    my ($v, $body, $recipient) = @_;
    my $spec = ZBC::Commands::by_name($v->{command});
    my $sender = key_of($v->{key});
    $recipient //= '';
    my $chain = bytes_of($v->{chain} // '');
    if ($spec->{recipient} eq 'required') { $recipient = parse_account(bytes_of($v->{params}{recipient}), $chain)->bytes; }
    elsif ($spec->{recipient} =~ /\Afrom:(.*)\z/) { $recipient = parse_account(bytes_of($v->{params}{$1}))->bytes; }
    my $message = bytes_of($v->{message} // '');
    if (defined $v->{node_registry}) {   # claim-node: the registered owner, and the notice when the signer is someone else
        my $text = $v->{params}{node_privkey};
        my $node = typed_node_layout($v->{command}, $v->{params}) ? node_arg($text)->{hash} : key_pair($text)->public_key;
        ($recipient, $message) = claim_notice($v->{node_registry}, $node, $sender->account_bytes);
    }
    my $escrow = $v->{escrow} ? ZBC::Escrow->new(%{ bytes_deep($v->{escrow}) }) : undef;
    return sign_transaction($v->{type}, $v->{timestamp}, $sender, $recipient, $v->{fee}, $body, ZBC::SigningContext->of($v->{genesis}), $escrow, $message);
}

sub check_signed {
    my ($v, $signed) = @_;
    my $e = $v->{expected};
    is(to_hex($signed->unsigned), $e->{unsigned_bytes}, "$v->{name}: unsigned bytes");
    is(to_hex($signed->digest), $e->{digest}, "$v->{name}: digest");
    is(to_hex($signed->signature), $e->{signature}, "$v->{name}: signature");
    is(to_hex($signed->bytes), $e->{transaction_bytes}, "$v->{name}: transaction bytes");
    is(to_hex($signed->hash), $e->{transaction_hash}, "$v->{name}: transaction hash");
    is($JSON->encode(ZBC::CLI::_chars($signed->payload)), $JSON->encode($e->{payload}), "$v->{name}: payload");
}

# The body of a vector and, for a command the builders make, its recipient: through the library, as a program would.
sub body_of {
    my ($v) = @_;
    my $spec = ZBC::Commands::by_name($v->{command}) or die "no command $v->{command}\n";
    my $sender = key_of($v->{key});
    my $ctx = ZBC::SigningContext->of($v->{genesis});
    my $custom = $spec->{custom} // '';
    if (ZBC::Builders::is_custom($custom)) {
        my $built = ZBC::Builders::build($spec, params_of($v), $sender, $ctx, bytes_of($v->{chain} // ''), undef, length bytes_of($v->{message} // ''));
        is($built->type, $v->{type}, "$v->{name}: the type the builder names");
        return ($built->body, $built->recipient);
    }
    if ($custom eq 'multisig' || $custom eq 'settle') { my ($body) = custom_body($spec, params_of($v), $sender, $ctx, $v->{timestamp}); return ($body, ''); }
    my %computed;
    my $ref = $v->{reference_block} ? [from_hex($v->{reference_block}{block_hash}), $v->{reference_block}{height}] : undef;
    compute_fields($spec, params_of($v), $sender, \%computed, $ref, $ctx);
    my %files = map { $_ => from_hex($v->{files}{$_}) } keys %{ $v->{files} // {} };
    return (build_body($spec, bytes_deep($v->{params}), $sender, \%files, \%computed), '');
}

sub all_vectors { return (@{ load('transactions-all.json')->{vectors} }, @{ load('node-keys.json')->{transactions} }); }

# The command line of a vector that needs no node, or nothing; the files it reads are written to a folder of this run.
my ($FILES, $files_written) = (File::Temp::tempdir(CLEANUP => 1), 0);
sub offline_args {
    my ($v) = @_;
    my $spec = ZBC::Commands::by_name($v->{command});
    return if $spec->{needs_node};
    my @p = @{ $spec->{params} };
    my %given = %{ $v->{params} };
    for my $name (sort keys %{ $v->{files} // {} }) {
        $given{$name} = sprintf '%s/%d-%s', $FILES, $files_written++, $name;
        open my $f, '>:raw', $given{$name} or die $!; print {$f} from_hex($v->{files}{$name}); close $f;
    }
    return ($spec, [$v->{command}, $v->{key}, map { $given{ $_->{name} } // $_->{default} // '' } @p[1 .. $#p]],
            ['--fee', $v->{fee}, '--timestamp', $v->{timestamp}, '--genesis', $v->{genesis}, '--offline', option_args($v, $spec)]);
}

subtest 'keys.json: seeds and wallets' => sub {
    my $d = load('keys.json');
    for my $s (@{ $d->{seeds} }) {
        my $kp = key_pair($s->{seed});
        is(to_hex($kp->public_key), $s->{public_key}, "public key of $s->{seed}");
        is($kp->address, $s->{address}, 'address');
        is($kp->node_address, $s->{node_address}, 'node address');
    }
    for my $w (@{ $d->{wallets} }) {
        ok(validate_mnemonic($w->{mnemonic}), 'mnemonic validates');
        for my $a (@{ $w->{accounts} }) {
            my $acct = wallet_account($w->{mnemonic}, $a->{index}, $w->{passphrase});
            is_deeply([$acct->path, to_hex($acct->seed), $acct->address, $acct->node_address], [@$a{qw(path seed address node_address)}], "account $a->{index}");
        }
    }
};

subtest 'addresses.json: every recipient form' => sub {
    for my $v (@{ load('addresses.json')->{vectors} }) {
        my $p = eval { parse_address(bytes_of($v->{input}), bytes_of($v->{chain} // '')) };
        if ($v->{valid}) { ok($p, "$v->{input} parses") and is_deeply([$p->type, to_hex($p->bytes), $p->type_name], [$v->{account_type}, $v->{address_bytes}, $v->{type_label}], "$v->{input}: type, bytes and label"); }
        else { ok(!$p, "$v->{input} is rejected"); }
    }
};

subtest 'messages.json: ZBC-MSG-v2, and v1 until its sunset' => sub {
    my $m = load('messages.json');
    for my $v (@{ $m->{vectors} }) {
        my $g = from_hex($v->{genesis_hash});
        my $s = sign_message($v->{seed}, from_hex($v->{message_hex}), $g);
        is_deeply([@$s{qw(scheme genesis_hash address public_key digest signature)}], [@$v{qw(scheme genesis_hash address public_key digest signature)}], "sign $v->{message_hex}");
        is(verify_message($v->{address}, from_hex($v->{message_hex}), $v->{signature}, $g), 'ZBC-MSG-v2', 'verifies as v2');
        ok(!verify_message($v->{address}, from_hex($v->{message_hex}), $v->{signature}), 'not without the genesis (v2 is chain-bound)');
        is(verify_message($v->{address}, from_hex($v->{message_hex}), $v->{signature}, $g, ZBC::Message::V1_SUNSET), 'ZBC-MSG-v2', 'v2 has no sunset');
    }
    ok(!eval { sign_message($m->{vectors}[0]{seed}, 'x'); 1 }, 'sign_message refuses to sign without a genesis');
    my $g = from_hex($m->{vectors}[0]{genesis_hash});
    for my $v (@{ $m->{legacy_v1} }) {
        my $msg = from_hex($v->{message_hex});
        is(verify_message($v->{address}, $msg, $v->{signature}, $g, ZBC::Message::V1_SUNSET - 1), 'ZBC-MSG-v1', "legacy $v->{message_hex}: accepted before the sunset");
        ok(!verify_message($v->{address}, $msg, $v->{signature}, $g, ZBC::Message::V1_SUNSET), "legacy $v->{message_hex}: refused from the sunset on");
        is(to_hex(ZBC::Message::message_digest($msg)), $v->{digest}, 'v1 digest');
    }
    for my $n (@{ $m->{invalid} }) {
        ok(!verify_message($n->{address}, bytes_of($n->{message}), $n->{signature}, defined $n->{genesis_hash} ? from_hex($n->{genesis_hash}) : undef), "invalid: $n->{case}");
    }
};

subtest 'transactions.json: SendZBC and ApprovalEscrow' => sub {
    for my $v (@{ load('transactions.json')->{vectors} }) {
        my $body = $v->{command} eq 'send-zbc' ? send_zbc_body($v->{params}{amount}) : approval_escrow_body($v->{params}{approval}, from_hex($v->{params}{transaction_hash}));
        is(to_hex($body), $v->{expected}{body}, "$v->{name}: body");
        check_signed($v, envelope($v, $body));
    }
};

subtest 'transactions-all.json and node-keys.json: every transaction through the library' => sub {
    my $n = 0;
    for my $v (all_vectors()) {
        my ($body, $recipient) = eval { body_of($v) };
        ok(defined $body, "$v->{name}: built") or do { diag words($@); next; };
        is(to_hex($body), $v->{expected}{body}, "$v->{name}: body");
        $n++;
        # kept as committed (bare node keys, which the tools no longer build): its notice has the wording of the tools before 0.7.2,
        # so its body is compared and its envelope is not. node-keys.json has the claim with the notice of today.
        next if $v->{name} eq 'claim-node/other-claimer';
        check_signed($v, envelope($v, $body, $recipient));
    }
    is($n, 103, 'all 103 vectors were built');
};

subtest 'every command has a vector' => sub {
    my %have = map { $_->{command} => 1 } all_vectors();
    $have{ $_->{args}[0] } = 1 for grep { $_->{expected}{exit_code} == 0 } @{ load('commands.json')->{vectors} };
    $have{'voucher-create'} = 1;   # its keys are random: check-commands-cli.py
    is(scalar(@ZBC::Commands::COMMANDS), 86, '86 commands');
    is(scalar(@ZBC::Commands::HELPERS), 10, '10 helpers');
    is_deeply([grep { !$have{$_} } map { $_->{command} } @ZBC::Commands::COMMANDS], [], 'every command');
    is_deeply([grep { !$have{$_} } map { $_->{command} } @ZBC::Commands::HELPERS], [], 'every helper');
};

subtest 'node-keys.json: typed node keys' => sub {
    my $d = load('node-keys.json');
    my ($c, @keys) = ($d->{context}, @{ $d->{keys} });
    my ($owner, $locked, $block) = (from_hex($c->{owner_account}), $c->{locked_balance}, [from_hex($c->{block_hash}), $c->{block_height}]);
    is(to_hex(ownership_message($owner, $block)), $c->{proof_message}, 'ownership message');
    for my $k (@keys) {
        my $key = node_key(from_hex($k->{typed_key}));
        is_deeply([$key->type, to_hex($key->key), to_hex($key->typed), to_hex($key->hash), $key->name, $key->id, to_hex($key->account_bytes)],
                  [@$k{qw(type key typed_key key_hash name node_id node_account)}], "key $k->{name}");
    }
    for my $pair ([@keys[0, 1]], [@keys[1, 0]]) {
        my ($k, $other) = @$pair;
        my ($key, $proof, $b) = (node_key(from_hex($k->{typed_key})), from_hex($k->{proof_of_ownership}), $k->{bodies});
        is(to_hex(register_node_body($key, $owner, $locked, $proof)), $b->{registration}, 'registration');
        is(to_hex(update_node_body($key->hash, $locked, $proof)), $b->{update_stake}, 'update, stake');
        is(to_hex(update_node_body($key->hash, $locked, from_hex($other->{proof_of_ownership}), node_key(from_hex($other->{typed_key})))), $b->{update_key_change}, 'update, key change');
        is(to_hex(remove_node_body($key->hash)), $b->{removal}, 'removal');
        is(to_hex(claim_node_body($key->hash, $proof)), $b->{claim}, 'claim');
    }
    my $node = node_key_pair($keys[0]{secret_text});
    is(to_hex($node->node_key->typed), $keys[0]{typed_key}, "the pair's typed key");
    is(to_hex(typed_proof_of_ownership($owner, $node, $block)), $keys[0]{proof_of_ownership}, 'proof of ownership');
    is(to_hex($node->sign_digest(from_hex($c->{duty_digest}))), $keys[0]{duty_signature}, 'duty signature');
    my $s = $d->{signature};
    is(to_hex(node_sign($s->{domain}, from_hex($s->{message}), node_key_pair($s->{secret_text}))), $s->{typed_signature}, 'typed signature');
    ok(!eval { node_key(from_hex($_->{typed_key})); 1 }, "typed key refused: $_->{case}") for @{ $d->{invalid}{typed_keys} };
    ok(!eval { node_key_pair($_->{text}); 1 }, "key text refused: $_->{case}") for @{ $d->{invalid}{secret_texts} };
    ok(!eval { node_key_pair('ed25519:' . '1' x 63 . "\n"); 1 }, 'key text refused: a line end in place of the last digit');
};

subtest 'node-keys.json: proof lines and proof checks' => sub {
    my $d = load('node-keys.json');
    for my $g (@{ $d->{proof_lines} }) {
        my $p = read_node_proof($g->{line});
        is_deeply([to_hex($p->{key}->typed), to_hex($p->{message}), to_hex($p->{signature}), $p->{block_height}],
                  [@$g{qw(typed_key message signature)}, $g->{block_height}], "proof line read: $g->{case}");
        is(write_node_proof($p->{key}, $p->{proof}), $g->{line}, "proof line written: $g->{case}");
        is(read_node_proof("  $g->{line}\n")->{proof}, $p->{proof}, "proof line with spaces around it: $g->{case}");
    }
    ok(!eval { read_node_proof($_->{line}); 1 }, "proof line refused: $_->{case}") for @{ $d->{invalid}{proof_lines} };
    is(scalar(@{ $d->{proof_checks} }), 17, '17 proof checks');
    for my $c (@{ $d->{proof_checks} }) {
        my $p = read_node_proof($c->{line});
        my $ok = eval { check_node_proof($p, from_hex($c->{account}), $c->{tip_height}); 1 };
        is($ok ? 0 : code_of($@), $c->{exit_code}, "proof check: $c->{case}");
        is(proof_verified_here($p) ? 1 : 0, $c->{proof_verified} ? 1 : 0, "verified here or not: $c->{case}") if $ok;
    }
    # a public key or an R of small order: refused, whatever the equation says (S = 0 and R = the identity fit the identity key)
    is_deeply([sort map { to_hex($_) } @ZBC::Ed25519::SMALL_ORDER], [sort @{ $d->{small_order_points} }], 'the list of small-order points');
    my $one = from_hex($d->{small_order_points}[0]);
    ok(!ZBC::Ed25519::verify('any message', $one . ("\0" x 32), $one), 'the identity as key and as R is refused');
};

# signing.md 1a: the comparison leaves the top bit of the last byte out, so the list has ten encodings, two of them with x = 0 and
# the sign bit set. A forged signature (R of small order, S = 0) under each is refused for two messages.
subtest 'a point of small order is refused whatever its sign bit' => sub {
    my @listed = map { from_hex($_) } @{ load('node-keys.json')->{small_order_points} };
    my %ten = map { $_ => 1 } map { my $p = $_; map { substr($p, 0, 31) . chr(ord(substr $p, 31, 1) & 0x7f | $_) } (0, 0x80) } @listed;
    my @ten = sort keys %ten;
    is(scalar(@ten), 10, 'ten encodings');
    is_deeply([sort @listed], \@ten, 'the list holds both sign bits of each');
    ok($ten{ from_hex('01' . '00' x 30 . '80') }, 'x = 0 with the sign bit set: the identity');
    ok($ten{ from_hex('ec' . 'ff' x 31) }, 'x = 0 with the sign bit set: the point of order 2');
    my @taken;
    for my $key (@ten) { for my $r (@ten) { for my $message ('pay me everything', 'pay me nothing') {
        push @taken, to_hex($key) . ' ' . to_hex($r) . " $message" if ZBC::Ed25519::verify($message, $r . ("\0" x 32), $key);
    } } }
    is_deeply(\@taken, [], '200 forgeries, none taken');
    # a good key: an R of small order under it is refused too, and x = 0 with the sign bit set is no point at all
    my $good = key_pair('11' x 32)->public_key;
    ok(!ZBC::Ed25519::verify('pay me everything', $_ . ("\0" x 32), $good), 'R of small order under a good key: ' . to_hex($_)) for @ten;
    ok(!eval { defined ZBC::Ed25519::_decode(from_hex($_)) or die "no point\n"; 1 }, "no point: $_") for '01' . '00' x 30 . '80', 'ec' . 'ff' x 31;
};

subtest 'node-keys.json: key proofs' => sub {
    for my $k (@{ load('node-keys.json')->{key_proofs} }) {
        my $spec = ZBC::Commands::by_name($k->{command});
        my (undef, $tag) = registry_key_proof_kind($k->{command});
        my $message = registry_key_proof_message($tag, map { from_hex($k->{$_}) } qw(genesis sender_account body_without_proof));
        is_deeply([$tag, to_hex($message)], [@$k{qw(tag message)}], "key proof message: $k->{command}");
        is(to_hex(ZBC::Ed25519::sign($message, from_hex($k->{registered_seed}))), $k->{key_proof}, "key proof: $k->{command}");
        is($spec->{body}[-1]{name}, 'key_proof', "the proof is the last field: $k->{command}");
    }
};

subtest 'node-keys.json: the chain says its layout' => sub {
    my $d = load('node-keys.json');
    my $bit = sub { my ($v) = @_; return defined $v ? $v ? 1 : 0 : undef; };
    is(typed_node_keys($_->{info}, $_->{fee_params}), $bit->($_->{typed_node_keys}), "chain info: $_->{case}") for @{ $d->{chain_info} };
    for my $c (@{ $d->{layout_cases} }) {
        is(is_node_command($c->{command}), $bit->($c->{node_command}), "node command: $c->{case}");
        my $ok = eval { check_layout(ZBC::Commands::by_name($c->{command}), $c->{params}, $bit->($c->{typed_node_keys})); 1 };
        is($ok ? 0 : code_of($@), $c->{refused} ? USAGE : 0, "chain layout: $c->{case}");
    }
};

subtest 'node-keys.json: a node\'s name is no account' => sub {
    my $d = load('node-keys.json');
    my $refused = sub { my ($name, $f) = @_; ok(!eval { $f->(); 1 }, "refused: $name"); like(words($@), qr/a node's (name|own account)/, "words: $name"); };
    for my $c (@{ $d->{account_texts} }) {
        my ($text, $chain) = @$c{qw(text chain)};
        if ($c->{account}) { is(to_hex(parse_account($text, $chain)->bytes), to_hex(parse_address($text, $chain)->bytes), $c->{case}); next; }
        $refused->($c->{case}, sub { parse_account($text, $chain) });
        $refused->("$c->{case}, approver", sub { ZBC::Escrow->new(approver => $text, timeout => 1)->to_bytes });
        $refused->("$c->{case}, approver in the payload", sub { ZBC::Escrow->new(approver => $text, timeout => 1)->to_payload });
    }
    my ($sender, $ctx) = (key_pair('11' x 32), ZBC::SigningContext->of($d->{transactions}[0]{genesis}));
    for my $c (@{ $d->{account_params} }) {
        my $spec = ZBC::Commands::by_name($c->{command});
        my ($p) = grep { $_->{name} eq $c->{param} } @{ $spec->{params} };
        $refused->($c->{case}, sub { validate_param($p, $c->{params}{ $c->{param} }) });
        $refused->("$c->{case}, body", sub { ($spec->{custom} // '') =~ /\A(?:multisig|settle)\z/ ? custom_body($spec, $c->{params}, $sender, $ctx, 1) : build_body($spec, $c->{params}, $sender) });
    }
};

subtest 'a node account receives and approves nothing' => sub {
    my ($sender, $ctx, $to) = (key_pair('11' x 32), ZBC::SigningContext->of('ab' x 32), key_pair('22' x 32)->account_bytes);
    my $node = "\x11\0\0\0" . ("\x01" x 32);
    ok(!eval { sign_transaction(SEND_ZBC, 1, $sender, $node, 1, send_zbc_body(1), $ctx); 1 }, 'a node account as recipient is not signed for');
    is(words($@), "a node's own account (type 17) receives nothing: name its owner's account", 'in these words');
    ok(!eval { sign_transaction(SEND_ZBC, 1, $sender, $to, 1, send_zbc_body(1), $ctx, ZBC::Escrow->new(timeout => 1, approver_bytes => $node)); 1 }, 'a node account as approver is not signed for');
    is(words($@), "a node's own account (type 17) approves no escrow", 'in these words');
    my $name = node_key_pair('ed25519:' . '22' x 32)->address;
    ok(!eval { ZBC::Builders::read_batch('send-zbc-batch', 'f', "# x\n$name,5\n"); 1 }, 'a node account in a line of a batch is refused');
    my $e = $@;
    is(code_of($e), USAGE, 'a usage error');
    like(words($e), qr/f line 2: a node's own account .type 17. receives nothing/, 'named by its line');
};

subtest 'claim-node: a node key not in the registry, or with no owner, is refused' => sub {
    my ($v) = grep { $_->{name} eq 'claim-node/other-claimer' } @{ load('transactions-all.json')->{vectors} };
    my ($node, $claimer) = (key_pair($v->{params}{node_privkey})->public_key, key_pair($v->{key})->account_bytes);
    my $no_owner = { nodes => [ map { +{ %$_, account_address => '' } } @{ $v->{node_registry}{nodes} } ] };
    for my $c ([{ nodes => [] }, "not in the node's registry"], [$no_owner, 'no owner account']) {
        ok(!eval { claim_notice($c->[0], $node, $claimer); 1 }, "refused: $c->[1]");
        like(words($@), qr/\Q$c->[1]\E/, "words: $c->[1]");
    }
};

subtest 'transaction id' => sub {
    is(transaction_id(from_hex('4ac2d11be8fe534bf2b2776fa7c1a3ece08e17f3b71e8d796545f5edde8b86fa')), 5427962248764179018, 'first 8 bytes, int64 LE');
};

subtest 'zbc-cli --offline reproduces every vector' => sub {
    my ($n, $asking) = (0, 0);
    for my $v (@{ load('transactions.json')->{vectors} }, all_vectors()) {
        my ($spec, $head, $tail) = offline_args($v) or do { $asking++; next; };   # scripts/check-commands-cli.py runs those that ask a node
        my @args = (@$head, @$tail);
        if ($v->{command} eq 'liquid-payment') {   # the token is an option of its own
            my @p = @{ $spec->{params} };
            @args = ($v->{command}, $v->{key}, (map { $v->{params}{ $_->{name} } // $_->{default} // '' } grep { $_->{name} ne 'token_id' } @p[1 .. $#p]), @$tail);
            push @args, '--token', $v->{params}{token_id} if ($v->{params}{token_id} // '0') ne '0';
        }
        push @args, '--message', $v->{message} if defined $v->{message} && length $v->{message};
        if (my $e = $v->{escrow}) {
            push @args, '--escrow-approver', $e->{approver}, '--escrow-commission', $e->{commission}, '--escrow-timeout', $e->{timeout};
            push @args, '--escrow-instruction', $e->{instruction} if defined $e->{instruction} && length $e->{instruction};
        }
        my ($rc, $out, $err) = run_cli(\@args);
        is($rc, 0, "$v->{name}: exit 0") or diag "$out$err";
        my $j = json_of($out);
        is($j->{transaction_hash}, $v->{expected}{transaction_hash}, "$v->{name}: transaction hash");
        is($JSON->encode($j->{payload}), $JSON->encode($v->{expected}{payload}), "$v->{name}: payload");
        $n++;
    }
    cmp_ok($n, '>=', 80, "$n vectors need no node, $asking do");
    cmp_ok($files_written, '>=', 2, "$files_written files were read");
};

subtest 'cli.json and the cli cases of node-keys.json' => sub {
    my @cases = (@{ load('cli.json')->{vectors} }, @{ load('node-keys.json')->{cli} });
    is(scalar(@cases), 164 + 97, '164 and 97 cases');
    for my $c (@cases) {
        my ($rc, $out, $err) = run_cli($c->{args}, stdin => $c->{stdin}, env => { %ENV_CLEAN, %{ bytes_deep($c->{env} // {}) } });
        is($rc, $c->{exit_code}, "$c->{case}: exit $c->{exit_code}") or diag "$out$err";
        my $j = json_of($out);
        is($j->{error_class}, $c->{error_class}, "$c->{case}: error_class") if defined $c->{error_class} && length $c->{error_class};
        same($j->{$_}, $c->{output_has}{$_}, "$c->{case}: $_") for sort keys %{ $c->{output_has} // {} };
        ok(index($j->{error} // '', $c->{error_has}) >= 0, "$c->{case}: the error has '$c->{error_has}'") || diag $out if exists $c->{error_has};
        if (exists $c->{stderr}) {
            my $said = join '', grep { !(/\Afee: / && /assumed/) } split /(?<=\n)/, $err;
            is($said, bytes_of($c->{stderr}), "$c->{case}: standard error");
        }
        for my $secret (@{ $c->{output_excludes} // [] }) { ok(index("$out$err", bytes_of($secret)) < 0, "$c->{case}: no private key in the output"); }
    }
};

subtest 'zbc-cli sign-message and verify-message' => sub {
    my $m = load('messages.json');
    for my $v (@{ $m->{vectors} }) {
        my @hexflag = $v->{hex_input} ? ('--hex') : ();
        my $msg = $v->{hex_input} ? $v->{message_hex} : $v->{message};
        my ($rc, $out) = run_cli(['sign-message', $v->{seed}, $msg, @hexflag, '--genesis', $v->{genesis_hash}]);
        is($rc, 0, 'sign-message exits 0');
        my $j = json_of($out);
        is_deeply([@$j{qw(scheme genesis_hash signature)}], ['ZBC-MSG-v2', @$v{qw(genesis_hash signature)}], 'scheme, genesis_hash, signature');
        ($rc, $out) = run_cli(['verify-message', $v->{address}, $msg, $v->{signature}, @hexflag, '--genesis', $v->{genesis_hash}]);
        $j = json_of($out);
        is_deeply([$rc, $j->{valid} ? 1 : 0, @$j{qw(scheme digest)}], [0, 1, 'ZBC-MSG-v2', $v->{digest}], 'verify-message: valid, the v2 scheme and its digest');
    }
    # sign-message needs the genesis: no node answers at the default --api, 'v1' is not a chain
    my ($rc, $out) = run_cli(['sign-message', $m->{vectors}[0]{seed}, 'hello zoobc']);
    is($rc, 3, 'sign-message with no node to name the chain: exit 3') or diag $out;
    ($rc, $out) = run_cli(['sign-message', $m->{vectors}[0]{seed}, 'hello zoobc', '--genesis', 'v1']);
    is_deeply([$rc, json_of($out)->{error_class}], [USAGE, 'usage'], 'sign-message without a chain genesis is a usage error');
    my $accepted = time < ZBC::Message::V1_SUNSET;   # v1 signatures verify until the sunset, never after it
    for my $v (@{ $m->{legacy_v1} }) {
        my @hexflag = $v->{hex_input} ? ('--hex') : ();
        my $msg = $v->{hex_input} ? $v->{message_hex} : $v->{message};
        for my $genesis ([], ['--genesis', $m->{vectors}[0]{genesis_hash}]) {
            ($rc, $out) = run_cli(['verify-message', $v->{address}, $msg, $v->{signature}, @hexflag, @$genesis]);
            my $j = json_of($out);
            if ($accepted) { is_deeply([$rc, $j->{valid} ? 1 : 0, @$j{qw(scheme digest)}], [0, 1, 'ZBC-MSG-v1 (accepted until 2026-12-01)', $v->{digest}], "legacy $v->{message_hex}: still accepted"); }
            else { is_deeply([$rc, exists $j->{valid} && !$j->{valid} ? 1 : 0], [VERIFY_FAILED, 1], "legacy $v->{message_hex}: refused after the sunset"); }
        }
    }
    for my $n (@{ $m->{invalid} }) {
        my @genesis = defined $n->{genesis_hash} && length $n->{genesis_hash} ? ('--genesis', $n->{genesis_hash}) : ();
        my ($rc, $out) = run_cli(['verify-message', $n->{address}, $n->{message}, $n->{signature}, @genesis]);
        is($rc, $n->{exit_code}, "invalid: $n->{case}");
        is(json_of($out)->{error_class}, $n->{error_class}, "invalid: $n->{case}: error_class");
    }
};

subtest 'zbc-cli --json-input and ZBC_KEY' => sub {
    my $v = load('transactions.json')->{vectors}[0];
    my $stdin = $JSON->encode({ sender_privkey => $v->{key}, recipient => $v->{params}{recipient}, amount => $v->{params}{amount}, fee => $v->{fee}, timestamp => $v->{timestamp}, offline => JSON::PP::true });
    my ($rc, $out, $err) = run_cli(['send-zbc', '--json-input', '--genesis', $v->{genesis}], stdin => $stdin);
    is($rc, 0, 'json input exits 0') or diag "$out$err";
    is(($JSON->decode($out))->{transaction_hash}, $v->{expected}{transaction_hash}, 'json input hash');
    my %env = (%ENV_CLEAN, ZBC_KEY => $v->{key});
    for my $args ([$v->{params}{recipient}, $v->{params}{amount}], ['-', $v->{params}{recipient}, $v->{params}{amount}]) {
        ($rc, $out, $err) = run_cli(['send-zbc', @$args, '--timestamp', $v->{timestamp}, '--genesis', $v->{genesis}, '--offline'], env => \%env);
        is($rc, 0, 'ZBC_KEY exits 0') or diag "$out$err";
        is(($JSON->decode($out))->{transaction_hash}, $v->{expected}{transaction_hash}, 'ZBC_KEY hash');
    }
};

subtest 'encryption.json: sealed messages' => sub {
    my $d = load('encryption.json');
    for my $k (@{ $d->{keys} }) {
        is(to_hex(ed25519_pk_to_x25519(from_hex($k->{public_key}))), $k->{x25519_public_key}, "pk conversion $k->{seed}");
        is(to_hex(ed25519_seed_to_x25519(from_hex($k->{seed}))), $k->{x25519_secret_key}, 'sk conversion');
        is(to_hex(x25519_base(from_hex($k->{x25519_secret_key}))), $k->{x25519_public_key}, 'X25519 base');
    }
    for my $v (@{ $d->{sealed} }) {
        my $f = seal(from_hex($v->{plaintext_hex}), from_hex($v->{recipient_public_key}), from_hex($v->{ephemeral_secret_key}));
        is(to_hex($f), $v->{message_field}, "$v->{name}: sealed byte for byte");
        is(to_hex(open_sealed($f, from_hex($v->{recipient_seed})) // ''), $v->{plaintext_hex}, "$v->{name}: opens");
    }
    for my $v (@{ $d->{samples} }) { is(to_hex(open_sealed(from_hex($v->{message_field}), from_hex($v->{recipient_seed})) // ''), $v->{plaintext_hex}, "$v->{name}: the C++ tool's field opens"); }
    for my $v (@{ $d->{invalid} }) { next unless is_hex($v->{message_field}); ok(!defined open_sealed(from_hex($v->{message_field}), from_hex($v->{recipient_seed})), "invalid: $v->{case}"); }
    my $kp = key_pair($d->{keys}[0]{seed});
    my $f = seal('round trip', $kp->public_key);
    is(length($f), 10 + SEALED_OVERHEAD, 'random seal length');
    is(open_sealed($f, $kp->seed), 'round trip', 'random round trip');
};

subtest 'zbc-cli --encrypt and decrypt-message' => sub {
    my $d = load('encryption.json');
    my $smp = $d->{samples}[0];
    my ($rc, $out, $err) = run_cli(['send-zbc', $d->{keys}[0]{seed}, $smp->{recipient_address}, '1', '--message', $smp->{plaintext}, '--encrypt', '--genesis', 'v1', '--offline']);
    is($rc, 0, 'send-zbc --encrypt exits 0') or diag "$out$err";
    my $j = eval { $JSON->decode($out) } // {};
    is($j->{message}, $smp->{plaintext}, 'plaintext still printed');
    my $field = $j->{payload}{message_hex} // '';
    ok($field =~ /^5a424531/ && length($field) == 2 * (length(bytes_of($smp->{plaintext})) + 52), 'sealed field shape');
    ($rc, $out, $err) = run_cli(['decrypt-message', $smp->{recipient_seed}, $field]);
    is($rc, 0, 'decrypt-message exits 0') or diag "$out$err";
    is((eval { $JSON->decode($out) } // {})->{message}, $smp->{plaintext}, 'decrypt-message plaintext');
    for my $v (@{ $d->{samples} }) {
        ($rc, $out) = run_cli(['decrypt-message', $v->{recipient_seed}, $v->{message_field}]);
        is($rc, 0, "$v->{name}: exit 0"); is((eval { $JSON->decode($out) } // {})->{message_hex}, $v->{plaintext_hex}, "$v->{name}: plaintext");
    }
    for my $v (@{ $d->{invalid} }) {
        ($rc, $out) = run_cli(['decrypt-message', $v->{recipient_seed}, $v->{message_field}]);
        is($rc, $v->{exit_code}, "$v->{case}: exit $v->{exit_code}") or diag $out;
        is((eval { $JSON->decode($out) } // {})->{error_class}, $v->{error_class}, "$v->{case}: error_class");
    }
    ($rc) = run_cli(['send-zbc', $d->{keys}[0]{seed}, '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045', '1', '--message', 'x', '--encrypt', '--genesis', 'v1', '--offline']);
    is($rc, 2, '--encrypt to a non-ZBC recipient is a usage error');
};

# The rules of the contract that no vector holds.
my $KEY = '3a7c' x 16;                            # no key of the vectors
my $SLIP = '11' x 15 . '1O' . '11' x 16;          # a key with 'O' for a digit in its middle: no 48 hex characters in a row
my $TO = key_pair('22' x 32)->address;
my $G = 'ab' x 32;
my $INFO = '{"signing_version": 2, "genesis_hash": "' . $G . '"}';

subtest 'a price above the ceiling in the middle of a batch' => sub {
    my %price = ('actions=25&body_length=1127&message_length=0&type=257' => 500000000, 'actions=6&body_length=272&message_length=0&type=257' => 500000001);
    my $node = StandIn->new(sub {
        my ($method, $path, $body) = @_;
        return (200, $JSON->encode({ status => 'staging', transaction_hash => hash_of($JSON->decode($body)) })) if $method eq 'POST' && $path eq '/api/v1/transactions';
        my ($route, $query) = split /\?/, $path, 2;
        my $fee = $route eq '/api/v1/blockchain/estimate-fee' ? $price{ join '&', sort split /&/, $query // '' } : undef;
        return defined $fee ? (200, $JSON->encode({ minimum_fee => $fee })) : (404, '{"error": "not found"}');
    });
    my $dir = File::Temp::tempdir(CLEANUP => 1);
    open my $f, '>', "$dir/p" or die $!; print {$f} "$TO,1\n" x 31; close $f;
    # 25 lines at the ceiling are sent; the 6 lines after them (2 + 6 * 45 bytes) cost more than the ceiling
    my ($rc, $out, $err) = run_cli(['send-zbc-batch', '11' x 32, "$dir/p", '--genesis', $G, '--api', $node->url]);
    my $j = json_of($out);
    my @posted = $node->posted;
    $node->close;
    same([$rc, $j->{lines_sent}, [map { $_->{status} } @{ $j->{transactions} // [] }]], [2, 25, ['submitted', 'not sent']], 'the first transaction is sent, the second is not') or diag "$out$err";
    same([map { $_->{fee} } @posted], [500000000], 'one submission, at the price the node named');
    is($j->{transactions}[0]{transaction_hash}, @posted ? hash_of($posted[0]) : 'nothing was posted', 'the answer names what was sent');
    like($j->{transactions}[1]{error} // '', qr/of 272 bytes, above the 5 ZBC/, 'the refusal names the size and the ceiling');
};

subtest 'the price by size leaves the chain\'s own figures' => sub {
    local $ZBC::CLI::IO = quiet_io();
    my ($o, $sender) = (ZBC::CLI::_options(), key_pair('11' x 32));
    $o->{offline} = 1;
    my $ask = sub { ZBC::CLI::_fee_of_size(1, $o, undef, $sender, 'x' x 300, '', 0, undef, $_[0], 0) };
    is_deeply([$ask->(0), $ask->(7)], [0, 7], "a duty's 0 stays; offline the default stays");
};

subtest 'the new node key is named' => sub {
    my $words = "ZBC_NEW_NODE_KEY is set, but the command names no new key: give \@env to change the node's key, or unset the variable to change the stake only";
    my ($t) = grep { $_->{command} eq 'update-node' && ($_->{params}{new_node_privkey} // '') =~ /\AZBCNODE1:/ } @{ load('node-keys.json')->{transactions} };
    ok($t, 'node-keys.json has an update-node with a proof line as the new key') or return;
    my $args = sub { ['update-node', $t->{key}, $t->{params}{node_privkey}, $t->{params}{locked_balance}, @_, '--fee', $t->{fee}, '--timestamp', $t->{timestamp}, '--genesis', $t->{genesis}, '--offline'] };
    my %env = (%ENV_CLEAN, ZBC_NEW_NODE_KEY => $t->{params}{new_node_privkey});
    for my $a ($args->(), $args->('')) {
        my ($rc, $out) = run_cli($a, env => \%env);
        is_deeply([$rc, json_of($out)->{error}], [2, $words], 'set and not named: refused');
    }
    my ($rc, $out) = run_cli($args->('@env'), env => \%env);   # named: the key change of the vector
    is_deeply([$rc, json_of($out)->{transaction_hash}], [0, $t->{expected}{transaction_hash}], 'named with @env: the key change of the vector');
    my %v;
    {
        local $ZBC::CLI::IO = quiet_io(ZBC_NODE_KEY => 'ed25519:' . '22' x 32);
        ZBC::CLI::read_secrets([{ name => 'node_privkey', kind => 'privkey', env => 'ZBC_NODE_KEY', required => JSON::PP::true, help => '' }], \%v);
    }
    is($v{node_privkey}, 'ed25519:' . '22' x 32, 'a required key still reads its variable when its place is empty');
};

# cli-contract.md 4: a key in the place of every argument of every recorded command, as an argument and inside --json-input, as
# typed and in capitals with 0x. Whatever the tool then says, it does not say the key.
subtest 'no refusal repeats a typed key' => sub {
    my ($runs, $refusals, @said) = (0, 0);
    for my $v (@{ load('transactions.json')->{vectors} }, all_vectors()) {
        my ($spec, $head, $tail) = offline_args($v) or next;
        my @args = (@$head, @$tail);
        my @names = map { $_->{name} } @{ $spec->{params} };
        for my $i (2 .. $#args) {
            next if $args[$i] eq '--offline' || $args[$i] eq '--genesis' || $args[$i - 1] eq '--genesis';   # a genesis hash of 64 hex is one, and chain_genesis names it
            for my $typed ($KEY, '0x' . uc $KEY) {
                my ($rc, $out, $err) = run_cli([@args[0 .. $i - 1], $typed, @args[$i + 1 .. $#args]]);
                $runs++;
                next unless $rc != 0;
                $refusals++;
                push @said, "$v->{name}, argument $i" if index(lc "$out$err", $KEY) >= 0;
            }
        }
        my %fields = (fee => "$v->{fee}", timestamp => $v->{timestamp});
        @fields{@names} = @$head[1 .. scalar @names];
        for my $k (@names[1 .. $#names], 'fee', 'timestamp') {
            my ($rc, $out, $err) = run_cli([$v->{command}, '--json-input', '--genesis', $v->{genesis}, '--offline', option_args($v, $spec)], stdin => $JSON->encode({ %fields, $k => $KEY }));
            $runs++;
            next unless $rc != 0;
            $refusals++;
            push @said, "$v->{name}, field $k" if index(lc "$out$err", $KEY) >= 0;
        }
    }
    is_deeply(\@said, [], "no refusal of $refusals repeats the key ($runs runs)");
    cmp_ok($refusals, '>', 500, 'more than 500 refusals');
    # the rule itself: what was typed, what holds it and what it holds; a hash nobody typed stays
    ZBC::Error::forget_typed();
    ZBC::Error::note_typed('send-zbc', '0x' . uc $KEY, 'ab' x 23);
    is(ZBC::Error::without_typed_keys("got: $KEY."), 'got: <64 hex characters, not repeated: they may be a key>.', 'the key as typed');
    is(ZBC::Error::without_typed_keys("got: 00${KEY}ff"), 'got: <68 hex characters, not repeated: they may be a key>', 'a run that holds it');
    is(ZBC::Error::without_typed_keys('hash ' . 'cd' x 32 . ' and ' . 'ab' x 23), 'hash ' . 'cd' x 32 . ' and ' . 'ab' x 23, 'a hash nobody typed, and 46 typed characters, stay');
    ZBC::Error::note_typed('ef' x 40);
    is(ZBC::Error::without_typed_keys('part ' . 'ef' x 32), 'part <64 hex characters, not repeated: they may be a key>', 'a part of what was typed');
    ZBC::Error::forget_typed();
};

# cli-contract.md 2: 48 or more hex characters as the host, with or without a scheme, 0x, a port or a path, are a key in the wrong
# place. The URL is refused before anything is looked up, also with --offline, and the refusal does not repeat it.
subtest 'a URL that is nothing but hex names no machine' => sub {
    my $key48 = substr $KEY, 0, 48;
    for my $c ([$KEY, 64], ["http://$KEY:8080/api", 64], ['HTTPS://0X' . uc $KEY, 66], [$key48, 48], ["http://[$key48]:80", 48], ["0x$key48", 50]) {
        my ($url, $n) = @$c;
        is_deeply([node_url($url)], ['', "the node URL is refused: it is nothing but $n hex characters, which names no machine. They are not repeated: they may be "
                                         . 'a key given in the wrong place. Nothing was asked of it'], "refused: $n hex characters");
        ok(url_may_be_a_key($url), "may be a key: $n hex characters");
        ok(!eval { ZBC::Client->new($url)->node_info; 1 }, 'the library asks nothing of it');
        my $e = $@;
        is_deeply([code_of($e), index(lc words($e), substr $KEY, 0, 40) >= 0 ? 1 : 0], [2, 0], 'a usage error that does not repeat it');
    }
    my $key47 = substr $KEY, 0, 47;
    ok(!url_may_be_a_key($_), "a host like another, or refused for another reason: $_") for $key47, "0x$key47", "$KEY.example.org", "http://node-$KEY:8080", "ftp://$KEY", "${KEY}g";
    is((node_url($key47))[0], "http://$key47", '47 hex characters are a host');
    my @pay = ('send-zbc', '11' x 32, $TO, '1', '--genesis', $G);
    for my $args (['--api', $KEY], ['--api', $KEY, '--offline'], ['1000', $KEY], ['--api', "http://0x$KEY:8080/x", '--offline']) {
        my ($rc, $out, $err) = run_cli([@pay, @$args]);
        is_deeply([$rc, json_of($out)->{error_class}, index("$out$err", $KEY) >= 0 ? 1 : 0], [2, 'usage', 0], "refused and not repeated: @$args[0 .. $#$args - 1] ...");
    }
    my ($rc, $out, $err) = run_cli([@pay, '--offline'], env => { %ENV_CLEAN, ZBC_API => $KEY });
    is_deeply([$rc, index("$out$err", $KEY) >= 0 ? 1 : 0], [2, 0], 'in ZBC_API');
    ($rc, $out, $err) = run_cli(['send-zbc', '--json-input', '--genesis', $G, '--offline'], stdin => $JSON->encode({ sender_privkey => '11' x 32, recipient => $TO, amount => '1', api_url => $KEY }));
    is_deeply([$rc, index("$out$err", $KEY) >= 0 ? 1 : 0], [2, 0], 'as api_url of --json-input');
    ($rc) = run_cli([@pay, '--offline', '--api', 'ftp://nowhere']);   # --offline: nothing else of the URL is looked at
    is($rc, 0, '--offline looks at nothing else of the URL');
    # the place of the hex test: after the scheme's and the characters', before the port's. A URL the tests before it refuse is
    # refused in their words when a node is asked, and is not looked at with --offline, a key in it or not
    ok(url_may_be_a_key("$KEY:99999"), 'the hex test comes before the port\'s');
    for my $c (["ftp://$KEY", 'is neither http:// nor https://'], ["$KEY/a b", 'its path holds'], ["u\@$KEY", 'its host part holds'], ["[$KEY", 'does not close it']) {
        my ($url, $words) = @$c;
        like((node_url($url))[1], qr/\Q$words\E/, "refused in the words of its own test: $words");
        ok(!url_may_be_a_key($url), "no key by the URL's rule: $words");
        ($rc, $out, $err) = run_cli([@pay, '--api', $url]);
        is_deeply([$rc, index(json_of($out)->{error} // '', $words) >= 0 ? 1 : 0, index("$out$err", $KEY) >= 0 ? 1 : 0], [2, 1, 0], "the tool: $words, and the key is not repeated");
        ($rc, $out, $err) = run_cli([@pay, '--api', $url, '--offline']);
        is_deeply([$rc, index("$out$err", $KEY) >= 0 ? 1 : 0], [0, 0], "--offline: not looked at ($words)");
    }
};

# api.md 3c: with no inner fee given and no price named, 10000000 is signed and standard error says that it is assumed, offline
# too. The answer names inner_fee and inner_timestamp; a second signer who gives both again signs the same inner transaction.
subtest 'a multisig names what the second signer gives' => sub {
    my ($one, $two) = (key_pair('11' x 32), key_pair('22' x 32));
    my @tail = ('--fee', '7000000', '--timestamp', '1700000123', '--genesis', $G, '--rule', 'multisig_participant_tag=on', '--offline');
    my ($rc, $out, $err) = run_cli(['multisig', '11' x 32, $one->address . ',' . $two->address, '2', '0', '11' x 32, $two->address, '1000', @tail]);
    my $first = json_of($out);
    same([$rc, @$first{qw(inner_fee inner_timestamp)}], [0, 10000000, 1700000123], 'the first signer: the inner fee and timestamp are named') or diag "$out$err";
    is($err, "inner fee: none was given and no node is asked (--offline), so 10000000 atomic units (0.1 ZBC) is assumed. This inner transaction can cost more: "
             . "ask a node GET /api/v1/blockchain/estimate-fee?type=1&body_length=8&message_length=0 and give it as inner_fee.\n", 'standard error says what is assumed');
    ($rc, $out, $err) = run_cli(['multisig', '22' x 32, $one->address . ',' . $two->address, '2', '0', '22' x 32, $two->address, '1000', "$first->{inner_fee}", @tail]);
    my $second = json_of($out);
    is_deeply([$rc, $err], [0, ''], 'the second signer gives the fee: nothing is assumed');
    same([@$second{qw(inner_tx_hash inner_fee inner_timestamp participant_digest)}], [@$first{qw(inner_tx_hash inner_fee inner_timestamp participant_digest)}], 'the same inner transaction');
    ok(defined $first->{participant_digest} && length $first->{participant_digest} == 64, 'the participant digest is named');
    isnt($second->{transaction_hash}, $first->{transaction_hash}, 'two transactions');
};

# api.md 1: a whole number of 2 or more that fits 64 bits. A number that is 2 only when cut to 32 bits is no 2, none below 0 is
# one, and one that fits no 64 bits is no whole number of a node.
subtest 'the signing version is read at its full width' => sub {
    my @good = qw(2 3 4294967297 4294967298 9223372036854775808 18446744073709551615);
    my @bad = ('-1', '-4294967294', '0', '1', '18446744073709551616', '1180591620717411303424', '2.0', '1e1', '2.5', '"2"', 'true', 'null', '[2]');
    my @all = (@good, @bad);
    my $node = StandIn->new(sub { my ($method, $path) = @_; my ($i) = $path =~ m{\A/v([0-9]+)/api/v1/node/info\z}; return defined $i ? (200, qq({"signing_version": $all[$i], "genesis_hash": "$G"})) : (404, '{}'); });
    for my $i (0 .. $#all) {
        my $rule = eval { ZBC::Client->new($node->url . "/v$i")->signing_rule };
        my $e = $@;
        if ($i < @good) { is($rule ? to_hex($rule->genesis_hash) : words($e), $G, "signing_version $all[$i] names a chain"); }
        else { is_deeply([$rule ? 'taken' : code_of($e), index(words($e), 'does not name a chain to sign for') >= 0 ? 1 : 0], [3, 1], "signing_version $all[$i] names no chain"); }
    }
    is(scalar($node->asked), scalar(@all), 'each answer was asked of the node once');
    $node->close;
};

# cli-contract.md 2: ZBC_TIMEOUT is the default of --timeout when it is digits only and from 1 to 86400; anything else is not used
# and is no error; what is typed wins, a typed 20 too.
subtest 'the time-out of the environment' => sub {
    for my $c (['1', 1], ['86400', 86400], ['007', 7], ['abc', 20], ['12abc', 20], ['0', 20], ['86401', 20], ['-5', 20], [' 5', 20], ['+5', 20], ['+1', 20], ["5\n", 20], ['', 20], ["\x{0665}", 20]) {
        my ($value, $want) = ($c->[0], $c->[1]);
        local $ZBC::CLI::IO = quiet_io(ZBC_TIMEOUT => bytes_of($value));
        my $shown = $JSON->encode([$c->[0]]);
        is((ZBC::CLI::parse_args([]))[1]{timeout}, $want, "ZBC_TIMEOUT $shown");
        is((ZBC::CLI::parse_args(['--timeout', '20']))[1]{timeout}, 20, "ZBC_TIMEOUT $shown, --timeout 20");
        is((ZBC::CLI::parse_args(['--timeout-seconds', '3']))[1]{timeout}, 3, "ZBC_TIMEOUT $shown, --timeout-seconds 3");
    }
};

# cli-contract.md 4, the two limits: 48 hex characters in a row, and a whole value of 60 to 130 characters that is hex but for one
# or two of them. What the environment gives the tool counts as typed.
subtest 'what may be a key' => sub {
    my ($named, $whole) = ('<%d hex characters, not repeated: they may be a key>', '<%d characters, not repeated: they may be a key>');
    my $run = '3a7c' x 12;
    (my $run47 = substr $run, 0, 47) =~ tr/3/5/;
    ZBC::Error::forget_typed();
    ZBC::Error::note_typed($run, $run47);
    is(ZBC::Error::without_typed_keys('got: ' . uc $run), 'got: ' . sprintf($named, 48), '48 hex characters in a row: named');
    is(ZBC::Error::without_typed_keys("got: $run47"), "got: $run47", '47: shown');
    ZBC::Error::forget_typed();
    my $broken = substr($SLIP, 0, 30) . "\n" . substr($SLIP, 30);
    for my $c ([$SLIP, $SLIP], ["0x$SLIP", "0x$SLIP"], ["--fee=$SLIP", $SLIP], [qq({"amount": "$SLIP"}), $SLIP], [$broken, $broken], ["--$SLIP", $SLIP],
               [substr($SLIP, 0, 60), substr($SLIP, 0, 60)], [$SLIP . 'ab' x 33, $SLIP . 'ab' x 33]) {
        my ($typed, $said) = @$c;
        ZBC::Error::note_typed($typed);
        is(ZBC::Error::without_typed_keys('got: ' . uc($said) . '.'), 'got: ' . sprintf($whole, length $said) . '.', 'a key with a slip, ' . length($typed) . ' characters typed');
        ZBC::Error::forget_typed();
    }
    # no key with a slip: too short, too long, three characters that are no hex, or all of it hex (the run's limit then)
    for my $typed (substr($SLIP, 0, 59), join('O', ('1' x 43) x 3), substr($SLIP, 0, 20) . 'xyz' . substr($SLIP, 23), '11' x 23 . '1') {
        ZBC::Error::note_typed($typed);
        is(ZBC::Error::without_typed_keys("got: $typed."), "got: $typed.", 'no key with a slip: ' . length($typed) . ' characters');
        ZBC::Error::forget_typed();
    }
    ZBC::Error::note_typed($SLIP);   # a hash nobody typed stays, whatever was typed beside it
    is(ZBC::Error::without_typed_keys('hash ' . 'cd' x 32), 'hash ' . 'cd' x 32, 'a hash nobody typed stays');
    ZBC::Error::forget_typed();
    # the environment's values the tool reads: a refusal that quotes one does not repeat it
    for my $c (['ZBC_API', "ftp://$KEY", ['--genesis', $G]], ['ZBC_API', "http://$KEY.example:99999", ['--genesis', $G]],
               ['ZOOBC_GENESIS_HASH', "${KEY}zz", ['--offline']], ['ZOOBC_GENESIS_HASH', $SLIP, ['--offline']]) {
        my ($name, $value, $args) = @$c;
        my ($rc, $out, $err) = run_cli(['send-zbc', '11' x 32, $TO, '1', '--fee', '1000', @$args], env => { %ENV_CLEAN, $name => $value });
        is_deeply([$rc, index("$out$err", $KEY) >= 0 ? 1 : 0, index("$out$err", $SLIP) >= 0 ? 1 : 0], [2, 0, 0], "$name: refused, and its value is not repeated") or diag $out;
    }
};

# commands.md 3: a line of the file counts as typed. A key in any column, whole, cut short or with a wrong character, is named by
# its line and its place and not shown: by the command, and by the library's reader on its own.
subtest 'a line of a batch file repeats no key' => sub {
    my %good = ('send-zbc-batch' => "$TO,1\n", 'transfer-token-batch' => "42,$TO,1\n");
    my $dir = File::Temp::tempdir(CLEANUP => 1);
    my $runs = 0;
    for my $bad ($KEY, substr($KEY, 0, 48), $SLIP, uc $KEY) {
        for my $c (['send-zbc-batch', "$bad,2"], ['send-zbc-batch', "$TO,$bad"], ['transfer-token-batch', "42,$bad,2"], ['transfer-token-batch', "$bad,$TO,2"], ['transfer-token-batch', "42,$TO,$bad"]) {
            my ($command, $line) = @$c;
            my $text = $good{$command} . "$line\n";
            open my $f, '>', "$dir/pay.csv" or die $!; print {$f} $text; close $f;
            my ($rc, $out, $err) = run_cli([$command, '11' x 32, "$dir/pay.csv", '--genesis', $G, '--offline']);
            is($rc, 2, "$command: refused") or diag $out;
            ok(index($out, 'pay.csv line 2: ') >= 0, "$command: named by its line") or diag $out;
            ok(index(lc "$out$err", lc $bad) < 0, "$command: the tool does not repeat it");
            ZBC::Error::forget_typed();
            ok(!eval { ZBC::Builders::read_batch($command, 'pay.csv', $text); 1 }, "$command: the library's reader refuses the line");
            my $e = $@;
            ok(code_of($e) == 2 && index(lc words($e), lc $bad) < 0, "$command: the library's reader does not repeat it") or diag words($e);
            ZBC::Error::forget_typed();
            $runs++;
        }
    }
    is($runs, 20, '20 runs');
};

# commands.md 12.6: a 405 is a gateway's answer; the hint is in the JSON, and with --verbose on standard error.
subtest 'cancel at a gateway names the way out' => sub {
    my $node = StandIn->new(sub { my ($method) = @_; return $method eq 'DELETE' ? (405, '{"error": "Method Not Allowed"}') : (404, '{}'); });
    my @args = ('cancel-pending', '11' x 32, 'ab' x 32, '--genesis', 'cd' x 32, '--timestamp', '1700000000', '--api', $node->url);
    my ($rc, $out, $err) = run_cli(\@args);
    my $j = json_of($out);
    same([$rc, $j->{http_code}, $err], [6, 405, ''], 'exit 6, the status named, nothing on standard error') or diag "$out$err";
    like($j->{hint} // '', qr/\Athis address takes no cancel \(a gateway passes only GET and POST\): give the API of the node/, 'the hint is in the JSON');
    ($rc, $out, $err) = run_cli([@args, '--verbose']);
    is($rc, 6, '--verbose: exit 6');
    is($err, "Hint: this address takes no cancel (a gateway passes only GET and POST): give the API of the node that holds the transaction, --api http://<node>:8080\n", '--verbose: the hint on standard error');
    is(scalar(grep { $_->[0] eq 'DELETE' } $node->asked), 2, 'the cancel was asked each time');
    $node->close;
};

# cli-contract.md 7: a port refuses a plus sign before a number and a space around it. A number that is no number in --json-input
# is a usage error, never an internal one. The digits are 0 to 9 and a line end is a space like any other: a pattern's \d also takes
# the digits of other scripts, and its $ stands before a last line end too.
subtest 'a number is digits only' => sub {
    my @off = ('--genesis', $G, '--timestamp', '1700000000', '--offline');
    my $seed = '11' x 32;
    my @held = ('--escrow-approver', $TO, '--escrow-timeout');
    my $usage = sub { my ($name, $args, $stdin) = @_; my ($rc, $out) = run_cli($args, stdin => $stdin); is_deeply([$rc, json_of($out)->{error_class}], [2, 'usage'], $name) or diag $out; };
    my $n = 0;
    for my $args (['send-zbc', $seed, $TO, '5', '--fee', '+5'], ['send-zbc', $seed, $TO, '5', '--fee', ' 5'], ['send-zbc', $seed, $TO, '5', '--fee', '5 '], ['send-zbc', $seed, $TO, '+5'],
                  ['send-zbc', $seed, $TO, ' 5 '], ['send-zbc', $seed, $TO, '5', '+7'], ['send-zbc', $seed, $TO, '5', ' 7'], ['mint-token', $seed, '+7', '1'], ['mint-token', $seed, ' -7', '1'],
                  ['send-zbc', $seed, $TO, '5', @held, '+1800000000'], ['send-zbc', $seed, $TO, '5', @held, '1800000000', '--escrow-commission', ' 1']) {
        $usage->('a sign or a space, argument form ' . ++$n, [@$args, @off]);
    }
    my %js = (sender_privkey => $seed, recipient => $TO, amount => '5');
    my %esc = (approver => $TO, timeout => 1800000000);
    $n = 0;
    for my $more ({ fee => '+5' }, { fee => ' 5' }, { amount => ' 5' }, { amount => '+5' }, { timestamp => '+1700000000' }, { escrow => { %esc, timeout => '+1800000000' } },
                  { escrow => { %esc, timeout => ' 1800000000' } }, { escrow => { %esc, commission => '7 ' } }, { escrow => { %esc, commission => '' } }, { escrow => { %esc, timeout => 'ONE_E_NINE' } }) {
        (my $stdin = $JSON->encode({ %js, %$more })) =~ s/"ONE_E_NINE"/1e9/;   # a number with an exponent is no whole number
        $usage->('a sign or a space, --json-input form ' . ++$n, ['send-zbc', '--json-input', @off], $stdin);
    }
    my $refused = 0;
    for my $form ("\x{0661}\x{0662}", "\x{ff11}\x{ff12}", "7\n", "\n7", "7\r") {
        my $shown = $JSON->encode([$form]);
        my @runs = ([['send-zbc', $seed, $TO, $form]], [['send-zbc', $seed, $TO, '5', '--fee', $form]], [['send-zbc', $seed, $TO, '5', $form]],
                    [['send-zbc', $seed, $TO, '5', '--timeout', $form]], [['send-zbc', $seed, $TO, '5', @held, $form]],
                    [['send-zbc', $seed, $TO, '5', @held, '1800000000', '--escrow-commission', $form]], [['mint-token', $seed, $form, '1']],
                    [['mint-token', $seed, '7', $form]], [['set-split-policy', $seed, "$TO=$form"]]);
        push @runs, [['send-zbc', '--json-input'], $JSON->encode({ %js, %$_ })]
            for { fee => $form }, { amount => $form }, { timestamp => $form }, { escrow => { %esc, timeout => $form } }, { escrow => { %esc, commission => $form } };
        for my $r (@runs) {
            $usage->("$shown in place " . (1 + $refused % 14) . " of 14", [@{ $r->[0] }, @off], $r->[1]);
            $refused++;
        }
        $usage->("$shown as --timestamp", ['send-zbc', $seed, $TO, '5', '--timestamp', $form, '--genesis', $G, '--offline']);
    }
    is($refused, 70, '70 runs');
    for my $form ("\x{0661}\x{0662}", "\x{ff11}\x{ff12}") {   # a line of a batch
        ok(!eval { ZBC::Builders::read_batch('send-zbc-batch', 'pay.csv', bytes_of("$TO,$form\n")); 1 }, 'a line of a batch: ' . $JSON->encode([$form]));
        is(code_of($@), 2, 'a usage error');
    }
    # the same of a key: 63 hex characters and a line end are no 64
    $usage->('a key that ends in a line end', ['send-zbc', $_, $TO, '5', @off]) for 'ab' x 31 . "a\n", 'ab' x 31 . "\na";
    for my $c ([['send-zbc', $seed, $TO, '5', '7']], [['mint-token', $seed, '-7', '1', '--fee', '0']],
               [['send-zbc', '--json-input'], $JSON->encode({ %js, fee => '7', escrow => { %esc, timeout => '1800000000', commission => 0 } })]) {
        my ($rc, $out) = run_cli([@{ $c->[0] }, @off], stdin => $c->[1]);
        is($rc, 0, "a number in digits is taken: @{ $c->[0] }[0, 1]") or diag $out;
    }
};

# api.md: an answer is read up to 4 MiB; a longer one is an error of its own, exit 3, whatever the route and the status.
subtest 'an answer of a node is read up to 4 MiB' => sub {
    is(ANSWER_LIMIT, 4 * 1024 * 1024, 'the limit');
    my %sizes = ('/exact/api/v1/node/info' => [200, ANSWER_LIMIT], '/long/api/v1/node/info' => [200, ANSWER_LIMIT + 1], '/refusal/api/v1/node/info' => [500, ANSWER_LIMIT + 1],
                 '/long/api/v1/blockchain/estimate-fee' => [200, ANSWER_LIMIT + 1]);
    my $node = StandIn->new(sub {
        my ($method, $path) = @_;
        $path =~ s/\?.*\z//s;
        my ($status, $size) = @{ $sizes{$path} // [404, 2] };
        return ($status, $size > length $INFO ? $INFO . ' ' x ($size - length $INFO) : '{}');
    });
    my $url = $node->url;
    is(to_hex(eval { ZBC::Client->new("$url/exact")->signing_rule->genesis_hash } // ''), $G, '4 MiB exactly is read') or diag words($@);
    for my $prefix ('/long', '/refusal') {
        ok(!eval { ZBC::Client->new($url . $prefix)->signing_rule; 1 }, "$prefix: one byte more is no answer");
        my $e = $@;
        is(code_of($e), 3, "$prefix: exit 3");
        like(words($e), qr/longer than 4 MiB/, "$prefix: in these words");
        my ($rc, $out) = run_cli(['send-zbc', '11' x 32, $TO, '5', '--fee', '1000', '--api', $url . $prefix]);
        my $j = json_of($out);
        same([$rc, $j->{exit_code}, $j->{error_class}], [3, 3, 'node_unreachable'], "$prefix: the tool exits 3") or diag $out;
        like($j->{error} // '', qr/longer than 4 MiB/, "$prefix: the tool says why");
    }
    ok(!defined ZBC::Client->new("$url/long")->estimate_fee(type => 1, body_length => 8, message_length => 0), 'a price too long is no answer: the default fee');
    $node->close;
    # --timeout bounds each wait on the node, not the whole call: the help says so
    my ($rc, $out) = run_cli(['send-zbc', '--help']);
    like($out, qr/Bound for each wait on the node/, 'the help: each wait');
    unlike($out, qr/Bound for each HTTP call/, 'the help: not the whole call');
};

# api.md: an answer that ends before the length its header names was not received: exit 3, whatever part of it arrived and
# whether that part can be read as JSON. For the chain: nothing is signed. For the price: no answer. For a submission: unknown.
subtest 'an answer cut short is no answer' => sub {
    my ($price, $taken) = ('{"minimum_fee": 5200000}', '{"status": "staging"}');
    my $node = StandIn->new(sub {
        my ($method, $path) = @_;
        $path =~ s/\?.*\z//s;
        my ($cut, $route) = $path =~ m{\A/([^/]*)/(.*)\z};
        return (204, '', 40) if $cut eq 'empty204';   # an answer that has no body by its status: a length in its header names nothing that is owed
        my %answers = ('api/v1/node/info' => [200, $INFO, $cut eq 'cutinfo'], 'api/v1/blockchain/estimate-fee' => [200, $price, $cut eq 'cutprice'],
                       'api/v1/transactions' => [$cut eq 'cut500' ? 500 : 200, $taken, $cut eq 'cutpost' || $cut eq 'cut500']);
        my ($status, $data, $short) = @{ $answers{$route} // [404, '{}', 0] };
        return ($status, $data, $short ? 40 : 0);   # then the connection closes: 40 bytes never come
    });
    my $url = $node->url;
    my @size = (type => 1, body_length => 8, message_length => 0);
    is(to_hex(eval { ZBC::Client->new("$url/whole")->signing_rule->genesis_hash } // ''), $G, 'whole: the chain is named');
    is(ZBC::Client->new("$url/whole")->estimate_fee(@size), '5200000', 'whole: the price is named');
    ok(!eval { ZBC::Client->new("$url/cutinfo")->signing_rule; 1 }, 'node/info cut short names no chain');
    is(code_of($@), 3, 'exit 3');
    ok(!defined ZBC::Client->new("$url/cutprice")->estimate_fee(@size), 'a price cut short is no answer: the default fee');
    for my $cut ('cutpost', 'cut500') {
        ok(!eval { ZBC::Client->new("$url/$cut")->submit({}); 1 }, "$cut: a submission's answer cut short is no answer");
        my $e = $@;
        is_deeply([code_of($e), ref $e && $e->can('extra') ? $e->extra->{outcome} // 'unknown' : 'no error object'], [3, 'unknown'], "$cut: exit 3, outcome unknown");
    }
    is_deeply([eval { ZBC::Client->new("$url/empty204")->submit({}) }], [204, ''], 'a 204 owes no body') or diag words($@);
    $node->forget;
    my @pay = ('send-zbc', '11' x 32, $TO, '5');
    my ($rc, $out, $err) = run_cli([@pay, '--fee', '1000', '--api', "$url/cutinfo"]);
    is_deeply([$rc, json_of($out)->{error_class}, scalar(() = $node->posted)], [3, 'node_unreachable', 0], 'the tool: nothing is signed for a chain cut short') or diag $out;
    ($rc, $out, $err) = run_cli([@pay, '--api', "$url/cutprice", '--genesis', $G, '--timestamp', '1700000000']);
    my @posted = $node->posted;
    same([$rc, @posted ? $posted[-1]{fee} : 'nothing was posted'], [6, 5000000], 'the tool: the default fee (this stand-in names no hash, so exit 6)') or diag $out;
    unlike($err, qr/the node names/, 'and no price is said to be the node\'s');
    for my $cut ('cutpost', 'cut500') {
        ($rc, $out, $err) = run_cli([@pay, '--fee', '1000', '--api', "$url/$cut"]);
        my $j = json_of($out);
        is_deeply([$rc, @$j{qw(error_class outcome)}], [3, 'node_unreachable', 'unknown'], "the tool, $cut: exit 3, outcome unknown") or diag $out;
    }
    $node->close;
};

# api.md: NaN, Infinity and -Infinity are no JSON, and neither are bytes that are no UTF-8 or half of a surrogate pair. A body that holds one is read as a
# body that is no JSON at all, whatever else stands in it: it names no chain and no price, refuses nothing and accepts nothing.
subtest 'an answer that is no JSON is no answer of a node' => sub {
    my $info = '{"signing_version": 2, "genesis_hash": "' . $G . '"';
    my %odd = (nan => '"x": NaN', inf => '"x": Infinity', ninf => '"x": -Infinity', utf8 => qq("x": "\xff\xfe"), half => '"x": "\ud800"', twice => '"x": "\ud800", "x": 1', whole => '"x": 1');
    my $node = StandIn->new(sub {
        my ($method, $path, $body) = @_;
        $path =~ s/\?.*\z//s;
        my ($where, $how, $route) = $path =~ m{\A/([^/]*)/([^/]*)/(.*)\z};
        my %answers = ('api/v1/node/info' => [200, $info], 'api/v1/blockchain/estimate-fee' => [200, '{"minimum_fee": 5200000'], 'api/v1/transactions' => [400, '{"error": "insufficient balance"']);
        my ($status, $text) = @{ $answers{ $route // '' } // [404, '{"error": "not found"'] };
        ($status, $text) = (200, '{"status": "staging", "transaction_hash": "' . hash_of($JSON->decode($body)) . '"') if $method eq 'POST' && $where eq 'post200';
        my %place = ('api/v1/node/info' => 'info', 'api/v1/blockchain/estimate-fee' => 'price');
        my $mine = $where eq ($place{ $route // '' } // ($method eq 'POST' ? $where : ''));
        return ($status, "$text, " . $odd{ $mine ? $how : 'whole' } . '}');
    });
    my $url = $node->url;
    my @pay = ('send-zbc', '11' x 32, $TO, '5', '--timestamp', '1700000000');
    my @known = ('--genesis', $G);
    my @size = (type => 1, body_length => 8, message_length => 0);
    is(to_hex(eval { ZBC::Client->new("$url/info/whole")->signing_rule->genesis_hash } // ''), $G, 'whole: the chain is named');
    is(ZBC::Client->new("$url/price/whole")->estimate_fee(@size), '5200000', 'whole: the price is named');
    is((run_cli([@pay, '--fee', '1000', '--api', "$url/post200/whole", @known]))[0], 0, 'whole: a submission is accepted');
    is((run_cli([@pay, '--fee', '1000', '--api', "$url/post400/whole", @known]))[0], 4, "whole: a node's refusal (insufficient balance)");
    my $taken = 0;
    for my $how (qw(nan inf ninf utf8 half twice)) {
        $node->forget;
        ok(!eval { ZBC::Client->new("$url/info/$how")->signing_rule; 1 }, "$how in node/info: names no chain");   # nothing is signed for it
        is(code_of($@), 3, "$how in node/info: exit 3");
        my ($rc, $out, $err) = run_cli([@pay, '--fee', '1000', '--api', "$url/info/$how"]);
        is_deeply([$rc, scalar(() = $node->posted)], [3, 0], "$how in node/info: the tool exits 3 and sends nothing") or diag $out;
        ok(!defined ZBC::Client->new("$url/price/$how")->estimate_fee(@size), "$how in the price: no answer");
        ($rc, $out, $err) = run_cli([@pay, '--api', "$url/price/$how", @known]);
        my @posted = $node->posted;
        same([@posted ? $posted[-1]{fee} : 'nothing was posted', $err =~ /the node names/ ? 1 : 0], [5000000, 0], "$how in the price: the default fee is paid") or diag $out;
        ($rc, $out, $err) = run_cli([@pay, '--fee', '1000', '--api', "$url/post400/$how", @known]);   # a 400: in no node's words, so no refusal
        my $j = json_of($out);
        is_deeply([$rc, @$j{qw(error_class outcome)}], [3, 'node_unreachable', 'unknown'], "$how in a 400: no refusal of a node") or diag $out;
        ($rc, $out, $err) = run_cli([@pay, '--fee', '1000', '--api', "$url/post200/$how", @known]);   # a 200 with the hash: names no transaction
        $j = json_of($out);
        is_deeply([$rc, @$j{qw(error_class outcome)}], [6, 'rejected', 'unknown'], "$how in a 200 with the right hash: names no transaction") or diag $out;
        $taken++;
    }
    is($taken, 6, 'six forms');
    $node->close;
};

# cli-contract.md 2: the node's URL is read by one rule, the C++ tools' own. Another scheme is refused before anything is asked:
# a URL library that opens files would read a folder as a node's answer.
subtest 'the node URL is http or https and nothing else' => sub {
    for my $c (['http://localhost:8080', 'http://localhost:8080'], ['https://Node.Example.org/', 'https://node.example.org'], ['HTTP://h:80/prefix/', 'http://h:80/prefix'],
               ['node.example.org:8080', 'http://node.example.org:8080'], ['nonsense', 'http://nonsense'], ['http://[::1]:8080/a', 'http://[::1]:8080/a'],
               ['http://h:00080', 'http://h:80'], ['http://h/a/b//', 'http://h/a/b']) {
        is_deeply([node_url($c->[0])], [$c->[1], ''], "read: $c->[0]");
    }
    for my $c (['ftp://h', 'is neither http:// nor https://'], ['file:///var/lib/node', 'is neither http:// nor https://'], ['http://', 'names no host'], ['', 'names no host'],
               ['//h', 'names no host'], ['http://:80', 'names no host'], ['http://h:0', 'a port that is not a number'], ['http://h:65536', 'a port that is not a number'],
               ['http://h:', 'a port that is not a number'], ['http://h:8o', 'a port that is not a number'], [bytes_of("http://h:\x{0668}\x{0660}"), 'a port that is not a number'],
               ['http://u:p@h', 'its host part holds'], ['http://h/a?b', 'its path holds'], ['http://h/a#b', 'its path holds'], ['http://h/a b', 'its path holds'],
               ['http://h\\x', 'its host part holds'], ["http://h/a\n", 'its path holds'], ['http://[::1', 'does not close it'], ['http://[::1]x', 'that is not a port'],
               ['http://[::g]', 'a malformed IPv6 address'], ['http://a:1:2', 'more than one \':\'']) {
        my ($url, $why) = @$c;
        my ($asked, $refused) = node_url($url);
        my $shown = $JSON->encode([$url]);
        is_deeply([$asked, index($refused, "the node URL $url ") == 0 ? 1 : 0, index($refused, $why) >= 0 ? 1 : 0], ['', 1, 1], "refused: $shown") or diag $refused;
        ok(!eval { ZBC::Client->new($url)->node_info; 1 }, "the library makes no request for $shown");
        is(code_of($@), 2, "a usage error: $shown");
    }
    my @pay = ('send-zbc', '11' x 32, $TO, '5', '--fee', '1000');
    my $folder = File::Temp::tempdir(CLEANUP => 1);   # a folder that answers like a node, for a library that opens files
    mkdir "$folder/$_" or die $! for 'api', 'api/v1', 'api/v1/node';
    open my $f, '>', "$folder/api/v1/node/info" or die $!; print {$f} $INFO; close $f;
    ok(!eval { ZBC::Client->new("file://$folder")->signing_rule; 1 }, 'file://: the library reads no folder as a node');
    is(code_of($@), 2, 'file://: a usage error');
    my ($rc, $out) = run_cli([@pay, '--api', "file://$folder"]);
    is_deeply([$rc, json_of($out)->{error_class}], [2, 'usage'], 'file://: the tool refuses it') or diag $out;
    like(json_of($out)->{error} // '', qr{is neither http:// nor https://}, 'file://: in these words');
    my $node = StandIn->new(sub { my ($method, $path) = @_; return (200, $path eq '/prefix/api/v1/node/info' ? $INFO : '{}'); });
    my $port = $node->port;
    # a text without a scheme is a host, asked over http; the path is the API's prefix
    for my $url ("127.0.0.1:$port/prefix", "HTTP://127.0.0.1:$port/prefix/", "http://127.0.0.1:$port/prefix") {
        (my $shown = $url) =~ s/$port/<port>/;
        is(to_hex(eval { ZBC::Client->new($url)->signing_rule->genesis_hash } // ''), $G, "asked over http with the prefix: $shown") or diag words($@);
    }
    $node->close;
};

# A node that holds one open voucher under the claim key of the seed 11..11 behind each prefix /v<i>, and takes every submission.
# A case: [create_tx_id, claim_declare_fee] as each stands in the node's JSON; undef = the answer has no such field.
my $CLAIM_SEED = '11' x 32;
sub voucher_node {
    my (@cases) = @_;
    my $claim_key = to_hex(key_pair($CLAIM_SEED)->public_key);
    return StandIn->new(sub {
        my ($method, $path, $body) = @_;
        my ($i, $route) = $path =~ m{\A/v([0-9]+)(/[^?]*)};
        return (404, '{"error": "not found"}') unless defined $i && $i < @cases;
        return (200, $JSON->encode({ status => 'staging', transaction_hash => hash_of($JSON->decode($body)) })) if $method eq 'POST' && $route eq '/api/v1/transactions';
        return (404, '{"error": "not found"}') unless $route eq "/api/v1/vouchers/$claim_key";
        my ($id, $fee) = @{ $cases[$i] };
        return (200, sprintf '{"vouchers": [{%s"claim_key": "%s", "amount": 10000000, "status": "open", "blocks_left": 100, "claimable": true, "claim_yield": 9000000%s}]}',
                             defined $id ? qq("create_tx_id": $id, ) : '', $claim_key, defined $fee ? qq(, "claim_declare_fee": $fee) : '');
    });
}
# (exit code, the answer, what was posted) of voucher-claim against the voucher behind /v<i>.
sub claim_voucher {
    my ($node, $i, @more) = @_;
    $node->forget;
    my ($rc, $out) = run_cli(['voucher-claim', '@env', $TO, '--genesis', $G, '--timestamp', '1700000000', '--api', $node->url . "/v$i", @more],
                             env => { %ENV_CLEAN, ZBC_VOUCHER => 'ZBCV1:' . uc(substr $G, 0, 8) . ":$CLAIM_SEED" });
    return ($rc, json_of($out), [$node->posted]);
}

# commands.md 4.2: the node gives create_tx_id as a text, and an id is 8 bytes of a hash read with a sign: nine of ten have 19
# digits. The id is signed as it stands. The fee is a JSON whole number, up to the most a fee can be.
subtest 'voucher-claim signs an id of 19 digits that the node gives as a text' => sub {
    my @ids = qw(5427962248764179018 -5427962248764179018 9223372036854775807 -9223372036854775808 542796224876417901 -5 0);
    my @fees = qw(1000000000000000000 9223372036854775807);
    my $bytes = sub { my $n = "$_[0]"; return to_hex(pack 'q<', $n); };   # of a copy: the id itself stays a text
    my $node = voucher_node((map { [qq("$_"), '2500000'] } @ids), (map { ['"-5"', $_] } @fees));
    for my $i (0 .. $#ids) {
        my ($rc, $j, $posted) = claim_voucher($node, $i);
        same([$rc, $j->{create_tx_id}, [map { $_->{transaction_body_bytes} } @$posted]], [0, "$ids[$i]", [$bytes->($ids[$i])]], "the id \"$ids[$i]\" is claimed") or diag $j->{error};
    }
    my ($rc, $j, $posted) = claim_voucher($node, 0, '--create-tx-id', $ids[0]);
    same([$rc, $j->{create_tx_id}, scalar @$posted], [0, "$ids[0]", 1], 'and when --create-tx-id names it') or diag $j->{error};
    for my $i (0 .. $#fees) {
        my ($rc, $j, $posted) = claim_voucher($node, @ids + $i);
        is($JSON->encode([$rc, map { $_->{fee} } @$posted]), "[0,$fees[$i]]", "the fee $fees[$i] is paid") or diag $j->{error};
    }
    $node->close;
};

# The guide: nothing is guessed where a node cannot be read. A create_tx_id or a claim fee that is no whole number of its range
# is not 0, not 1 and not cut to fit: the command stops before anything is signed. No fee named at all is no answer either.
subtest 'voucher-claim signs no id and no fee that it could not read' => sub {
    my @ids = (undef, '7', '5427962248764179018', 'null', '""', '[]', '{}', 'false', 'true', '1.5', '7.0', '1e3', '"9223372036854775808"', '9223372036854775808', '18446744073709551615',
               '18446744073709551616', '-9223372036854775809', '"-9223372036854775809"', '" 7"', '"7 "', '"+7"', '"7\n"', '"0x7"', '"seven"');
    my @fees = (undef, '"5"', '"0"', '1.0', '1e3', '9223372036854775808', '18446744073709551615', 'null', '""', '[]', '{}', 'false', 'true', '-1', '"-1"', '"-0"', '2.5', '18446744073709551616', '"18446744073709551616"', '" 5"', '"+5"');
    my $node = voucher_node((map { [$_, '2500000'] } @ids), (map { ['"-5"', $_] } @fees), ['"-5"', '0'], ['"0"', '0']);
    my $stopped = sub {
        my ($i, $name, @more) = @_;
        my ($rc, $j, $posted) = claim_voucher($node, $i, @more);
        same([$rc, @$j{qw(error_class error)}, scalar @$posted, scalar grep { $_->[0] eq 'GET' } $node->asked],
             [1, 'internal', "the node's answer about the voucher is not the expected JSON", 0, 1], $name) or diag $JSON->encode($j);
    };
    $stopped->($_, 'a create_tx_id that is ' . ($ids[$_] // 'not there') . ': nothing is signed') for 0 .. $#ids;
    $stopped->(@ids + $_, "a claim fee that is " . ($fees[$_] // 'not there') . ": nothing is signed") for 0 .. $#fees;
    # a fee that was typed is paid: the node's is not read
    my ($rc, $j, $posted) = claim_voucher($node, scalar(@ids), '--fee', '7');
    same([$rc, map { $_->{fee} } @$posted], [0, 7], 'a typed fee is paid whatever the node names');
    my $at = @ids + @fees;
    for my $case ([$at, 'the fee 0', '-5'], [$at + 1, 'the id "0" and the fee 0', '0']) {
        my ($i, $name, $id) = @$case;
        ($rc, $j, $posted) = claim_voucher($node, $i);
        same([$rc, $j->{create_tx_id}, map { $_->{fee} } @$posted], [0, $id, 0], $name) or diag $JSON->encode($j);
    }
    $node->close;
};

# api.md 2a: a 5xx is an answer, and after it the outcome is unknown. HTTP::Tiny reports its own failure (no connection, a wait
# that ran out) with the status 599, which a server can send too: an answer 599 is read as an answer, whatever its body says,
# and never as "no node received it", after which the user would sign anew.
subtest 'an answer HTTP 599 is an answer, not the library\'s own failure' => sub {
    my @words = ('Could not connect', 'timed out', 'Timed out while waiting for socket to become ready for reading', 'exceeds the maximum allowed', 'SSL connection failed', 'must be installed');
    my $node = StandIn->new(sub {
        my ($method, $path) = @_;
        my ($i, $route) = $path =~ m{\A/v([0-9]+)(/[^?]*)};
        return (599, $JSON->encode({ error => $words[$i] })) if $method eq 'POST' || $route eq '/api/v1/node/info';
        return (404, '{}');
    });
    my @pay = ('send-zbc', '11' x 32, $TO, '5', '--fee', '1000', '--timestamp', '1700000000');
    for my $i (0 .. $#words) {
        $node->forget;
        my ($rc, $out) = run_cli([@pay, '--genesis', $G, '--api', $node->url . "/v$i"]);
        my $j = json_of($out);
        same([$rc, @$j{qw(error_class outcome http_code error)}, scalar $node->posted], [9, 'node_busy', 'unknown', 599, $words[$i], 1], "a submission answered 599 \"$words[$i]\": unknown") or diag $out;
        ($rc, $out) = run_cli([@pay, '--api', $node->url . "/v$i"]);
        $j = json_of($out);
        same([$rc, @$j{qw(error_class http_code)}], [9, 'node_busy', 599], "node/info answered 599 \"$words[$i]\": an answer of a busy node") or diag $out;
        like($j->{error} // '', qr{\Acannot read /api/v1/node/info from \S+ \(HTTP 599\) }, 'and the words name the status');
        my ($status, $answer) = eval { ZBC::Client->new($node->url . "/v$i")->submit({ fee => 1 }) };
        same([$status, ref $answer eq 'HASH' ? $answer->{error} : $answer], [599, $words[$i]], 'the library hands the answer on') or diag words($@);
    }
    my $port = $node->port;
    $node->close;
    # the library's own failure stays what it was: nobody listens there, so no node received it
    my ($rc, $out) = run_cli([@pay, '--genesis', $G, '--api', "http://127.0.0.1:$port"]);
    my $j = json_of($out);
    same([$rc, @$j{qw(error_class outcome)}, exists $j->{http_code} ? 1 : 0], [3, 'node_unreachable', 'not_sent', 0], 'no connection: not sent, and no status is named') or diag $out;
};

# api.md: the chain to sign for, the price and the acceptance of a submission are a node's answers, so over https they are taken
# only from a server whose certificate was checked. HTTP::Tiny before 0.083 (Perl before 5.38) checks none unless told to; newer
# ones keep that old default behind PERL_HTTP_TINY_SSL_INSECURE_BY_DEFAULT. The client says it, whatever the default.
subtest 'https is asked only of a server whose certificate was checked' => sub {
    local $ENV{PERL_HTTP_TINY_SSL_INSECURE_BY_DEFAULT} = 1;
    ok(ZBC::Client->new('https://localhost')->_http->{verify_SSL}, 'the certificate is checked whatever the default of this HTTP::Tiny');
    SKIP: {
        skip 'IO::Socket::SSL is not installed: no https server can stand in here', 4 unless eval { require IO::Socket::SSL; require IO::Socket::SSL::Utils; 1 };
        my ($cert, $key) = IO::Socket::SSL::Utils::CERT_create(subject => { commonName => 'localhost' }, subjectAltNames => [[IP => '127.0.0.1']]);   # signed by nobody
        my $answer = sub {
            my ($method, $path, $body) = @_;
            return (200, $JSON->encode({ status => 'staging', transaction_hash => hash_of($JSON->decode($body)) })) if $method eq 'POST';
            return $path eq '/api/v1/node/info' ? (200, $INFO) : (404, '{}');
        };
        my @pay = ('send-zbc', '11' x 32, $TO, '5', '--fee', '1000', '--timestamp', '1700000000');
        my $node = StandIn->new($answer, cert => $cert, key => $key);
        like($node->url, qr{\Ahttps://}, 'the stand-in speaks https, with a certificate nobody signed');
        my ($rc, $out) = run_cli([@pay, '--api', $node->url]);
        my $j = json_of($out);
        same([$rc, $j->{error_class}, scalar $node->asked], [3, 'node_unreachable', 0], 'its node/info names no chain to sign for: nothing is signed, nothing sent') or diag $out;
        ($rc, $out) = run_cli([@pay, '--genesis', $G, '--api', $node->url]);
        $j = json_of($out);
        same([$rc, $j->{outcome}, scalar $node->asked], [3, 'not_sent', 0], 'a submission is not handed to it') or diag $out;
        $node->close;
        # and a certificate that an authority this machine knows has signed is taken: the check refuses no honest server
        my ($ca, $ca_key) = IO::Socket::SSL::Utils::CERT_create(CA => 1, subject => { commonName => 'a test authority' });
        ($cert, $key) = IO::Socket::SSL::Utils::CERT_create(issuer_cert => $ca, issuer_key => $ca_key, subject => { commonName => 'localhost' }, subjectAltNames => [[IP => '127.0.0.1']]);
        my $known = File::Temp->new;
        print {$known} IO::Socket::SSL::Utils::PEM_cert2string($ca); $known->flush;
        local $ENV{SSL_CERT_FILE} = $known->filename;
        IO::Socket::SSL::default_ca('');   # HTTP::Tiny 0.089 and later asks it, and it looks once in a process: a zbc-cli is a process of its own
        $node = StandIn->new($answer, cert => $cert, key => $key);
        ($rc, $out) = run_cli([@pay, '--api', $node->url]);
        same([$rc, scalar $node->posted], [0, 1], 'a server with a certificate of a known authority is asked and takes the submission') or diag $out;
        $node->close;
    }
};

# Trap 9 of large integers: a whole number leaves the tool as the digits it has. Perl's own arithmetic turns one that fits no 64
# bits into a float (1.84467440737096e+19), in a number read from a node, in a sum, in a product; none of those is printed, and
# a fee above 2^63 - 1 is never signed.
subtest 'a whole number is never a float' => sub {
    my $wide = '{"a": 18446744073709551616, "b": "18446744073709551616", "c": [-9223372036854775809, 18446744073709551615, -9223372036854775808, 99999999999999999999],'
             . ' "d": "x 18446744073709551616 \" 18446744073709551617", "e": {"18446744073709551616": 1180591620717411303424}}';
    my $j = ZBC::Client::json_decode($wide);
    same([ZBC::Client::json_text($j->{b}), ZBC::Client::json_text($j->{a}), ZBC::Client::json_uint($j->{a}), ZBC::Client::json_uint($j->{c}[1])], [1, 0, undef, '18446744073709551615'],
         'a number beyond 64 bits is no whole number of 64 bits, and the largest of those still is one');
    is(ZBC::Client::json_line($j->{c}), '[-9223372036854775809, 18446744073709551615, -9223372036854775808, 99999999999999999999]', 'a number beyond 64 bits keeps its digits');
    is(ZBC::Client::json_line([@$j{qw(a b d)}, $j->{e}{'18446744073709551616'}]),
       '[18446744073709551616, "18446744073709551616", "x 18446744073709551616 \" 18446744073709551617", 1180591620717411303424]', 'and a text that holds such digits stays the text');
    for my $bad ('{"a": "x 18446744073709551616}', '[18446744073709551616', '{"a": 018446744073709551616}', '["a" 18446744073709551616]', '18446744073709551616"') {
        ok(!defined eval { ZBC::Client::json_decode($bad) }, "no JSON stays no JSON: $bad");
    }
    my $node = StandIn->new(sub {
        my ($method, $path, $body) = @_;
        return (200, $JSON->encode({ status => 'staging', transaction_hash => hash_of($JSON->decode($body)) })) if $method eq 'POST';
        return (200, '{"giver": "00000000' . 'd0' x 32 . '", "can_reply": true, "left": ' . ($1 == 42 ? '9223372036854775807' : '18446744073709551616')
                     . ', "replies_left": 1000000000000000000, "reply_minimum_fee": 2600000}') if $path =~ m{\A/api/v1/allowances/(42|43)\?};
        return (404, '{}');
    });
    my ($rc, $out) = run_cli(['allowance-reply', '11' x 32, '42', '--genesis', $G, '--timestamp', '1700000000', '--api', $node->url]);
    is($rc, 0, 'allowance-reply, the largest allowance') or diag $out;
    like($out, qr/"left": 9223372036854775807,/, 'what is left is printed in its digits');
    like($out, qr/"replies_left": 1000000000000000000,/, 'and so are the replies left');
    ($rc, $out) = run_cli(['allowance-reply', '11' x 32, '43', '--genesis', $G, '--timestamp', '1700000000', '--api', $node->url]);
    same([$rc, json_of($out)->{error}], [1, "the node's answer about the allowance is not the expected JSON"], 'an allowance beyond 64 bits is no answer') or diag $out;
    $node->close;
    my $dir = File::Temp::tempdir(CLEANUP => 1);
    my $batch = sub {
        my ($amount, $fee) = @_;
        open my $f, '>', "$dir/p" or die $!; print {$f} "$TO,$amount\n" x 3; close $f;
        return run_cli(['send-zbc-batch', '11' x 32, "$dir/p", '--fee', $fee, '--genesis', $G, '--timestamp', '1700000000', '--offline']);
    };
    ($rc, $out) = $batch->(1, '9223372036854775807');
    same([$rc, json_of($out)->{error_class}], [2, 'usage'], 'a batch whose fee for three lines is more than a fee can be is refused') or diag $out;
    unlike($out, qr/transaction_bytes|signature/, 'and nothing is signed');
    is(json_of($out)->{error}, '--fee 9223372036854775807 for each of the 3 lines of a transaction is more than 9223372036854775807, the most a fee can be: nothing was signed', 'in these words');
    ($rc, $out) = $batch->(1, '3074457345618258603');
    is($rc, 2, 'one line fewer would hold it: 2^63 + 1 is refused') or diag $out;
    ($rc, $out) = $batch->(1, '3074457345618258602');
    like($out, qr/"fee": 9223372036854775806,/, 'the largest fee three lines can have is signed and printed in its digits') or diag $out;
    like(json_of($out)->{transactions}[0]{transaction_bytes} // '', qr/02000000feffffffffffff7f89000000/, 'and those are the bytes signed');
    ($rc, $out) = $batch->('9223372036854775807', 5);
    is($rc, 0, 'a batch whose amounts add up beyond 64 bits') or diag $out;
    unlike($out, qr/total_amount/, 'has no total: each line pays what it says');
    ($rc, $out) = $batch->('3074457345618258602', 5);
    like($out, qr/"total_amount": 9223372036854775806,/, 'a total that 64 bits hold is printed in its digits') or diag $out;
    ($rc, $out) = run_cli(['send-zbc', '11' x 32, $TO, '0000000000000000000000005', '--genesis', $G, '--timestamp', '1700000000', '--offline']);
    like($out, qr/"amount": 5,/, 'an amount typed with zeros before it is echoed as the number it is') or diag $out;
    ($rc, $out) = run_cli(['approve-escrow', '11' x 32, '0', 'ab' x 32, '--fee', '00000000000000000000007', '--genesis', $G, '--timestamp', '1700000000', '--offline']);
    like($out, qr/"fee": 7,/, 'and so is a fee') or diag $out;
    ($rc, $out) = run_cli(['send-zbc', '--json-input', '--genesis', $G, '--offline'], env => { %ENV_CLEAN, ZBC_KEY => '11' x 32 }, stdin => qq({"recipient": "$TO", "amount": 18446744073709551616}));
    same([$rc, json_of($out)->{error}], [2, 'amount must be a whole number or a text (in quotes), got: 18446744073709551616'], 'an amount of 2^64 in --json-input is refused, in its digits') or diag $out;
    unlike($out, qr/e\+/, 'and no float is in the refusal');
};

# ---- what a caller says is signed as it was said, or refused (cli-contract.md 1, commands.md 1 and 3) ----

# api.md 1: one reader for every JSON a tool takes. The kinds stay apart, and what is no JSON is none whatever member it stands in.
subtest 'one reader for every JSON text' => sub {
    my %order;
    my $j = json_decode(' {"b": 7, "a": "7", "b": -0, "c": [true, null, 7.0, 1e3], "d": "\u0063\ud83d\ude00\/\n", "e": 18446744073709551616} ', \%order);
    same([json_int($j->{b}), json_int($j->{a}), json_text($j->{a}), (map { json_int($_) } @{ $j->{c} }), json_int($j->{e})], ['0', undef, 1, undef, undef, undef, undef, undef],
         'a text, true, a fraction, an exponent and a number beyond 64 bits are no whole number; of two members the last counts');
    is(to_hex($j->{d}), '63f09f98802f0a', 'escapes are the characters they stand for, in UTF-8');
    is_deeply($order{ Scalar::Util::refaddr($j) }, [qw(b a c d e)], 'the names in the order of the document');
    for my $bad ('', '{', '{}x', '{a:1}', '{"a":1,}', '[1,]', '01', '+1', '1.', '.5', 'NaN', '-Infinity', "\"a\nb\"", '"\x"', '"\u12"', '"abc', "'a'", '{"a" 1}', '{1:1}', "\xef\xbb\xbf{}",
                 '"\ud800"', '"\udc00"', '"\ud800x\udc00"', '"\ud800\ud800"', '{"\ud800":1}', '{"a":"\ud800","a":1}', "\"\xff\"", "\"\xed\xa0\x80\"", "\"\xc0\x80\"", "\"\xf4\x90\x80\x80\"") {
        ok(!defined eval { json_decode($bad) }, 'no JSON: ' . to_hex($bad));
    }
    is(length json_decode('"' . '\n' x 100000 . '"'), 100000, 'a text of 100000 escapes is read whole');
};

# What is nested deeply is JSON all the same: Perl's own warning of a deep recursion is not the tool's, and an answer to a submission
# is reported at every depth that is read.
subtest 'JSON nested deeply' => sub {
    my $deep = sub { return '[' x $_[0] . ']' x $_[0]; };
    my @warned;
    local $SIG{__WARN__} = sub { push @warned, $_[0]; };
    my ($rc, $out, $err) = run_cli(['send-zbc', '--json-input', '--genesis', $G, '--offline'], stdin => qq({"sender_privkey": "$KEY", "recipient": "$TO", "amount": 5, "escrow": ) . $deep->(150) . '}');
    is_deeply([$rc, $err, json_of($out)->{error}], [2, '', 'escrow must be an object with approver, commission, timeout and instruction, got: a list'], 'in --json-input');
    my $node = StandIn->new(sub {
        my ($method, $path, $body) = @_;
        my ($status, $levels) = $path =~ m{\A/([0-9]+)/([0-9]+)/};
        my $x = ', "x": ' . $deep->($levels) . '}';
        return (200, substr($INFO, 0, -1) . $x) if $path =~ m{/node/info\z};
        return ($status, '{"error": "insufficient balance", "transaction_hash": "' . hash_of($JSON->decode($body)) . "\"$x") if $method eq 'POST';
        return (200, "{\"accepted\": true$x");
    });
    for my $levels (150, 512) {
        for my $c ([200, 0], [400, 4]) {
            ($rc, $out, $err) = run_cli(['send-zbc', $KEY, $TO, '5', '--fee', '5', '--api', $node->url . "/$c->[0]/$levels"]);
            is_deeply([$rc, $err, $out =~ /"transaction_hash" ?: "[0-9a-f]{64}"/ ? 1 : 0], [$c->[1], '', 1], "a submission answered $c->[0] with $levels levels") or diag substr $out, 0, 300;
        }
        for my $more ([], ['--verbose']) {
            ($rc, $out, $err) = run_cli(['sender-list-show', $TO, @$more, '--api', $node->url . "/200/$levels"]);
            is_deeply([$rc, $err], [0, ''], "sender-list-show @$more: $levels levels") or diag substr $out, 0, 300;
        }
    }
    is_deeply(\@warned, [], 'and Perl warns of nothing');
    $node->close;
};

subtest 'every member of --json-input is read or refused' => sub {
    my $good = qq("sender_privkey": "$KEY", "recipient": "$TO", "amount": 5);
    my $run = sub { my ($more, @args) = @_; return run_cli(['send-zbc', '--json-input', '--genesis', $G, '--timestamp', '1700000000', @args], stdin => "{$good$more}"); };
    my ($rc, $out) = $run->('', '--offline');
    my $plain = json_of($out)->{transaction_hash};
    is($rc, 0, 'the payment alone is signed') or diag $out;
    for my $c ([', "offline": "true"', 'offline must be true or false, got: a text'], [', "offline": 1', 'offline must be true or false, got: 1'], [', "offline": 0', 'offline must be true or false, got: 0'],
               [', "verbose": null', 'verbose must be true or false, got: null'], [', "message": 5', 'message must be a text (in quotes), got: 5'], [', "message": true', 'message must be a text (in quotes), got: true'],
               [', "escrow": "x"', 'escrow must be an object with approver, commission, timeout and instruction, got: a text'], [', "escrow": {}', 'Escrow requires --escrow-approver'],
               [', "escrow": {"no": 1}', 'unknown field in the JSON: escrow.no'], [', "fee": [5]', 'fee must be a whole number (a JSON integer or a text of digits), got: a list'],
               [', "fee": true', 'fee must be a whole number (a JSON integer or a text of digits), got: true'], [', "amount": true', 'amount must be a whole number or a text (in quotes), got: true'],
               [', "amount": {"a": 5}', 'amount must be a whole number or a text (in quotes), got: an object'], [', "zz": 1, "aa": 1', 'unknown field in the JSON: zz (an option such as --encrypt, --chain or --genesis is typed on the command line)'],
               [", \"message\": \"a\xffb\"", 'Invalid JSON input'], [", \"message\": \"\xed\xa0\x80\"", 'Invalid JSON input'], [', "message": "\ud800"', 'Invalid JSON input']) {
        ($rc, $out) = $run->($c->[0], '--offline');
        same([$rc, json_of($out)->{error}], [2, $c->[1]], 'refused: ' . ($c->[0] =~ /[^\x20-\x7e]/ ? to_hex($c->[0]) : $c->[0])) or diag $out;
    }
    # a typed --offline stays; without a node an online run would end with exit 3
    ($rc, $out) = $run->(', "offline": false', '--offline', '--api', 'http://127.0.0.1:9');
    same([$rc, json_of($out)->{transaction_hash}], [0, $plain], '"offline": false does not take a typed --offline back') or diag $out;
    ($rc, $out) = run_cli(['sign-message', '--json-input', '--genesis', $G], stdin => qq({"sender_privkey": "$KEY", "message": 0}));
    same([$rc, json_of($out)->{message}], [0, '0'], 'the message of sign-message is a parameter, and "0" is a text like another') or diag $out;
    # a key with a character written as an escape is not known from the text that was read, only from what it says: another key than
    # the sender's, which stands there as it is
    my $other = '22' x 32;
    my $escaped = sprintf '%s\u%04x%s', substr($other, 0, 30), ord(substr $other, 30, 1), substr($other, 31);
    for my $more (qq(, "$escaped": 1), qq(, "amount": "$escaped"), qq(, "escrow": {"$escaped": 1}), qq(, "escrow": {"approver": "$escaped"})) {
        my ($rc, $out, $err) = $run->($more, '--offline');
        is_deeply([$rc, index(lc "$out$err", $other) >= 0 ? 1 : 0], [2, 0], 'a key with an escape in it is refused and not repeated') or diag $rc;
    }
    # a leading minus is named as that at any size, as a number of JSON and as a text (cli-contract.md 7)
    for my $n ('-1', '-9223372036854775808', '-9223372036854775809', '-99999999999999999999999') {
        for my $c (['fee', 'fee'], ['timeout_seconds', 'timeout_seconds'], ['timestamp', 'timestamp'], ['escrow.commission', 'commission'], ['escrow.timeout', 'timeout']) {
            for my $value ($n, "\"$n\"") {
                ($rc, $out) = $run->($c->[0] =~ /escrow/ ? qq(, "escrow": {"approver": "$TO", "$c->[1]": $value}) : qq(, "$c->[1]": $value), '--offline');
                same([$rc, json_of($out)->{error}], [2, "$c->[0] must not be negative, got: $n"], "$c->[0] $value") or diag $out;
            }
        }
    }
};

subtest 'an empty place, a typed token, a typed genesis' => sub {
    my @off = ('--genesis', $G, '--timestamp', '1700000000', '--offline');
    my $signed = sub { my ($rc, $out) = run_cli([@_, @off]); return $rc ? "exit $rc" : json_of($out)->{transaction_hash}; };
    my @stream = ('liquid-payment', $KEY, $TO, '5', '60');
    is($signed->(@stream, ''), $signed->(@stream), 'an empty token_id is the default');
    is($signed->(@stream, '0'), $signed->(@stream), '"0" is that default');
    is($signed->(@stream, '07', '--token', '7'), $signed->(@stream, '--token', '7'), 'token_id 07 and --token 7 are one token');
    is($signed->(@stream, '0', '--token', '7'), 'exit 2', 'ZBC and --token 7 are two');
    is($signed->(@stream, '--token', $_), 'exit 2', "--token '$_' is no token") for '', 'x', '7.0', '9223372036854775808';
    is($signed->('multisig', $KEY, $TO, '1', '', $KEY, $TO, '5'), 'exit 2', "a multisig's empty nonce is not the nonce 0");
    # 32 characters that are typed are no 32 bytes of a hash
    for my $genesis ('z' x 32, 'mainnet') {
        my ($rc) = run_cli(['send-zbc', $KEY, $TO, '5', '--genesis', $genesis, '--offline']);
        is($rc, 2, '--genesis of ' . length($genesis) . ' characters that are no hash is refused');
    }
    for my $args (['--message', "a\xffb"], ['--escrow-approver', $TO, '--escrow-timeout', '1800000000', '--escrow-instruction', "\xed\xa0\x80"]) {
        my ($rc, $out) = run_cli(['send-zbc', $KEY, $TO, '5', @$args, @off]);
        is($rc, 2, "$args->[0]: an argument that is no UTF-8 is refused") or diag $out;
    }
};

# transactions/README.md: a length of one or two bytes is never cut, and neither is a number its field cannot hold.
subtest 'no length and no number is cut' => sub {
    my $kp = key_pair($KEY);
    my $field = sub { my ($encoding, $value) = @_; my $b = eval { ZBC::Body::encode_field({ name => 'f', from => 'p', encoding => $encoding }, { p => $value }, $kp) }; my $e = $@; return $b // code_of($e) . ' ' . words($e); };
    for my $c (['str16', 'a', 65535], ['hex16', 'ab', 65535], ['str8', 'a', 255]) {
        my ($encoding, $unit, $most) = @$c;
        is(length $field->($encoding, $unit x $most), $most + ($encoding eq 'str8' ? 1 : 2), "$encoding: $most bytes are written");
        is($field->($encoding, $unit x ($most + 1)), "2 p is longer than $most bytes", "$encoding: one more is refused");
    }
    is(to_hex($field->('str32', 'a' x 65536)), '00000100' . '61' x 65536, 'str32: 65536 bytes are written');
    is(to_hex($field->('u16le', '65535')), 'ffff', 'u16le: 65535');
    is($field->('u16le', '65536'), '2 f must be between 0 and 65535', 'u16le: 65536 is refused');
    is(substr($field->('u8', '256'), 0, 2), '2 ', 'u8: 256 is refused');
    is(code_of((eval { ZBC::Builders::_str8('a' x 256); 1 }, $@)[-1]), 2, 'the builders: an account of 256 bytes');
    is(code_of((eval { ZBC::Builders::_str16('a' x 65536, 'x'); 1 }, $@)[-1]), 2, 'the builders: 65536 bytes behind two');
    is(code_of((eval { ZBC::Custom::stored_file_owner_root('r' x 32, 'a' x 256, ''); 1 }, $@)[-1]), 2, 'the owner of a stored file');
    # through the command line, in every such place: the size, then one byte more
    my $runs = 0;
    for my $spec (@ZBC::Commands::COMMANDS) {
        my %of = map { $_->{from} => $_->{encoding} } grep { defined $_->{from} && ($_->{encoding} // '') =~ /\A(?:str16|hex16)\z/ } @{ $spec->{body} // [] };
        next if !%of || ($spec->{custom} // '') ne '';
        my ($v) = grep { $_->{command} eq $spec->{command} } all_vectors();
        for my $name (sort keys %of) {
            my ($p) = grep { $_->{name} eq $name } @{ $spec->{params} };
            next if defined $p->{max_bytes};
            for my $size (65535, 65536) {
                my %in = (%{ $v->{params} }, sender_privkey => $v->{key}, $name => join '', ($of{$name} eq 'hex16' ? 'ab' : 'a') x $size);
                my ($rc, $out) = run_cli([$spec->{command}, '--json-input', '--genesis', $G, '--timestamp', '1700000000', '--offline'], stdin => $JSON->encode(\%in));
                same([$rc, json_of($out)->{error}], $size == 65535 ? [0, undef] : [2, "$name is longer than 65535 bytes"], "$spec->{command} $name, $size bytes") or diag substr $out, 0, 300;
                $runs++;
            }
        }
    }
    is($runs, 8, 'issue-token symbol and name, app-create params_hex, app-move move_hex');
};

# commands.md 3: a list saved by a spreadsheet is read as it is, and a key with a blank in it is not repeated.
subtest 'a batch file as a spreadsheet writes it' => sub {
    my $read = sub { my ($text) = @_; my $a = eval { ZBC::Builders::read_batch('send-zbc-batch', 'f', $text) }; my $e = $@; ZBC::Error::forget_typed(); return $a ? join ' ', map { "$_->{line}:$_->{amount}" } @$a : words($e); };
    my $mark = "\xef\xbb\xbf";
    is($read->("$mark\"$TO\",\"5\"\r\n\"$TO\"\t7\r\n"), '1:5 2:7', 'a byte-order mark, quotes and carriage returns');
    is($read->("$mark# a comment\n$TO,5"), '2:5', 'a comment after the mark');
    like($read->("$mark$mark$TO,5"), qr/\Af line 1: invalid recipient /, 'one mark only');
    like($read->("$TO,5\n$mark$TO,5"), qr/\Af line 2: invalid recipient /, 'and only at the start');
    is($read->("$TO,\"\""), 'f line 1: amount must be a whole number, got ""', 'an empty field in quotes is a field');
    is($read->("$TO,\"1,000\""), 'f line 1: expected recipient,amount (3 fields given)', 'an amount with a comma is two fields');
    is($read->("$TO,\""), 'f line 1: amount must be a whole number, got """', 'one quote alone stays');
    my $alone = 'f line 1: expected recipient,amount; nothing of the line is repeated: without its blanks it holds 48 or more hex characters in a row, which may be a private key';
    is($read->($_), $alone, 'a key with a blank in it: the form alone') for substr($KEY, 0, 30) . ' ' . substr($KEY, 30) . ',5', "$TO," . substr($KEY, 0, 47) . "\t" . substr($KEY, 47), "$TO,x " . substr($KEY, 0, 20) . ' ' . substr($KEY, 20, 28);
    is($read->('0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045 123456789'), '1:123456789', 'a good line is paid, whatever its characters make without the blank');
};

# ---- what a node says is of its kind, or nothing is signed (commands.md, the preface; api.md 3) ----

subtest 'a node\'s answer of another kind' => sub {
    my ($me, $hash) = (key_pair($KEY), 'cd' x 32);
    my $node = StandIn->new(sub { my ($method, $path) = @_; my ($hex) = $path =~ m{\A/([0-9a-f]+)/}; return $method eq 'GET' && defined $hex ? (200, pack 'H*', $hex) : (404, '{}'); });
    my $client = sub { return ZBC::Client->new($node->url . '/' . to_hex($_[0])); };   # a node that answers this, whatever it is asked
    my $said = sub { my ($f) = @_; my @got = eval { $f->() }; my $e = $@; return $e ? code_of($e) . ' ' . words($e) : join ' ', map { /[^\x20-\x7e]/ ? to_hex($_) : $_ } @got; };
    # the latest block
    for my $c (['"height": 0', 0], ['"height": 4294967295', 4294967295]) {
        is($said->(sub { $client->(qq({"block_hash": "$hash", $c->[0]}))->latest_block }), "$hash $c->[1]", "latest block: $c->[0]");
    }
    is($said->(sub { $client->(qq({"block_hash": "", "hash": "$hash", "height": 5}))->latest_block }), "$hash 5", 'an empty block_hash: hash counts');
    for my $body ((map { qq({"block_hash": "$hash", "height": $_}) } '4294967296', '-1', '5.0', '"5"', 'true', 'null', '1e2', '18446744073709551616', '[5]'), qq({"block_hash": "$hash"}), qq({"block_hash": "${hash}00", "height": 5}),
                  '{"block_hash": 5, "height": 5}', qq({"block_hash": "0", "hash": "$hash", "height": 5}), '[]', '5', qq({"block_hash": "$hash", "height": 5, "x": "\\ud800"})) {
        like($said->(sub { $client->($body)->latest_block }), qr/\A1 Failed to fetch latest block from /, "no latest block: $body");
    }
    # the account a list belongs to
    my $holder = sub { my ($body) = @_; return $said->(sub { ZBC::Builders::list_holder({}, $me, '', $client->($body)) }); };
    is($holder->('{}'), to_hex($me->account_bytes), 'no list_holder: the own account');
    is($holder->('{"list_holder": "' . 'ab' x 255 . '"}'), 'ab' x 255, 'a holder of 255 bytes');
    is($holder->("{\"list_holder\": $_}"), "1 the node's answer about the list is not the expected JSON", 'no holder: ' . substr $_, 0, 20) for 'null', '""', '"abc"', '"xy"', '5', '["ab"]', '"' . 'ab' x 256 . '"';
    # the rows of a list, with and without --test
    my $file = File::Temp->new; print {$file} "$TO\n"; $file->flush;
    for my $c (['sender-list-show', 'entries', '{"list": "accept", "entry": "x"}', ['5', '"x"', 'null', '[]', '{"list": 5}', '{"entry": null}']],
               ['block-show', 'lines', '{"action": "block", "kind": "funds", "who": "*"}', ['5', '"x"', 'null', '[]', '{"action": 5}', '{"kind": true}', '{"who": 7}']]) {
        my ($command, $member, $good, $bad) = @$c;
        for my $test ([], ['--test', $file->filename]) {
            my $show = sub { my ($rows) = @_; my $api = $node->url . '/' . to_hex('{"holder": "' . to_hex($me->account_bytes) . "\"$rows}");
                             my ($rc, $out) = run_cli([$command, $TO, @$test, '--genesis', $G, '--api', $api]); return $rc ? "$rc " . (json_of($out)->{error} // '') : 'ok'; };
            is($show->($_), 'ok', "$command @{[scalar @$test]}: $_") for '', ", \"$member\": null", ", \"$member\": []", ", \"$member\": [$good]";
            is($show->(", \"$member\": $_"), "1 the node's answer about the list is not the expected JSON", "$command @{[scalar @$test]}, no rows: $_") for '5', '{}', 'false', '"x"', map { "[$good, $_]" } @$bad;
        }
    }
    # an allowance: the kinds, then the giver, then can_reply, then the fee
    my $reply = sub { my ($body, $given) = @_; return $said->(sub { my $b = ZBC::Builders::build(ZBC::Commands::by_name('allowance-reply'), { offer_tx_id => '42' }, $me, ZBC::SigningContext->of($G), '', $client->($body), 0, 0, $given); return $b->fee // 'none' }); };
    my $giver = '"giver": "00000000' . 'd0' x 32 . '"';
    my $no = "1 the node's answer about the allowance is not the expected JSON";
    is($reply->("{$giver, \"can_reply\": true, \"reply_minimum_fee\": 9223372036854775807}"), '9223372036854775807', 'the largest fee');
    is($reply->("{$giver, \"can_reply\": true, \"reply_minimum_fee\": \"x\"}", 1), 'none', "a fee that was given: the node's is not looked at");
    is($reply->("{$giver, \"can_reply\": true$_}"), $no, "an allowance$_") for '', map({ ", \"reply_minimum_fee\": $_" } '1.5', '"5"', 'null', '-1', '9223372036854775808', 'true'), ', "left": "5"', ', "replies_left": 1.0', ', "why_not": 5';
    is($reply->($_), $no, "an allowance $_") for "{$giver, \"can_reply\": 1}", '{"can_reply": false}', '{"giver": "", "can_reply": false}', '{"giver": "abc", "can_reply": true}', '[]';
    is($reply->("{$giver$_}"), '6 the allowance cannot pay a reply now: unknown', "cannot reply$_") for '', ', "can_reply": false';
    # an escrow request, from a node and from a file
    my %row = (id_str => '"42"', status_name => '"pending"', requester_address => '"00000000' . 'd0' x 32 . '"', approver_address => '"00000000' . 'd1' x 32 . '"', proposed_amount => 1000, commission => 0, timeout => 1800000000);
    my $fund = sub {
        my (%more) = @_;
        my %r = (%row, %more);
        my $body = '{"escrow_requests": [{' . join(', ', map { "\"$_\": $r{$_}" } sort grep { defined $r{$_} } keys %r) . '}]}';
        my $f = File::Temp->new; print {$f} $body; $f->flush;
        my @both = map { my @with = @$_; $said->(sub { my $b = ZBC::Builders::build(ZBC::Commands::by_name('fund-escrow-request'), { request_id => '42', @{ $with[0] } }, $me, ZBC::SigningContext->of($G), '', $with[1], 0, 0); return ('ok', $b->escrow->instruction) }) }
            [[], $client->($body)], [['--request', $f->filename], undef];
        return "@both[0, 0]" eq "@both" ? $both[0] : "two answers: @both";
    };
    is($fund->(), 'ok ', 'a request');
    is($fund->(instruction_hex => '"70c3a9"', instruction => '"x"'), 'ok 70c3a9', 'its instruction in hex counts');
    is($fund->(instruction_hex => '""', instruction => '"x"'), 'ok x', 'an empty one does not');
    for my $c ([proposed_amount => '1000.0'], [proposed_amount => '"1000"'], [proposed_amount => 0], [proposed_amount => undef], [commission => -1], [commission => '1.5'], [timeout => 'true'], [timeout => '"1800000000"'],
               [approver_address => '"abc"'], [approver_address => undef], [requester_address => 5], [instruction_hex => '"7"'], [instruction_hex => '"ff"'], [instruction_hex => 5], [instruction => 5], [status_name => 5]) {
        is($fund->(@$c), "1 the node's escrow request 42 is incomplete", "$c->[0]: " . ($c->[1] // 'not there'));
    }
    is($fund->(status_name => '"funded"', proposed_amount => 0), '6 escrow request 42 is funded, not pending', 'the kinds, then the status, then the amounts');
    like($fund->(instruction => '"pay \ud800"'), qr/\Atwo answers: 1 unexpected escrow_requests answer from the node 2 --request: \S+ holds no escrow request/, 'half of a surrogate pair: no JSON, from a node and from a file');
    $node->close;
    # the notice of the wallet: a height no 64 bits with a sign hold does not count, and half of a pair in the notice is no JSON
    my $row = sub { my ($height, $value) = @_; return json_decode(sprintf '{"datasets": [{"setter": "%s", "property": "wallet.release", "height": %s, "value": %s}]}', $me->address, $height, $value // '"{}"'); };
    my $verdict = sub { my ($v, $f) = ZBC::Helpers::check_wallet_notice($row->(@_), $me->address, 1700000000); return "$v: $f->{reason}"; };
    is($verdict->($_), 'none: no wallet.release set by the publisher', "height $_: as if the row were not there") for '9223372036854775808', '18446744073709551621', '-1', '5.0', '"5"', 'true';
    is($verdict->('9223372036854775807'), "refused: the notice's version is not a version", 'the largest height counts');
    is($verdict->('5', '"{\"version\": \"\\\\ud800\"}"'), 'refused: the notice is not a JSON object', 'half of a surrogate pair in the notice');
    my $broken = File::Temp->new; print {$broken} '{"found": false, "x": "\ud800"}'; $broken->flush;
    my ($rc, $out) = run_cli(['verify-wallet-notice', $me->address, $broken->filename]);
    same([$rc, json_of($out)->{reason}], [10, "the node's answer holds no datasets list"], 'and in the file: no answer') or diag $out;
};

# api.md 1: the end of an answer is known from its length or its last chunk; another transfer coding cannot be read.
subtest 'an answer in another transfer coding is no answer' => sub {
    my $chunk = sprintf "%x\r\n%s\r\n", length $INFO, $INFO;
    my %how = (whole => ["${chunk}0\r\n\r\n", 'chunked'], trailer => ["${chunk}0\r\nX-A: b\r\n\r\n", 'chunked'], noend => [$chunk, 'chunked'], inside => [substr($chunk, 0, 40), 'chunked'], gzip => [$INFO, 'gzip'], both => ["${chunk}0\r\n\r\n", 'gzip, chunked']);
    my $node = StandIn->new(sub { my ($method, $path) = @_; my ($k) = $path =~ m{\A/([a-z]+)/}; return (200, $how{$k}[0], 0, "Transfer-Encoding: $how{$k}[1]"); });
    for my $k (sort keys %how) {
        my $rule = eval { ZBC::Client->new($node->url . "/$k")->signing_rule };
        my $e = $@;
        is($rule ? 'read' : code_of($e), $k eq 'whole' || $k eq 'trailer' ? 'read' : 3, "$k: " . ($rule ? 'read' : words($e)));
    }
    $node->close;
};

# cli-contract.md 3: a variable that is set and is no UTF-8 is not one that is not set.
subtest 'a variable of the environment that is no UTF-8' => sub {
    my $node = StandIn->new(sub { my ($method, $path) = @_; return $path =~ m{node/info} ? (200, $INFO) : (404, '{}'); });
    my @pay = ('send-zbc', $KEY, $TO, '5', '--fee', '5');
    for my $env ({ ZOOBC_GENESIS_HASH => "$G\xff", ZBC_API => $node->url }, { ZOOBC_GENESIS_HASH => "\xff" x 32, ZBC_API => $node->url }, { ZBC_API => $node->url . "/\xff" }) {
        my ($rc, $out) = run_cli(\@pay, env => { %ENV_CLEAN, %$env });
        is_deeply([$rc, scalar(() = $node->asked)], [2, 0], 'refused, nothing asked: ' . join ' ', sort keys %$env) or diag $out;
    }
    my ($rc) = run_cli([@pay[0, 2 .. 5], '--genesis', $G, '--offline'], env => { %ENV_CLEAN, ZBC_KEY => "$KEY\xff" });
    is($rc, 2, 'ZBC_KEY: no key');
    $node->close;
};

subtest 'small refusals no vector holds' => sub {
    is(ZBC::CLI::_calendar(0), '1970-01-01 00:00:00 UTC', 'a date');
    is(ZBC::CLI::_calendar(253402300799), '9999-12-31 23:59:59 UTC', 'the last second of the year 9999');
    ok(!defined ZBC::CLI::_calendar(9223372036854775807), 'a time no calendar holds has none');
    is(to_hex(ZBC::Address::parse_address(join $_, unpack '(A9)*', $TO)->bytes), to_hex(ZBC::Address::parse_address($TO)->bytes), sprintf 'an address with the blank %02x in it', ord) for "\t", "\n", "\x0b", "\x0c", "\r", ' ';
    my ($rc, $out) = run_cli(['cancel-pending', 'abc', 'ab' x 32, '--genesis', $G]);
    is($rc, 2, 'cancel-pending: a key that is none') or diag $out;
    ($rc, $out) = run_cli(['escrow-approve-when', $KEY, 'ab' x 32, '100', 'payment', 'x', 'y', $TO, $TO, '--genesis', $G, '--offline']);
    like(json_of($out)->{error} // '', qr/\Atoken_id /, 'of two parts that are wrong the earlier one is named');
    ($rc, $out) = run_cli(['escrow-approve-when', $KEY, 'ab' x 32, '100', 'event', 'the-event', 'the-value', '--genesis', $G, '--offline']);
    my $j = json_of($out);
    same([$rc, grep { exists $j->{$_} } qw(a b c d)], [0], 'the answer repeats none of a to d') or diag $out;
};

# cli-contract.md 1: neither a private key nor a voucher's QR text is shown while it is typed, and an interrupt there leaves the
# user a terminal that shows what is typed. On a terminal of the kernel's own (Linux's /dev/ptmx).
subtest 'a key typed at a terminal is not shown' => sub {
    plan skip_all => 'no /dev/ptmx to make a terminal with' unless $^O eq 'linux' && -r '/dev/ptmx' && -w _;
    my $echo = sub { my ($tty) = @_; my $t = POSIX::Termios->new; $t->getattr(fileno $tty); return $t->getlflag & POSIX::ECHO() ? 1 : 0; };
    # runs zbc-cli at a terminal; `talk` is given a sub that waits for words on the screen, one that types, and the process
    my $at_a_terminal = sub {
        my ($args, $talk) = @_;
        sysopen(my $master, '/dev/ptmx', POSIX::O_RDWR() | POSIX::O_NOCTTY()) or die "ptmx: $!";
        my $n = pack 'i', 0;
        ioctl($master, 0x40045431, $n) or die "unlock: $!";      # TIOCSPTLCK
        ioctl($master, 0x80045430, $n) or die "number: $!";      # TIOCGPTN
        my $name = '/dev/pts/' . unpack 'i', $n;
        sysopen(my $tty, $name, POSIX::O_RDWR() | POSIX::O_NOCTTY()) or die "$name: $!";   # kept open: its settings are looked at afterwards
        my $pid = fork // die "fork: $!";
        if (!$pid) {
            POSIX::setsid();
            open STDIN, '+<', $name or POSIX::_exit(99); open STDOUT, '>&STDIN' or POSIX::_exit(99); open STDERR, '>&STDIN' or POSIX::_exit(99);
            %ENV = %ENV_CLEAN;
            exec $^X, "-I$FindBin::Bin/../lib", "$FindBin::Bin/../bin/zbc-cli", @$args or POSIX::_exit(98);
        }
        my $screen = '';
        my $more = sub { my ($seconds) = @_; my $in = ''; vec($in, fileno $master, 1) = 1; return select($in, undef, undef, $seconds) > 0 && sysread $master, $screen, 65536, length $screen; };
        my $wait = sub { my ($words) = @_; my $end = time + 30; while (index($screen, $words) < 0) { die "no '$words' on the screen: $screen\n" if time > $end; $more->(0.2); } return $echo->($tty); };
        my $ok = eval { $talk->($wait, sub { syswrite $master, $_[0] }, $pid); 1 };
        my $why = $@;
        kill 'KILL', $pid unless $ok;
        my $end = time + 30;
        while (waitpid($pid, POSIX::WNOHANG()) == 0) { if (time > $end) { kill 'KILL', $pid; $end += 60; } $more->(0.1); }
        my $status = $?;
        1 while $more->(0.1);
        diag $why unless $ok;
        return ($ok, $status, $screen, $echo->($tty));
    };
    my $qr = 'ZBCV1:' . uc(substr $G, 0, 8) . ':' . uc $KEY;
    my @claim = ('voucher-claim', '-', $TO, '--genesis', $G, '--offline');
    my $during;
    my ($ok, $status, $screen, $after) = $at_a_terminal->(\@claim, sub { my ($wait, $type) = @_; $during = $wait->(': '); $type->("$qr\n"); });
    is_deeply([$ok, $status >> 8, index(lc $screen, lc $KEY) >= 0 ? 1 : 0, $during, $after], [1, 2, 0, 0, 1], "a voucher's QR text given for '-' is not shown, and the terminal shows again afterwards") or diag $screen;
    like($screen, qr/does not run --offline/, 'it was read');
    ($ok, $status, $screen, $after) = $at_a_terminal->(['voucher-claim', '--verbose', '--genesis', $G, '--offline'], sub {
        my ($wait, $type) = @_;
        $during = $wait->(': '); $type->("$qr\n");
        $wait->("\n"); $wait->(ZBC::Commands::by_name('voucher-claim')->{params}[1]{help}); $type->("$TO\n");
    });
    is_deeply([$ok, $status >> 8, index(lc $screen, lc $KEY) >= 0 ? 1 : 0, $during, $after], [1, 2, 0, 0, 1], 'nor at a prompt of --verbose') or diag $screen;
    like($screen, qr/\Q$TO\E/, 'where the address is shown');
    ($ok, $status, $screen, $after) = $at_a_terminal->(['send-zbc', '--verbose', '--genesis', $G, '--offline'], sub {
        my ($wait, $type) = @_;
        $during = $wait->(': '); $type->("$KEY\n");
        $wait->(ZBC::Commands::by_name('send-zbc')->{params}[1]{help}); $type->("$TO\n");
        $wait->(ZBC::Commands::by_name('send-zbc')->{params}[2]{help}); $type->("5\n");
    });
    is_deeply([$ok, $status, index(lc $screen, lc $KEY) >= 0 ? 1 : 0, $during, $after], [1, 0, 0, 0, 1], 'a private key is not shown') or diag $screen;
    for my $c (["a\xc3\xa9b", 0], ["a\xffb", 2], ["a\xed\xa0\x80b", 2]) {
        ($ok, $status, $screen, $after) = $at_a_terminal->(['sign-message', '--verbose', '--genesis', $G], sub {
            my ($wait, $type) = @_;
            $wait->(': '); $type->("$KEY\n");
            $wait->('text to sign'); $type->("$c->[0]\n");
        });
        is_deeply([$ok, $status >> 8, $screen =~ /[0-9a-f]{128}/ ? 1 : 0, $screen =~ /is no UTF-8/ ? 1 : 0], [1, $c->[1], $c->[1] ? (0, 1) : (1, 0)], 'a text typed as ' . to_hex($c->[0])) or diag $screen;
    }
    for my $signal (qw(INT TERM HUP)) {
        ($ok, $status, $screen, $after) = $at_a_terminal->(\@claim, sub { my ($wait, $type, $pid) = @_; $during = $wait->(': '); $type->(substr $qr, 0, 40); kill $signal, $pid; });
        is_deeply([$ok, $status & 127, index($screen, substr $qr, 0, 20) >= 0 ? 1 : 0, $during, $after], [1, POSIX->can("SIG$signal")->(), 0, 0, 1], "SIG$signal while it is typed ends the run and leaves a terminal that shows what is typed") or diag $screen;
    }
};

done_testing;
