#!/usr/bin/env php
<?php
// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
// Every file in spec/vectors, through the library and through the CLI (in this process: Cli::run with buffers), and the
// tests no vector can hold, against stand-in nodes on 127.0.0.1 (tests/standin.php). No test framework needed:
// php tests/run.php exits 0 when every check passes, 1 otherwise, and prints what failed. Nothing is skipped: a vector
// that names a command, a field or an encoding this port does not know fails.
declare(strict_types=1);

spl_autoload_register(function (string $class): void {
    if (str_starts_with($class, 'Zoobc\\Zbc\\')) { require __DIR__ . '/../src/' . substr($class, 10) . '.php'; }
});

use Zoobc\Zbc\{Address, BigNumber, Body, BodyContext, Cli, Client, Commands, Custom, CustomInput, Encoding, Encryption, Escrow, ExitCode, Helpers, Io, Json, KeyPair, Message,
    NodeAccountError, NodeKey, NodeKeys, NodeProof, ReferenceBlock, SigningContext, Spec, Terminal, ToolError, Transaction, Typed, Wallet};

$dir = __DIR__ . '/../../spec/vectors';
function load(string $f): array { global $dir; return json_decode(file_get_contents("$dir/$f"), true, 512, JSON_THROW_ON_ERROR); }
/** The same file with its objects kept as objects, as a node's answer is read. */
function loadAnswer(string $f): \stdClass { global $dir; return Json::decode(file_get_contents("$dir/$f"))[1]; }

$failures = 0; $checks = 0; $tests = 0; $current = '';
function check(string $name, bool $ok, string $detail = ''): void
{
    global $failures, $checks, $current; $checks++;
    if (!$ok) { $failures++; fwrite(STDERR, "FAIL [$current] $name " . substr($detail, 0, 1500) . "\n"); }
}
function same(string $name, mixed $got, mixed $want): void
{
    check($name, $got === $want, 'got ' . json_encode($got, JSON_PARTIAL_OUTPUT_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE) . ' want ' . json_encode($want, JSON_PARTIAL_OUTPUT_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE));
}
function test(string $name, callable $body): void
{
    global $tests, $current, $failures, $checks; $tests++; $current = $name; $before = $checks;
    try { $body(); }
    catch (\Throwable $e) { $failures++; fwrite(STDERR, "FAIL [$name] stopped by " . get_class($e) . ": {$e->getMessage()} at line {$e->getLine()} of " . basename($e->getFile()) . "\n"); }
    if ($checks === $before) { $failures++; fwrite(STDERR, "FAIL [$name] made no check\n"); }
}
/** Run zbc-cli in this process: [exit code, standard output, standard error]. The environment is $env and nothing else. */
function cli(array $args, ?string $stdin = null, array $env = []): array
{
    $out = ''; $err = '';
    $io = new Io(fn() => $stdin ?? '', function (string $s) use (&$out) { $out .= $s; }, function (string $s) use (&$err) { $err .= $s; }, fn(string $k) => $env[$k] ?? null, false);
    return [Cli::run($args, $io), $out, $err];
}
function answer(string $out): array { return json_decode($out, true) ?? []; }
function canonical(mixed $v): string
{
    if (is_array($v)) { ksort($v, SORT_STRING); foreach ($v as $k => $x) { $v[$k] = is_array($x) ? json_decode(canonical($x), true) : $x; } }
    return json_encode($v, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
}
/** What an exception says, or null when nothing was thrown. */
function thrown(callable $f): ?\Throwable { try { $f(); return null; } catch (\Throwable $e) { return $e; } }
/** A Cli object for the tests of its private parts. */
function cliObject(array $env = [], ?string &$err = null): array
{
    $class = new ReflectionClass(Cli::class);
    $o = $class->newInstanceWithoutConstructor();
    $io = new Io(fn() => '', fn(string $s) => null, function (string $s) use (&$err) { $err .= $s; }, fn(string $k) => $env[$k] ?? null, false);
    $class->getConstructor()->invoke($o, $io);
    return [$o, fn(string $method, array $args) => $class->getMethod($method)->invokeArgs($o, $args)];
}

// ---- stand-in nodes ----------------------------------------------------------------------------
$standins = [];
$scratch = sys_get_temp_dir() . '/zbc-php-tests-' . getmypid() . '-' . bin2hex(random_bytes(4));
mkdir($scratch, 0700);
/** Start a stand-in node with these rules: [its URL, a function that returns the requests it got so far (and forgets them)]. */
function standin(array $rules): array
{
    global $standins, $scratch;
    $n = count($standins);
    $rulesFile = "$scratch/rules$n.json"; $log = "$scratch/log$n.txt";
    file_put_contents($rulesFile, json_encode($rules)); file_put_contents($log, '');
    $proc = proc_open([PHP_BINARY, __DIR__ . '/standin.php', $rulesFile, $log], [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
    $port = (int) trim((string) fgets($pipes[1]));
    if ($port <= 0) { throw new RuntimeException('the stand-in node did not start'); }
    $standins[] = [$proc, $pipes[1]];
    $requests = function (?string $method = null) use ($log): array {
        $all = array_map(fn($l) => json_decode($l, true), array_filter(explode("\n", (string) file_get_contents($log))));
        file_put_contents($log, '');
        return array_values(array_filter($all, fn($r) => $method === null || $r['method'] === $method));
    };
    return ["http://127.0.0.1:$port", $requests];
}
function cleanUp(): void
{
    global $standins, $scratch;
    foreach ($standins as [$proc, $pipe]) { proc_terminate($proc, 9); fclose($pipe); proc_close($proc); }
    $standins = [];
    foreach (glob("$scratch/*") ?: [] as $f) { is_dir($f) ? array_map('unlink', glob("$f/*") ?: []) && rmdir($f) : unlink($f); }
    @rmdir($scratch);
}
register_shutdown_function('cleanUp');

$SEED1 = str_repeat('11', 32); $SEED2 = str_repeat('22', 32); $G = str_repeat('ab', 32);
$TO = KeyPair::fromHex($SEED2)->address();

// ---- the library ------------------------------------------------------------------------------

test('keccak256', function () {
    foreach (['', 'abc', str_repeat('x', 135), str_repeat('x', 136), str_repeat('y', 300)] as $m) {
        check('Keccak with the padding of SHA3 is SHA3-256, ' . strlen($m) . ' bytes', Encoding::keccak256($m, 0x06) === hash('sha3-256', $m, true));
    }
    same('Keccak-256 of nothing', bin2hex(Encoding::keccak256('')), 'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470');
    same('Keccak-256 of abc', bin2hex(Encoding::keccak256('abc')), '4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45');
});

test('keys', function () {
    $d = load('keys.json');
    foreach ($d['seeds'] as $s) {
        $kp = KeyPair::fromHex($s['seed']);
        same("seed {$s['seed']}", [bin2hex($kp->publicKey), $kp->address(), $kp->nodeAddress()], [$s['public_key'], $s['address'], $s['node_address']]);
    }
    foreach ($d['wallets'] as $w) {
        check('mnemonic valid', Wallet::validateMnemonic($w['mnemonic']));
        foreach ($w['accounts'] as $a) {
            [$kp, $path] = Wallet::account($w['mnemonic'], $a['index'], $w['passphrase']);
            same("wallet account {$a['index']}", [$path, bin2hex($kp->seed), $kp->address(), $kp->nodeAddress()], [$a['path'], $a['seed'], $a['address'], $a['node_address']]);
        }
    }
});

test('addresses', function () {
    foreach (load('addresses.json')['vectors'] as $v) {
        $input = $v['input']; $chain = $v['chain'] ?? '';
        $e = thrown(function () use ($input, $chain, &$p) { $p = Address::parse($input, $chain); });
        if ($v['valid']) {
            check("address $input $chain", $e === null, (string) $e?->getMessage());
            if ($e === null) { same("address $input $chain", [$p->type, bin2hex($p->bytes()), $p->typeName()], [$v['account_type'], $v['address_bytes'], $v['type_label']]); }
        } else {
            check("address $input $chain is refused", $e instanceof InvalidArgumentException, $e === null ? 'accepted' : get_class($e));
        }
    }
});

test('messages', function () {
    $m = load('messages.json');
    $before = Message::V1_SUNSET - 1; $after = Message::V1_SUNSET;
    foreach ($m['vectors'] as $v) {
        $kp = KeyPair::fromHex($v['seed']); $msg = hex2bin($v['message_hex']); $g = hex2bin($v['genesis_hash']); $sig = hex2bin($v['signature']);
        $s = Message::sign($kp, $msg, $g);
        same("sign-message {$v['seed']}", [$s['scheme'], $s['genesis_hash'], $s['address'], $s['public_key'], $s['digest'], $s['signature']],
            ['ZBC-MSG-v2', $v['genesis_hash'], $v['address'], $v['public_key'], $v['digest'], $v['signature']]);
        same("verify-message {$v['seed']}", Message::verify($v['address'], $msg, $sig, $g), 'ZBC-MSG-v2');
        check('v2 has no sunset', Message::verify($v['address'], $msg, $sig, $g, $after) !== null);
        check('v2 never verifies without the genesis', Message::verify($v['address'], $msg, $sig) === null);
    }
    check('nothing is signed without a genesis', thrown(fn() => Message::sign(KeyPair::fromHex($m['vectors'][0]['seed']), 'x', '')) instanceof InvalidArgumentException);
    $g = hex2bin($m['vectors'][0]['genesis_hash']);
    foreach ($m['legacy_v1'] as $v) {
        $msg = hex2bin($v['message_hex']); $sig = hex2bin($v['signature']);
        same("legacy v1 {$v['message_hex']} digest", bin2hex(Message::digest($msg)), $v['digest']);
        same("legacy v1 {$v['message_hex']} accepted before the sunset", Message::verify($v['address'], $msg, $sig, null, $before), Message::SCHEME_V1);
        check('v1 still passes with a genesis', Message::verify($v['address'], $msg, $sig, $g, $before) !== null);
        check('v1 is refused after the sunset', Message::verify($v['address'], $msg, $sig, null, $after) === null);
    }
    foreach ($m['invalid'] as $n) {
        $sig = Encoding::isHex($n['signature'], 128) ? hex2bin($n['signature']) : '';
        check("invalid message: {$n['case']}", Message::verify($n['address'], $n['message'], $sig, isset($n['genesis_hash']) && Encoding::isHex($n['genesis_hash'], 64) ? hex2bin($n['genesis_hash']) : null) === null);
    }
});

function keyOf(string $text): KeyPair { return NodeKeys::isKeyText($text) ? NodeKeys::keyPair($text) : KeyPair::fromHex($text); }
/** The parameters with the command's own options beside them, under their names with the two dashes, as the CLI passes them. */
function paramsOf(array $v): array
{
    $p = $v['params'];
    foreach ($v['options'] ?? [] as $k => $x) { $p["--$k"] = $x === true ? '' : (string) $x; }
    return $p;
}
/** What a vector adds to the command line: the rules of its description stated as on, --chain, the command's own options. */
function optionArgs(array $v, array $def): array
{
    $args = [];
    foreach ($def['rules'] ?? [] as $rule) { array_push($args, '--rule', "$rule=on"); }
    if (($v['chain'] ?? '') !== '') { array_push($args, '--chain', $v['chain']); }
    foreach ($v['options'] ?? [] as $k => $x) { $args[] = "--$k"; if ($x !== true) { $args[] = (string) $x; } }
    return $args;
}
function escrowOf(array $v): ?Escrow
{
    if (empty($v['escrow'])) { return null; }
    $e = $v['escrow'];
    $unknown = array_diff(array_keys($e), ['approver', 'commission', 'timeout', 'instruction']);
    if ($unknown !== []) { throw new RuntimeException('a vector names an escrow field this test does not know: ' . implode(',', $unknown)); }
    return new Escrow($e['approver'], $e['commission'] ?? 0, $e['timeout'] ?? 0, $e['instruction'] ?? '');
}
function envelope(array $v, string $body, string $recipient = ''): Zoobc\Zbc\SignedTransaction
{
    $def = Spec::command($v['command']);
    $sender = keyOf($v['key']);
    if ($def['recipient'] === 'required') { $recipient = Address::parseAccount($v['params']['recipient'], $v['chain'] ?? '')->bytes(); }
    elseif (str_starts_with($def['recipient'], 'from:')) { $recipient = Address::parseAccount($v['params'][substr($def['recipient'], 5)])->bytes(); }
    $message = $v['message'] ?? '';
    if (isset($v['node_registry'])) {   // claim-node: the registered owner, and the notice when the signer is someone else
        $text = $v['params']['node_privkey'];
        $node = NodeKeys::typedLayout($v['command'], $v['params']) ? NodeKeys::nodeArg($text)['hash'] : KeyPair::fromHex($text)->publicKey;
        [$recipient, $message] = Custom::claimNotice(Json::objects($v['node_registry']), $node, $sender->accountBytes());
    }
    return Transaction::sign($v['type'], $v['timestamp'], $sender, $recipient, $v['fee'], $body, SigningContext::of($v['genesis']), escrowOf($v), $message);
}
function checkSigned(array $v, Zoobc\Zbc\SignedTransaction $signed): void
{
    $name = $v['name']; $e = $v['expected'];
    same("$name unsigned", bin2hex($signed->unsigned), $e['unsigned_bytes']);
    same("$name digest", bin2hex($signed->digest), $e['digest']);
    same("$name signature", bin2hex($signed->signature), $e['signature']);
    same("$name bytes", bin2hex($signed->bytes), $e['transaction_bytes']);
    same("$name hash", bin2hex($signed->hash), $e['transaction_hash']);
    same("$name payload", canonical($signed->payload), canonical($e['payload']));
}
$KNOWN_VECTOR_FIELDS = ['timestamp', 'type', 'genesis', 'fee', 'node_registry', 'command', 'name', 'expected', 'message', 'options', 'escrow', 'files', 'reference_block', 'params', 'key', 'chain'];

test('core transactions', function () {
    foreach (load('transactions.json')['vectors'] as $v) {
        $p = $v['params'];
        $body = match ($v['command']) {
            'send-zbc' => Transaction::sendZbcBody((int) $p['amount']),
            'approve-escrow' => Transaction::approvalEscrowBody((int) $p['approval'], hex2bin($p['transaction_hash'])),
        };
        same("{$v['name']} body", bin2hex($body), $v['expected']['body']);
        checkSigned($v, envelope($v, $body));
    }
});

test('all transaction types', function () use ($KNOWN_VECTOR_FIELDS) {
    $vectors = array_merge(load('transactions-all.json')['vectors'], load('node-keys.json')['transactions']);
    $all = 0;
    foreach ($vectors as $v) {
        $all++;
        $unknown = array_diff(array_keys($v), $KNOWN_VECTOR_FIELDS);
        check("{$v['name']}: every field of the vector is known", $unknown === [], implode(',', $unknown));
        $def = Spec::command($v['command']);
        if ($def === null) { check("{$v['name']}: the command {$v['command']} is known", false); continue; }
        foreach (array_keys($v['params']) as $k) { check("{$v['name']}: the parameter $k is one of {$v['command']}", in_array($k, array_column($def['params'], 'name'), true)); }
        $sender = keyOf($v['key']); $ctx = SigningContext::of($v['genesis']); $recipient = '';
        $custom = $def['custom'] ?? '';
        if (in_array($custom, Commands::CUSTOM, true)) {
            $built = Commands::build($def, paramsOf($v), $sender, $ctx, $v['chain'] ?? '', null, strlen($v['message'] ?? ''));
            same("{$v['name']} type", $built->type, $v['type']);
            $body = $built->body; $recipient = $built->recipient;
        } elseif ($custom === 'multisig' || $custom === 'settle') {
            [$body] = Custom::body(new CustomInput($def, paramsOf($v), $sender, $ctx, $v['timestamp']));
        } else {
            $block = isset($v['reference_block']) ? new ReferenceBlock(hex2bin($v['reference_block']['block_hash']), $v['reference_block']['height']) : null;
            $bc = new BodyContext($sender, array_map('hex2bin', $v['files'] ?? []));
            Custom::computeFields(new CustomInput($def, paramsOf($v), $sender, $ctx, $v['timestamp'], $block), $bc);
            $body = Body::build($def, $v['params'], $bc);
        }
        same("{$v['name']} body", bin2hex($body), $v['expected']['body']);
        if ($v['name'] === 'claim-node/other-claimer') {
            // kept as committed (bare node keys, which the tools no longer build): its notice has the wording of the tools before
            // 0.7.2, so its body is compared and its envelope is not. node-keys.json has the claim with the notice of today.
            continue;
        }
        checkSigned($v, envelope($v, $body, $recipient));
    }
    same('the vectors of transactions-all.json', count(load('transactions-all.json')['vectors']), 83);
    check('every vector ran', $all === count($vectors));
});

test('every command has a vector', function () {
    $have = ['voucher-create' => true];   // its keys are random: scripts/check-commands-cli.py
    foreach (array_merge(load('transactions-all.json')['vectors'], load('node-keys.json')['transactions']) as $v) { $have[$v['command']] = true; }
    foreach (load('commands.json')['vectors'] as $c) { if ($c['expected']['exit_code'] === 0) { $have[$c['args'][0]] = true; } }
    $commands = array_column(Spec::commands(), 'command');
    same('commands without a vector', array_values(array_filter($commands, fn($c) => !isset($have[$c]))), []);
    same('helpers without a vector', array_values(array_filter(array_keys(Spec::helpers()), fn($c) => !isset($have[$c]))), []);
    same('transaction commands', count($commands), 86);
    same('helpers', count(Spec::helpers()), 10);
    same('message commands', count(Cli::MESSAGE_COMMANDS), 3);
    [$rc, $out] = cli(['list']);
    foreach (array_merge($commands, array_keys(Spec::helpers()), array_keys(Cli::MESSAGE_COMMANDS)) as $c) { check("list names $c", preg_match('/^  ' . preg_quote($c, '/') . ' /m', $out) === 1); }
    check('list names 99 commands', $rc === 0 && str_contains($out, '99 commands.'));
    foreach (['relay' . '-register', 'cancel' . '-longevity'] as $gone) {   // written in two parts: no line of this folder names them
        check("no command is called $gone", Spec::command($gone) === null && Spec::helper($gone) === null && preg_match('/^  ' . preg_quote($gone, '/') . ' /m', $out) !== 1);
        same("$gone is an unknown command", cli([$gone, 'x'])[0], 2);
    }
});

test('node keys', function () {
    $d = load('node-keys.json'); $c = $d['context']; $keys = $d['keys'];
    $owner = hex2bin($c['owner_account']); $locked = (int) $c['locked_balance']; $block = new ReferenceBlock(hex2bin($c['block_hash']), $c['block_height']);
    same('ownership message', bin2hex(NodeKeys::ownershipMessage($owner, $block)), $c['proof_message']);
    foreach ($keys as $k) {
        $key = new NodeKey(hex2bin($k['typed_key']));
        same("node key {$k['name']}", [$key->type, bin2hex($key->key()), bin2hex($key->typed), bin2hex($key->hash()), $key->name(), (string) $key->id(), bin2hex($key->accountBytes())],
            [$k['type'], $k['key'], $k['typed_key'], $k['key_hash'], $k['name'], (string) $k['node_id'], $k['node_account']]);
    }
    foreach ([[$keys[0], $keys[1]], [$keys[1], $keys[0]]] as [$k, $other]) {
        $key = new NodeKey(hex2bin($k['typed_key'])); $proof = hex2bin($k['proof_of_ownership']); $b = $k['bodies'];
        same("registration {$k['name']}", bin2hex(NodeKeys::registerBody($key, $owner, $locked, $proof)), $b['registration']);
        same("update, stake {$k['name']}", bin2hex(NodeKeys::updateBody($key->hash(), $locked, $proof)), $b['update_stake']);
        same("update, key change {$k['name']}", bin2hex(NodeKeys::updateBody($key->hash(), $locked, hex2bin($other['proof_of_ownership']), new NodeKey(hex2bin($other['typed_key'])))), $b['update_key_change']);
        same("removal {$k['name']}", bin2hex(NodeKeys::removeBody($key->hash())), $b['removal']);
        same("claim {$k['name']}", bin2hex(NodeKeys::claimBody($key->hash(), $proof)), $b['claim']);
    }
    $node = NodeKeys::keyPair($keys[0]['secret_text']);
    same('node key pair', bin2hex($node->nodeKey()->typed), $keys[0]['typed_key']);
    same('proof of ownership', bin2hex(NodeKeys::proofOfOwnership($owner, $node, $block)), $keys[0]['proof_of_ownership']);
    same('duty signature', bin2hex($node->signDigest(hex2bin($c['duty_digest']))), $keys[0]['duty_signature']);
    $s = $d['signature'];
    same('typed signature', bin2hex(NodeKeys::sign($s['domain'], hex2bin($s['message']), NodeKeys::keyPair($s['secret_text']))), $s['typed_signature']);
    foreach ($d['invalid']['typed_keys'] as $n) {
        check("typed key refused: {$n['case']}", thrown(fn() => new NodeKey(Encoding::isHex($n['typed_key']) ? hex2bin($n['typed_key']) : throw new InvalidArgumentException('not hex'))) instanceof InvalidArgumentException);
    }
    foreach ($d['invalid']['secret_texts'] as $n) { check("node key text refused: {$n['case']}", thrown(fn() => NodeKeys::keyPair($n['text'])) instanceof InvalidArgumentException); }
});

test('proof lines', function () {
    $d = load('node-keys.json');
    foreach ($d['proof_lines'] as $g) {
        $p = NodeProof::read($g['line']);
        same("read: {$g['case']}", [bin2hex($p->key->typed), bin2hex($p->message), bin2hex($p->signature), $p->blockHeight], [$g['typed_key'], $g['message'], $g['signature'], $g['block_height']]);
        same("written: {$g['case']}", NodeProof::write($p->key, $p->proof()), $g['line']);
        same("read with white space around it: {$g['case']}", NodeProof::read("  {$g['line']}\n")->proof(), $p->proof());
    }
    foreach ($d['invalid']['proof_lines'] as $n) { check("refused: {$n['case']}", thrown(fn() => NodeProof::read($n['line'])) instanceof InvalidArgumentException); }
    same('the lines of proof_checks', count($d['proof_checks']), 17);
    foreach ($d['proof_checks'] as $c) {
        $p = NodeProof::read($c['line']);
        $e = thrown(fn() => $p->check(hex2bin($c['account']), $c['tip_height']));
        if ($c['exit_code']) {
            check("proof check: {$c['case']}", $e instanceof ToolError && $e->getCode() === $c['exit_code'], $e === null ? 'taken' : get_class($e) . ' ' . $e->getCode());
        } else {
            check("proof check: {$c['case']}", $e === null, (string) $e?->getMessage());
            same("proof verified here: {$c['case']}", $p->verifiedHere(), $c['proof_verified']);
        }
    }
    // a public key or an R of small order: refused, whatever the equation says (S = 0 and R = the identity fit the identity key)
    $mine = KeyPair::SMALL_ORDER; sort($mine); $theirs = $d['small_order_points']; sort($theirs);
    same('the points of small order', $mine, $theirs);
    $one = hex2bin($d['small_order_points'][0]);
    check('a signature under the identity key', !KeyPair::verify('any message', $one . str_repeat("\0", 32), $one));
});

test('a point of small order is refused whatever its sign bit', function () {
    // signing.md 1a: the comparison leaves the top bit of the last byte out, so the list has ten encodings, two of them with
    // x = 0 and the sign bit set. A forged signature (R of small order, S = 0) under each is refused for two messages.
    $listed = array_map('hex2bin', load('node-keys.json')['small_order_points']);
    $ten = [];
    foreach ($listed as $p) { foreach ([0, 0x80] as $bit) { $q = $p; $q[31] = chr(ord($p[31]) & 0x7f | $bit); $ten[$q] = true; } }
    $ten = array_map('strval', array_keys($ten)); sort($ten); sort($listed);
    same('ten encodings', count($ten), 10);
    same('the list is the ten', array_map('bin2hex', $listed), array_map('bin2hex', $ten));
    check('x = 0 with the sign bit set, y = 1', in_array(hex2bin('01' . str_repeat('00', 30) . '80'), $ten, true));
    check('x = 0 with the sign bit set, y = -1', in_array(hex2bin('ec' . str_repeat('ff', 31)), $ten, true));
    $forged = 0; $taken = [];
    foreach ($ten as $key) { foreach ($ten as $r) { foreach (['pay me everything', 'pay me nothing'] as $message) {
        $forged++;
        if (KeyPair::verify($message, $r . str_repeat("\0", 32), $key)) { $taken[] = bin2hex($key) . ' ' . bin2hex($r) . ' ' . $message; }
    } } }
    same('forged signatures made', $forged, 200);
    same('forged signatures taken', $taken, []);
    foreach ($ten as $p) { check('has small order: ' . bin2hex($p), KeyPair::hasSmallOrder($p)); }
    // the libsodium of this machine may refuse all ten itself, so the forgeries above do not say whose refusal it was: the
    // port's own comparison is asked by name, for each of the ten as the key and as R, and verify is seen to go through it
    $honest = KeyPair::fromHex(str_repeat('11', 32)); $signature = $honest->sign('m');
    foreach ($ten as $p) {
        check('refused before the library, as the key: ' . bin2hex($p), KeyPair::refusedBeforeTheLibrary($signature, $p));
        check('refused before the library, as R: ' . bin2hex($p), KeyPair::refusedBeforeTheLibrary($p . substr($signature, 32), $honest->publicKey));
    }
    check('an honest signature is not refused before the library', !KeyPair::refusedBeforeTheLibrary($signature, $honest->publicKey));
    check('another length is refused before the library', KeyPair::refusedBeforeTheLibrary(substr($signature, 1), $honest->publicKey) && KeyPair::refusedBeforeTheLibrary($signature, substr($honest->publicKey, 1)));
    $source = (string) file_get_contents((new ReflectionClass(KeyPair::class))->getFileName());
    $verify = substr($source, (int) strpos($source, 'public static function verify('));
    $own = strpos($verify, 'self::refusedBeforeTheLibrary($signature, $publicKey)'); $library = strpos($verify, 'sodium_crypto_sign_verify_detached(');
    check('verify asks its own comparison first, the library after it', $own !== false && $library !== false && $own < $library && substr_count($source, 'sodium_crypto_sign_verify_detached(') === 1);
    // a good key: an R of small order under it is refused too
    $good = KeyPair::fromHex(str_repeat('11', 32));
    foreach ($ten as $r) { check('an R of small order under a good key: ' . bin2hex($r), !KeyPair::verify('pay me everything', $r . str_repeat("\0", 32), $good->publicKey)); }
    check('a good key is none of them', !KeyPair::hasSmallOrder($good->publicKey) && KeyPair::verify('m', $good->sign('m'), $good->publicKey));
    // R is a canonical encoding (signing.md 1a): the same point with y written as y + p is not taken
    $sig = $good->sign('m'); $r = substr($sig, 0, 32);
    foreach (['edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f', 'eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f'] as $h) {
        check("an R that is no canonical encoding: $h", !KeyPair::verify('m', hex2bin($h) . substr($sig, 32), $good->publicKey) && !KeyPair::verify('m', hex2bin($h) . str_repeat("\0", 32), hex2bin($h)));
    }
});

test('key proofs', function () {
    foreach (load('node-keys.json')['key_proofs'] as $k) {
        $def = Spec::command($k['command']); [$what, $tag] = Custom::REGISTRY_KEY_PROOF[$k['command']];
        same("tag: {$k['command']}", $tag, $k['tag']);
        $message = Custom::registryKeyProofMessage($tag, hex2bin($k['genesis']), hex2bin($k['sender_account']), hex2bin($k['body_without_proof']));
        same("message: {$k['command']}", bin2hex($message), $k['message']);
        same("key proof: {$k['command']}", bin2hex(KeyPair::fromHex($k['registered_seed'])->sign($message)), $k['key_proof']);
        same("the proof ends the body: {$k['command']}", end($def['body'])['name'], 'key_proof');
    }
});

test('chain layout', function () {
    $d = load('node-keys.json'); $answers = loadAnswer('node-keys.json');
    foreach ($answers->chain_info as $c) { same("chain info: {$c->case}", NodeKeys::typedNodeKeys($c->info, $c->fee_params), $c->typed_node_keys); }
    foreach ($d['layout_cases'] as $c) {
        same("node command: {$c['case']}", NodeKeys::isNodeCommand($c['command']), $c['node_command']);
        $e = thrown(fn() => NodeKeys::checkLayout(Spec::command($c['command']), $c['params'], $c['typed_node_keys']));
        check("chain layout: {$c['case']}", $c['refused'] ? ($e instanceof ToolError && $e->getCode() === 2) : $e === null, (string) $e?->getMessage());
    }
});

test("a node's name is no account", function () {
    $d = load('node-keys.json');
    $node = fn(?\Throwable $e, string ...$classes): bool => $e !== null && in_array(get_class($e), $classes, true) && preg_match("/a node's (name|own account)/", $e->getMessage()) === 1;
    foreach ($d['account_texts'] as $c) {
        if ($c['account']) { same("account text: {$c['case']}", bin2hex(Address::parseAccount($c['text'], $c['chain'])->bytes()), bin2hex(Address::parse($c['text'], $c['chain'])->bytes())); continue; }
        check("no account: {$c['case']}", $node(thrown(fn() => Address::parseAccount($c['text'], $c['chain'])), NodeAccountError::class));
        $escrow = new Escrow($c['text'], 0, 1);
        check("no approver, bytes: {$c['case']}", $node(thrown(fn() => $escrow->bytes()), NodeAccountError::class));
        check("no approver, payload: {$c['case']}", $node(thrown(fn() => $escrow->payload()), NodeAccountError::class));
    }
    $sender = KeyPair::fromHex(str_repeat('11', 32)); $ctx = SigningContext::of($d['transactions'][0]['genesis']);
    foreach ($d['account_params'] as $c) {
        $def = Spec::command($c['command']); $p = $c['params'];
        $param = array_values(array_filter($def['params'], fn($x) => $x['name'] === $c['param']))[0];
        check("no account: {$c['case']}", $node(thrown(fn() => Body::validateParam($param, $p[$c['param']])), ToolError::class));
        check("no body: {$c['case']}", $node(thrown(fn() => in_array($def['custom'] ?? '', ['multisig', 'settle'], true)
            ? Custom::body(new CustomInput($def, $p, $sender, $ctx, 1)) : Body::build($def, $p, new BodyContext($sender))), ToolError::class, NodeAccountError::class));
    }
});

test('a node account receives and approves nothing', function () use ($SEED1, $SEED2, $G) {
    $sender = KeyPair::fromHex($SEED1); $ctx = SigningContext::of($G); $to = KeyPair::fromHex($SEED2)->accountBytes();
    $node = "\x11\0\0\0" . str_repeat("\x01", 32);
    $e = thrown(fn() => Transaction::sign(Transaction::SEND_ZBC, 1, $sender, $node, 1, Transaction::sendZbcBody(1), $ctx));
    check('the library signs nothing for a node as recipient', $e instanceof NodeAccountError && $e->getMessage() === "a node's own account (type 17) receives nothing: name its owner's account", (string) $e?->getMessage());
    $e = thrown(fn() => Transaction::sign(Transaction::SEND_ZBC, 1, $sender, $to, 1, Transaction::sendZbcBody(1), $ctx, new Escrow('', 0, 1, '', $node)));
    check('the library signs nothing with a node as approver', $e instanceof NodeAccountError && $e->getMessage() === "a node's own account (type 17) approves no escrow", (string) $e?->getMessage());
    $name = NodeKeys::keyPair('ed25519:' . $SEED2)->address();
    $e = thrown(fn() => Commands::readBatch('send-zbc-batch', 'f', "# x\n$name,5\n"));
    check('the batch reader refuses a node in a line', $e instanceof ToolError && str_contains($e->getMessage(), "f line 2: a node's own account (type 17) receives nothing"), (string) $e?->getMessage());
    $e = thrown(fn() => Commands::readBatch('transfer-token-batch', 'f', "7,$name,5\n"));
    check('the batch reader refuses a node in a line of tokens', $e instanceof ToolError && str_contains($e->getMessage(), "f line 1: a node's own account (type 17) receives nothing"), (string) $e?->getMessage());
});

test('claim notice refusals', function () {
    foreach (load('transactions-all.json')['vectors'] as $v) {
        if ($v['name'] !== 'claim-node/other-claimer') { continue; }
        $node = KeyPair::fromHex($v['params']['node_privkey'])->publicKey; $claimer = KeyPair::fromHex($v['key'])->accountBytes();
        $noOwner = ['nodes' => array_map(fn($n) => ['account_address' => ''] + $n, $v['node_registry']['nodes'])];
        foreach ([[(object) ['nodes' => []], "not in the node's registry"], [Json::objects($noOwner), 'no owner account']] as [$registry, $why]) {
            $e = thrown(fn() => Custom::claimNotice($registry, $node, $claimer));
            check("claim-node refused: $why", $e instanceof InvalidArgumentException && str_contains($e->getMessage(), $why), (string) $e?->getMessage());
        }
        [$to, $notice] = Custom::claimNotice(Json::objects($v['node_registry']), $node, $claimer, 40320);
        same('the notice of today', $notice, 'Claim on your node ' . bin2hex($node) . '. It executes 40,320 blocks after the block that carries this claim, unless you remove the node with your owner key.');
        same('the wait of the chain, in the notice', str_contains(Custom::claimNotice(Json::objects($v['node_registry']), $node, $claimer, 1234567)[1], 'executes 1,234,567 blocks'), true);
    }
});

test('transaction id', function () {
    same('transaction id', Transaction::id(hex2bin('4ac2d11be8fe534bf2b2776fa7c1a3ece08e17f3b71e8d796545f5edde8b86fa')), 5427962248764179018);
});

test('numbers past 2^53 and past 2^63', function () {
    // PHP's integers have 64 bits with a sign, and its JSON reader makes a larger number a float: Json keeps the digits
    [$ok, $j] = Json::decode('{"a": 9007199254740993, "b": 9223372036854775807, "c": 9223372036854775808, "d": 18446744073709551615, "e": 1e30, "f": 2.0, "g": "18446744073709551615", "h": {}, "i": []}');
    check('read', $ok && $j->a === 9007199254740993 && $j->b === PHP_INT_MAX && $j->c instanceof BigNumber && $j->c->digits === '9223372036854775808' && $j->d instanceof BigNumber
        && is_float($j->e) && is_float($j->f) && $j->g === '18446744073709551615' && $j->h instanceof stdClass && $j->i === []);
    same('written as it was read', Json::encode($j), '{"a":9007199254740993,"b":9223372036854775807,"c":9223372036854775808,"d":18446744073709551615,"e":1.0e+30,"f":2.0,"g":"18446744073709551615","h":{},"i":[]}');
    same('the 8 bytes of 2^64 - 1', bin2hex(Encoding::le64(Body::parseInteger('18446744073709551615', 'uint64', 'n'))), 'ffffffffffffffff');
    same('the 8 bytes of 2^63', bin2hex(Encoding::le64(Body::parseInteger('9223372036854775808', 'uint64', 'n'))), '0000000000000080');
    check('2^64 is out of range', thrown(fn() => Body::parseInteger('18446744073709551616', 'uint64', 'n')) instanceof ToolError);
    foreach (['NaN', '{"x": NaN}', '{"x": Infinity}', '{"x": -Infinity}', "{\"x\": \"\xff\xfe\"}", '', '{'] as $text) { check('no JSON: ' . bin2hex($text), Json::decode($text)[0] === false); }
});

// ---- the command line, without a node ---------------------------------------------------------

test('cli offline reproduces every vector', function () use ($scratch) {
    // every vector but those of the commands that ask a node for a block: scripts/check-commands-cli.py runs them
    $ran = 0; $withAFile = 0;
    foreach (array_merge(load('transactions.json')['vectors'], load('transactions-all.json')['vectors'], load('node-keys.json')['transactions']) as $v) {
        $def = Spec::command($v['command']);
        if ($def['needs_node']) { continue; }
        $p = $v['params']; $args = [$v['command'], $v['key']];
        foreach ($v['files'] ?? [] as $name => $content) {   // a parameter that names a file: the vector holds its bytes
            $p[$name] = "$scratch/vector-$withAFile-$name";
            file_put_contents($p[$name], (string) hex2bin($content));
            $withAFile++;
        }
        foreach (array_slice($def['params'], 1) as $pd) { if (!($v['command'] === 'liquid-payment' && $pd['name'] === 'token_id')) { $args[] = $p[$pd['name']] ?? $pd['default'] ?? ''; } }
        array_push($args, '--fee', (string) $v['fee'], '--timestamp', (string) $v['timestamp'], '--genesis', $v['genesis'], '--offline', ...optionArgs($v, $def));
        if (($v['message'] ?? '') !== '') { array_push($args, '--message', $v['message']); }
        if (!empty($v['escrow'])) {
            $e = $v['escrow']; array_push($args, '--escrow-approver', $e['approver'], '--escrow-commission', (string) $e['commission'], '--escrow-timeout', (string) $e['timeout']);
            if (($e['instruction'] ?? '') !== '') { array_push($args, '--escrow-instruction', $e['instruction']); }
        }
        if ($v['command'] === 'liquid-payment' && ($p['token_id'] ?? '0') !== '0') { array_push($args, '--token', $p['token_id']); }
        [$rc, $out, $err] = cli($args);
        $j = answer($out); $ran++;
        same("{$v['name']} exit", $rc, 0);
        same("{$v['name']} hash", $j['transaction_hash'] ?? null, $v['expected']['transaction_hash']);
        same("{$v['name']} unsigned bytes", $j['unsigned_bytes'] ?? null, $v['expected']['unsigned_bytes']);
        same("{$v['name']} payload", canonical($j['payload'] ?? null), canonical($v['expected']['payload']));
    }
    check('vectors ran, two of them with a file', $ran > 80 && $withAFile >= 2, "$ran, $withAFile");
    foreach (glob("$scratch/vector-*") ?: [] as $f) { unlink($f); }
});

test('cli exit codes', function () {
    $cases = load('cli.json')['vectors'];
    same('the cases of cli.json', count($cases), 164);
    $known = ['case', 'args', 'stdin', 'env', 'exit_code', 'error_class', 'error_has', 'output_excludes', 'output_has', 'stderr', 'success'];
    foreach (array_merge($cases, load('node-keys.json')['cli']) as $c) {
        check("{$c['case']}: every field of the case is known", array_diff(array_keys($c), $known) === [], implode(',', array_diff(array_keys($c), $known)));
        [$rc, $out, $err] = cli($c['args'], $c['stdin'] ?? null, $c['env'] ?? []);
        $j = answer($out);
        same("exit: {$c['case']}", $rc, $c['exit_code']);
        if (!empty($c['error_class'])) { same("error class: {$c['case']}", $j['error_class'] ?? null, $c['error_class']); }
        if (array_key_exists('success', $c) && $j !== []) { same("success: {$c['case']}", $j['success'] ?? null, $c['success']); }
        foreach ($c['output_has'] ?? [] as $k => $x) { same("output $k: {$c['case']}", $j[$k] ?? null, $x); }
        if (isset($c['error_has'])) { check("the error holds its words: {$c['case']}", str_contains((string) ($j['error'] ?? ''), $c['error_has']), "{$c['error_has']} / " . ($j['error'] ?? '')); }
        if (array_key_exists('stderr', $c)) {
            $lines = array_filter(preg_split('/(?<=\n)/', $err), fn($l) => $l !== '' && !(str_starts_with($l, 'fee: ') && str_contains($l, 'assumed')));
            same("standard error: {$c['case']}", implode('', $lines), $c['stderr']);
        }
        foreach ($c['output_excludes'] ?? [] as $secret) { check("a text that stands nowhere in the output: {$c['case']}", !str_contains($out . $err, $secret), $out . $err); }
    }
});

test('the price by size leaves the chain\'s own figures', function () use ($SEED1) {
    $err = '';
    [$o, $call] = cliObject([], $err);
    $options = new Zoobc\Zbc\Options(); $options->offline = true;
    $ask = fn(int $fee) => $call('feeOfSize', [1, $options, new Client(), KeyPair::fromHex($SEED1), str_repeat('x', 300), '', 0, null, $fee, 0]);
    same("a duty's 0 stays; offline the default stays", [$ask(0), $ask(7)], [0, 7]);
    check('and standard error says that it is assumed', str_contains((string) $err, 'so the default of 7 atomic units is assumed'), (string) $err);
});

test('the new node key is named', function () use ($SEED2) {
    $words = "ZBC_NEW_NODE_KEY is set, but the command names no new key: give @env to change the node's key, or unset the variable to change the stake only";
    $t = null;
    foreach (load('node-keys.json')['transactions'] as $x) { if ($x['command'] === 'update-node' && str_starts_with($x['params']['new_node_privkey'] ?? '', 'ZBCNODE1:')) { $t = $x; break; } }
    check('the vector of a key change by a proof line is there', $t !== null);
    $args = fn(string ...$new) => ['update-node', $t['key'], $t['params']['node_privkey'], $t['params']['locked_balance'], ...$new, '--fee', (string) $t['fee'], '--timestamp', (string) $t['timestamp'],
        '--genesis', $t['genesis'], '--offline'];
    $env = ['ZBC_NEW_NODE_KEY' => $t['params']['new_node_privkey']];
    foreach ([$args(), $args('')] as $a) {
        [$rc, $out] = cli($a, null, $env);
        same('no new key named', [$rc, answer($out)['error'] ?? null], [2, $words]);
    }
    [$rc, $out] = cli(['update-node', '--json-input', '--genesis', $t['genesis'], '--offline'], json_encode(['sender_privkey' => $t['key'], 'node_privkey' => $t['params']['node_privkey'],
        'locked_balance' => $t['params']['locked_balance']]), $env);
    same('no new key named in --json-input', [$rc, answer($out)['error'] ?? null], [2, $words]);
    [$rc, $out] = cli($args('@env'), null, $env);   // named: the key change of the vector
    same('named: the key change of the vector', [$rc, answer($out)['transaction_hash'] ?? null], [0, $t['expected']['transaction_hash']]);
    [, $call] = cliObject(['ZBC_NODE_KEY' => "ed25519:$SEED2"]);
    $v = [];
    $call('readSecrets', [[['name' => 'node_privkey', 'kind' => 'privkey', 'env' => 'ZBC_NODE_KEY', 'required' => true, 'help' => '']], &$v]);
    same('a required key still reads its variable when its place is empty', $v['node_privkey'] ?? null, "ed25519:$SEED2");
});

test('no refusal repeats a typed key', function () {
    // cli-contract.md 4: a key in the place of every argument of every recorded command, as an argument and inside --json-input,
    // as typed and in capitals with 0x. Whatever the tool then says, it does not say the key.
    $key = str_repeat('3a7c', 16);   // no key of the vectors
    $runs = 0; $refusals = 0; $said = [];
    foreach (array_merge(load('transactions.json')['vectors'], load('transactions-all.json')['vectors'], load('node-keys.json')['transactions']) as $v) {
        $def = Spec::command($v['command']);
        if ($def['needs_node'] || array_filter($def['params'], fn($p) => $p['kind'] === 'file')) { continue; }
        $names = array_column(array_slice($def['params'], 1), 'name');
        $args = [$v['command'], $v['key']];
        foreach (array_slice($def['params'], 1) as $pd) { $args[] = $v['params'][$pd['name']] ?? $pd['default'] ?? ''; }
        array_push($args, '--fee', (string) $v['fee'], '--timestamp', (string) $v['timestamp'], '--genesis', $v['genesis'], '--offline', ...optionArgs($v, $def));
        for ($i = 2; $i < count($args); $i++) {
            if (in_array($args[$i], ['--offline', '--genesis'], true) || $args[$i - 1] === '--genesis') { continue; }   // a genesis hash of 64 hex is one
            foreach ([$key, '0x' . strtoupper($key)] as $typed) {
                $a = $args; $a[$i] = $typed;
                [$rc, $out, $err] = cli($a);
                $runs++;
                if ($rc !== 0) { $refusals++; if (str_contains(strtolower($out . $err), $key)) { $said[] = "{$v['name']}, argument $i"; } }
            }
        }
        $fields = array_combine(array_merge([$def['params'][0]['name']], $names), array_slice($args, 1, 1 + count($names)));
        $fields['fee'] = (string) $v['fee']; $fields['timestamp'] = $v['timestamp'];
        foreach (array_slice(array_keys($fields), 1) as $k) {
            [$rc, $out, $err] = cli(array_merge([$v['command'], '--json-input', '--genesis', $v['genesis'], '--offline'], optionArgs($v, $def)), json_encode(array_merge($fields, [$k => $key])));
            $runs++;
            if ($rc !== 0) { $refusals++; if (str_contains(strtolower($out . $err), $key)) { $said[] = "{$v['name']}, field $k"; } }
        }
    }
    same('refusals that repeat the key', $said, []);
    check("more than 500 refusals in $runs runs", $refusals > 500, (string) $refusals);
    // the rule itself: what was typed, what holds it and what it holds; a hash nobody typed stays
    Typed::forget();
    Typed::note('send-zbc', '0x' . strtoupper($key), str_repeat('ab', 23));
    same('what was typed', Typed::without("got: $key."), 'got: <64 hex characters, not repeated: they may be a key>.');
    same('what holds it', Typed::without("got: 00{$key}ff"), 'got: <68 hex characters, not repeated: they may be a key>');
    $hash = str_repeat('cd', 32);
    same('a hash nobody typed stays', Typed::without("hash $hash and " . str_repeat('ab', 23)), "hash $hash and " . str_repeat('ab', 23));
    Typed::note(str_repeat('ef', 40));
    same('what it holds', Typed::without('part ' . str_repeat('ef', 32)), 'part <64 hex characters, not repeated: they may be a key>');
    Typed::forget();
});

test('a URL that is nothing but hex names no machine', function () use ($SEED1, $TO, $G) {
    // cli-contract.md 2: 48 or more hex characters as the host, with or without a scheme, 0x, a port or a path, are a key in the
    // wrong place. The URL is refused before anything is looked up, also with --offline, and the refusal does not repeat it.
    $key = str_repeat('3a7c', 16); $k48 = substr($key, 0, 48); $k47 = substr($key, 0, 47);
    foreach ([[$key, 64], ["http://$key:8080/api", 64], ['HTTPS://0X' . strtoupper($key), 66], [$k48, 48], ["http://[$k48]:80", 48], ["0x$k48", 50]] as [$url, $n]) {
        same("refused: $url", Client::nodeUrl($url), ['', "the node URL is refused: it is nothing but $n hex characters, which names no machine. They are not repeated: they may be "
            . 'a key given in the wrong place. Nothing was asked of it']);
        check("may be a key: $url", Client::urlMayBeAKey($url));
        $e = thrown(fn() => (new Client($url))->nodeInfo());
        check("the library asks nothing of $url", $e instanceof ToolError && $e->getCode() === 2 && !str_contains(strtolower($e->getMessage()), substr($key, 0, 40)), (string) $e?->getMessage());
    }
    foreach ([$k47, "0x$k47", "$key.example.org", "http://node-$key:8080", "ftp://$key", "{$key}g"] as $url) { check("a host like another, or refused for another reason: $url", !Client::urlMayBeAKey($url)); }
    same('47 hex characters are a host', Client::nodeUrl($k47)[0], "http://$k47");
    $pay = ['send-zbc', $SEED1, $TO, '1', '--genesis', $G];
    foreach ([['--api', $key], ['--api', $key, '--offline'], ['1000', $key], ['--api', "http://0x$key:8080/x", '--offline']] as $args) {
        [$rc, $out, $err] = cli(array_merge($pay, $args));
        same('refused: ' . implode(' ', $args), [$rc, answer($out)['error_class'] ?? null, str_contains($out . $err, $key)], [2, 'usage', false]);
    }
    [$rc, $out, $err] = cli(array_merge($pay, ['--offline']), null, ['ZBC_API' => $key]);
    same('refused in ZBC_API, offline too', [$rc, str_contains($out . $err, $key)], [2, false]);
    [$rc, $out, $err] = cli(['send-zbc', '--json-input', '--genesis', $G, '--offline'], json_encode(['sender_privkey' => $SEED1, 'recipient' => $TO, 'amount' => '1', 'api_url' => $key]));
    same('refused as api_url, offline too', [$rc, str_contains($out . $err, $key)], [2, false]);
    same('--offline: nothing else of the URL is looked at', cli(array_merge($pay, ['--offline', '--api', 'ftp://nowhere']))[0], 0);
    // the place of the hex test: after the scheme's and the characters', before the port's. A URL the tests before it refuse is
    // refused in their words when a node is asked, and is not looked at with --offline, a key in it or not
    check('the hex test stands before the port\'s', Client::urlMayBeAKey("$key:99999"));
    foreach ([["ftp://$key", 'is neither http:// nor https://'], ["$key/a b", 'its path holds'], ["u@$key", 'its host part holds'], ["[$key", 'does not close it']] as [$url, $words]) {
        check("refused in its own words: $url", str_contains(Client::nodeUrl($url)[1], $words) && !Client::urlMayBeAKey($url));
        [$rc, $out, $err] = cli(array_merge($pay, ['--api', $url]));
        same("when a node is asked: $url", [$rc, str_contains(answer($out)['error'] ?? '', $words), str_contains($out . $err, $key)], [2, true, false]);
        [$rc, $out, $err] = cli(array_merge($pay, ['--api', $url, '--offline']));
        same("with --offline: $url", [$rc, str_contains($out . $err, $key)], [0, false]);
    }
});

test('a multisig names what the second signer gives', function () use ($SEED1, $SEED2, $G) {
    // api.md 3c: with no inner fee given and no price named, 10000000 is signed and standard error says that it is assumed,
    // offline too. The answer names inner_fee and inner_timestamp; a second signer who gives both again signs the same inner transaction.
    $one = KeyPair::fromHex($SEED1)->address(); $two = KeyPair::fromHex($SEED2)->address();
    $tail = ['--fee', '7000000', '--timestamp', '1700000123', '--genesis', $G, '--rule', 'multisig_participant_tag=on', '--offline'];
    [$rc, $out, $err] = cli(array_merge(['multisig', $SEED1, "$one,$two", '2', '0', $SEED1, $two, '1000'], $tail));
    $first = answer($out);
    same('the first signer', [$rc, $first['inner_fee'] ?? null, $first['inner_timestamp'] ?? null], [0, 10000000, 1700000123]);
    same('standard error', $err, 'inner fee: none was given and no node is asked (--offline), so 10000000 atomic units (0.1 ZBC) is assumed. This inner transaction can cost more: '
        . "ask a node GET /api/v1/blockchain/estimate-fee?type=1&body_length=8&message_length=0 and give it as inner_fee.\n");
    [$rc, $out, $err] = cli(array_merge(['multisig', $SEED2, "$one,$two", '2', '0', $SEED2, $two, '1000', (string) $first['inner_fee']], $tail));
    $second = answer($out);
    same('the second signer', [$rc, $err], [0, '']);
    foreach (['inner_tx_hash', 'inner_fee', 'inner_timestamp', 'participant_digest'] as $k) { same("the same $k", $second[$k] ?? null, $first[$k] ?? 0); }
    check('another outer transaction', ($second['transaction_hash'] ?? '') !== ($first['transaction_hash'] ?? ''));
    same('the form of the digest', $first['digest_form'] ?? null, 'participant');
    [$rc, $out] = cli(array_merge(['multisig', $SEED1, "$one,$two", '2', '0', $SEED1, $two, '1000'], ['--genesis', $G, '--rule', 'multisig_participant_tag=off', '--offline']));
    check('the rule stated as off is refused', $rc === 2 && str_contains(answer($out)['error'] ?? '', '--rule multisig_participant_tag=off asks for the form before it'), $out);
});

test('the time-out of the environment', function () {
    // cli-contract.md 2: ZBC_TIMEOUT is the default of --timeout when it is digits only and from 1 to 86400; anything else is
    // not used and is no error; what is typed wins, a typed 20 too.
    foreach ([['1', 1], ['86400', 86400], ['007', 7], ['abc', 20], ['12abc', 20], ['0', 20], ['86401', 20], ['-5', 20], [' 5', 20], ['+5', 20], ['+1', 20], ["5\n", 20], ['', 20], ["\u{0665}", 20],
              ['99999999999999999999999', 20]] as [$value, $want]) {
        [, $call] = cliObject(['ZBC_TIMEOUT' => $value]);
        same('ZBC_TIMEOUT ' . json_encode($value), $call('parseArgs', [[]])[1]->timeout, $want);
        same('a typed 20 wins over ' . json_encode($value), $call('parseArgs', [['--timeout', '20']])[1]->timeout, 20);
        same('--timeout-seconds wins over ' . json_encode($value), $call('parseArgs', [['--timeout-seconds', '3']])[1]->timeout, 3);
    }
    foreach ([['0', '--timeout must be > 0'], ['86401', 'out of range (at most 86400)'], ['99999999999999999999999', 'out of range (at most 86400)'], ['x', 'must be a whole number of seconds'], ['-1', 'must be a whole number of seconds']] as [$typed, $words]) {
        [$rc, $out] = cli(['send-zbc', 'x', 'y', '1', '--timeout', $typed]);
        check("--timeout $typed is refused", $rc === 2 && str_contains(answer($out)['error'] ?? '', $words), $out);
    }
    foreach (['1', '86400'] as $typed) { same("--timeout $typed is taken", cli(['list', '--timeout', $typed])[0], 0); }
});

test('what may be a key', function () use ($SEED1, $TO, $G) {
    // cli-contract.md 4, the two limits: 48 hex characters in a row, and a whole value of 60 to 130 characters that is hex but
    // for one or two of them. What the environment gives the tool counts as typed.
    $named = fn(int $n) => "<$n hex characters, not repeated: they may be a key>"; $whole = fn(int $n) => "<$n characters, not repeated: they may be a key>";
    $run = str_repeat('3a7c', 12);
    $slip = str_repeat('11', 15) . '1O' . str_repeat('11', 16);   // a key with 'O' for a digit in its middle: no 48 hex characters in a row
    Typed::forget();
    $r47 = str_replace('3', '5', substr($run, 0, 47));
    Typed::note($run, $r47);
    same('48 in a row', Typed::without('got: ' . strtoupper($run)), 'got: ' . $named(48));
    same('47 in a row are shown', Typed::without("got: $r47"), "got: $r47");
    Typed::forget();
    $wrapped = substr($slip, 0, 30) . "\n" . substr($slip, 30);
    foreach ([[$slip, $slip], ["0x$slip", "0x$slip"], ["--fee=$slip", $slip], ["{\"amount\": \"$slip\"}", $slip], [$wrapped, $wrapped], ["--$slip", $slip], [substr($slip, 0, 60), substr($slip, 0, 60)],
              [$slip . str_repeat('ab', 33), $slip . str_repeat('ab', 33)]] as [$typed, $said]) {
        Typed::note($typed);
        same('hex but for one or two: ' . json_encode($typed), Typed::without('got: ' . strtoupper($said) . '.'), 'got: ' . $whole(strlen($said)) . '.');
        Typed::forget();
    }
    // no key with a slip: too short, too long, three characters that are no hex, or all of it hex (the run's limit then)
    foreach ([substr($slip, 0, 59), implode('O', array_fill(0, 3, str_repeat('1', 43))), substr($slip, 0, 20) . 'xyz' . substr($slip, 23), str_repeat('11', 23) . '1'] as $typed) {
        Typed::note($typed);
        same("no key: $typed", Typed::without("got: $typed."), "got: $typed.");
        Typed::forget();
    }
    Typed::note($slip);
    same('a hash nobody typed stays, whatever was typed beside it', Typed::without('hash ' . str_repeat('cd', 32)), 'hash ' . str_repeat('cd', 32));
    Typed::forget();
    check('the limits', Typed::mayBeAKey($run) && !Typed::mayBeAKey($r47) && Typed::mayBeAKey($slip) && !Typed::mayBeAKey(substr($slip, 0, 59)) && Typed::hexButForTwo($slip) && !Typed::hexButForTwo($run));
    // the environment's values the tool reads: a refusal that quotes one does not repeat it
    $key = str_repeat('3a7c', 16);
    foreach ([['ZBC_API', "ftp://$key", ['--genesis', $G]], ['ZBC_API', "http://$key.example:99999", ['--genesis', $G]], ['ZOOBC_GENESIS_HASH', "{$key}zz", ['--offline']],
              ['ZOOBC_GENESIS_HASH', $slip, ['--offline']]] as [$name, $value, $args]) {
        [$rc, $out, $err] = cli(array_merge(['send-zbc', $SEED1, $TO, '1', '--fee', '1000'], $args), null, [$name => $value]);
        same("$name=$value is refused", $rc, 2);
        check("and not repeated: $name", !str_contains($out . $err, $key) && !str_contains($out . $err, $slip), $out . $err);
    }
});

test('a line of a batch file repeats no key', function () use ($SEED1, $TO, $G, $scratch) {
    // commands.md 3: a line of the file counts as typed. A key in any column, whole, cut short or with a wrong character, is
    // named by its line and its place and not shown: by the command, and by the library's reader on its own.
    $key = str_repeat('3a7c', 16); $slip = str_repeat('11', 15) . '1O' . str_repeat('11', 16);
    $good = ['send-zbc-batch' => "$TO,1\n", 'transfer-token-batch' => "42,$TO,1\n"];
    $runs = 0;
    mkdir("$scratch/batch");
    foreach ([$key, substr($key, 0, 48), $slip, strtoupper($key)] as $bad) {
        foreach ([['send-zbc-batch', "$bad,2"], ['send-zbc-batch', "$TO,$bad"], ['transfer-token-batch', "42,$bad,2"], ['transfer-token-batch', "$bad,$TO,2"], ['transfer-token-batch', "42,$TO,$bad"]] as [$command, $line]) {
            $text = $good[$command] . "$line\n"; $path = "$scratch/batch/pay.csv";
            file_put_contents($path, $text);
            [$rc, $out, $err] = cli([$command, $SEED1, $path, '--genesis', $G, '--offline']);
            same("$command, $line: exit", $rc, 2);
            check("$command: the line is named", str_contains($out, 'pay.csv line 2: '), $out);
            check("$command: the key is not shown", !str_contains(strtolower($out . $err), strtolower($bad)), $out . $err);
            Typed::forget();
            $e = thrown(fn() => Commands::readBatch($command, 'pay.csv', $text));
            check("$command: the reader on its own", $e instanceof ToolError && !str_contains(strtolower($e->getMessage()), strtolower($bad)) && str_contains($e->getMessage(), 'pay.csv line 2: '), (string) $e?->getMessage());
            Typed::forget();
            $runs++;
        }
    }
    same('runs', $runs, 20);
});

test("a spreadsheet's list is read, and a key with a blank in it is not repeated", function () use ($TO) {
    // commands.md 3, through the library's reader: the command line is checked by the cases of commands.json.
    $bom = "\xef\xbb\xbf"; $eth = '0x' . str_repeat('ab', 20);
    $read = fn(string $command, string $text): array => array_map(fn($a) => [$a->line, $a->token, $a->amount], Commands::readBatch($command, 'b.csv', $text));
    $refusal = function (string $command, string $text): string { Typed::forget(); $e = thrown(fn() => Commands::readBatch($command, 'b.csv', $text)); Typed::forget(); return $e instanceof ToolError ? $e->getCode() . ' ' . $e->getMessage() : 'NOT REFUSED'; };
    same('a mark, quotes and CRLF', $read('send-zbc-batch', "$bom\"$TO\",\"250\"\r\n\"$TO\"\t7\r\n"), [[1, 0, 250], [2, 0, 7]]);
    same('a comment after the mark', $read('send-zbc-batch', "$bom# paid in May\n$TO,5\n"), [[2, 0, 5]]);
    same('tokens, every field in quotes', $read('transfer-token-batch', "$bom\"42\",\"$TO\",\"9\"\n"), [[1, 42, 9]]);
    same('no mark, no quotes: as before', $read('send-zbc-batch', "$TO,5\n"), [[1, 0, 5]]);
    check('a second mark stays in its field', str_starts_with($refusal('send-zbc-batch', "$bom$bom$TO,5\n"), '2 b.csv line 1: invalid recipient'), $refusal('send-zbc-batch', "$bom$bom$TO,5\n"));
    check('a mark on the second line stays in its field', str_starts_with($refusal('send-zbc-batch', "$TO,5\n$bom$TO,5\n"), '2 b.csv line 2: invalid recipient'));
    same('two quotes are an empty field, which is no amount', $refusal('send-zbc-batch', "$TO,\"\"\n"), '2 b.csv line 1: amount must be a whole number, got ""');
    same('one quote is one character', $refusal('send-zbc-batch', "$TO,\"\n"), '2 b.csv line 1: amount must be a whole number, got "' . '""');
    same('a comma inside quotes parts two fields', $refusal('send-zbc-batch', "$TO,\"1,000\"\n"), '2 b.csv line 1: expected recipient,amount (3 fields given)');
    check('a quote that is not closed stays', str_starts_with($refusal('send-zbc-batch', "\"$TO,5\n"), '2 b.csv line 1: invalid recipient'));
    same('only one pair is taken off', $refusal('send-zbc-batch', "$TO,\"\"5\"\"\n"), '2 b.csv line 1: amount must be a whole number, got ""5""');
    // a key with a blank or a tab in it, in every column: the line's number and its form, nothing of the line
    $key = str_repeat('3a7c', 16); $runs = 0;
    $alone = fn(string $form): string => "2 b.csv line 2: expected $form; nothing of the line is repeated: without its blanks it holds 48 or more hex characters in a row, which may be a private key";
    foreach ([' ', "\t", '  ', " \t "] as $blank) {
        foreach ([10, 30, 47] as $at) {
            $broken = substr($key, 0, $at) . $blank . substr($key, $at);
            foreach ([['send-zbc-batch', $broken], ['send-zbc-batch', "$broken,5"], ['send-zbc-batch', "$TO,$broken"], ['send-zbc-batch', "\"$broken\",5"], ['transfer-token-batch', "$broken,$TO,5"], ['transfer-token-batch', "42,$broken,5"],
                      ['transfer-token-batch', "42,$TO,$broken"], ['transfer-token-batch', "42,$TO,5,$broken"]] as [$command, $line]) {
                $good = $command === 'send-zbc-batch' ? "$TO,1\n" : "42,$TO,1\n";
                same("$command, a key broken at $at by " . json_encode($blank) . ' in ' . str_replace([$broken, $TO], ['KEY', 'TO'], $line), $refusal($command, "$good$line\n"),
                    $alone($command === 'send-zbc-batch' ? 'recipient,amount' : 'token_id,recipient,amount'));
                $runs++;
            }
        }
    }
    same('runs', $runs, 96);
    // never for the run alone: this line is good, though without its blank it is 49 hex characters in a row
    same('an Ethereum address, a blank and an amount of nine digits', $read('send-zbc-batch', "$eth 123456789\n"), [[1, 0, 123456789]]);
    // a refused line with a run that no blank breaks keeps its own words (with the key named, not shown)
    $whole = $refusal('send-zbc-batch', "$TO,5\n$key,5\n");
    check('a whole key is refused in the words of its column', str_starts_with($whole, '2 b.csv line 2: invalid recipient') && !str_contains($whole, $key) && !str_contains($whole, 'without its blanks'), $whole);
    same('the longest run of hex', [Commands::longestHexRun(''), Commands::longestHexRun(str_repeat('a', 47)), Commands::longestHexRun(str_repeat('a', 48) . ' ' . str_repeat('B', 50) . 'g'), Commands::longestHexRun('0x' . str_repeat('ab', 24))], [0, 0, 50, 48]);
});

test('a fee for each line that fits no 64 bits is refused by name', function () use ($SEED1, $TO, $G, $scratch) {
    // a batch's fee is for each line: the product can pass 2^63, where PHP has no whole number. A usage error that names the
    // fee, before anything is signed; never an error of PHP with the place of the installed source in it.
    $off = ['--genesis', $G, '--timestamp', '1700000000', '--offline'];
    file_put_contents("$scratch/one.csv", "$TO,1\n"); file_put_contents("$scratch/two.csv", "$TO,1\n$TO,2\n"); file_put_contents("$scratch/many.csv", str_repeat("$TO,1\n", 26));
    $run = function (string $file, string $fee) use ($SEED1, $off, $scratch): array { [$rc, $out] = cli(array_merge(['send-zbc-batch', $SEED1, "$scratch/$file", '--fee', $fee], $off)); return [$rc, answer($out), $out]; };
    $half = intdiv(PHP_INT_MAX, 2);
    [$rc, $j] = $run('two.csv', (string) $half);
    same('two lines, the largest fee whose double fits', [$rc, $j['transactions'][0]['fee'] ?? null], [0, 2 * $half]);
    [$rc, $j] = $run('one.csv', (string) PHP_INT_MAX);
    same('one line, the largest fee', [$rc, $j['transactions'][0]['fee'] ?? null], [0, PHP_INT_MAX]);
    foreach ([['two.csv', (string) PHP_INT_MAX, 2], ['two.csv', (string) ($half + 1), 2], ['many.csv', (string) (intdiv(PHP_INT_MAX, 25) + 1), 25]] as [$file, $fee, $lines]) {
        [$rc, $j, $out] = $run($file, $fee);
        same("$file, a fee of $fee for each line", [$rc, $j['exit_code'] ?? null, $j['error_class'] ?? null, isset($j['transactions'])], [2, 2, 'usage', false]);
        check("$file, a fee of $fee: the fee is named", ($j['error'] ?? '') === "--fee $fee for each of the $lines lines of a transaction is more than 9223372036854775807, the most a fee can be: nothing was signed", $out);
        check("$file, a fee of $fee: no place of the source", !str_contains($out, 'called in') && !str_contains($out, '.php') && !str_contains($out, dirname(__DIR__)), $out);
    }
    [$rc, $j] = $run('many.csv', (string) intdiv(PHP_INT_MAX, 25));
    same('26 lines, the largest fee that fits 25 times', [$rc, array_column($j['transactions'] ?? [], 'fee')], [0, [25 * intdiv(PHP_INT_MAX, 25), intdiv(PHP_INT_MAX, 25)]]);
    // before a node is asked: a node that is not there is not the refusal
    [$rc, $out] = cli(['send-zbc-batch', $SEED1, "$scratch/two.csv", '--fee', (string) PHP_INT_MAX, '--api', 'http://127.0.0.1:9', '--timeout', '2']);
    same('the fee is refused before the chain is asked for', [$rc, answer($out)['error_class'] ?? null], [2, 'usage']);
    // each line pays what it says; only a sum that is more than 64 bits hold has no place in the answer
    file_put_contents("$scratch/sum.csv", "$TO," . PHP_INT_MAX . "\n$TO,1\n" . str_repeat("$TO,1\n", 24));
    [$rc, $j] = $run('sum.csv', '1');
    same('a row whose amounts add up to more than 2^63 - 1 has no total, the next one has', [$rc, array_map(fn($r) => $r['total_amount'] ?? 'none', $j['transactions'] ?? [])], [0, ['none', 1]]);
    [$rc, $out] = cli(array_merge(['send-zbc-batch', $SEED1, "$scratch/sum.csv", '--verbose'], $off));
    check('the table of --verbose shows a dash for it', $rc === 0 && preg_match('/^  1  1-25 +25 +- +/m', $out) === 1, $out);
    foreach (['one.csv', 'two.csv', 'many.csv', 'sum.csv'] as $f) { unlink("$scratch/$f"); }
    // an error of PHP itself that does reach the output says what, not where in the installed files
    $e = thrown(fn() => (function (int $fee): int { return $fee; })(...[PHP_INT_MAX * 2]));
    check('a TypeError names the file it was called in', $e instanceof TypeError && str_contains($e->getMessage(), 'called in') && str_contains($e->getMessage(), __FILE__), (string) $e?->getMessage());
    $words = Cli::internalWords($e);
    check('the words of an internal error leave that out', str_contains($words, 'must be of type int, float given') && !str_contains($words, 'called in') && !str_contains($words, dirname(__DIR__)), $words);
    same('any other error keeps its words', Cli::internalWords(new RuntimeException('Path must not be empty')), 'Path must not be empty');
});

test('a number is digits only', function () use ($SEED1, $TO, $G) {
    // cli-contract.md 7: a plus sign before a number and a space around it are refused. A number that is no number in
    // --json-input is a usage error, never an internal one.
    $off = ['--genesis', $G, '--timestamp', '1700000000', '--offline'];
    $seed = $SEED1; $to = $TO;
    $held = ['--escrow-approver', $to, '--escrow-timeout'];
    $usage = function (string $what, array $args, ?string $stdin = null) {
        [$rc, $out] = cli($args, $stdin);
        same($what, [$rc, answer($out)['error_class'] ?? null], [2, 'usage']);
    };
    foreach ([['send-zbc', $seed, $to, '5', '--fee', '+5'], ['send-zbc', $seed, $to, '5', '--fee', ' 5'], ['send-zbc', $seed, $to, '5', '--fee', '5 '], ['send-zbc', $seed, $to, '+5'],
              ['send-zbc', $seed, $to, ' 5 '], ['send-zbc', $seed, $to, '5', '+7'], ['send-zbc', $seed, $to, '5', ' 7'], ['mint-token', $seed, '+7', '1'], ['mint-token', $seed, ' -7', '1'],
              array_merge(['send-zbc', $seed, $to, '5'], $held, ['+1800000000']), array_merge(['send-zbc', $seed, $to, '5'], $held, ['1800000000', '--escrow-commission', ' 1'])] as $args) {
        $usage('refused: ' . json_encode(array_slice($args, 2)), array_merge($args, $off));
    }
    $js = ['sender_privkey' => $seed, 'recipient' => $to, 'amount' => '5']; $esc = ['approver' => $to, 'timeout' => 1800000000];
    foreach ([['fee' => '+5'], ['fee' => ' 5'], ['amount' => ' 5'], ['amount' => '+5'], ['timestamp' => '+1700000000'], ['escrow' => ['timeout' => '+1800000000'] + $esc],
              ['escrow' => ['timeout' => ' 1800000000'] + $esc], ['escrow' => ['commission' => '7 '] + $esc], ['escrow' => ['commission' => ''] + $esc], ['escrow' => ['timeout' => 1e9] + $esc],
              ['fee' => true], ['fee' => null], ['fee' => 5.5], ['timestamp' => [1]]] as $more) {
        $usage('refused in --json-input: ' . json_encode($more), array_merge(['send-zbc', '--json-input'], $off), json_encode($more + $js, JSON_PRESERVE_ZERO_FRACTION));
    }
    // The digits are 0 to 9 and a line end is a space like any other: a pattern's \d may take the digits of other scripts, and
    // its $ stands before a last line end too.
    $refused = 0;
    foreach (["\u{0661}\u{0662}", "\u{ff11}\u{ff12}", "7\n", "\n7", "7\r"] as $form) {
        $runs = [[['send-zbc', $seed, $to, $form], null], [['send-zbc', $seed, $to, '5', '--fee', $form], null], [['send-zbc', $seed, $to, '5', $form], null],
                 [['send-zbc', $seed, $to, '5', '--timeout', $form], null], [array_merge(['send-zbc', $seed, $to, '5'], $held, [$form]), null],
                 [array_merge(['send-zbc', $seed, $to, '5'], $held, ['1800000000', '--escrow-commission', $form]), null], [['mint-token', $seed, $form, '1'], null],
                 [['mint-token', $seed, '7', $form], null], [['set-split-policy', $seed, "$to=$form"], null]];
        foreach ([['fee' => $form], ['amount' => $form], ['timestamp' => $form], ['escrow' => ['timeout' => $form] + $esc], ['escrow' => ['commission' => $form] + $esc]] as $more) {
            $runs[] = [['send-zbc', '--json-input'], json_encode($more + $js)];
        }
        foreach ($runs as [$args, $stdin]) {
            $usage('refused: ' . json_encode([$args[0], $form, $stdin !== null ? 'json' : 'argument', array_slice($args, 3)]), array_merge($args, $off), $stdin);
            $refused++;
        }
        $usage('refused: --timestamp ' . json_encode($form), ['send-zbc', $seed, $to, '5', '--timestamp', $form, '--genesis', $G, '--offline']);
    }
    same('runs with the digits of another script or a line end', $refused, 70);
    foreach (["\u{0661}\u{0662}", "\u{ff11}\u{ff12}", "7\r\r", '+7', '-0'] as $form) {   // a line of a batch
        check('a line of a batch: ' . json_encode($form), thrown(fn() => Commands::readBatch('send-zbc-batch', 'pay.csv', "$to,$form\n")) instanceof ToolError);
    }
    foreach ([str_repeat('ab', 31) . "a\n", str_repeat('ab', 31) . "\na"] as $bad) {   // the same of a key: 63 hex characters and a line end are no 64
        $usage('a key that ends in a line end', array_merge(['send-zbc', $bad, $to, '5'], $off));
        check('63 hex characters and a line end are no hex', !Encoding::isHex($bad, 64) && !Encoding::isHex($bad));
    }
    foreach (['-0', '-5'] as $negative) {   // no number is negative, a negative zero neither; an id may be
        $usage("a negative amount: $negative", array_merge(['send-zbc', $seed, $to, $negative], $off));
        $usage("a negative fee: $negative", array_merge(['send-zbc', $seed, $to, '5', '--fee', $negative], $off));
    }
    foreach ([[['send-zbc', $seed, $to, '5', '7'], null], [['mint-token', $seed, '-7', '1', '--fee', '0'], null],
              [['send-zbc', '--json-input'], json_encode($js + ['fee' => '7', 'escrow' => ['timeout' => '1800000000', 'commission' => 0] + $esc])]] as [$args, $stdin]) {
        [$rc, $out] = cli(array_merge($args, $off), $stdin);
        same('taken: ' . json_encode(array_slice($args, 0, 1)), $rc, 0);
    }
    check('a list is split at commas, and only spaces and tabs are taken off', Body::splitList(" a ,\tb\t, c\n,") === ['a', 'b', "c\n"]);
});

test('command options, extra arguments and secrets from standard input', function () use ($SEED1, $SEED2, $TO, $G) {
    $off = ['--genesis', $G, '--timestamp', '1700000000', '--offline'];
    $error = fn(array $args, ?string $stdin = null, array $env = []) => (function () use ($args, $stdin, $env) { [$rc, $out] = cli($args, $stdin, $env); return [$rc, answer($out)['error'] ?? null]; })();
    same('an option of another command', $error(array_merge(['send-zbc', $SEED1, $TO, '5', '--private'], $off)), [2, '--private does not apply to send-zbc']);
    same('a message where none is carried', $error(array_merge(['block-set', $SEED1, $TO, '--message', 'x'], $off)), [2, 'block-set carries no message']);
    check('a third extra argument', str_contains((string) $error(array_merge(['send-zbc', $SEED1, $TO, '5', '7', 'http://h', 'more'], $off))[1], 'Unexpected extra argument "more"'));
    check('the fee twice', str_contains((string) $error(array_merge(['send-zbc', $SEED1, $TO, '5', '7', '--fee', '8'], $off))[1], 'The fee is given twice'));
    check('the URL twice', str_contains((string) $error(array_merge(['send-zbc', $SEED1, $TO, '5', '7', 'http://h', '--api', 'http://i'], $off))[1], 'The node URL is given twice'));
    same('--rule without on or off', $error(array_merge(['send-zbc', $SEED1, $TO, '5', '--rule', 'x'], $off)), [2, '--rule takes <name>=on or <name>=off']);
    same('--rule twice', $error(array_merge(['send-zbc', $SEED1, $TO, '5', '--rule', 'x=on', '--rule', 'x=off'], $off)), [2, '--rule x is given twice']);
    // a private key that is not the sender's: '-' is one line of standard input each, in the order of the parameters
    $gateway = KeyPair::fromHex($SEED2);
    $typed = cli(array_merge(['register-gateway', $SEED1, bin2hex($gateway->publicKey), 'example.org', 'https://example.org', $SEED2], $off));
    $piped = cli(array_merge(['register-gateway', $SEED1, bin2hex($gateway->publicKey), 'example.org', 'https://example.org', '-'], $off), "$SEED2\n");
    $named = cli(array_merge(['register-gateway', $SEED1, bin2hex($gateway->publicKey), 'example.org', 'https://example.org', '@env'], $off), null, ['ZBC_REGISTERED_KEY' => $SEED2]);
    $left = cli(array_merge(['register-gateway', $SEED1, bin2hex($gateway->publicKey), 'example.org', 'https://example.org'], $off), null, ['ZBC_REGISTERED_KEY' => $SEED2]);
    check('the registered key is typed, piped, named and left out to the same transaction', $typed[0] === 0 && isset(answer($typed[1])['transaction_hash'])
        && answer($piped[1])['transaction_hash'] === answer($typed[1])['transaction_hash'] && answer($named[1])['transaction_hash'] === answer($typed[1])['transaction_hash']
        && answer($left[1])['transaction_hash'] === answer($typed[1])['transaction_hash'], $typed[1] . $piped[1] . $named[1] . $left[1]);
    same('- with nothing on standard input', $error(array_merge(['register-gateway', $SEED1, bin2hex($gateway->publicKey), 'example.org', 'https://example.org', '-'], $off), '')[0], 2);
    same('@env with the variable not set', $error(array_merge(['register-gateway', $SEED1, bin2hex($gateway->publicKey), 'example.org', 'https://example.org', '@env'], $off))[0], 2);
    check('a voucher\'s QR text is never an argument', str_contains((string) $error(['voucher-claim', 'ZBCV1:ABABABAB:' . strtoupper($SEED2), $TO, '--genesis', $G])[1], 'never given on the command line'));
});

test('a key is asked at a terminal without echo, or not at all', function () use ($SEED1, $SEED2, $G) {
    // cli-contract.md 1: a private key given as '-' is read at a terminal without echo. The echo is switched off by stty; where
    // that cannot be done the key is not read there, and the refusal names the other ways to give it.
    $streams = function (string $typed): array { $in = fopen('php://memory', 'w+'); fwrite($in, $typed); rewind($in); return [$in, fopen('php://memory', 'w+')]; };
    $shown = function ($err): string { rewind($err); return (string) stream_get_contents($err); };
    $ran = [];
    $stty = function (string $command) use (&$ran, $SEED2): ?string { $ran[] = $command; return str_contains($command, '-g') ? "500:5:bf:8a3b\n" : (str_contains($command, '-echo') ? "read:$SEED2" : null); };
    [$in, $err] = $streams("never read\n");
    same('a secret: the line the shell read', Terminal::ask("the key's: ", true, $in, $err, $stty), $SEED2);
    same('two commands: the settings, then the one that reads', [count($ran), $ran[0], $ran[1] ?? null, ftell($in), $shown($err)], [2, 'stty -g 2>/dev/null', Terminal::secretCommand('500:5:bf:8a3b', "the key's: "), 0, '']);
    $command = Terminal::secretCommand('500:5:bf:8a3b', "the key's: ");
    check('that command sets the terminal back when it ends and when it is interrupted, switches the echo off before the prompt, and reads after it',
        preg_match("/\\Atrap 'stty 500:5:bf:8a3b 2>\\/dev\\/null' EXIT; trap 'exit 130' INT TERM HUP; stty -echo 2>\\/dev\\/null \\|\\| exit 1; printf %s .* >&2; IFS= read -r line; /", $command) === 1, $command);
    foreach (['this PHP runs no command' => null, 'stty says nothing' => fn(string $c): ?string => null, 'stty -echo fails' => fn(string $c): ?string => str_contains($c, '-g') ? "500:5\n" : '',
              'the settings are no settings' => fn(string $c): ?string => str_contains($c, '-g') ? "x; rm y\n" : "read:x"] as $what => $shell) {
        [$in, $err] = $streams("$SEED2\n");
        same("a secret, $what: not asked, not read", [Terminal::ask('key: ', true, $in, $err, $shell), $shown($err), ftell($in)], [null, '', 0]);
    }
    // the command itself, run by a real shell with a stand-in for stty that writes down how it was called
    $bin = sys_get_temp_dir() . '/zbc-php-stty-' . getmypid();
    @mkdir($bin, 0700);
    $sh = function (string $sttyBody, string $typed) use ($bin, $command): array {
        file_put_contents("$bin/stty", "#!/bin/sh\necho \"\$*\" >> " . escapeshellarg("$bin/log") . "\n$sttyBody\n"); chmod("$bin/stty", 0700); @unlink("$bin/log");
        $proc = proc_open(['/bin/sh', '-c', $command], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, null, ['PATH' => "$bin:" . getenv('PATH')]);
        fwrite($pipes[0], $typed); fclose($pipes[0]);
        $out = (string) stream_get_contents($pipes[1]); $err = (string) stream_get_contents($pipes[2]);
        return [proc_close($proc), $out, $err, (string) @file_get_contents("$bin/log")];
    };
    if (is_executable('/bin/sh')) {
        same('the shell: echo off, the prompt, one line, the terminal set back', $sh('exit 0', "a line with  blanks \\ and a backslash\nmore\n"),
            [0, 'read:a line with  blanks \\ and a backslash', "the key's: \n", "-echo\n500:5:bf:8a3b\n"]);
        same('the shell, stty -echo fails: no prompt, nothing read, the settings still set back', $sh('[ "$1" = -echo ] && exit 1; exit 0', "a line\n"), [1, '', '', "-echo\n500:5:bf:8a3b\n"]);
        same('the shell, no line at all (the terminal hung up)', $sh('exit 0', ''), [0, 'read:', "the key's: \n", "-echo\n500:5:bf:8a3b\n"]);
    } else {
        fwrite(STDERR, "NOTE [a key is asked at a terminal without echo, or not at all] no /bin/sh: the command that reads a secret was not run by a shell\n");
    }
    @unlink("$bin/stty"); @unlink("$bin/log"); @rmdir($bin);
    [$in, $err] = $streams("yes\n");
    same('no secret: asked and read, with no command run', [Terminal::ask('sure? ', false, $in, $err, null), $shown($err)], ["yes\n", 'sure? ']);
    check('a stream that is no terminal', !Terminal::isTty($in));
    // the command line at a terminal that cannot hide a key: exit 2, with the variable and @env named
    $at = function (array $args, callable $prompt, array $env = []) use (&$asked): array {
        $out = ''; $err = ''; $asked = [];
        $io = new Io(fn() => 'never read', function (string $s) use (&$out) { $out .= $s; }, function (string $s) use (&$err) { $err .= $s; }, fn(string $k) => $env[$k] ?? null, true,
            function (string $p, bool $secret) use (&$asked, $prompt): ?string { $asked[] = $secret; return $prompt($p, $secret); });
        return [Cli::run($args, $io), answer($out), $err];
    };
    $gateway = bin2hex(KeyPair::fromHex($SEED2)->publicKey);
    $register = ['register-gateway', $SEED1, $gateway, 'example.org', 'https://example.org', '-', '--genesis', $G, '--timestamp', '1700000000', '--offline'];
    [$rc, $j] = $at($register, fn() => null);
    same('a terminal without stty, a key that has a variable', [$rc, $j['error_class'] ?? null, $asked], [2, 'usage', [true]]);
    check('the refusal names the variable and @env', str_contains($j['error'] ?? '', 'gateway_privkey: the echo of this terminal cannot be switched off')
        && str_contains($j['error'] ?? '', 'Set ZBC_REGISTERED_KEY and give @env in its place, or pipe it in on standard input'), (string) ($j['error'] ?? ''));
    [$rc, $j] = $at(['link-account', $SEED1, '-', '200', '7', '--genesis', $G, '--timestamp', '1700000000', '--offline'], fn() => null);
    check('a terminal without stty, a key that has no variable', $rc === 2 && str_contains($j['error'] ?? '', 'member_privkey: the echo of this terminal cannot be switched off')
        && str_contains($j['error'] ?? '', 'it is not read. Pipe it in on standard input') && !str_contains($j['error'] ?? '', '@env'), (string) ($j['error'] ?? ''));
    [$rc, $j, $err] = $at(['send-zbc', '--verbose'], fn(string $p, bool $secret) => $secret ? null : 'x');
    check('every field asked in turn: the sender\'s key is not read either', $rc === 2 && $asked === [true] && str_contains($err, 'Set ZBC_KEY and give @env in its place'), $err);
    [$rc, $j] = $at($register, fn() => "$SEED2\n");
    [, $piped] = cli($register, "$SEED2\n");
    check('a terminal with stty: the key that was typed signs', $rc === 0 && $asked === [true] && strlen($j['transaction_hash'] ?? '') === 64 && $j['transaction_hash'] === (answer($piped)['transaction_hash'] ?? ''));
    // every command asked field by field (--verbose at a terminal): a private key and a voucher's QR text are asked as secrets,
    // every other field is not, by the kinds of the table
    $commands = 0; $secrets = 0;
    $all = array_merge(array_map(fn($c) => [$c['command'], $c['params']], Spec::commands()), array_map(fn($k, $h) => [$k, $h['params']], array_keys(Spec::helpers()), Spec::helpers()),
        array_map(fn($k, $m) => [$k, $m[1]], array_keys(Cli::MESSAGE_COMMANDS), Cli::MESSAGE_COMMANDS));
    foreach ($all as [$command, $params]) {
        if ($params === []) { continue; }
        $asked = [];
        $io = new Io(fn() => 'never read', fn(string $s) => null, fn(string $s) => null, fn(string $k) => null, true, function (string $p, bool $secret) use (&$asked): ?string { $asked[] = $secret; return "x\n"; });
        Cli::run([$command, '--verbose'], $io);
        $want = array_map(fn($p) => in_array($p['kind'], ['privkey', 'voucher'], true), $params);
        same("$command --verbose: which fields are asked without echo", $asked, $want);
        foreach ($params as $p) { if (preg_match('/privkey|voucher|secret|seed/', $p['name']) === 1 && !in_array($p['kind'], ['privkey', 'voucher'], true)) { check("$command {$p['name']}: a secret by its name has a secret's kind", false); } }
        $commands++; $secrets += count(array_filter($want));
    }
    check('every command was asked', $commands >= 95 && $secrets >= 100, "$commands commands, $secrets secrets");
    [$rc, $j, $err] = $at(['voucher-claim', '--verbose'], fn(string $p, bool $secret) => $secret ? null : 'x');
    check("a voucher's QR text at a terminal that cannot hide it: not read", $rc === 2 && $asked === [true] && str_contains($err, 'voucher_qr: the echo of this terminal cannot be switched off') && str_contains($err, 'Set ZBC_VOUCHER'), $err);
    // the program itself at a real terminal, where this PHP can open one: with no posix extension, and with shell_exec switched off
    $terminal = function (string $disabled, string $type) use ($register): ?array {
        $spec = [0 => ['pty'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']];
        $proc = @proc_open(array_merge([PHP_BINARY, '-d', "disable_functions=$disabled", __DIR__ . '/../bin/zbc-cli'], $register), $spec, $pipes, null, ['PATH' => (string) getenv('PATH')]);
        if (!is_resource($proc)) { return null; }
        foreach ($pipes as $p) { stream_set_blocking($p, false); }
        $out = ''; $err = ''; $echo = ''; $typed = false; $until = microtime(true) + 20;
        while (microtime(true) < $until && !(feof($pipes[1]) && feof($pipes[2]))) {
            $read = [$pipes[1], $pipes[2]]; $w = null; $x = null;
            if (@stream_select($read, $w, $x, 0, 100000) === false) { break; }
            $out .= (string) fread($pipes[1], 65536); $err .= (string) fread($pipes[2], 65536); $echo .= (string) @fread($pipes[0], 65536);
            if (!$typed && str_ends_with($err, ': ')) { fwrite($pipes[0], $type); $typed = true; }   // the prompt is there: type the key
        }
        usleep(100000); $echo .= (string) @fread($pipes[0], 65536);
        $status = proc_get_status($proc); $ended = !$status['running'];   // before PHP 8.3 the exit code is told once: it is this one
        if (!$ended) { proc_terminate($proc, 9); }
        foreach ($pipes as $p) { fclose($p); }
        proc_close($proc);
        return [$ended ? $status['exitcode'] : -1, answer($out), $err, $echo, $typed];
    };
    $probe = $terminal('', "$SEED2\n");
    if ($probe === null) {
        fwrite(STDERR, "NOTE [a key is asked at a terminal without echo, or not at all] this PHP opens no pseudo-terminal: the three runs at a real terminal were not made\n");
        return;
    }
    foreach (['' => 'as PHP is', 'posix_isatty' => 'without the posix extension'] as $disabled => $what) {
        [$rc, $j, $err, $echo, $typed] = $disabled === '' ? $probe : $terminal($disabled, "$SEED2\n");
        check("at a terminal, $what: asked, and signed with the key that was typed", $rc === 0 && $typed && ($j['transaction_hash'] ?? '') === (answer($piped)['transaction_hash'] ?? '-'), "exit $rc");
        check("at a terminal, $what: the key is not shown", !str_contains($echo . $err, $SEED2));
    }
    [$rc, $j, $err, $echo, $typed] = $terminal('shell_exec', "$SEED2\n");
    check('at a terminal, shell_exec switched off: exit 2, no prompt, the variable named', $rc === 2 && !$typed && ($j['error_class'] ?? '') === 'usage'
        && str_contains($j['error'] ?? '', 'Set ZBC_REGISTERED_KEY and give @env'), "exit $rc " . ($j['error'] ?? ''));    // interrupted while the key is typed, at a terminal that is the run's own (script gives one): it shows what is typed again
    $script = trim((string) @shell_exec('command -v script 2>/dev/null'));
    if ($script === '') {
        fwrite(STDERR, "NOTE [a key is asked at a terminal without echo, or not at all] no script(1) here: the interrupt at a terminal was not made\n");
        return;
    }
    $program = PHP_BINARY . ' ' . escapeshellarg(__DIR__ . '/../bin/zbc-cli') . ' ' . implode(' ', array_map('escapeshellarg', $register));
    // the outer shell outlives the interrupt (its children do not) and prints the terminal's settings afterwards: the shell that
    // read the key sets them back as it ends, a moment after PHP is gone, so the settings are looked at for up to 5 seconds
    $proc = proc_open([$script, '-qec', 'sh -c ' . escapeshellarg("trap : INT; $program; rc=\$?; echo; echo AFTER \$rc; i=0; while [ \$i -lt 50 ] && stty -a | tr ' ;' '\\n\\n' | grep -qx -- -echo; do sleep 0.1; i=\$((i+1)); done; stty -a; echo DONE"), '/dev/null'], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
    stream_set_blocking($pipes[1], false);
    $out = ''; $interrupted = false; $until = microtime(true) + 20;
    while (microtime(true) < $until && !feof($pipes[1]) && !str_contains($out, 'DONE')) {
        $read = [$pipes[1]]; $w = null; $x = null;
        if (@stream_select($read, $w, $x, 0, 100000) === false) { break; }
        $out .= (string) fread($pipes[1], 65536);
        if (!$interrupted && str_contains($out, ': ')) { usleep(300000); fwrite($pipes[0], "\x03"); $interrupted = true; }   // the prompt is there: Ctrl-C
    }
    fclose($pipes[0]); proc_terminate($proc); foreach ([1, 2] as $n) { fclose($pipes[$n]); } proc_close($proc);
    $after = strstr($out, 'AFTER');
    if ($after === false || !$interrupted) {
        fwrite(STDERR, "NOTE [a key is asked at a terminal without echo, or not at all] script(1) gave no terminal here: the interrupt at a terminal was not made\n");
        return;
    }
    check('interrupted at the prompt: the run ended by the interrupt and signed nothing', preg_match('/\AAFTER (130|2)\b/', $after) === 1 && !str_contains($out, 'transaction_hash'), substr($after, 0, 20));
    check('interrupted at the prompt: the terminal shows what is typed again', preg_match('/(?<![-\w])echo\b/', $after) === 1 && preg_match('/-echo\b/', $after) !== 1, $after);
});

// ---- against stand-in nodes -------------------------------------------------------------------

test('the signing version is read at its full width', function () use ($G) {
    // api.md 1: a whole number of 2 or more that fits 64 bits. A number that is 2 only when cut to 32 bits is no 2, none below 0
    // is one, and one that fits no 64 bits is no whole number of a node.
    $good = ['2', '3', '4294967297', '4294967298', '9223372036854775808', '18446744073709551615'];
    $bad = ['-1', '-4294967294', '0', '1', '18446744073709551616', '1180591620717411303424', '2.0', '1e1', '2.5', '"2"', 'true', 'null', '[2]', '-0', '2e0', '-9223372036854775808'];
    $rules = ['/none/api/v1/node/info' => ['status' => 200, 'body' => "{\"genesis_hash\": \"$G\"}"], '/list/api/v1/node/info' => ['status' => 200, 'body' => "[2, \"$G\"]"],
              '/short/api/v1/node/info' => ['status' => 200, 'body' => '{"signing_version": 2, "genesis_hash": "abab"}']];
    foreach (array_merge($good, $bad) as $i => $version) { $rules["/v$i/api/v1/node/info"] = ['status' => 200, 'body' => "{\"signing_version\": $version, \"genesis_hash\": \"$G\"}"]; }
    [$url] = standin($rules);
    foreach (array_merge($good, $bad) as $i => $version) {
        $e = thrown(function () use ($url, $i, &$ctx) { $ctx = (new Client("$url/v$i"))->signingRule(); });
        if ($i < count($good)) { check("signing_version $version names the chain", $e === null && $ctx->genesisHash === hex2bin($G) && $ctx->version === 2, (string) $e?->getMessage()); }
        else { check("signing_version $version names no chain", $e instanceof Zoobc\Zbc\NoChainNamed && $e->getCode() === 3 && str_contains($e->getMessage(), 'does not name a chain to sign for'), $e === null ? 'taken' : $e->getMessage()); }
    }
    foreach (['none', 'list', 'short'] as $where) {
        $e = thrown(fn() => (new Client("$url/$where"))->signingRule());
        check("an answer that names no chain: $where", $e instanceof ToolError && $e->getCode() === 3, (string) $e?->getMessage());
    }
    [$rc, $out] = cli(['send-zbc', str_repeat('11', 32), KeyPair::fromHex(str_repeat('22', 32))->address(), '5', '--fee', '1000', '--api', "$url/none"]);
    same('the command line: no chain named', [$rc, answer($out)['error'] ?? null], [3, "the API at $url/none does not name a chain to sign for (no signing_version 2 and genesis hash in "
        . '/api/v1/node/info); pass --genesis <hex> to sign for a known chain']);
});

test('a price above the ceiling in the middle of a batch', function () use ($SEED1, $TO, $G, $scratch) {
    $ask = fn(int $bytes, int $actions) => "GET /api/v1/blockchain/estimate-fee?type=257&body_length=$bytes&message_length=0&actions=$actions";
    // 25 lines at the ceiling are sent; the 6 lines after them (2 + 6 * 45 bytes) cost more than the ceiling
    [$url, $requests] = standin([$ask(1127, 25) => ['status' => 200, 'body' => '{"minimum_fee": 500000000}'], $ask(272, 6) => ['status' => 200, 'body' => '{"minimum_fee": 500000001}'],
        'POST /api/v1/transactions' => ['status' => 200, 'body' => '{"status": "staging", "transaction_hash": "{hash}"}']]);
    file_put_contents("$scratch/p.csv", str_repeat("$TO,1\n", 31));
    [$rc, $out] = cli(['send-zbc-batch', $SEED1, "$scratch/p.csv", '--genesis', $G, '--api', $url]);
    $j = answer($out);
    same('the run', [$rc, $j['lines_sent'] ?? null, array_column($j['transactions'] ?? [], 'status')], [2, 25, ['submitted', 'not sent']]);
    $posted = array_map(fn($r) => json_decode($r['body'], true), $requests('POST'));
    same('what was sent', array_column($posted, 'fee'), [500000000]);
    check('above the ceiling: said, with the size', str_contains($j['transactions'][1]['error'] ?? '', 'of 272 bytes, above the 5 ZBC'), $out);
    check('the first is named by its hash', strlen($j['transactions'][0]['transaction_hash'] ?? '') === 64);
});

test('the price of a node, at the full width of 64 bits', function () use ($SEED1, $TO, $G) {
    $rules = [];
    $cases = ['max' => '18446744073709551615', 'over' => '18446744073709551616', 'big' => '9223372036854775808', 'ceiling' => '500000000', 'above' => '500000001', 'low' => '1', 'zero' => '0',
              'float' => '6000000.0', 'text' => '"6000000"', 'minus' => '-1', 'more' => '6000000'];
    foreach ($cases as $k => $fee) { $rules["/$k/api/v1/blockchain/estimate-fee"] = ['status' => 200, 'body' => "{\"minimum_fee\": $fee}"]; $rules["POST /$k/api/v1/transactions"] = ['status' => 200, 'body' => '{"transaction_hash": "{hash}"}']; }
    [$url, $requests] = standin($rules);
    $long = str_repeat('m', 200);
    $want = ['max' => [2, null], 'over' => [0, 5000000], 'big' => [2, null], 'ceiling' => [0, 500000000], 'above' => [2, null], 'low' => [0, 5000000], 'zero' => [0, 5000000], 'float' => [0, 5000000],
             'text' => [0, 5000000], 'minus' => [0, 5000000], 'more' => [0, 6000000]];
    foreach ($cases as $k => $fee) {
        same("the library reads $fee", (new Client("$url/$k"))->estimateFee(['type' => 1, 'body_length' => 8, 'message_length' => 0]), in_array($k, ['over', 'float', 'text', 'minus'], true) ? null : $fee);
        $requests();
        [$rc, $out, $err] = cli(['send-zbc', $SEED1, $TO, '5', '--genesis', $G, '--timestamp', '1700000000', '--message', $long, '--api', "$url/$k"]);
        $posted = array_map(fn($r) => json_decode($r['body'], true), $requests('POST'));
        same("a price of $fee", [$rc, $posted[0]['fee'] ?? null], $want[$k]);
        if ($want[$k][0] === 2) { check("a price of $fee: said in its digits, nothing signed", str_contains(answer($out)['error'] ?? '', "names a fee of $fee atomic units") && $posted === [], $out); }
    }
    // the inner fee of a multisig left empty has the same ceiling (api.md 3c): exactly 5 ZBC is signed, one unit more is refused
    $one = KeyPair::fromHex($SEED1)->address();
    foreach (['ceiling' => [0, 500000000], 'above' => [2, null], 'max' => [2, null], 'more' => [0, 10000000]] as $k => [$exit, $inner]) {
        $requests();
        [$rc, $out, $err] = cli(['multisig', $SEED1, "$one,$TO", '2', '0', $SEED1, $TO, '1000', '--fee', '7000000', '--genesis', $G, '--timestamp', '1700000000', '--api', "$url/$k"]);
        $j = answer($out);
        $all = $requests();
        same("multisig, the inner fee left empty and a price of {$cases[$k]}", [$rc, $j['inner_fee'] ?? null, count(array_filter($all, fn($r) => $r['method'] === 'POST'))], [$exit, $inner, $exit === 0 ? 1 : 0]);
        same("multisig, a price of {$cases[$k]}: asked once, for the inner payment", array_values(array_filter(array_column($all, 'target'), fn($t) => str_contains($t, 'estimate-fee'))),
            ["/$k/api/v1/blockchain/estimate-fee?type=1&body_length=8&message_length=0"]);
        if ($exit === 2) {
            check("multisig, a price of {$cases[$k]}: refused by name, nothing signed", ($j['error_class'] ?? '') === 'usage' && !isset($j['transaction_hash'])
                && str_contains($j['error'] ?? '', "names a fee of {$cases[$k]} atomic units for this transaction of 8 bytes, above the 5 ZBC")
                && str_contains($j['error'] ?? '', 'give the inner fee if it is meant; nothing was signed'), $out);
        } elseif ($inner > Cli::INNER_FEE) {
            check('multisig, the price at the ceiling: said on standard error', str_contains($err, "the inner fee: $inner atomic units"), $err);
        }
    }
});

test("what a node's answer holds is of its kind, or nothing is signed", function () use ($SEED1, $SEED2, $TO, $G, $scratch) {
    // commands.md, the preface, 4.2, 5, 6.2 and 10: a number is a JSON integer of 64 bits, never a text, a fraction or true; hex is
    // whole pairs. Anything else is exit 1 with the words of that page: never a usage error, never exit 3, never a value cut to fit.
    $words = fn(callable $f): string => ($e = thrown($f)) instanceof ToolError ? $e->getCode() . ' ' . $e->getMessage() : ($e === null ? 'NOT REFUSED' : get_class($e) . ': ' . $e->getMessage());
    $json = fn(string $text): mixed => Json::decode($text)[1];
    // the library, without a node
    foreach (['5' => true, '0' => true, '-9223372036854775808' => true, '9223372036854775807' => true, '9223372036854775808' => false, '"5"' => false, '1.5' => false, '5.0' => false, '1e2' => false,
              'true' => false, 'null' => false, '[5]' => false, '{}' => false] as $value => $is) {
        same("a number of a node's answer: $value", Commands::ofKinds($json("{\"n\": $value}"), ['n' => 'int']), $is);
    }
    foreach (['"x"' => true, '""' => true, '"0"' => true, '5' => false, 'true' => false, 'null' => false, '[]' => false, '{}' => false] as $value => $is) {
        same("a text of a node's answer: $value", Commands::ofKinds($json("{\"t\": $value}"), ['t' => 'text']), $is);
    }
    foreach (['true' => true, 'false' => true, '1' => false, '0' => false, '"true"' => false, 'null' => false] as $value => $is) {
        same("true or false in a node's answer: $value", Commands::ofKinds($json("{\"b\": $value}"), ['b' => 'bool']), $is);
    }
    same('a member that is not there says nothing', Commands::ofKinds($json('{}'), ['n' => 'int', 't' => 'text', 'b' => 'bool']), true);
    same('a list is no object', [Commands::ofKinds($json('[]'), ['n' => 'int']), Commands::ofKinds(null, []), Commands::ofKinds('x', [])], [false, false, false]);
    $none = fn(string $about): string => "1 the node's answer about the $about is not the expected JSON";
    foreach (['0' => 0, '2500000' => 2500000, '9223372036854775807' => PHP_INT_MAX] as $value => $fee) {
        same("a fee a node names: $value", Commands::namedFee($json("{\"claim_declare_fee\": $value}"), ['claim_declare_fee', 'claim_allowance'], 'voucher'), $fee);
    }
    foreach (['-1', '1.5', '5.0', '"5"', 'true', 'false', 'null', '[5]', '{}', '9223372036854775808', '18446744073709551615', '18446744073709551616', '1e3'] as $value) {
        same("a fee a node names: $value is none", $words(fn() => Commands::namedFee($json("{\"claim_declare_fee\": $value}"), ['claim_declare_fee', 'claim_allowance'], 'voucher')), $none('voucher'));
    }
    same('no fee named', $words(fn() => Commands::namedFee($json('{}'), ['reply_minimum_fee'], 'allowance')), $none('allowance'));
    same('the second name where the first is not there', Commands::namedFee($json('{"claim_allowance": 7}'), ['claim_declare_fee', 'claim_allowance'], 'voucher'), 7);
    same('the first name is the one read, also when it is wrong', $words(fn() => Commands::namedFee($json('{"claim_declare_fee": "x", "claim_allowance": 7}'), ['claim_declare_fee', 'claim_allowance'], 'voucher')), $none('voucher'));
    same("a list's holder", bin2hex(Commands::answeredHolder($json('{"list_holder": "00ab"}'), 'list_holder')), '00ab');
    foreach (['5', '""', '"zz"', '"abc"', 'null', 'true', '["ab"]', '"' . str_repeat('ab', 256) . '"'] as $value) {
        same("a list's holder: $value is none", $words(fn() => Commands::answeredHolder($json("{\"list_holder\": $value}"), 'list_holder')), $none('list'));
    }
    same("a list's holder of 255 bytes", strlen(Commands::answeredHolder($json('{"list_holder": "' . str_repeat('ab', 255) . '"}'), 'list_holder')), 255);
    same("a list's holder that is not there", $words(fn() => Commands::answeredHolder($json('{}'), 'holder')), $none('list'));
    same('node_key_type decides only as a text that is not empty', array_map(fn(string $v) => NodeKeys::typedNodeKeys($json("{\"node_key_type\": $v}")), ['"ed25519"', '"0"', '""', 'null', '5', 'true']), [true, true, null, null, null, null]);

    // against a stand-in node, through the library and through the command line
    $me = KeyPair::fromHex($SEED1); $mine = bin2hex($me->accountBytes());
    $giver = bin2hex(Address::parseAccount($TO)->bytes());
    $claimKey = bin2hex(KeyPair::fromHex($SEED2)->publicKey);
    $rules = ['POST /api/v1/transactions' => ['status' => 200, 'body' => '{"transaction_hash": "{hash}"}']];
    $allowance = fn(string $more): string => "{\"giver\": \"$giver\", \"can_reply\": true, \"left\": 5, \"replies_left\": 1, $more}";
    $allowances = ['fits' => [$allowance('"reply_minimum_fee": 9223372036854775807'), 0], 'zero' => [$allowance('"reply_minimum_fee": 0'), 0],
        'big' => [$allowance('"reply_minimum_fee": 9223372036854775808'), 1], 'over' => [$allowance('"reply_minimum_fee": 18446744073709551616'), 1], 'word' => [$allowance('"reply_minimum_fee": "5000000"'), 1],
        'list' => [$allowance('"reply_minimum_fee": [5]'), 1], 'half' => [$allowance('"reply_minimum_fee": 1.5'), 1], 'whole' => [$allowance('"reply_minimum_fee": 5.0'), 1], 'true' => [$allowance('"reply_minimum_fee": true'), 1],
        'minus' => [$allowance('"reply_minimum_fee": -1'), 1], 'null' => [$allowance('"reply_minimum_fee": null'), 1], 'nofee' => ["{\"giver\": \"$giver\", \"can_reply\": true}", 1],
        'giver' => ['{"giver": 5, "can_reply": true, "reply_minimum_fee": 5}', 1], 'odd' => ['{"giver": "abc", "can_reply": true, "reply_minimum_fee": 5}', 1],
        'can' => ["{\"giver\": \"$giver\", \"can_reply\": \"true\", \"reply_minimum_fee\": 5}", 1], 'one' => ["{\"giver\": \"$giver\", \"can_reply\": 1, \"reply_minimum_fee\": 5}", 1],
        'left' => ["{\"giver\": \"$giver\", \"can_reply\": true, \"left\": \"5\", \"reply_minimum_fee\": 5}", 1], 'replies' => ["{\"giver\": \"$giver\", \"can_reply\": true, \"replies_left\": 1.0, \"reply_minimum_fee\": 5}", 1],
        'why' => ["{\"giver\": \"$giver\", \"can_reply\": false, \"why_not\": 5}", 1], 'alist' => ['[]', 1], 'empty' => ['{}', 1]];
    foreach ($allowances as $k => [$body]) { $rules["/a$k/api/v1/allowances/7"] = ['status' => 200, 'body' => $body]; }
    $voucher = fn(string $more): string => "{\"vouchers\": [{\"claim_key\": \"$claimKey\", \"status\": \"open\", \"claimable\": true, $more}]}";
    $good = '"create_tx_id": "-5", "blocks_left": 100, "amount": 10000000, "claim_yield": 9000000, "claim_declare_fee": 2500000';
    $vouchers = ['fits' => [$voucher($good), 0], 'allowance' => [$voucher(str_replace('claim_declare_fee', 'claim_allowance', $good)), 0],
        'id' => [$voucher(str_replace('"-5"', '"9223372036854775808"', $good)), 1], 'idnumber' => [$voucher(str_replace('"-5"', '-5', $good)), 1], 'idword' => [$voucher(str_replace('"-5"', '"abc"', $good)), 1],
        'idempty' => [$voucher(str_replace('"-5"', '""', $good)), 1], 'idblank' => [$voucher(str_replace('"-5"', '"5 "', $good)), 1], 'noid' => [$voucher(substr($good, strlen('"create_tx_id": "-5", '))), 1],
        'fee' => [$voucher(str_replace('2500000', '9223372036854775808', $good)), 1], 'feeword' => [$voucher(str_replace('2500000', '"2500000"', $good)), 1], 'feehalf' => [$voucher(str_replace('2500000', '2500000.5', $good)), 1],
        'feetrue' => [$voucher(str_replace('2500000', 'true', $good)), 1], 'feeminus' => [$voucher(str_replace('2500000', '-1', $good)), 1], 'nofee' => [$voucher(str_replace(', "claim_declare_fee": 2500000', '', $good)), 1],
        'left' => [$voucher(str_replace('100', '1e400', $good)), 1], 'leftword' => [$voucher(str_replace('100', '"100"', $good)), 1], 'amount' => [$voucher(str_replace('10000000,', '"10000000",', $good)), 1],
        'yield' => [$voucher(str_replace('9000000', '0.5', $good)), 1], 'status' => [str_replace('"open"', '5', $voucher($good)), 1], 'claimable' => [str_replace('true', '"true"', $voucher($good)), 1],
        'one' => [str_replace('true', '1', $voucher($good)), 1], 'row' => ['{"vouchers": [5]}', 1], 'rowlist' => ['{"vouchers": [[]]}', 1], 'object' => ['{"vouchers": {}}', 1], 'alist' => ['[]', 1]];
    foreach ($vouchers as $k => [$body]) { $rules["/v$k/api/v1/vouchers/$claimKey"] = ['status' => 200, 'body' => $body]; }
    $request = fn(string $more): string => "{\"escrow_requests\": [{\"id_str\": \"9\", \"status_name\": \"pending\", \"requester_address\": \"$giver\", \"approver_address\": \"$giver\", $more}]}";
    $terms = '"proposed_amount": 5, "commission": 1, "timeout": 1800000000, "instruction": "x"';
    $requests = ['fits' => [$request($terms), 0], 'bare' => [$request('"proposed_amount": 5'), 0], 'most' => [$request(str_replace(': 5,', ': 9223372036854775807,', $terms)), 0],
        'amount' => [$request(str_replace(': 5,', ': 9223372036854775808,', $terms)), 1], 'amountword' => [$request(str_replace(': 5,', ': "5",', $terms)), 1], 'amounthalf' => [$request(str_replace(': 5,', ': 5.5,', $terms)), 1],
        'amountzero' => [$request(str_replace(': 5,', ': 0,', $terms)), 1], 'noamount' => [$request('"commission": 1'), 1], 'commission' => [$request(str_replace(': 1,', ': -1,', $terms)), 1],
        'commissionhalf' => [$request(str_replace(': 1,', ': 1.5,', $terms)), 1], 'commissionword' => [$request(str_replace(': 1,', ': "1",', $terms)), 1], 'timeout' => [$request(str_replace('1800000000', '-1', $terms)), 1],
        'timeoutword' => [$request(str_replace('1800000000', '"1800000000"', $terms)), 1], 'timeouttrue' => [$request(str_replace('1800000000', 'true', $terms)), 1], 'instruction' => [$request(str_replace('"x"', '5', $terms)), 1],
        'sealedodd' => [$request($terms . ', "instruction_hex": "a"'), 1], 'sealedbad' => [$request($terms . ', "instruction_hex": "ff"'), 1], 'sealednumber' => [$request($terms . ', "instruction_hex": 5'), 1],
        'sealed' => [$request($terms . ', "instruction_hex": "c3a9"'), 0], 'requester' => [str_replace("\"requester_address\": \"$giver\"", '"requester_address": 5', $request($terms)), 1],
        'approver' => [str_replace("\"approver_address\": \"$giver\"", '"approver_address": "zz"', $request($terms)), 1], 'state' => [str_replace('"pending"', '5', $request($terms)), 1]];
    foreach ($requests as $k => [$body]) { $rules["/r$k/api/v1/escrow_requests"] = ['status' => 200, 'body' => $body]; }
    $holders = ['fits' => ["{\"list_holder\": \"$giver\"}", 0], 'none' => ['{}', 0], 'number' => ['{"list_holder": 5}', 1], 'empty' => ['{"list_holder": ""}', 1], 'word' => ['{"list_holder": "zz"}', 1],
        'odd' => ['{"list_holder": "abc"}', 1], 'null' => ['{"list_holder": null}', 1], 'list' => ['{"list_holder": []}', 1]];
    foreach ($holders as $k => [$body]) { $rules["/h$k/api/v1/sender-list/entry"] = ['status' => 200, 'body' => $body]; }
    $shown = ['fits' => ["{\"holder\": \"$giver\", \"mode\": \"accept\", \"entries\": []}", 0], 'number' => ['{"holder": 5, "entries": []}', 1], 'none' => ['{"entries": []}', 1], 'word' => ['{"holder": "zz", "entries": []}', 1]];
    foreach ($shown as $k => [$body]) { $rules["/s$k/api/v1/accounts/$giver/sender-list"] = ['status' => 200, 'body' => $body]; }
    foreach (array_merge(array_map(fn($k) => "a$k", array_keys($allowances)), array_map(fn($k) => "v$k", array_keys($vouchers)), array_map(fn($k) => "r$k", array_keys($requests)), array_map(fn($k) => "h$k", array_keys($holders))) as $k) {
        $rules["POST /$k/api/v1/transactions"] = $rules['POST /api/v1/transactions'];
    }
    [$url, $asked] = standin($rules);
    $tail = ['--genesis', $G, '--timestamp', '1700000000'];
    $ctx = SigningContext::of($G);
    $run = function (array $args, array $env = []) use ($asked): array {
        $asked();
        [$rc, $out, $err] = cli($args, null, $env);
        $j = answer($out);
        return [$rc, $j, array_map(fn($r) => json_decode($r['body'], true), $asked('POST')), $out . $err];
    };
    $nothing = function (string $what, array $got, string $error) use ($SEED2): void {
        [$rc, $j, $posted, $all] = $got;
        same("$what: exit 1, the words, nothing signed", [$rc, $j['exit_code'] ?? null, $j['error_class'] ?? null, $j['error'] ?? null, $posted, isset($j['transaction_hash'])], [1, 1, 'internal', $error, [], false]);
        check("$what: no key in the output", !str_contains(strtolower($all), $SEED2));
    };
    // allowance-reply
    foreach ($allowances as $k => [$body, $bad]) {
        $args = array_merge(['allowance-reply', $SEED1, '7', '--api', "$url/a$k"], $tail);
        $library = $words(fn() => Commands::build(Spec::command('allowance-reply'), ['offer_tx_id' => '7'], $me, $ctx, '', new Client("$url/a$k", 5))->fee);
        if (!$bad) {
            [$rc, $j, $posted] = $run($args);
            same("allowance-reply ($k): signed with the node's fee", [$rc, $posted[0]['fee'] ?? null], [0, $k === 'zero' ? 0 : PHP_INT_MAX]);
            continue;
        }
        if ($k === 'why') { same("allowance-reply ($k), the library", $library, "1 the node's answer about the allowance is not the expected JSON"); $nothing("allowance-reply ($k)", $run($args), "the node's answer about the allowance is not the expected JSON"); continue; }
        same("allowance-reply ($k), the library", $library, "1 the node's answer about the allowance is not the expected JSON");
        $nothing("allowance-reply ($k)", $run($args), "the node's answer about the allowance is not the expected JSON");
        if (in_array($k, ['big', 'word', 'list', 'half', 'true', 'minus', 'null', 'nofee'], true)) {   // a fee that was given stands: the node's is not looked at
            [$rc, $j, $posted] = $run(array_merge($args, ['--fee', '7']));
            same("allowance-reply ($k) with --fee: the node's fee is not looked at", [$rc, $posted[0]['fee'] ?? null], [0, 7]);
        }
    }
    // voucher-claim
    $qr = 'ZBCV1:' . strtoupper(substr($G, 0, 8)) . ':' . strtoupper($SEED2);
    foreach ($vouchers as $k => [$body, $bad]) {
        $args = array_merge(['voucher-claim', '@env', $TO, '--api', "$url/v$k"], $tail);
        if (!$bad) {
            [$rc, $j, $posted] = $run($args, ['ZBC_VOUCHER' => $qr]);
            same("voucher-claim ($k): signed with the node's numbers", [$rc, $posted[0]['fee'] ?? null, $j['create_tx_id'] ?? null, $posted[0]['transaction_body_bytes'] ?? null], [0, 2500000, '-5', 'fbffffffffffffff']);
            continue;
        }
        $nothing("voucher-claim ($k)", $run($args, ['ZBC_VOUCHER' => $qr]), "the node's answer about the voucher is not the expected JSON");
        if (!str_starts_with($k, 'fee') && $k !== 'nofee') {
            same("voucher-claim ($k), the library", $words(fn() => Commands::openVouchers(new Client("$url/v$k", 5), (string) hex2bin($claimKey))), $none('voucher'));
        } else {
            [$rc, $j, $posted] = $run(array_merge($args, ['--fee', '7']), ['ZBC_VOUCHER' => $qr]);
            same("voucher-claim ($k) with --fee: the node's fee is not looked at", [$rc, $posted[0]['fee'] ?? null], [0, 7]);
        }
    }
    // fund-escrow-request: from the node, and from the same answer kept in a file
    foreach ($requests as $k => [$body, $bad]) {
        file_put_contents("$scratch/request.json", $body);
        foreach ([array_merge(['fund-escrow-request', $SEED1, '9', '--api', "$url/r$k"], $tail), array_merge(['fund-escrow-request', $SEED1, '9', '--request', "$scratch/request.json", '--offline'], $tail)] as $n => $args) {
            $where = $n ? 'the file' : 'the node';
            if (!$bad) {
                [$rc, $j, $posted] = $run($args);
                $signed = $n ? ($j['payload'] ?? []) : ($posted[0] ?? []);
                // (the stand-in's {hash} knows no escrow block, so the run against it ends as a hash that differs: what was posted is the proof)
                same("fund-escrow-request ($k), $where: signed as the request says", [$n ? $rc : count($posted) - 1, $signed['transaction_body_bytes'] ?? null, $signed['escrow']['commission'] ?? null, $signed['escrow']['instruction'] ?? null],
                    [0, $k === 'most' ? 'ffffffffffffff7f' : '0500000000000000', $k === 'bare' ? 0 : 1, $k === 'bare' ? null : ($k === 'sealed' ? 'é' : 'x')]);
                continue;
            }
            $nothing("fund-escrow-request ($k), $where", $run($args), "the node's escrow request 9 is incomplete");
        }
    }
    unlink("$scratch/request.json");
    // whose list: sender-list-add and block-set ask, and an answer that names no account in hex stops them
    foreach ($holders as $k => [$body, $bad]) {
        foreach ([['sender-list-add', $SEED1, 'accept', $TO], ['block-set', $SEED1, "block funds $TO"]] as $command) {
            $args = array_merge($command, ['--api', "$url/h$k"], $tail);
            if (!$bad) {
                [$rc, $j, $posted] = $run($args);
                same("{$command[0]} ($k): signed for the holder the node names, or the key's own", [$rc, count($posted), $command[0] === 'block-set' ? null : ($j['holder'] ?? null)], [0, 1, $command[0] === 'block-set' ? null : ($k === 'fits' ? $giver : $mine)]);
                continue;
            }
            $nothing("{$command[0]} ($k)", $run($args), "the node's answer about the list is not the expected JSON");
        }
        if ($bad) { same("the list's holder ($k), the library", $words(fn() => Commands::listHolder([], $me, '', new Client("$url/h$k", 5))), $none('list')); }
    }
    // sender-list-show --test: the entries are made for the holder the answer names
    file_put_contents("$scratch/test.txt", "$TO\n");
    foreach ($shown as $k => [$body, $bad]) {
        [$rc, $out] = cli(array_merge(['sender-list-show', $TO, '--test', "$scratch/test.txt", '--api', "$url/s$k"], $tail));
        $j = answer($out);
        if (!$bad) { same("sender-list-show --test ($k)", [$rc, count($j['tested'] ?? [])], [0, 1]); continue; }
        same("sender-list-show --test ($k): no entry for a holder that is none", [$rc, $j['error'] ?? null, isset($j['tested'])], [1, "the node's answer about the list is not the expected JSON", false]);
    }
    // a list with a row that is no object, or with a member of another kind, could not be read: it is not shown, and no address is said to be on no list
    $odd = ['number' => '5', 'text' => '"x"', 'null' => 'null', 'list' => '[]', 'entry' => '{"entry": 5, "who": 5}', 'none' => '{"list": null, "action": null}', 'kind' => '{"list": ["accept"], "kind": {}}'];
    $rules = [];
    foreach ($odd as $k => $row) {
        $rules["/$k/api/v1/accounts/$giver/sender-list"] = ['status' => 200, 'body' => "{\"holder\": \"$giver\", \"entries\": [{\"entry\": \"ab\", \"list\": \"accept\"}, $row]}"];
        $rules["/$k/api/v1/accounts/$giver/block-lines"] = ['status' => 200, 'body' => "{\"holder\": \"$giver\", \"lines\": [{\"who\": \"ab\", \"action\": \"block\", \"kind\": \"funds\"}, $row]}"];
    }
    [$url] = standin($rules);
    foreach (['sender-list-show', 'block-show'] as $command) {
        foreach ($odd as $k => $row) {
            foreach ([['--test', "$scratch/test.txt"], []] as $test) {
                [$rc, $out] = cli(array_merge([$command, $TO], $test, ['--api', "$url/$k"], $tail));
                $j = answer($out);
                same("$command " . ($test[0] ?? 'alone') . ", a row that is $row", [$rc, $j['error'] ?? null, isset($j['tested'])], [1, "the node's answer about the list is not the expected JSON", false]);
            }
        }
    }
    // the kind of the list itself: {} is no list with no rows; null, or nothing, is one. The second page is read as the first
    foreach (['{}' => null, '""' => null, '"0"' => null, '0' => null, 'false' => null, '5' => null, '[]' => 0, 'null' => 0, '[{}]' => 1, '[{"x": 5}]' => 1] as $value => $count) {
        same("a list that is $value", $words(fn() => same("rows of $value", count(Commands::answeredRows($json("{\"entries\": $value}"), 'entries', ['entry' => 'text'])), $count)), $count === null ? $none('list') : 'NOT REFUSED');
    }
    same('a list that is not there', Commands::answeredRows($json('{}'), 'entries', ['entry' => 'text']), []);
    [$url] = standin(["GET /api/v1/accounts/$giver/sender-list?limit=2001" => ['status' => 200, 'body' => "{\"holder\": \"$giver\", \"entries\": [], \"next\": \"ab\"}"],
        "GET /api/v1/accounts/$giver/sender-list?limit=2001&after=ab" => ['status' => 200, 'body' => '{"entries": {}}']]);
    [$rc, $out] = cli(array_merge(['sender-list-show', $TO, '--api', $url], $tail));
    same('the second page is no list', [$rc, answer($out)['error'] ?? null], [1, "the node's answer about the list is not the expected JSON"]);
    unlink("$scratch/test.txt");
});

test("the latest block's height is a height, or no proof of ownership is signed", function () use ($SEED1, $SEED2, $G) {
    // api.md 3: 4 bytes of what a node's key signs. Never a value cut to fit, and never 0 in the place of what could not be read
    $hash = str_repeat('cd', 32);
    $heights = ['0' => 0, '7' => 7, '4294967295' => 4294967295, '-0' => 0, '4294967296' => null, '-1' => null, '5.0' => null, '1e2' => null, '0.0' => null, '"5"' => null, '""' => null, 'true' => null,
        'false' => null, 'null' => null, '[5]' => null, '{}' => null, '9223372036854775808' => null];
    $rules = ['/none/api/v1/blocks/latest' => ['status' => 200, 'body' => "{\"block_hash\": \"$hash\"}"]]; $n = 0;
    foreach ($heights as $value => $_) { $rules['/h' . $n++ . '/api/v1/blocks/latest'] = ['status' => 200, 'body' => "{\"block_hash\": \"$hash\", \"height\": $value}"]; }
    foreach (array_merge(['none'], array_map(fn(int $i): string => "h$i", range(0, $n - 1))) as $k) {
        $rules["POST /$k/api/v1/transactions"] = ['status' => 200, 'body' => '{"transaction_hash": "{hash}"}'];
        $rules["/$k/api/v1/node/info"] = ['status' => 200, 'body' => '{}'];
    }
    [$url, $asked] = standin($rules);
    same('no height named', thrown(fn() => (new Client("$url/none", 5))->latestBlock())?->getMessage(), "Failed to fetch latest block from $url/none");
    $n = 0;
    foreach ($heights as $value => $height) {
        $api = "$url/h" . $n++; $error = "Failed to fetch latest block from $api";
        $read = null; $e = thrown(function () use ($api, &$read) { $read = (new Client($api, 5))->latestBlock()->height; });
        same("the height $value, the library", [$read, $e?->getMessage()], [$height, $height === null ? $error : null]);
        foreach (['typed' => "ed25519:$SEED2", 'bare' => $SEED2] as $kind => $key) {
            $asked();
            [$rc, $out] = cli(['register-node', $SEED1, $key, '100000000000', '--genesis', $G, '--timestamp', '1700000100', '--fee', '5', '--api', $api]);
            $j = answer($out); $posted = count($asked('POST'));
            if ($height !== null) { same("the height $value, a $kind key", [$rc, $posted], [0, 1]); continue; }
            same("the height $value, a $kind key: nothing signed, nothing sent", [$rc, $j['error'] ?? null, isset($j['transaction_hash']), $posted], [1, $error, false, 0]);
        }
    }
});

test("the latest block's hash is a text of 64 hex, or it is no answer", function () {
    $hash = str_repeat('cd', 32); $ones = str_repeat('1', 64);
    $answers = ["{\"block_hash\": \"$hash\", \"height\": 7}" => $hash, "{\"hash\": \"$hash\", \"height\": 7}" => $hash, "{\"block_hash\": \"\", \"hash\": \"$hash\", \"height\": 7}" => $hash,
        "{\"block_hash\": $ones, \"height\": 7}" => null, "{\"block_hash\": 5, \"hash\": \"$hash\", \"height\": 7}" => null, "{\"block_hash\": \"0\", \"hash\": \"$hash\", \"height\": 7}" => null,
        "{\"block_hash\": [\"$hash\"], \"height\": 7}" => null, '{"height": 7}' => null, '[]' => null, "[{\"block_hash\": \"$hash\", \"height\": 7}]" => null, "\"$hash\"" => null, 'null' => null];
    $rules = []; $n = 0;
    foreach ($answers as $body => $_) { $rules['/b' . $n++ . '/api/v1/blocks/latest'] = ['status' => 200, 'body' => $body]; }
    [$url] = standin($rules); $n = 0;
    foreach ($answers as $body => $want) {
        $api = "$url/b" . $n++; $got = null;
        $e = thrown(function () use ($api, &$got) { $got = bin2hex((new Client($api, 5))->latestBlock()->hash); });
        same("the latest block $body", [$got, $e?->getCode(), $e?->getMessage()], $want !== null ? [$want, null, null] : [null, 1, "Failed to fetch latest block from $api"]);
    }
});

test('half of a surrogate pair and bytes that are no UTF-8 are no JSON, in every JSON the tool takes', function () use ($SEED1, $TO, $G, $scratch) {
    // api.md 1: the whole text is none, also where nobody reads the member
    $odd = ['the first half' => '\\ud800', 'the second half' => '\\udc00', 'the halves the wrong way round' => '\\udc00\\ud800', 'no UTF-8' => "a\xffb", 'half a pair as bytes' => "\xed\xa0\x80"];
    $giver = bin2hex(Address::parseAccount($TO)->bytes()); $pay = ['send-zbc', $SEED1, $TO, '5', '--timestamp', '1700000000'];
    $names = array_keys($odd); $rules = [];
    foreach ($names as $n => $what) {
        $more = ', "x": {"y": ["' . $odd[$what] . '"]}}';
        $r = fn(string $body): array => ['status' => 200, 'body_hex' => bin2hex($body . $more)];
        $rules["GET /info$n/api/v1/node/info"] = $r("{\"signing_version\": 2, \"genesis_hash\": \"$G\"");
        $rules["GET /s$n/api/v1/blockchain/estimate-fee"] = $r('{"minimum_fee": 5200000');
        $rules["POST /s$n/api/v1/transactions"] = ['status' => 400] + $r('{"error": "insufficient balance"');
        $rules["GET /s$n/api/v1/blocks/latest"] = $r('{"block_hash": "' . str_repeat('cd', 32) . '", "height": 7');
        $rules["GET /s$n/api/v1/escrow_requests"] = $r('{"escrow_requests": []');
    }
    [$url, $asked] = standin($rules);
    $request = "{\"id_str\": \"9\", \"status_name\": \"pending\", \"requester_address\": \"$giver\", \"approver_address\": \"$giver\", \"proposed_amount\": 5, \"instruction\": \"%s\"}";
    foreach ($names as $n => $what) {
        $bad = $odd[$what];
        same("$what: the reader", [Json::decode("\"$bad\""), Json::decode("{\"$bad\": 1}")], [[false, null], [false, null]]);
        // --json-input
        foreach (['send-zbc' => "{\"sender_privkey\": \"$SEED1\", \"recipient\": \"$TO\", \"amount\": 5, \"message\": \"$bad\"}", 'sign-message' => "{\"sender_privkey\": \"$SEED1\", \"message\": \"$bad\"}"] as $command => $text) {
            [$rc, $out] = cli([$command, '--json-input', '--offline', '--genesis', $G, '--timestamp', '1700000000'], $text);
            same("$what in the JSON of $command", [$rc, answer($out)['error'] ?? null], [2, 'Invalid JSON input']);
        }
        // a node's answer: no chain, no price, no refusal
        $asked();
        [$rc] = cli(array_merge($pay, ['--fee', '5', '--api', "$url/info$n"]));
        same("$what in node/info: nothing signed, nothing sent", [$rc, count($asked('POST'))], [3, 0]);
        [$rc, $out] = cli(array_merge($pay, ['--genesis', $G, '--api', "$url/s$n"]));
        $j = answer($out);
        same("$what in the price: the default is signed; in a refusal: it is none", [json_decode($asked('POST')[0]['body'] ?? '{}', true)['fee'] ?? null, $rc, $j['error_class'] ?? null, $j['outcome'] ?? null], [5000000, 3, 'node_unreachable', 'unknown']);
        same("$what in the latest block", thrown(fn() => (new Client("$url/s$n", 5))->latestBlock())?->getCode(), 1);
        [$rc, $out] = cli(['fund-escrow-request', $SEED1, '9', '--genesis', $G, '--api', "$url/s$n"]);
        same("$what in the escrow requests", [$rc, answer($out)['error'] ?? null], [1, 'unexpected escrow_requests answer from the node']);
        // a --request file
        file_put_contents("$scratch/request.json", sprintf($request, $bad));
        [$rc, $out] = cli(['fund-escrow-request', $SEED1, '9', '--request', "$scratch/request.json", '--offline', '--genesis', $G, '--timestamp', '1700000000']);
        check("$what in the --request file", $rc === 2 && str_contains(answer($out)['error'] ?? '', 'holds no escrow request'), $out);
        // the answer file of verify-wallet-notice, and the notice in it
        file_put_contents("$scratch/answer.json", "{\"found\": false, \"x\": \"$bad\"}");
        [$rc, $out] = cli(['verify-wallet-notice', $TO, "$scratch/answer.json"]);
        same("$what in the answer file", [$rc, answer($out)['reason'] ?? null], [10, "the node's answer holds no datasets list"]);
        $row = (object) ['property' => 'wallet.release', 'setter' => $TO, 'height' => 9, 'value' => "{\"version\": \"V1\", \"x\": \"$bad\"}"];
        same("$what in the notice", Helpers::checkWalletNotice((object) ['datasets' => [$row]], $TO, 1700000000), ['refused', ['reason' => 'the notice is not a JSON object']]);
    }
    unlink("$scratch/request.json"); unlink("$scratch/answer.json");
});

test('a notice counts by a height that is a whole number from 0 to 2^63 - 1', function () use ($TO) {
    $row = fn(string $height, string $value): string => "{\"property\": \"wallet.release\", \"setter\": \"$TO\", \"value\": \"$value\"" . ($height === '' ? '' : ", \"height\": $height") . '}';
    foreach (['0' => true, '-0' => true, '9223372036854775807' => true, '9223372036854775808' => false, '18446744073709551625' => false, '-1' => false, '5.0' => false, '"5"' => false, 'true' => false, 'null' => false, '' => false] as $height => $counts) {
        [$verdict, $fields] = Helpers::checkWalletNotice(Json::decode('{"datasets": [' . $row((string) $height, 'x') . ']}')[1], $TO, 1700000000);
        same("the height $height", [$verdict, $fields['reason']], $counts ? ['refused', 'the notice is not a JSON object'] : ['none', 'no wallet.release set by the publisher']);
    }
    $both = fn(string $a, string $b): string => Helpers::checkWalletNotice(Json::decode('{"datasets": [' . $row('9223372036854775807', $a) . ', ' . $row('9223372036854775807', $b) . ']}')[1], $TO, 1700000000)[1]['reason'];
    same('two at one height', [$both('x', 'y'), $both('x', 'x')], ['two different notices set at one height', 'the notice is not a JSON object']);
});

test('a refusal of the JSON names a list or an object by its kind', function () use ($SEED1, $TO, $G) {
    foreach (['["ab"]' => 'a list', '[]' => 'a list', '{"a": 1}' => 'an object', '{}' => 'an object', 'true' => 'true', 'null' => 'null', '1.5' => '1.5'] as $value => $named) {
        foreach (['fee' => "\"fee\": $value", 'timestamp' => "\"timestamp\": $value", 'timeout_seconds' => "\"timeout_seconds\": $value",
                  'escrow.timeout' => "\"escrow\": {\"approver\": \"$TO\", \"timeout\": $value}", 'escrow.commission' => "\"escrow\": {\"approver\": \"$TO\", \"timeout\": 5, \"commission\": $value}"] as $field => $member) {
            [$rc, $out] = cli(['send-zbc', '--json-input', '--offline', '--genesis', $G], "{\"sender_privkey\": \"$SEED1\", \"recipient\": \"$TO\", \"amount\": 5, $member}");
            same("$field that is $value", [$rc, answer($out)['error'] ?? null], [2, "$field must be a whole number (a JSON integer or a text of digits), got: $named"]);
        }
    }
});

test('a variable of the environment that is no UTF-8 is not one that is not set', function () use ($SEED1, $TO, $G) {
    // cli-contract.md 2: the chain and the node are never others than the ones that were said
    [$url, $asked] = standin(['/api/v1/node/info' => ['status' => 200, 'body' => "{\"signing_version\": 2, \"genesis_hash\": \"$G\"}"], '*' => ['status' => 200, 'body' => '{"transaction_hash": "{hash}"}']]);
    $pay = [$TO, '5', '--fee', '5', '--timestamp', '1700000000', '--api', $url];
    foreach ([['ZOOBC_GENESIS_HASH', $G . "\xff", [$SEED1]], ['ZOOBC_GENESIS_HASH', "\xff", [$SEED1]], ['ZBC_KEY', $SEED1 . "\xff", []], ['ZBC_KEY', $SEED1 . "\xff", ['-']]] as [$name, $value, $key]) {
        [$rc, $out, $err] = cli(array_merge(['send-zbc'], $key, $pay), null, [$name => $value]);
        same("$name with the byte ff: nothing asked, nothing signed", [$rc, answer($out)['error_class'] ?? null, isset(answer($out)['transaction_hash']), count($asked('POST')), str_contains($out . $err, $SEED1)], [2, 'usage', false, 0, false]);
    }
    [$rc, $out] = cli(['send-zbc', $SEED1, $TO, '5', '--fee', '5'], null, ['ZBC_API' => "$url/\xff"]);
    check('ZBC_API with the byte ff: nothing asked, signed or sent', in_array($rc, [2, 3], true) && answer($out) !== [] && !isset(answer($out)['transaction_hash']) && $asked() === [], $out);
});

test('a refused voucher creation at a time no calendar holds', function () use ($SEED1, $G, $scratch) {
    // commands.md 4.1: qr_file_expires is the timestamp and one hour; where that is no time PHP can count to, the answer goes
    // without it. The creation was signed and refused: the run ends as refused, never as an error of PHP.
    [$url] = standin(['POST /api/v1/transactions' => ['status' => 400, 'body' => '{"error": "no"}']]);
    foreach ([['1700000000', '2023-11-14 23:13:20 UTC'], [(string) (PHP_INT_MAX - 3600), '292277026596-12-04 15:30:07 UTC'], [(string) (PHP_INT_MAX - 3599), null], [(string) PHP_INT_MAX, null]] as $n => [$timestamp, $expires]) {
        $file = "$scratch/vouchers$n.txt";
        [$rc, $out] = cli(['voucher-create', $SEED1, '1', '10000000', '100', '--fee', '1', '--qr-file', $file, '--genesis', $G, '--timestamp', $timestamp, '--api', $url]);
        $j = answer($out);
        same("a creation at $timestamp, refused", [$rc, $j['outcome'] ?? null, $j['qr_file_expires'] ?? null, $j['qr_file'] ?? null, is_file("$file.refused")], [6, 'refused', $expires, "$file.refused", true]);
        @unlink("$file.refused");
    }
});

test('cancel at a gateway names the way out', function () use ($SEED1, $G) {
    // commands.md 12.6: a 405 is a gateway's answer; the hint is in the JSON, and with --verbose on standard error.
    [$url, $requests] = standin(['DELETE /api/v1/transactions/pending/' . $G => ['status' => 405, 'body' => '{"error": "Method Not Allowed"}']]);
    $args = ['cancel-pending', $SEED1, $G, '--genesis', str_repeat('cd', 32), '--timestamp', '1700000000', '--api', $url];
    [$rc, $out, $err] = cli($args);
    same('the answer', [$rc, answer($out)['http_code'] ?? null, $err], [6, 405, '']);
    check('the hint', str_starts_with(answer($out)['hint'] ?? '', 'this address takes no cancel (a gateway passes only GET and POST): give the API of the node'));
    $sent = $requests('DELETE');
    check('a DELETE with its signature in the body', count($sent) === 1 && isset(json_decode($sent[0]['body'], true)['signature']) && json_decode($sent[0]['body'], true)['timestamp'] === 1700000000);
    [$rc, $out, $err] = cli(array_merge($args, ['--verbose']));
    same('with --verbose', [$rc, $err], [6, "Hint: this address takes no cancel (a gateway passes only GET and POST): give the API of the node that holds the transaction, --api http://<node>:8080\n"]);
});

test('an answer of a node is read up to 4 MiB', function () use ($SEED1, $TO, $G) {
    // api.md: an answer is read up to 4 MiB; a longer one is an error of its own, exit 3, whatever the route and the status.
    same('the limit', Client::ANSWER_LIMIT, 4 * 1024 * 1024);
    $info = "{\"signing_version\": 2, \"genesis_hash\": \"$G\"}";
    [$url] = standin(['/exact/api/v1/node/info' => ['status' => 200, 'body' => $info, 'pad' => Client::ANSWER_LIMIT], '/long/api/v1/node/info' => ['status' => 200, 'body' => $info, 'pad' => Client::ANSWER_LIMIT + 1],
        '/refusal/api/v1/node/info' => ['status' => 500, 'body' => $info, 'pad' => Client::ANSWER_LIMIT + 1], '/long/api/v1/blockchain/estimate-fee' => ['status' => 200, 'body' => '{"minimum_fee": 6000000}', 'pad' => Client::ANSWER_LIMIT + 1]]);
    same('exactly 4 MiB is read', bin2hex((new Client("$url/exact"))->signingRule()->genesisHash), $G);
    foreach (['/long', '/refusal'] as $prefix) {
        $e = thrown(fn() => (new Client($url . $prefix))->signingRule());
        check("4 MiB and a byte: $prefix", $e instanceof Zoobc\Zbc\AnswerTooLong && $e->getCode() === 3 && str_contains($e->getMessage(), 'longer than 4 MiB'), (string) $e?->getMessage());
    }
    check('a price too long is no answer: the default fee', (new Client("$url/long"))->estimateFee(['type' => 1, 'body_length' => 8, 'message_length' => 0]) === null);
    [$rc, $out] = cli(['send-zbc', $SEED1, $TO, '5', '--fee', '1000', '--api', "$url/long"]);
    $j = answer($out);
    same('the command line', [$rc, $j['exit_code'] ?? null, $j['error_class'] ?? null], [3, 3, 'node_unreachable']);
    check('in its own words', str_contains($j['error'] ?? '', 'longer than 4 MiB'), $out);
    // --timeout bounds each wait on the node, not the whole call: the help says so
    [$rc, $out] = cli(['send-zbc', '--help']);
    check('the help: each wait', $rc === 0 && str_contains($out, 'Bound for each wait on the node') && !str_contains($out, 'Bound for each HTTP call') && str_contains($out, 'An answer is read up to 4 MiB'));
});

test('an answer cut short is no answer', function () use ($SEED1, $TO, $G) {
    // api.md: an answer that ends before the length its header names was not received: exit 3, whatever part of it arrived and
    // whether that part can be read as JSON. For the chain: nothing is signed. For the price: no answer. For a submission: unknown.
    $info = "{\"signing_version\": 2, \"genesis_hash\": \"$G\"}"; $price = '{"minimum_fee": 5200000}'; $taken = '{"status": "staging"}';
    $rules = ['/empty204/api/v1/transactions' => ['status' => 204, 'body' => '', 'declare' => 40], '/empty304/api/v1/node/info' => ['status' => 304, 'body' => '', 'declare' => 40]];
    foreach (['whole', 'cutinfo', 'cutprice', 'cutpost', 'cut500'] as $cut) {
        $rules["/$cut/api/v1/node/info"] = ['status' => 200, 'body' => $info, 'declare' => $cut === 'cutinfo' ? 40 : 0];
        $rules["/$cut/api/v1/blockchain/estimate-fee"] = ['status' => 200, 'body' => $price, 'declare' => $cut === 'cutprice' ? 40 : 0];
        $rules["/$cut/api/v1/transactions"] = ['status' => $cut === 'cut500' ? 500 : 200, 'body' => $taken, 'declare' => in_array($cut, ['cutpost', 'cut500'], true) ? 40 : 0];
    }
    [$url, $requests] = standin($rules);
    $query = ['type' => 1, 'body_length' => 8, 'message_length' => 0];
    same('a whole answer names the chain', bin2hex((new Client("$url/whole"))->signingRule()->genesisHash), $G);
    same('a whole answer names the price', (new Client("$url/whole"))->estimateFee($query), '5200000');
    $e = thrown(fn() => (new Client("$url/cutinfo"))->signingRule());
    check('node/info cut short: no chain', $e instanceof ToolError && $e->getCode() === 3, (string) $e?->getMessage());
    check('the price cut short: no answer', (new Client("$url/cutprice"))->estimateFee($query) === null);
    foreach (['cutpost', 'cut500'] as $cut) {
        $e = thrown(fn() => (new Client("$url/$cut"))->submit([]));
        check("a submission cut short, $cut: not known", $e instanceof ToolError && $e->getCode() === 3 && ($e->extra['outcome'] ?? 'unknown') === 'unknown', (string) $e?->getMessage());
    }
    same('a 204 owes nothing', (new Client("$url/empty204"))->submit([]), [204, '']);
    same('a 304 owes nothing', (new Client("$url/empty304"))->getJson('/api/v1/node/info'), [304, null]);
    $requests();
    $pay = ['send-zbc', $SEED1, $TO, '5'];
    [$rc, $out] = cli(array_merge($pay, ['--fee', '1000', '--api', "$url/cutinfo"]));
    same('the command line, node/info cut short', [$rc, answer($out)['error_class'] ?? null, count($requests('POST'))], [3, 'node_unreachable', 0]);
    [$rc, $out, $err] = cli(array_merge($pay, ['--api', "$url/cutprice", '--genesis', $G, '--timestamp', '1700000000']));
    $posted = $requests('POST');
    same('the command line, the price cut short: the default', [$rc, json_decode($posted[0]['body'] ?? '{}', true)['fee'] ?? null], [6, 5000000]);   // this stand-in names no hash, so exit 6
    check('and no price is said to be named', !str_contains($err, 'the node names'));
    foreach (['cutpost', 'cut500'] as $cut) {
        [$rc, $out] = cli(array_merge($pay, ['--fee', '1000', '--api', "$url/$cut"]));
        $j = answer($out);
        same("the command line, a submission cut short, $cut", [$rc, $j['error_class'] ?? null, $j['outcome'] ?? null, strlen($j['transaction_hash'] ?? ''), isset($j['transaction_bytes'])], [3, 'node_unreachable', 'unknown', 64, true]);
    }
});

test('an answer that is no JSON is no answer of a node', function () use ($SEED1, $TO, $G) {
    // api.md: NaN, Infinity and -Infinity are no JSON, and neither are bytes that are no UTF-8. A body that holds one is read as
    // a body that is no JSON at all, whatever else stands in it: it names no chain and no price, refuses nothing and accepts nothing.
    $odd = ['nan' => '"x": NaN', 'inf' => '"x": Infinity', 'ninf' => '"x": -Infinity', 'utf8' => "\"x\": \"\xff\xfe\"", 'whole' => '"x": 1'];
    $rules = [];
    foreach ($odd as $how => $member) {
        $with = fn(string $text, bool $mine) => bin2hex($text . ', ' . ($mine ? $member : $odd['whole']) . '}');
        foreach (['info', 'price', 'post200', 'post400'] as $where) {
            $rules["GET /$where/$how/api/v1/node/info"] = ['status' => 200, 'body_hex' => $with("{\"signing_version\": 2, \"genesis_hash\": \"$G\"", $where === 'info')];
            $rules["GET /$where/$how/api/v1/blockchain/estimate-fee"] = ['status' => 200, 'body_hex' => $with('{"minimum_fee": 5200000', $where === 'price')];
        }
        $rules["POST /post400/$how/api/v1/transactions"] = ['status' => 400, 'body_hex' => $with('{"error": "insufficient balance"', true)];
        $rules["POST /price/$how/api/v1/transactions"] = ['status' => 400, 'body_hex' => $with('{"error": "insufficient balance"', false)];
        // the right hash stands in the body, and the member that is no JSON after it
        $rules["POST /post200/$how/api/v1/transactions"] = ['status' => 200, 'body' => '{"status": "staging", "transaction_hash": "{hash}", ' . ($how === 'utf8' ? '"x": "{bad}"' : $member) . '}'];
    }
    [$url, $requests] = standin($rules);
    $pay = ['send-zbc', $SEED1, $TO, '5', '--timestamp', '1700000000']; $known = ['--genesis', $G];
    $query = ['type' => 1, 'body_length' => 8, 'message_length' => 0];
    same('a whole answer names the chain', bin2hex((new Client("$url/info/whole"))->signingRule()->genesisHash), $G);
    same('a whole answer names the price', (new Client("$url/price/whole"))->estimateFee($query), '5200000');
    same('a whole 200 with the hash is taken', cli(array_merge($pay, ['--fee', '1000', '--api', "$url/post200/whole"], $known))[0], 0);
    same("a whole 400 is a node's refusal", cli(array_merge($pay, ['--fee', '1000', '--api', "$url/post400/whole"], $known))[0], 4);
    $taken = 0;
    foreach (['nan', 'inf', 'ninf'] as $how) {
        $requests();
        $e = thrown(fn() => (new Client("$url/info/$how"))->signingRule());   // the chain: nothing is signed for it
        check("$how in node/info: no chain", $e instanceof ToolError && $e->getCode() === 3, (string) $e?->getMessage());
        [$rc, $out] = cli(array_merge($pay, ['--fee', '1000', '--api', "$url/info/$how"]));
        same("$how in node/info: the command line", [$rc, count($requests('POST'))], [3, 0]);
        check("$how in the price: no answer", (new Client("$url/price/$how"))->estimateFee($query) === null);
        [$rc, $out, $err] = cli(array_merge($pay, ['--api', "$url/price/$how"], $known));
        $posted = $requests('POST');
        same("$how in the price: the default is sent", [json_decode($posted[0]['body'] ?? '{}', true)['fee'] ?? null, str_contains($err, 'the node names')], [5000000, false]);
        [$rc, $out] = cli(array_merge($pay, ['--fee', '1000', '--api', "$url/post400/$how"], $known));   // a 400: in no node's words, so no refusal
        $j = answer($out);
        same("$how in a 400", [$rc, $j['error_class'] ?? null, $j['outcome'] ?? null], [3, 'node_unreachable', 'unknown']);
        [$rc, $out] = cli(array_merge($pay, ['--fee', '1000', '--api', "$url/post200/$how"], $known));   // a 200 with the hash: names no transaction
        $j = answer($out);
        same("$how in a 200 with the right hash", [$rc, $j['error_class'] ?? null, $j['outcome'] ?? null], [6, 'rejected', 'unknown']);
        $taken++;
    }
    // bytes that are no UTF-8, in each of the four places
    $requests();
    $e = thrown(fn() => (new Client("$url/info/utf8"))->signingRule());
    check('bad UTF-8 in node/info: no chain', $e instanceof ToolError && $e->getCode() === 3, (string) $e?->getMessage());
    same('bad UTF-8 in node/info: the command line', [cli(array_merge($pay, ['--fee', '1000', '--api', "$url/info/utf8"]))[0], count($requests('POST'))], [3, 0]);
    check('bad UTF-8 in the price: no answer', (new Client("$url/price/utf8"))->estimateFee($query) === null);
    [$rc, $out] = cli(array_merge($pay, ['--fee', '1000', '--api', "$url/post400/utf8"], $known));
    $j = answer($out);
    same('bad UTF-8 in a 400', [$rc, $j['error_class'] ?? null, $j['outcome'] ?? null], [3, 'node_unreachable', 'unknown']);
    check('and the answer is printed as JSON all the same', $j !== [] && json_last_error() === JSON_ERROR_NONE);
    $taken++;
    same('forms tried', $taken, 4);
});

test('an answer that is no JSON: bad UTF-8 in a 200 with the right hash', function () use ($SEED1, $TO, $G) {
    // the stand-in cannot write the hash and raw bytes from one rule, so this node is made here: it answers every POST with the
    // right hash and two bytes that are no UTF-8
    $payload = null;
    [$rc, $out] = cli(['send-zbc', $SEED1, $TO, '5', '--timestamp', '1700000000', '--fee', '1000', '--genesis', $G, '--offline']);
    $hash = answer($out)['transaction_hash'];
    [$url] = standin(['POST /api/v1/transactions' => ['status' => 200, 'body_hex' => bin2hex("{\"status\": \"staging\", \"transaction_hash\": \"$hash\", \"x\": \"\xff\xfe\"}")],
        'POST /good/api/v1/transactions' => ['status' => 200, 'body' => "{\"status\": \"staging\", \"transaction_hash\": \"$hash\"}"]]);
    same('the same answer in UTF-8 is taken', cli(['send-zbc', $SEED1, $TO, '5', '--timestamp', '1700000000', '--fee', '1000', '--genesis', $G, '--api', "$url/good"])[0], 0);
    [$rc, $out] = cli(['send-zbc', $SEED1, $TO, '5', '--timestamp', '1700000000', '--fee', '1000', '--genesis', $G, '--api', $url]);
    $j = answer($out);
    same('bad UTF-8 in a 200 with the right hash', [$rc, $j['error_class'] ?? null, $j['outcome'] ?? null, $j['transaction_hash'] ?? null], [6, 'rejected', 'unknown', $hash]);
});

test('a chunked answer without its end is no answer', function () use ($SEED1, $TO, $G) {
    // api.md: a chunked answer without its last chunk was not received, like one cut short of its Content-Length. The client
    // reads the chunks itself, so the suite holds it: whole, without the chunk of length 0, and ended inside a chunk.
    $info = "{\"signing_version\": 2, \"genesis_hash\": \"$G\"}"; $price = '{"minimum_fee": 5200000}'; $taken = '{"status": "staging", "transaction_hash": "{hash}"}';
    $how = ['whole' => [], 'nolast' => ['last' => false], 'inside' => ['cut' => 30]];
    $rules = [];
    foreach ($how as $k => $more) {
        $chunked = ['chunked' => true] + $more;
        $rules["/$k/api/v1/node/info"] = ['status' => 200, 'body' => $info] + $chunked;
        $rules["/$k/api/v1/blockchain/estimate-fee"] = ['status' => 200, 'body' => $price] + $chunked;
        $rules["/$k/api/v1/transactions"] = ['status' => 200, 'body' => $taken] + $chunked;
        if ($k !== 'whole') {   // the chain and the price are whole here: only the submission's answer has no end
            $rules["/post$k/api/v1/node/info"] = ['status' => 200, 'body' => $info, 'chunked' => true];
            $rules["/post$k/api/v1/transactions"] = ['status' => 200, 'body' => $taken] + $chunked;
            $rules["/price$k/api/v1/node/info"] = ['status' => 200, 'body' => $info, 'chunked' => true];
            $rules["/price$k/api/v1/blockchain/estimate-fee"] = ['status' => 200, 'body' => $price] + $chunked;
            $rules["/price$k/api/v1/transactions"] = ['status' => 200, 'body' => $taken, 'chunked' => true];
        }
    }
    [$url, $requests] = standin($rules);
    $query = ['type' => 1, 'body_length' => 8, 'message_length' => 0];
    $pay = ['send-zbc', $SEED1, $TO, '5', '--timestamp', '1700000000'];
    same('chunked and whole: the chain', bin2hex((new Client("$url/whole"))->signingRule()->genesisHash), $G);
    same('chunked and whole: the price', (new Client("$url/whole"))->estimateFee($query), '5200000');
    $requests();
    [$rc, $out, $err] = cli(array_merge($pay, ['--api', "$url/whole"]));
    $posted = $requests('POST');
    same('chunked and whole: the command line', [$rc, json_decode($posted[0]['body'] ?? '{}', true)['fee'] ?? null, strlen(answer($out)['transaction_hash'] ?? '')], [0, 5200000, 64]);
    foreach (['nolast' => 'the answer ended before its last chunk', 'inside' => 'the answer ended inside a chunk'] as $k => $words) {
        $e = thrown(fn() => (new Client("$url/$k"))->signingRule());
        check("node/info, $k: no chain", $e instanceof ToolError && $e->getCode() === 3 && str_contains($e->getMessage(), $words), (string) $e?->getMessage());
        check("the price, $k: no answer", (new Client("$url/$k"))->estimateFee($query) === null);
        $e = thrown(fn() => (new Client("$url/$k"))->submit([]));
        check("a submission, $k: not known", $e instanceof ToolError && $e->getCode() === 3 && ($e->extra['outcome'] ?? 'unknown') === 'unknown' && str_contains($e->getMessage(), $words), (string) $e?->getMessage());
        $requests();
        [$rc, $out] = cli(array_merge($pay, ['--fee', '1000', '--api', "$url/$k"]));
        same("the command line, node/info $k: nothing signed, nothing posted", [$rc, answer($out)['error_class'] ?? null, isset(answer($out)['transaction_hash']), count($requests('POST'))], [3, 'node_unreachable', false, 0]);
        [$rc, $out, $err] = cli(array_merge($pay, ['--api', "$url/price$k"]));
        $posted = $requests('POST');
        same("the command line, the price $k: the default", [$rc, json_decode($posted[0]['body'] ?? '{}', true)['fee'] ?? null], [0, 5000000]);
        check("the price $k: no price is said to be named", !str_contains($err, 'the node names'), $err);
        [$rc, $out] = cli(array_merge($pay, ['--fee', '1000', '--api', "$url/post$k"]));
        $j = answer($out);
        same("the command line, a submission $k: unknown", [$rc, $j['error_class'] ?? null, $j['outcome'] ?? null, strlen($j['transaction_hash'] ?? ''), isset($j['transaction_bytes'])], [3, 'node_unreachable', 'unknown', 64, true]);
        check("the command line, a submission $k: in words", str_contains($j['error'] ?? '', $words), $out);
    }
});

test('the node URL is http or https and nothing else', function () use ($SEED1, $TO, $G, $scratch) {
    // cli-contract.md 2: the node's URL is read by one rule, the C++ tools' own. Another scheme is refused before anything is
    // asked: a language's own URL library would open a file for file:// and read it as a node's answer.
    foreach ([['http://localhost:8080', 'http://localhost:8080'], ['https://Node.Example.org/', 'https://node.example.org'], ['HTTP://h:80/prefix/', 'http://h:80/prefix'],
              ['node.example.org:8080', 'http://node.example.org:8080'], ['nonsense', 'http://nonsense'], ['http://[::1]:8080/a', 'http://[::1]:8080/a'],
              ['http://h:00080', 'http://h:80'], ['http://h/a/b//', 'http://h/a/b']] as [$url, $asked]) {
        same("read: $url", Client::nodeUrl($url), [$asked, '']);
    }
    foreach ([['ftp://h', 'is neither http:// nor https://'], ['file:///var/lib/node', 'is neither http:// nor https://'], ['http://', 'names no host'], ['', 'names no host'],
              ['//h', 'names no host'], ['http://:80', 'names no host'], ['http://h:0', 'a port that is not a number'], ['http://h:65536', 'a port that is not a number'],
              ['http://h:', 'a port that is not a number'], ['http://h:8o', 'a port that is not a number'], ["http://h:\u{0668}\u{0660}", 'a port that is not a number'],
              ['http://u:p@h', 'its host part holds'], ['http://h/a?b', 'its path holds'], ['http://h/a#b', 'its path holds'], ['http://h/a b', 'its path holds'],
              ['http://h\\x', 'its host part holds'], ["http://h/a\n", 'its path holds'], ['http://[::1', 'does not close it'], ['http://[::1]x', 'that is not a port'],
              ['http://[::g]', 'a malformed IPv6 address'], ['http://a:1:2', "more than one ':'"], ["http://h:80\n", 'its host part holds'], ['http://h:80 ', 'its host part holds']] as [$url, $why]) {
        [$asked, $refused] = Client::nodeUrl($url);
        check('refused: ' . json_encode($url), $asked === '' && str_starts_with($refused, "the node URL $url ") && str_contains($refused, $why), $refused);
        $e = thrown(fn() => (new Client($url))->nodeInfo());   // the library makes no request for it
        check('the library asks nothing of ' . json_encode($url), $e instanceof ToolError && $e->getCode() === 2, (string) $e?->getMessage());
    }
    $info = "{\"signing_version\": 2, \"genesis_hash\": \"$G\"}";
    $pay = ['send-zbc', $SEED1, $TO, '5', '--fee', '1000'];
    // a folder that answers like a node, for a library that opens files
    $folder = "$scratch/node"; mkdir("$folder/api/v1/node", 0700, true); file_put_contents("$folder/api/v1/node/info", $info);
    $e = thrown(fn() => (new Client("file://$folder"))->signingRule());
    check('file:// names no node', $e instanceof ToolError && $e->getCode() === 2, (string) $e?->getMessage());
    [$rc, $out] = cli(array_merge($pay, ['--api', "file://$folder"]));
    check('file:// on the command line', $rc === 2 && (answer($out)['error_class'] ?? '') === 'usage' && str_contains(answer($out)['error'] ?? '', 'is neither http:// nor https://'), $out);
    unlink("$folder/api/v1/node/info"); rmdir("$folder/api/v1/node"); rmdir("$folder/api/v1"); rmdir("$folder/api"); rmdir($folder);
    // a text without a scheme is a host, asked over http; the path is the API's prefix
    [$url, $requests] = standin(['/prefix/api/v1/node/info' => ['status' => 200, 'body' => $info], '*' => ['status' => 200, 'body' => '{}']]);
    $port = substr($url, strlen('http://127.0.0.1:'));
    foreach (["127.0.0.1:$port/prefix", "HTTP://127.0.0.1:$port/prefix/", "http://127.0.0.1:$port/prefix"] as $given) {
        same("asked: $given", bin2hex((new Client($given))->signingRule()->genesisHash), $G);
    }
    $seen = $requests('GET');
    check('what the request carries', count($seen) === 3 && str_contains($seen[0]['head'], "Host: 127.0.0.1:$port") && str_contains($seen[0]['head'], 'Accept: application/json') && str_contains($seen[0]['head'], 'User-Agent: zbc-cli/1.0'));
});

test('a file argument is a file of this machine, never a URL', function () use ($SEED1, $TO, $G, $scratch) {
    // PHP's file functions open http://, ftp://, php://, data: and more when a name looks like one: a typed name would make
    // the tool ask a host, also with --offline, follow its redirects and sign what it answers. Every such name is a file that
    // is not there: exit 2, and nothing is asked.
    $account = bin2hex(Address::parseAccount($TO)->bytes());
    [$url, $requests] = standin(['/x' => ['status' => 200, 'body' => "$TO,5\n"],
        "/api/v1/accounts/$account/sender-list" => ['status' => 200, 'body' => "{\"holder\": \"$account\", \"entries\": []}"],
        "/api/v1/accounts/$account/block-lines" => ['status' => 200, 'body' => '{"lines": []}']]);
    $off = ['--genesis', $G, '--timestamp', '1700000000', '--offline'];
    $on = ['--genesis', $G, '--api', $url];
    $data = 'data://text/plain;base64,' . base64_encode("$TO,5\n");
    $runs = function (string $name) use ($SEED1, $TO, $off, $on): array {
        return [
            'send-zbc-batch' => [array_merge(['send-zbc-batch', $SEED1, $name], $off), "cannot read the file $name"],
            'transfer-token-batch' => [array_merge(['transfer-token-batch', $SEED1, $name], $off), "cannot read the file $name"],
            'fund-escrow-request --request' => [array_merge(['fund-escrow-request', $SEED1, '42', '--request', $name], $off), "--request: cannot read $name"],
            'sender-list-show --test' => [array_merge(['sender-list-show', $TO, '--test', $name], $on), "--test: cannot read $name"],
            'block-show --test' => [array_merge(['block-show', $TO, '--test', $name], $on), "--test: cannot read $name"],
            'verify-wallet-notice' => [['verify-wallet-notice', $TO, $name], "cannot read the answer file $name"],
        ];
    };
    $asked = fn(): array => array_values(array_filter(array_column($requests(), 'target'), fn(string $t) => !str_starts_with($t, '/api/v1/accounts/')));
    foreach (["$url/x", strtoupper(substr($url, 0, 4)) . substr($url, 4) . '/x', 'php://stdin', 'php://memory', $data, 'data:text/plain,' . rawurlencode("$TO,5\n"),
              "compress.zlib://$url/x", 'phar://x.phar/p.csv', 'file://' . __FILE__, 'glob://' . __DIR__ . '/*'] as $name) {
        foreach ($runs($name) as $what => [$args, $words]) {
            [$rc, $out] = cli($args, "$TO,5\n");
            $j = answer($out);
            same("$what, $name", [$rc, $j['error_class'] ?? null, $j['error'] ?? null], [2, 'usage', $words]);
        }
        same("nothing was asked for $name", $asked(), []);
    }
    [$rc, $out] = cli(array_merge(['send-zbc-batch', '--json-input'], $off), json_encode(['sender_privkey' => $SEED1, 'file' => $data]));
    same('--json-input, a file that is a data: URL', [$rc, answer($out)['error'] ?? null], [2, "cannot read the file $data"]);
    [$rc, $out] = cli(array_merge(['send-zbc-batch', '--json-input'], $off), json_encode(['sender_privkey' => $SEED1, 'file' => "$url/x"]));
    same('--json-input, a file that is an http URL', [$rc, answer($out)['error'] ?? null, $asked()], [2, "cannot read the file $url/x", []]);
    [$rc, $out] = cli(array_merge(['send-zbc-batch', '--json-input'], $off), json_encode(['sender_privkey' => $SEED1, 'file' => "p.csv\0"]));
    same('--json-input, a name with a zero byte', [$rc, answer($out)['error_class'] ?? null], [2, 'usage']);
    // --qr-file: no host is asked whether the name is there, and none is given the keys
    $listener = stream_socket_server('tcp://127.0.0.1:0');
    $port = explode(':', (string) stream_socket_get_name($listener, false))[1];
    $patience = ini_set('default_socket_timeout', '2');
    try {
        foreach (["ftp://127.0.0.1:$port/v.txt", "ftp://anonymous:x@127.0.0.1:$port/v.txt"] as $name) {
            [$rc, $out] = cli(array_merge(['voucher-create', $SEED1, '1', '10000000', '100', '--qr-file', $name], $off));
            $j = answer($out);
            check("--qr-file $name: refused, nothing signed", $rc === 2 && ($j['error_class'] ?? '') === 'usage' && str_contains($j['error'] ?? '', "cannot write the vouchers' QR texts") && !isset($j['transaction_hash']), $out);
            $conn = @stream_socket_accept($listener, 0);
            check("--qr-file $name: no connection was made", $conn === false);
            if ($conn !== false) { fclose($conn); }
        }
    } finally {
        ini_set('default_socket_timeout', (string) $patience);
        fclose($listener);
    }
    // a name of this machine is read as before: absolute, relative, and one that begins like a scheme
    $here = getcwd();
    mkdir("$scratch/files"); mkdir("$scratch/files/http:"); file_put_contents("$scratch/files/p.csv", "$TO,5\n"); file_put_contents("$scratch/files/http:/q.csv", "$TO,6\n");
    chdir("$scratch/files");
    try {
        foreach (["$scratch/files/p.csv" => 5, 'p.csv' => 5, './p.csv' => 5, 'http:/q.csv' => 6, 'http://q.csv' => 6] as $name => $amount) {
            [$rc, $out] = cli(array_merge(['send-zbc-batch', $SEED1, (string) $name], $off));
            same("a file of this machine: $name", [$rc, answer($out)['transactions'][0]['total_amount'] ?? null], [0, $amount]);
        }
        [$rc, $out] = cli(array_merge(['send-zbc-batch', $SEED1, '.'], $off));
        same('a folder is no file', [$rc, answer($out)['error'] ?? null], [2, 'cannot read the file .']);
        [$rc, $out, $err] = cli(array_merge(['voucher-create', $SEED1, '1', '10000000', '100', '--qr-file', 'v.txt'], $off));
        same('--qr-file, a relative name: written, and named as it was given', [$rc, answer($out)['qr_file'] ?? null, is_file("$scratch/files/v.txt.unconfirmed")], [0, 'v.txt.unconfirmed', true]);
    } finally {
        chdir((string) $here);
        foreach (['http:/q.csv', 'p.csv', 'v.txt.unconfirmed'] as $f) { @unlink("$scratch/files/$f"); }
        @rmdir("$scratch/files/http:"); @rmdir("$scratch/files");
    }
});

test('a file argument that is empty is a usage error', function () use ($SEED1, $TO, $G) {
    // an empty shell variable in the place of a file: exit 2 like any file that cannot be read, never an internal error
    $account = bin2hex(Address::parseAccount($TO)->bytes());
    [$url] = standin(["/api/v1/accounts/$account/sender-list" => ['status' => 200, 'body' => "{\"holder\": \"$account\", \"entries\": []}"],
        "/api/v1/accounts/$account/block-lines" => ['status' => 200, 'body' => '{"lines": []}']]);
    $off = ['--genesis', $G, '--timestamp', '1700000000', '--offline'];
    $on = ['--genesis', $G, '--api', $url];
    foreach ([[array_merge(['send-zbc-batch', $SEED1, ''], $off), 'cannot read the file '], [array_merge(['transfer-token-batch', $SEED1, ''], $off), 'cannot read the file '],
              [array_merge(['fund-escrow-request', $SEED1, '42', '--request', ''], $off), '--request: cannot read '], [array_merge(['sender-list-show', $TO, '--test', ''], $on), '--test: cannot read '],
              [array_merge(['block-show', $TO, '--test', ''], $on), '--test: cannot read '], [['verify-wallet-notice', $TO, ''], 'cannot read the answer file ']] as [$args, $words]) {
        [$rc, $out] = cli($args);
        $j = answer($out);
        same("{$args[0]}, an empty file name", [$rc, $j['exit_code'] ?? null, $j['error_class'] ?? null, $j['error'] ?? null], [2, 2, 'usage', $words]);
    }
});

test('no redirect is followed, whatever the method', function () use ($SEED1, $TO, $G) {
    // every redirect of /a names a route of /b that answers like a node: a client that follows one arrives there, and is seen
    $info = "{\"signing_version\": 2, \"genesis_hash\": \"$G\"}";
    [$url, $requests] = standin(['/a/api/v1/node/info' => ['status' => 302, 'body' => 'moved', 'location' => '/b/api/v1/node/info'], '/b/api/v1/node/info' => ['status' => 200, 'body' => $info],
        'POST /a/api/v1/transactions' => ['status' => 307, 'body' => 'moved', 'location' => '/b/api/v1/transactions'],
        'GET /a/api/v1/blockchain/estimate-fee' => ['status' => 301, 'body' => '{"minimum_fee": 9}', 'location' => '/b/api/v1/blockchain/estimate-fee?type=1&body_length=8&message_length=0'],
        '/b/api/v1/blockchain/estimate-fee' => ['status' => 200, 'body' => '{"minimum_fee": 6000000}'],
        'POST /b/api/v1/transactions' => ['status' => 201, 'body' => '{"transaction_hash": "{hash}"}'],
        '/c/api/v1/node/info' => ['status' => 200, 'body' => $info], '/c/api/v1/blockchain/estimate-fee' => ['status' => 308, 'body' => '', 'location' => '/b/api/v1/blockchain/estimate-fee'],
        'POST /c/api/v1/transactions' => ['status' => 303, 'body' => '', 'location' => '/b/api/v1/node/info']]);
    /** The requests since the last look: [what arrived at /b (none may), how many arrived in all]. */
    $seen = function () use ($requests): array {
        $all = array_map(fn(array $r): string => "{$r['method']} {$r['target']}", $requests());
        return [array_values(array_filter($all, fn(string $r) => str_contains($r, ' /b/'))), count($all)];
    };
    $requests();
    $e = thrown(fn() => (new Client("$url/a"))->signingRule());
    check('node/info answered by a redirect names no chain', $e instanceof ToolError && $e->getCode() === 3 && ($e->extra['http_code'] ?? 0) === 302, (string) $e?->getMessage());
    same('node/info: the route the redirect names is not asked', $seen(), [[], 1]);
    check('a price answered by a redirect is no price', (new Client("$url/a"))->estimateFee(['type' => 1, 'body_length' => 8, 'message_length' => 0]) === null);
    same('the price: the route the redirect names is not asked', $seen(), [[], 1]);
    $e = thrown(fn() => (new Client("$url/a"))->submitOrRaise([], str_repeat('00', 32)));
    check('the library, a submission answered by a redirect: not sent', $e instanceof ToolError && $e->getCode() === 3 && ($e->extra['outcome'] ?? '') === 'not_sent'
        && str_contains($e->getMessage(), "HTTP 307 to $url/b/api/v1/transactions"), (string) $e?->getMessage());
    same('the library, a submission: the route the redirect names is not asked', $seen(), [[], 1]);
    [$rc, $out] = cli(['send-zbc', $SEED1, $TO, '5', '--fee', '1000', '--genesis', $G, '--api', "$url/a"]);
    $j = answer($out);
    same('a submission answered by a redirect', [$rc, $j['outcome'] ?? null, $seen()], [3, 'not_sent', [[], 1]]);
    check('in words', str_contains($j['error'] ?? '', "answered a redirect (HTTP 307 to $url/b/api/v1/transactions) and took nothing; give the address it names as --api"), $out);
    // the command line: the chain is not learned from the address a redirect names
    [$rc, $out] = cli(['send-zbc', $SEED1, $TO, '5', '--fee', '1000', '--api', "$url/a"]);
    $j = answer($out);
    same('the command line, node/info answered by a redirect', [$rc, $j['error_class'] ?? null, $seen()], [3, 'node_unreachable', [[], 1]]);
    check('in the words of a node/info that cannot be read', str_contains($j['error'] ?? '', "cannot read /api/v1/node/info from $url/a (HTTP 302) to learn which chain to sign for"), $out);
    // nor the price: the default is signed, and the submission (a 303 to a route that answers 200) is not sent on as a GET
    [$rc, $out, $err] = cli(['send-zbc', $SEED1, $TO, '5', '--timestamp', '1700000000', '--api', "$url/c"]);
    $j = answer($out);
    $all = $requests();
    same('the command line, the price answered by a redirect: the requests', array_map(fn(array $r): string => $r['method'] . ' ' . explode('?', $r['target'])[0], $all),
        ['GET /c/api/v1/node/info', 'GET /c/api/v1/blockchain/estimate-fee', 'POST /c/api/v1/transactions']);
    same('the default fee is signed, and the 303 is no acceptance', [$rc, $j['outcome'] ?? null, json_decode($all[2]['body'] ?? '{}', true)['fee'] ?? null], [3, 'not_sent', 5000000]);
    check('a 303 in words', str_contains($j['error'] ?? '', "answered a redirect (HTTP 303 to $url/b/api/v1/node/info) and took nothing"), $out);
    check('no price is said to be named', !str_contains($err, 'the node names'), $err);
    // a redirect without a Location is said so
    [$bare] = standin(['POST /api/v1/transactions' => ['status' => 307, 'body' => 'moved']]);
    [$rc, $out] = cli(['send-zbc', $SEED1, $TO, '5', '--fee', '1000', '--genesis', $G, '--api', $bare]);
    check('a redirect that names no address', $rc === 3 && str_contains(answer($out)['error'] ?? '', 'answered a redirect (HTTP 307 to no Location) and took nothing'), $out);
    same('any 2xx that names the transaction is an acceptance', cli(['send-zbc', $SEED1, $TO, '5', '--fee', '1000', '--api', "$url/b"])[0], 0);
    same('judgePost: 202', Client::judgePost(202, (object) ['transaction_hash' => 'AB'], 'ab')[0], 'accepted');
    same('judgePost: a gateway that did not forward', Client::judgePost(403, (object) ['error' => 'RATE_LIMITED', 'message' => 'slow down'], 'ab')[0], 'not_sent');
    same('judgePost: 503 in a node\'s words', Client::judgePost(503, (object) ['error' => 'mempool full'], 'ab'), ['not_sent', 9, 'mempool full']);
    same('judgePost: a refusal', Client::judgePost(400, (object) ['error' => 'Fee too low'], 'ab'), ['refused', 5, 'Fee too low']);
});

// ---- messages, JSON input, encryption ---------------------------------------------------------

test('cli messages', function () {
    $m = load('messages.json');
    foreach ($m['vectors'] as $v) {
        $msg = $v['hex_input'] ? $v['message_hex'] : $v['message']; $flag = $v['hex_input'] ? ['--hex'] : []; $genesis = ['--genesis', $v['genesis_hash']];
        [$rc, $out] = cli(array_merge(['sign-message', $v['seed'], $msg], $flag, $genesis));
        $j = answer($out);
        same("sign-message {$v['seed']}", [$rc, $j['scheme'] ?? null, $j['genesis_hash'] ?? null, $j['signature'] ?? null], [0, 'ZBC-MSG-v2', $v['genesis_hash'], $v['signature']]);
        [$rc, $out] = cli(array_merge(['verify-message', $v['address'], $msg, $v['signature']], $flag, $genesis));
        $j = answer($out);
        same("verify-message {$v['seed']}", [$rc, $j['valid'] ?? null, $j['scheme'] ?? null, $j['digest'] ?? null], [0, true, 'ZBC-MSG-v2', $v['digest']]);
    }
    // sign-message needs the genesis: no node answers at the default --api, 'v1' is not a chain
    same('sign-message without a node', cli(['sign-message', $m['vectors'][0]['seed'], 'hello zoobc', '--api', 'http://127.0.0.1:9', '--timeout', '5'])[0], 3);
    [$rc, $out] = cli(['sign-message', $m['vectors'][0]['seed'], 'hello zoobc', '--genesis', 'v1']);
    same('sign-message for v1', [$rc, answer($out)['error_class'] ?? null], [2, 'usage']);
    $accepted = time() < Message::V1_SUNSET;   // v1 signatures verify until the sunset, never after it
    foreach ($m['legacy_v1'] as $v) {
        $msg = $v['hex_input'] ? $v['message_hex'] : $v['message']; $flag = $v['hex_input'] ? ['--hex'] : [];
        foreach ([['--api', 'http://127.0.0.1:9', '--timeout', '5'], ['--genesis', $m['vectors'][0]['genesis_hash']]] as $genesis) {
            [$rc, $out] = cli(array_merge(['verify-message', $v['address'], $msg, $v['signature']], $flag, $genesis));
            $j = answer($out);
            if ($accepted) { same("legacy v1 {$v['message_hex']}", [$rc, $j['valid'] ?? null, $j['scheme'] ?? null, $j['digest'] ?? null], [0, true, 'ZBC-MSG-v1 (accepted until 2026-12-01)', $v['digest']]); }
            else { same("legacy v1 {$v['message_hex']} after the sunset", [$rc, $j['valid'] ?? null], [10, false]); }
        }
    }
    foreach ($m['invalid'] as $n) {
        $genesis = !empty($n['genesis_hash']) ? ['--genesis', $n['genesis_hash']] : ['--api', 'http://127.0.0.1:9', '--timeout', '5'];
        [$rc, $out] = cli(array_merge(['verify-message', $n['address'], $n['message'], $n['signature']], $genesis));
        same("invalid message: {$n['case']}", [$rc, answer($out)['error_class'] ?? null], [$n['exit_code'], $n['error_class']]);
    }
});

test('cli json input and the key of the environment', function () {
    $v = load('transactions.json')['vectors'][0]; $p = $v['params'];
    [$rc, $out, $err] = cli(['send-zbc', '--json-input', '--genesis', $v['genesis']], json_encode(['sender_privkey' => $v['key'], 'recipient' => $p['recipient'], 'amount' => $p['amount'],
        'fee' => $v['fee'], 'timestamp' => $v['timestamp'], 'offline' => true]));
    same('json input', [$rc, answer($out)['transaction_hash'] ?? null], [0, $v['expected']['transaction_hash']]);
    foreach ([[$p['recipient'], $p['amount']], ['-', $p['recipient'], $p['amount']]] as $args) {
        [$rc, $out, $err] = cli(array_merge(['send-zbc'], $args, ['--timestamp', (string) $v['timestamp'], '--genesis', $v['genesis'], '--offline']), null, ['ZBC_KEY' => $v['key']]);
        same('ZBC_KEY ' . implode(' ', $args), [$rc, answer($out)['transaction_hash'] ?? null], [0, $v['expected']['transaction_hash']]);
    }
    [$rc, $out] = cli(['send-zbc', $v['key'], $p['recipient'], '1', '--api', 'http://127.0.0.1:9', '--timeout', '5']);
    same('a node that is not there', [$rc, answer($out)['error_class'] ?? null], [3, 'node_unreachable']);
    [$rc, $out] = cli(['send-zbc', $v['key'], $p['recipient'], '1', '--fee', '1000', '--genesis', $v['genesis'], '--api', 'http://127.0.0.1:9', '--timeout', '5']);
    $j = answer($out);
    same('a submission to a node that is not there was not sent', [$rc, $j['outcome'] ?? null, strlen($j['transaction_hash'] ?? ''), isset($j['transaction_bytes'])], [3, 'not_sent', 64, true]);
});

test('every member of the JSON is read or refused', function () use ($SEED1, $TO, $G) {
    // cli-contract.md 1, where no case of commands.json and no run of the sweep looks.
    $off = ['--json-input', '--genesis', $G, '--timestamp', '1700000000', '--offline'];
    $pay = ['sender_privkey' => $SEED1, 'recipient' => $TO, 'amount' => '5'];
    $run = function (string $command, string $json, array $more = []) use ($off): array { [$rc, $out, $err] = cli(array_merge([$command], $off, $more), $json); return [$rc, answer($out), $out . $err]; };
    // a token named by the parameter and by --token: one token, or a refusal
    $stream = $pay + ['complete_minutes' => '60'];
    [, $seven] = $run('liquid-payment', json_encode($stream + ['token_id' => '7']));
    check('a token stream is signed', strlen($seven['transaction_hash'] ?? '') === 64 && str_ends_with($seven['payload']['transaction_body_bytes'] ?? '', '0700000000000000'), json_encode($seven));
    foreach ([['7', '7', true], [7, '7', true], ['7', '8', false], ['7', '0', false], ['0', '7', false], ['', '7', true]] as [$inJson, $typed, $same]) {
        [$rc, $j] = $run('liquid-payment', json_encode($stream + ['token_id' => $inJson]), ['--token', $typed]);
        if ($same) { same("token_id " . json_encode($inJson) . " and --token $typed: that token", [$rc, $j['transaction_hash'] ?? null], [0, $seven['transaction_hash']]); }
        else { same("token_id " . json_encode($inJson) . " and --token $typed: refused", [$rc, $j['error'] ?? null, isset($j['transaction_hash'])], [2, 'token_id and --token disagree; give it once', false]); }
    }
    [$rc, $j] = $run('liquid-payment', json_encode($stream), ['--token', '7']);
    same('--token alone', [$rc, $j['transaction_hash'] ?? null], [0, $seven['transaction_hash']]);
    [$rc, $out] = cli(['liquid-payment', $SEED1, $TO, '5', '60', '7', '--token', '8', '--genesis', $G, '--timestamp', '1700000000', '--offline']);
    same('the token as an argument and another by --token', [$rc, answer($out)['error'] ?? null], [2, 'token_id and --token disagree; give it once']);
    // a whole number keeps every digit, where PHP's own reader makes a float above 2^63 - 1
    $number = fn(string $n): string => '{"sender_privkey": "' . $SEED1 . '", "recipient": "' . $TO . '", "amount": ' . $n . ', "complete_minutes": 18446744073709551615}';
    [$rc, $j] = $run('send-zbc', '{"sender_privkey": "' . $SEED1 . '", "recipient": "' . $TO . '", "amount": 9223372036854775807}');
    same('2^63 - 1 as a JSON number is signed with every digit', [$rc, $j['payload']['transaction_body_bytes'] ?? null], [0, 'ffffffffffffff7f']);
    [$rc, $j] = $run('liquid-payment', $number('5'));
    same('2^64 - 1 as a JSON number is a number, refused by its parameter', [$rc, $j['error'] ?? null], [2, 'complete_minutes is out of range for int64']);
    [$rc, $j] = $run('liquid-payment', str_replace('551615', '551616', $number('5')));
    same('2^64 as a JSON number is no parameter', [$rc, $j['error'] ?? null], [2, 'complete_minutes must be a whole number or a text (in quotes), got: 18446744073709551616']);
    [$rc, $j] = $run('send-zbc', '{"sender_privkey": "' . $SEED1 . '", "recipient": "' . $TO . '", "amount": true}');
    same('true is no number', [$rc, $j['error'] ?? null], [2, 'amount must be a whole number or a text (in quotes), got: true']);
    // a name PHP would make a number, an empty name, a name twice
    [$rc, $j] = $run('send-zbc', json_encode($pay + ['5' => 1]));
    check('a member whose name is digits', $rc === 2 && str_starts_with($j['error'] ?? '', 'unknown field in the JSON: 5 ('), json_encode($j));
    [$rc, $j] = $run('send-zbc', json_encode($pay + ['' => 1]));
    check('a member without a name', $rc === 2 && str_starts_with($j['error'] ?? '', 'unknown field in the JSON:  ('), json_encode($j));
    [$rc, $j] = $run('send-zbc', json_encode($pay + ['escrow' => ['approver' => $TO, 'timeout' => 1800000000, '7' => 1]]));
    same('a part of the escrow whose name is digits', [$rc, $j['error'] ?? null], [2, 'unknown field in the JSON: escrow.7']);
    // {} and [] are different things: an escrow that is an empty list is no object, one that is an empty object has no approver
    [$rc, $j] = $run('send-zbc', substr(json_encode($pay), 0, -1) . ', "escrow": []}');
    same('an escrow that is an empty list', [$rc, $j['error'] ?? null], [2, 'escrow must be an object with approver, commission, timeout and instruction, got: a list']);
    [$rc, $j] = $run('send-zbc', substr(json_encode($pay), 0, -1) . ', "escrow": {}}');
    same('an escrow that is an empty object', [$rc, $j['error'] ?? null], [2, 'Escrow requires --escrow-approver']);
    // "0" is a text like another, and false in PHP: a default of 0 is used, a given 0 is kept, an empty message is none
    [$rc, $j] = $run('send-zbc', json_encode($pay + ['message' => '0']));
    same('a message of the one character 0 is carried', [$rc, $j['message'] ?? null, $j['payload']['message_hex'] ?? null], [0, '0', '30']);
    [$rc, $out] = cli(['multisig', $SEED1, "$TO," . KeyPair::fromHex($SEED1)->address(), '2', '', $SEED1, $TO, '5', '1', '--genesis', $G, '--timestamp', '1700000000', '--offline', '--fee', '1']);
    check('an empty nonce is refused, not read as the nonce 0', $rc === 2 && str_contains(answer($out)['error'] ?? '', 'nonce must not be empty'), $out);
    // half of a surrogate pair is no text, so the input is no JSON, wherever it stands (cli-contract.md 1)
    foreach (['a parameter' => str_replace('"5"', '"\\ud800"', json_encode($pay)), 'the second half alone' => str_replace('"5"', '"\\udc00"', json_encode($pay)),
              'a name' => substr(json_encode($pay), 0, -1) . ', "\\ud800": 1}', 'inside a list' => substr(json_encode($pay), 0, -1) . ', "x": ["\\ud800"]}'] as $what => $json) {
        [$rc, $j, $all] = $run('send-zbc', $json);
        same("half of a surrogate pair, $what", [$rc, $j['error_class'] ?? null, $j['error'] ?? null, isset($j['transaction_hash'])], [2, 'usage', 'Invalid JSON input', false]);
    }
    [$rc, $j] = $run('send-zbc', substr(json_encode($pay), 0, -1) . ', "message": "\\ud83d\\ude00"}');
    same('both halves are one character', [$rc, $j['payload']['message_hex'] ?? null], [0, 'f09f9880']);
    // what the JSON says counts as typed: a key with one character written as an escape, in a place that is repeated
    $key = str_repeat('3a7c', 16);
    foreach (['a member' => substr(json_encode($pay), 0, -1) . ', "' . substr($key, 0, 9) . sprintf('\\u%04x', ord($key[9])) . substr($key, 10) . '": 1}',
              'a part of the escrow' => substr(json_encode($pay), 0, -1) . ', "escrow": {"approver": "' . $TO . '", "' . substr($key, 0, 9) . sprintf('\\u%04x', ord($key[9])) . substr($key, 10) . '": 1}}',
              'the recipient' => str_replace($TO, substr($key, 0, 9) . sprintf('\\u%04x', ord($key[9])) . substr($key, 10), json_encode($pay)),
              'the amount, in a list' => str_replace('"5"', '["' . substr($key, 0, 9) . sprintf('\\u%04x', ord($key[9])) . substr($key, 10) . '"]', json_encode($pay))] as $what => $json) {
        [$rc, $j, $all] = $run('send-zbc', $json);
        check("a key with an escape in it as $what: refused and not repeated", $rc === 2 && !str_contains(strtolower($all), $key), $all);
    }
});

test('the token named twice is one token or a refusal', function () use ($SEED1, $TO, $G) {
    // cli-contract.md 1: compared as numbers; --token is read by the kind and the bounds of token_id, whatever that parameter says
    $tail = ['--offline', '--genesis', $G, '--timestamp', '1700000000'];
    $words = fn(?string $id, string $token): array => cli(array_merge(['liquid-payment', $SEED1, $TO, '5', '60'], $id === null ? [] : [$id], ['--token', $token], $tail));
    $json = fn(string $id, string $token): array => cli(array_merge(['liquid-payment', '--json-input', '--token', $token], $tail),
        json_encode(['sender_privkey' => $SEED1, 'recipient' => $TO, 'amount' => '5', 'complete_minutes' => '60', 'token_id' => $id]));
    $hash = fn(array $r): array => [$r[0], answer($r[1])['transaction_hash'] ?? null];
    $seven = $hash(cli(array_merge(['liquid-payment', $SEED1, $TO, '5', '60', '7'], $tail)));
    check('a token by its parameter', $seven[0] === 0 && $seven[1] !== null);
    foreach ([[null, '7'], ['', '7'], ['7', '7'], ['7', '07'], ['07', '7']] as [$id, $token]) {
        same('token_id ' . json_encode($id) . " and --token $token", $hash($words($id, $token)), $seven);
        if ($id !== null) { same('the JSON, token_id ' . json_encode($id) . " and --token $token", $hash($json($id, $token)), $seven); }
    }
    foreach ([['7', '8'], ['7', '0'], ['0', '7'], ['7', '-7']] as [$id, $token]) {
        foreach ([$words($id, $token), $json($id, $token)] as [$rc, $out]) { same("token_id $id and --token $token", [$rc, answer($out)['error'] ?? null], [2, 'token_id and --token disagree; give it once']); }
    }
    foreach ([['x', 'must be a whole number, got "x"'], ['', 'must be a whole number, got ""'], ['7.0', 'must be a whole number, got "7.0"'], [' 7', 'must be a whole number, got " 7"'],
              ['9223372036854775808', 'is out of range for int64']] as [$token, $why]) {
        foreach ([null, '', '0', '7'] as $id) {
            [$rc, $out] = $words($id, $token);
            same('token_id ' . json_encode($id) . ' and --token ' . json_encode($token), [$rc, answer($out)['error'] ?? null], [2, "--token $why"]);
        }
    }
});

test('an argument that is no UTF-8 is refused and not repeated', function () use ($SEED1, $TO, $G) {
    // cli-contract.md 1: a usage error, never repeated with other characters in it
    $odd = "a\xffb";
    foreach ([[$SEED1, $odd, '5'], [$SEED1, $TO, $odd], [$SEED1, $TO, '5', $odd], [$SEED1, $TO, '5', '--message', $odd], [$SEED1, $TO, '5', "--$odd"]] as $n => $args) {
        [$rc, $out, $err] = cli(array_merge(['send-zbc'], $args, ['--offline', '--genesis', $G, '--timestamp', '1700000000']));
        same("an argument that is no UTF-8 ($n)", [$rc, answer($out)['error'] ?? null, $err], [2, 'an argument is no UTF-8 text; nothing was signed', '']);
    }
});

test('a length is never cut: 65,536 bytes in every place that writes one', function () use ($SEED1, $TO, $G) {
    // commands.md 1: chr() and pack() take a number by its last bytes, so 65536 bytes behind a length of two bytes would be signed
    // as none, with the bytes behind the body. Every writer of a length refuses instead.
    $big = str_repeat('a', 65536); $most = str_repeat('a', 65535);
    $refused = fn(callable $f): string => ($e = thrown($f)) === null ? 'NOT REFUSED' : get_class($e) . ': ' . $e->getMessage();
    same('len16, 65535 bytes', substr(Encoding::len16($most), 0, 2) . strlen(Encoding::len16($most)), "\xff\xff" . '65537');
    same('len16, 65536 bytes, a parameter', $refused(fn() => Encoding::len16($big, 'name')), 'Zoobc\\Zbc\\ToolError: name is longer than 65535 bytes');
    check('len16, 65536 bytes, no parameter', str_starts_with($refused(fn() => Encoding::len16($big)), 'LengthException: '));
    same('len8, 255 bytes', ord(Encoding::len8(str_repeat('a', 255))[0]), 255);
    same('len8, 256 bytes, a parameter', $refused(fn() => Encoding::len8(str_repeat('a', 256), 'name')), 'Zoobc\\Zbc\\ToolError: name is longer than 255 bytes');
    check('len8, 65536 bytes, no parameter', str_starts_with($refused(fn() => Encoding::len8($big)), 'LengthException: '));
    foreach ([[fn() => Encoding::le16(65536), 'le16, 65536'], [fn() => Encoding::le16(-1), 'le16, -1'], [fn() => Encoding::le32(4294967296), 'le32, 2^32'], [fn() => Encoding::le32(-1), 'le32, -1']] as [$f, $what]) {
        check("$what is no number of that width", str_starts_with($refused($f), 'RangeException: '), $refused($f));
    }
    same('le16 and le32 at their greatest', bin2hex(Encoding::le16(65535) . Encoding::le32(4294967295)), 'ffffffffffff');
    // every field of every description whose encoding has a length of one or two bytes: the table is the list
    $withLength = ['str8' => 255, 'str16' => 65535, 'hex16' => 65535]; $bounded = ['address8', 'address_list8', 'split_list8', 'u8', 'u16le', 'key32', 'bytes32', 'str32', 'address32', 'u32le', 'u64le'];
    $fields = 0;
    foreach (Spec::commands() as $def) {
        foreach ($def['body'] ?? [] as $f) {
            $enc = $f['encoding'];
            if (preg_match('/(8|16)(le)?\z/', $enc) === 1 && !isset($withLength[$enc]) && !in_array($enc, $bounded, true)) { check("{$def['command']}: the encoding $enc is known to this test", false); }
            if (!isset($withLength[$enc])) { continue; }
            $fields++;
            $src = $f['from'] ?? '';
            foreach ([65536, $withLength[$enc] + 1] as $n) {
                $value = $enc === 'hex16' ? str_repeat('ab', $n) : str_repeat('a', $n);
                same("{$def['command']} $src, $n bytes: refused", $refused(fn() => Body::encodeField($f, [$src => $value], new BodyContext())), "Zoobc\\Zbc\\ToolError: $src is longer than {$withLength[$enc]} bytes");
            }
            $value = $enc === 'hex16' ? str_repeat('ab', $withLength[$enc]) : str_repeat('a', $withLength[$enc]);
            $b = Body::encodeField($f, [$src => $value], new BodyContext());
            same("{$def['command']} $src, {$withLength[$enc]} bytes: written whole", [strlen($b), bin2hex(substr($b, 0, $enc === 'str8' ? 1 : 2))], [$withLength[$enc] + ($enc === 'str8' ? 1 : 2), $enc === 'str8' ? 'ff' : 'ffff']);
        }
    }
    check('the table has such fields', $fields >= 7, (string) $fields);
    check('u16le, 65536', str_starts_with($refused(fn() => Body::encodeField(['name' => 'n', 'from' => 'n', 'encoding' => 'u16le'], ['n' => '65536'], new BodyContext())), 'Zoobc\Zbc\ToolError: n must be between 0 and 65535'));
    // the writers outside the table
    $account = Address::parseAccount($TO)->bytes();
    check('a list entry, a holder of 65536 bytes', str_starts_with($refused(fn() => Commands::senderEntry(str_repeat("\0", 32), $big, $account)), 'LengthException: '));
    check('a list entry, a sender of 65536 bytes', str_starts_with($refused(fn() => Commands::senderEntry(str_repeat("\0", 32), $account, $big)), 'LengthException: '));
    check('a list entry, a holder of 256 bytes', str_starts_with($refused(fn() => Commands::senderEntry(str_repeat("\0", 32), str_repeat('a', 256), $account)), 'LengthException: '));
    check('a batch, a recipient of 65536 bytes', str_starts_with($refused(fn() => Commands::batchBody('send-zbc-batch', [new Zoobc\Zbc\BatchAction(1, 0, $big, 5)])), 'LengthException: '));
    check('a stored file, an owner of 65536 bytes', str_starts_with($refused(fn() => Custom::storedFileOwnerRoot(str_repeat("\0", 32), $big, '')), 'LengthException: '));
    check('a group consent, an account of 65536 bytes', str_starts_with($refused(fn() => Commands::groupConsentDigest('ZBC-GROUP-LINK', str_repeat("\0", 32), $big, $account, 1, 1)), 'LengthException: '));
    // through the command line: 65536 bytes fit no argument, so they come in the JSON
    $off = ['--json-input', '--genesis', $G, '--timestamp', '1700000000', '--offline'];
    $run = function (string $command, array $fields) use ($off, $SEED1): array { [$rc, $out] = cli(array_merge([$command], $off), json_encode(['sender_privkey' => $SEED1] + $fields)); $j = answer($out); return [$rc, $j['error'] ?? null, isset($j['transaction_hash'])]; };
    $token = ['symbol' => 'ABC', 'name' => 'A token', 'decimals' => '8', 'supply' => '1000', 'backing' => '0'];
    same('issue-token, a symbol of 65536 bytes', $run('issue-token', ['symbol' => $big] + $token), [2, 'symbol is longer than 65535 bytes', false]);
    same('issue-token, a name of 65536 bytes', $run('issue-token', ['name' => $big] + $token), [2, 'name is longer than 65535 bytes', false]);
    same('issue-token, a name of 65535 bytes', $run('issue-token', ['name' => $most] + $token), [0, null, true]);
    same('app-create, params of 65536 bytes', $run('app-create', ['app_type' => '1', 'stake_token' => '0', 'stake_amount' => '5', 'params_hex' => str_repeat('ab', 65536)]), [2, 'params_hex is longer than 65535 bytes', false]);
    same('app-move, a move of 65536 bytes', $run('app-move', ['app_id' => '7', 'move_hex' => str_repeat('ab', 65536)]), [2, 'move_hex is longer than 65535 bytes', false]);
    foreach ([['decline-escrow-request', ['target_id' => '7', 'reason' => $big, 'counterparty' => '-'], 'reason is longer than 512 bytes'],
              ['declare-source', ['url' => 'https://example.org/' . $big, 'pointer' => '', 'first_height' => '10', 'interval' => '0', 'rounds' => '1', 'form' => 'number'], 'DeclareSource: the URL is 1 to 256 bytes'],
              ['declare-source', ['url' => 'https://example.org/a', 'pointer' => '/' . $big, 'first_height' => '10', 'interval' => '0', 'rounds' => '1', 'form' => 'number'], 'DeclareSource: the JSON pointer is at most 128 bytes'],
              ['escrow-approve-when', ['escrow_hash' => str_repeat('ab', 32), 'until_height' => '10', 'fact' => 'event', 'a' => $big], 'ApproveEscrowWhen: fact 2: the event id is 1 to 128 bytes'],
              ['escrow-approve-when', ['escrow_hash' => str_repeat('ab', 32), 'until_height' => '10', 'fact' => 'event', 'a' => 'x', 'b' => $big], 'ApproveEscrowWhen: fact 2: the value is at most 128 bytes']] as [$command, $fields, $words]) {
        same("$command, 65536 bytes where its own limit is smaller", $run($command, $fields), [2, $words, false]);
    }
});

test('encryption', function () {
    $d = load('encryption.json');
    foreach ($d['keys'] as $k) {
        same("x25519 public key {$k['seed']}", bin2hex(Encryption::ed25519PublicKeyToX25519(hex2bin($k['public_key']))), $k['x25519_public_key']);
        same("x25519 secret key {$k['seed']}", bin2hex(Encryption::ed25519SeedToX25519(hex2bin($k['seed']))), $k['x25519_secret_key']);
        same("x25519 base {$k['seed']}", bin2hex(Encryption::x25519Base(hex2bin($k['x25519_secret_key']))), $k['x25519_public_key']);
    }
    foreach ($d['sealed'] as $v) {
        $f = Encryption::seal(hex2bin($v['plaintext_hex']), hex2bin($v['recipient_public_key']), hex2bin($v['ephemeral_secret_key']));
        same("sealed {$v['name']}", bin2hex($f), $v['message_field']);
        same("open {$v['name']}", bin2hex((string) Encryption::openSealed($f, hex2bin($v['recipient_seed']))), $v['plaintext_hex']);
    }
    foreach ($d['samples'] as $v) { same("open C++ sample {$v['name']}", bin2hex((string) Encryption::openSealed(hex2bin($v['message_field']), hex2bin($v['recipient_seed']))), $v['plaintext_hex']); }
    foreach ($d['invalid'] as $v) {
        if (Encoding::isHex($v['message_field'])) { check("invalid {$v['case']}", Encryption::openSealed(hex2bin($v['message_field']), hex2bin($v['recipient_seed'])) === null); }
        else { check("invalid {$v['case']}: no hex", cli(['decrypt-message', $v['recipient_seed'], $v['message_field']])[0] === $v['exit_code']); }
    }
    $kp = KeyPair::fromHex($d['keys'][0]['seed']);
    $f = Encryption::seal('round trip', $kp->publicKey);
    same('random seal length', strlen($f), 10 + Encryption::SEALED_OVERHEAD);
    same('random round trip', Encryption::openSealed($f, $kp->seed), 'round trip');
});

test('cli encrypt and decrypt', function () {
    $d = load('encryption.json'); $smp = $d['samples'][0];
    [$rc, $out] = cli(['send-zbc', $d['keys'][0]['seed'], $smp['recipient_address'], '1', '--message', $smp['plaintext'], '--encrypt', '--genesis', 'v1', '--offline']);
    $j = answer($out); $field = $j['payload']['message_hex'] ?? '';
    check('--encrypt', $rc === 0 && ($j['message'] ?? null) === $smp['plaintext'] && str_starts_with($field, '5a424531') && strlen($field) === 2 * (strlen($smp['plaintext']) + 52), $out);
    [$rc, $out] = cli(['decrypt-message', $smp['recipient_seed'], $field]);
    same('decrypt-message', [$rc, answer($out)['message'] ?? null], [0, $smp['plaintext']]);
    foreach ($d['samples'] as $v) {
        [$rc, $out] = cli(['decrypt-message', $v['recipient_seed'], $v['message_field']]);
        same("opens C++ sample {$v['name']}", [$rc, answer($out)['message_hex'] ?? null], [0, $v['plaintext_hex']]);
    }
    foreach ($d['invalid'] as $v) {
        [$rc, $out] = cli(['decrypt-message', $v['recipient_seed'], $v['message_field']]);
        same("invalid {$v['case']}", [$rc, answer($out)['error_class'] ?? null], [$v['exit_code'], $v['error_class']]);
    }
    same('--encrypt to a recipient that is no ZBC account', cli(['send-zbc', $d['keys'][0]['seed'], '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045', '1', '--message', 'x', '--encrypt', '--genesis', 'v1', '--offline'])[0], 2);
});

test('the program itself', function () use ($SEED1, $SEED2, $G) {
    // one run of bin/zbc-cli as a program: the environment and standard input it really reads
    $run = function (array $args, string $stdin, array $env): array {
        $proc = proc_open(array_merge([PHP_BINARY, __DIR__ . '/../bin/zbc-cli'], $args), [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, null, $env + ['PATH' => (string) getenv('PATH')]);
        fwrite($pipes[0], $stdin); fclose($pipes[0]);
        $out = stream_get_contents($pipes[1]); $err = stream_get_contents($pipes[2]);
        return [proc_close($proc), $out, $err];
    };
    $gateway = bin2hex(KeyPair::fromHex($SEED2)->publicKey);
    $tail = ['example.org', 'https://example.org', '-', '--genesis', $G, '--timestamp', '1700000000', '--offline'];
    [$rc, $out, $err] = $run(array_merge(['register-gateway', '@env', $gateway], $tail), "$SEED2\n", ['ZBC_KEY' => $SEED1]);
    [$rc2, $out2] = cli(array_merge(['register-gateway', $SEED1, $gateway], $tail), "$SEED2\n");
    check('ZBC_KEY and a key on standard input', $rc === 0 && $rc2 === 0 && answer($out)['transaction_hash'] === answer($out2)['transaction_hash'] && !str_contains($out . $err, $SEED2) && !str_contains($out . $err, $SEED1), $out . $err);
    [$rc, $out] = $run(['list'], '', []);
    check('list', $rc === 0 && str_contains($out, '99 commands.'));
    [$rc, $out] = $run(['send-zbc', '--json-input'], '0', []);
    same('"0" on standard input is a text, not nothing', [$rc, answer($out)['error'] ?? null], [2, 'Invalid JSON input']);
    [$rc, $out, $err] = $run([], '', []);
    same('no argument', $rc, 2);
});

cleanUp();
echo "$tests tests, $checks checks, $failures failures\n";
exit($failures === 0 ? 0 : 1);
