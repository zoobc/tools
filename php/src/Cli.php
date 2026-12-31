<?php
// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
declare(strict_types=1);

namespace Zoobc\Zbc;

/** zbc-cli: every transaction as a subcommand, the commands that send nothing, and the message commands (spec/cli-contract.md). */
final class Cli
{
    public const DEFAULT_FEE = 5000000;
    public const CATEGORY = [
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
    ];
    public const MESSAGE_COMMANDS = [
        'sign-message' => ['Sign a message with a private key (ZBC-MSG-v2: bound to one chain, needs --genesis <hex> or a node)', [
            ['name' => 'sender_privkey', 'kind' => 'privkey', 'required' => true, 'help' => 'Sender private key (64 hex)'],
            ['name' => 'message', 'kind' => 'string', 'required' => true, 'help' => 'text to sign (hex bytes with --hex)']]],
        'verify-message' => ['Verify a message signature against a ZBC_ address (ZBC-MSG-v2 with the chain genesis; v1 accepted until 2026-12-01)', [
            ['name' => 'address', 'kind' => 'string', 'required' => true, 'help' => "signer's ZBC_ address (or 64-hex public key)"],
            ['name' => 'message', 'kind' => 'string', 'required' => true, 'help' => 'the signed text (hex bytes with --hex)'],
            ['name' => 'signature', 'kind' => 'string', 'required' => true, 'help' => '64-byte Ed25519 signature, 128 hex']]],
        'decrypt-message' => ["Decrypt a transaction message sealed with --encrypt, with the recipient's private key (off-chain)", [
            ['name' => 'sender_privkey', 'kind' => 'privkey', 'required' => true, 'help' => "the recipient's private key (64 hex); '-' or omitted = ZBC_KEY"],
            ['name' => 'message_hex', 'kind' => 'string', 'required' => true, 'help' => "the transaction's message field as hex: ZBE1 then the sealed box"]]],
    ];
    /**
     * ZBC_KEY with one positional short and a 64-hex first positional: a typed key with a later argument missing would
     * shift into the recipient (or the body) and be published on chain, so the tool refuses (cli-contract.md section 1).
     */
    public const KEY_GIVEN_TWICE = 'ZBC_KEY is set and the first argument looks like a private key: give the key one way';
    /** Options that belong to single commands: a description lists the ones it takes in `options`, any other command refuses them. */
    public const COMMAND_FLAGS = ['--private'];
    public const COMMAND_OPTIONS = ['--allow', '--holder', '--request', '--qr-file', '--create-tx-id', '--test', '--node'];
    public const VOUCHER_ON_THE_COMMAND_LINE = 'voucher_qr is a private key: it is never given on the command line, where the process list and the shell history show it; set '
        . 'ZBC_VOUCHER (and give @env, or nothing, in its place), pass - to read it from stdin, or give it in --json-input';
    /**
     * The environment's values this tool reads count as typed (cli-contract.md 4). ZBC_KEY and the other variables that are the
     * place FOR a secret are not among them: nothing prints those.
     */
    public const TYPED_VARIABLES = ['ZBC_API', 'ZBC_TIMEOUT', 'ZOOBC_GENESIS_HASH'];
    /** --timeout bounds each wait on the node, and no wait is longer than a day (cli-contract.md 2). */
    public const TIMEOUT_MOST = 86400;
    public const PROOF_NOT_CHECKED = "the proof's ML-DSA-44 signature was not checked here: check the line with the C++ zbc-cli before sending";
    public const RULE_OFF = 'this tool builds the form of rule %s in force (the chains of 0.7.2): --rule %s=off asks for the form before it, '
        . 'which it does not build; nothing was signed';
    public const NEW_KEY_NOT_NAMED = "ZBC_NEW_NODE_KEY is set, but the command names no new key: give @env to change the node's key, "
        . 'or unset the variable to change the stake only';
    // The question what a transaction costs (api.md 3c).
    /** Body, message and escrow part above this may well cost more than the default fee. */
    public const FEE_DOUBT_BYTES = 256;
    /** 5 ZBC: the most that is paid because a node says so. */
    public const FEE_CEILING = 500000000;
    private const SEND_ZBC = 1, ATTEST_EVENT = 17, SCHEDULED_TRANSFER = 29;
    /** A block can carry a transaction for an hour after its timestamp. */
    public const TRANSACTION_EXPIRATION_SECONDS = 3600;
    /** 0.1 ZBC: the least a multisig's inner payment is signed with when its fee is left empty. */
    public const INNER_FEE = 10000000;
    private const WHITE = " \t\n\r\x0b\x0c";

    public const USAGE_TEXT = <<<'TXT'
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

TXT;

    /** Standard input that was not read yet; null = not asked for. */
    private ?string $input = null;
    /** The parameters that were given a value that is not empty, by name: the others have their default. */
    private array $given = [];

    private function __construct(private readonly Io $io) {}

    // ---- reading and writing -----------------------------------------------------------------------

    private function env(string $name): string { return (string) (($this->io->env)($name) ?? ''); }
    private function out(string $text): void { ($this->io->stdout)($text); }
    private function err(string $text): void { ($this->io->stderr)($text); }
    private function json(mixed $value): void { $this->out(Json::encode($value === [] ? new \stdClass() : $value, true) . "\n"); }

    private function readAll(): string
    {
        $this->input ??= ($this->io->stdin)();
        $rest = $this->input; $this->input = '';
        return $rest;
    }

    /**
     * A line asked at the terminal. A secret is asked without echo; where the echo cannot be switched off it is not read at
     * all, and the refusal names the other ways to give it ($name: the parameter, $var: the variable that can hold it, or '').
     */
    private function ask(string $prompt, bool $secret, string $name, string $var): string
    {
        $line = ($this->io->prompt)($prompt, $secret);
        if ($line === null) {
            throw ToolError::usage("$name: the echo of this terminal cannot be switched off (no stty, or this PHP may run no command), so a key typed here would show on the "
                . 'screen: it is not read. ' . ($var !== '' ? "Set $var and give @env in its place, or pipe" : 'Pipe') . ' it in on standard input (-), or use --json-input');
        }
        return $line;
    }

    /** One line: asked at a terminal, else the next line of standard input. */
    private function readLine(string $prompt, bool $secret, string $name, string $var): string
    {
        if ($this->io->isTty && $this->io->prompt !== null) { return $this->ask($prompt, $secret, $name, $var); }
        $this->input ??= ($this->io->stdin)();
        $end = strpos($this->input, "\n");
        $line = $end === false ? $this->input : substr($this->input, 0, $end + 1);
        $this->input = (string) substr($this->input, strlen($line));
        return $line;
    }

    /** Every error leaves through here, so no sentence that quotes what it refuses need know of typed keys. */
    private function emitError(ToolError $e, bool $verbose): int
    {
        if ($verbose) { $this->err('Error: ' . Typed::without($e->getMessage()) . "\n"); return $e->getCode(); }
        $j = $e->toArray();
        foreach (['error', 'hint'] as $k) { if (is_string($j[$k] ?? null)) { $j[$k] = Typed::without($j[$k]); } }
        $this->json($j);
        return $e->getCode();
    }

    // ---- the command line --------------------------------------------------------------------------

    /** Refuse a command option the command does not take, and a rule stated as off (cli-contract.md 9). */
    private static function checkCommandOptions(array $def, Options $o): void
    {
        foreach ($o->opts as $name => $_) {
            if (!in_array(substr((string) $name, 2), $def['options'], true)) { throw ToolError::usage("$name does not apply to {$def['command']}"); }
        }
        if (($o->message ?? '') !== '' && !in_array('message', $def['options'], true)) { throw ToolError::usage("{$def['command']} carries no message"); }
        foreach ($o->rules as $name => $on) {
            if (!$on && in_array((string) $name, $def['rules'] ?? [], true)) { throw ToolError::usage(sprintf(self::RULE_OFF, $name, $name)); }
        }
    }

    private static function fits63(string $digits): bool
    {
        return Json::compare($digits, '-9223372036854775808') >= 0 && Json::compare($digits, '9223372036854775807') <= 0;
    }

    /** [positional arguments, Options] */
    private function parseArgs(array $argv): array
    {
        $o = new Options(); $positional = []; $escrow = [];
        $o->api = $this->env('ZBC_API') !== '' ? $this->env('ZBC_API') : 'http://localhost:8080';
        $envTimeout = $this->env('ZBC_TIMEOUT');
        if (Body::digitsOnly($envTimeout) && Json::compare($envTimeout, '0') > 0 && Json::compare($envTimeout, (string) self::TIMEOUT_MOST) <= 0) {   // anything else is not used, without a word
            $o->timeout = (int) $envTimeout;
        }
        $n = count($argv);
        // JSON cannot carry such bytes, and an error would repeat them with other characters in it (cli-contract.md 1)
        foreach ($argv as $a) { if (preg_match('//u', $a) !== 1) { throw ToolError::usage('an argument is no UTF-8 text; nothing was signed'); } }
        for ($i = 0; $i < $n; $i++) {
            $a = (string) $argv[$i];
            $need = function (string $what = '') use ($argv, &$i, $n, $a): string {
                if ($i + 1 >= $n) { throw ToolError::usage("$a requires a value$what"); }
                return (string) $argv[++$i];
            };
            $integer = function (string $s, string $what, ?string $name = null) use ($a): int {
                if (!Body::digitsOnly($s, true) || !self::fits63($s)) { throw ToolError::usage($what); }
                if ($s[0] === '-') { throw ToolError::usage(($name ?? $a) . " must not be negative, got: $s"); }   // no number is negative (cli-contract.md 1)
                return (int) $s;
            };
            switch (true) {
                case $a === '-v' || $a === '--verbose': $o->verbose = true; break;
                case $a === '--json': $o->verbose = false; break;
                case $a === '--json-input': $o->jsonInput = true; break;
                case $a === '--encrypt': $o->encrypt = true; break;
                case $a === '--hex': $o->hex = true; break;
                case $a === '--offline': $o->offline = true; break;
                case $a === '-h' || $a === '--help': $o->help = true; break;
                case $a === '--message': $o->message = $need(); break;
                case $a === '--fee': $o->fee = $integer($need(), '--fee must be a whole number of atomic units'); break;
                case $a === '--api': $o->api = $need(); $o->apiGiven = true; break;
                case $a === '--timeout' || $a === '--timeout-seconds':
                    $v = $need(' (seconds)');
                    if (!Body::digitsOnly($v)) { throw ToolError::usage("$a must be a whole number of seconds"); }
                    if (Json::compare($v, (string) self::TIMEOUT_MOST) > 0) { throw ToolError::usage("$a (seconds) is out of range (at most " . self::TIMEOUT_MOST . "), got: $v"); }
                    $o->timeout = (int) $v;
                    if ($o->timeout <= 0) { throw ToolError::usage("$a must be > 0"); }
                    break;
                case $a === '--genesis': $o->genesis = $need(); break;
                case $a === '--chain': $o->chain = $need(); break;
                case $a === '--token': $o->token = $need(); break;
                case $a === '--rule':
                    $v = $need(' (<name>=on|off)');
                    $eq = strpos($v, '=');
                    $name = $eq === false ? $v : substr($v, 0, $eq); $state = $eq === false ? '' : substr($v, $eq + 1);
                    if ($name === '' || ($state !== 'on' && $state !== 'off')) { throw ToolError::usage('--rule takes <name>=on or <name>=off'); }
                    if (array_key_exists($name, $o->rules)) { throw ToolError::usage("--rule $name is given twice"); }
                    $o->rules[$name] = $state === 'on';
                    break;
                case in_array($a, self::COMMAND_FLAGS, true): $o->opts[$a] = ''; break;
                case in_array($a, self::COMMAND_OPTIONS, true): $o->opts[$a] = $need(); break;
                case $a === '--timestamp':
                    $o->timestamp = $integer($need(' (Unix seconds)'), '--timestamp must be a whole number of Unix seconds', '--timestamp (Unix seconds)');
                    if ($o->timestamp <= 0) { throw ToolError::usage('--timestamp must be > 0'); }
                    break;
                case $a === '--escrow-approver': $escrow['approver'] = $need(); break;
                case $a === '--escrow-commission': $escrow['commission'] = $integer($need(), '--escrow-commission must be a whole number of atomic units'); break;
                case $a === '--escrow-timeout':
                    $escrow['timeout'] = $integer($need(), '--escrow-timeout must be a Unix timestamp in seconds', '--escrow-timeout (a Unix timestamp in seconds)');
                    break;
                case $a === '--escrow-instruction': $escrow['instruction'] = $need(); break;
                case strlen($a) > 1 && $a[0] === '-' && !(($a[1] >= '0' && $a[1] <= '9') || $a[1] === '.'): throw ToolError::usage("Unknown option: $a");
                default: $positional[] = $a;
            }
        }
        if ($o->offline && $o->genesis === '' && $this->env('ZOOBC_GENESIS_HASH') === '') {
            throw ToolError::usage('--offline needs --genesis <hex|v1> (or ZOOBC_GENESIS_HASH): nothing is asked of a node');
        }
        if ($escrow !== []) { $o->escrow = self::checkEscrow($escrow); }
        return [$positional, $o];
    }

    private static function checkEscrow(array $e): array
    {
        if (($e['approver'] ?? '') === '') { throw ToolError::usage('Escrow requires --escrow-approver'); }
        try { Address::parseAccount($e['approver'], '', 'approver'); }
        catch (NodeAccountError $x) { throw ToolError::usage($x->getMessage()); }
        catch (\InvalidArgumentException $x) { throw ToolError::usage("invalid escrow approver: {$x->getMessage()}"); }
        if (($e['timeout'] ?? 0) <= 0) { throw ToolError::usage('Escrow requires --escrow-timeout > 0'); }
        if (($e['commission'] ?? 0) < 0) { throw ToolError::usage('Escrow commission cannot be negative'); }
        return ['approver' => $e['approver'], 'commission' => $e['commission'] ?? 0, 'timeout' => $e['timeout'], 'instruction' => $e['instruction'] ?? ''];
    }

    /**
     * A whole number of --json-input: a JSON integer, or a text of digits only. Never negative (cli-contract.md 7); no sign, no
     * space, no fraction, no exponent, and no true or null read as a number.
     */
    private static function whole(mixed $value, string $field): int
    {
        if (Json::isWhole($value)) { $s = (string) Json::digits($value); }
        elseif (is_string($value)) { $s = $value; }
        else { throw ToolError::usage("$field must be a whole number (a JSON integer or a text of digits), got: " . Json::named($value)); }
        if (str_starts_with($s, '-') && Body::digitsOnly(substr($s, 1))) { throw ToolError::usage("$field must not be negative, got: $s"); }
        if (!Body::digitsOnly($s) || !self::fits63($s)) { throw ToolError::usage("$field must be a whole number (a JSON integer or a text of digits), got: " . Body::shown($s)); }
        return (int) $s;
    }

    private static function isPlaceholder(string $s): bool { return $s === '-' || $s === '@env' || $s === 'env:ZBC_KEY'; }

    /**
     * The private keys besides the sender's: '-' is one line of standard input, '@env' or nothing the variable the description
     * names (cli-contract.md 1), but for update-node's new key, which has to be named. So no key has to stand on the command
     * line, where every user of the machine can read it.
     */
    private function readSecrets(array $params, array &$values): void
    {
        foreach ($params as $p) {
            if ($p['name'] === 'sender_privkey' || ($p['kind'] !== 'privkey' && empty($p['env']))) { continue; }
            $name = $p['name']; $var = $p['env'] ?? ''; $v = $values[$name] ?? '';
            if ($v === '-') {
                $v = trim($this->readLine("{$p['help']}: ", true, $name, $var), self::WHITE);
                if ($v === '') { throw ToolError::usage("$name is '-' but nothing was read from standard input"); }
            } elseif ($v === '@env') {
                $v = $var !== '' ? $this->env($var) : '';
                if ($v === '') { throw ToolError::usage("$name is @env but " . ($var !== '' ? "$var is not set" : 'no variable holds it: pass - and give it on standard input')); }
            } elseif ($v === '' && $name === 'new_node_privkey') {   // a variable left in the environment must not make a stake update a key change
                if ($var !== '' && $this->env($var) !== '') { throw ToolError::usage(self::NEW_KEY_NOT_NAMED); }
            } elseif ($v === '' && $var !== '') {
                $v = $this->env($var);
                if ($v === '' && $p['required']) { throw ToolError::usage("$name is required: set $var, pass - to give it on standard input, or use --json-input"); }
            }
            $values[$name] = $v;
        }
    }

    private function offlineNeedsGenesis(Options $o): void
    {
        if ($o->offline && $o->genesis === '' && $this->env('ZOOBC_GENESIS_HASH') === '') {
            throw ToolError::usage('--offline needs --genesis <hex|v1> (or ZOOBC_GENESIS_HASH): nothing is asked of a node');
        }
    }

    /**
     * Every member of the object of --json-input is read or refused, never passed over (cli-contract.md 1): a payment whose
     * "escrow" is a text must not go out without its escrow, nor what says "offline": "true" to a node. The kinds are checked
     * on the JSON as it was read, before anything becomes a text: true is no number, and 1 is not true. A parameter is a text
     * or a whole number from -2^63 to 2^64 - 1, with every digit.
     */
    private static function checkJson(\stdClass $j, array $params): void
    {
        $fault = fn(string $name, string $what, mixed $x): ToolError => ToolError::usage("$name must be $what, got: " . Json::named($x));
        $names = array_column($params, 'name');
        foreach (get_object_vars($j) as $name => $x) {
            $name = (string) $name;   // PHP makes a name of digits a number
            if (in_array($name, $names, true)) {
                $digits = Json::digits($x);
                if (!is_string($x) && ($digits === null || Json::compare($digits, '-9223372036854775808') < 0 || Json::compare($digits, '18446744073709551615') > 0)) {
                    throw $fault($name, 'a whole number or a text (in quotes)', $x);
                }
            } elseif (in_array($name, ['offline', 'hex', 'verbose'], true)) {
                if (!is_bool($x)) { throw $fault($name, 'true or false', $x); }
            } elseif ($name === 'api_url' || $name === 'message') {
                if (!is_string($x)) { throw $fault($name, 'a text (in quotes)', $x); }
            } elseif ($name === 'escrow') {
                if (!$x instanceof \stdClass) { throw $fault($name, 'an object with approver, commission, timeout and instruction', $x); }
                foreach (get_object_vars($x) as $part => $y) {
                    $part = (string) $part;
                    if (!in_array($part, ['approver', 'commission', 'timeout', 'instruction'], true)) { throw ToolError::usage("unknown field in the JSON: escrow.$part"); }
                    if (($part === 'approver' || $part === 'instruction') && !is_string($y)) { throw $fault("escrow.$part", 'a text (in quotes)', $y); }
                }
            } elseif (!in_array($name, ['fee', 'timeout_seconds', 'timestamp'], true)) {
                throw ToolError::usage("unknown field in the JSON: $name (an option such as --encrypt, --chain or --genesis is typed on the command line)");
            }
        }
    }

    /**
     * What the JSON says counts as typed, not only how it is written (cli-contract.md 4): "\u0063" in the middle of a key is
     * the character c. Every name and every text of what was read, before the first refusal.
     */
    private static function noteSaid(mixed $x): void
    {
        if (is_string($x)) { Typed::note($x); return; }
        if (!$x instanceof \stdClass && !is_array($x)) { return; }
        foreach ($x instanceof \stdClass ? get_object_vars($x) : $x as $k => $y) {
            if ($x instanceof \stdClass) { Typed::note((string) $k); }
            self::noteSaid($y);
        }
    }

    /**
     * An empty text in the place of a parameter that has a default is the default (cli-contract.md 1); "0" is a default like
     * another. One with `min_bytes` is never read so: a multisig's empty nonce would be the nonce 0, another account's.
     */
    private static function orDefault(array $p, string $value): string
    {
        return $value === '' && ($p['default'] ?? '') !== '' && !isset($p['min_bytes']) ? $p['default'] : $value;
    }

    private function resolveParams(array $params, array $positional, Options $o): array
    {
        $values = [];
        $keyIsFirst = $params !== [] && $params[0]['name'] === 'sender_privkey';
        $envKey = $keyIsFirst ? $this->env('ZBC_KEY') : '';
        if ($o->jsonInput) {
            $text = trim($this->readAll(), self::WHITE);
            Typed::note($text);
            if ($text === '') { throw ToolError::usage('No JSON input received on stdin'); }
            [$ok, $j] = Json::decode($text);
            if (!$ok || !$j instanceof \stdClass) { throw ToolError::usage('Invalid JSON input'); }   // half of a surrogate pair ("\ud800" alone) too: PHP reads none
            self::noteSaid($j);
            self::checkJson($j, $params);
            foreach ($params as $p) {
                $name = $p['name'];
                if (property_exists($j, $name)) {
                    $values[$name] = self::orDefault($p, is_string($j->{$name}) ? $j->{$name} : Json::line($j->{$name}));
                    if ($j->{$name} !== '') { $this->given[$name] = true; }
                }
                elseif ((($p['default'] ?? '') !== '')) { $values[$name] = $p['default']; }
                elseif ($name === 'sender_privkey' && $envKey !== '') { $values[$name] = $envKey; }
                elseif ($p['required'] && !(!empty($p['env']) && $this->env($p['env']) !== '')) { throw ToolError::usage("Missing required field: $name"); }
                else { $values[$name] = ''; }
                if ($keyIsFirst && $name === 'sender_privkey' && self::isPlaceholder($values[$name])) {
                    if ($envKey === '') { throw ToolError::usage("sender_privkey is '-' but ZBC_KEY is not set"); }
                    $values[$name] = $envKey;
                }
            }
            $num = fn(string $k, string $what): ?int => property_exists($j, $k) ? self::whole($j->{$k}, $what) : null;
            $fee = $num('fee', 'fee');
            if ($fee !== null) { $o->fee = $fee; }
            $to = $num('timeout_seconds', 'timeout_seconds');
            if ($to !== null) {
                if ($to <= 0 || $to > self::TIMEOUT_MOST) { throw ToolError::usage('timeout_seconds must be 1 .. ' . self::TIMEOUT_MOST); }
                $o->timeout = $to;
            }
            $ts = $num('timestamp', 'timestamp');
            if ($ts !== null) {
                if ($ts <= 0) { throw ToolError::usage('timestamp must be > 0'); }
                $o->timestamp = $ts;
            }
            // a parameter of the same name is that parameter (sign-message's message); a typed --offline, --hex or --verbose is never taken back
            $names = array_column($params, 'name');
            $said = fn(string $k): bool => !in_array($k, $names, true) && property_exists($j, $k);
            if ($said('offline')) { $o->offline = $o->offline || $j->offline; }
            if ($said('hex')) { $o->hex = $o->hex || $j->hex; }
            if ($said('verbose')) { $o->verbose = $o->verbose || $j->verbose; }
            if ($said('api_url')) { $o->api = $j->api_url; }
            if ($said('message')) { $o->message = $j->message; }
            if ($said('escrow')) {
                $e = [];
                foreach (get_object_vars($j->escrow) as $k => $x) { $e[(string) $k] = $x; }
                foreach (['commission', 'timeout'] as $k) { if (array_key_exists($k, $e)) { $e[$k] = self::whole($e[$k], "escrow.$k"); } }
                $o->escrow = self::checkEscrow($e);
            }
            $this->offlineNeedsGenesis($o);
            $this->readSecrets($params, $values);
            return $values;
        }
        if ($positional === [] && $this->io->isTty && $o->verbose && $this->io->prompt !== null) {
            foreach ($params as $p) {
                $prompt = "  {$p['help']}" . ((($p['default'] ?? '') !== '') ? " [{$p['default']}]" : '') . ': ';
                $secret = in_array($p['kind'], ['privkey', 'voucher'], true);
                $answer = trim($this->ask($prompt, $secret, $p['name'], $p['name'] === 'sender_privkey' ? 'ZBC_KEY' : ($p['env'] ?? '')), self::WHITE);
                $values[$p['name']] = $answer !== '' ? $answer : ($p['default'] ?? '');
                if ($p['name'] === 'sender_privkey' && ($values[$p['name']] === '' || self::isPlaceholder($values[$p['name']]))) { $values[$p['name']] = $envKey; }
                if ($p['required'] && $values[$p['name']] === '') { throw ToolError::usage("Missing required argument: {$p['name']}"); }
            }
            return $values;
        }
        $pos = $positional;
        if ($keyIsFirst) {
            $required = count(array_filter($params, fn($p) => $p['required'] && (($p['default'] ?? '') === '')));
            if ($pos !== [] && self::isPlaceholder($pos[0])) {
                if ($envKey === '') { throw ToolError::usage("key argument is '-' but ZBC_KEY is not set"); }
                $pos[0] = $envKey;
            } elseif ($envKey !== '' && count($pos) + 1 === $required) {
                if ($pos !== [] && (Encoding::isHex($pos[0], 64) || NodeKeys::isKeyText($pos[0]))) { throw ToolError::usage(self::KEY_GIVEN_TWICE); }
                array_unshift($pos, $envKey);
            }
        }
        foreach ($params as $i => $p) {
            if ($i < count($pos)) {
                $values[$p['name']] = self::orDefault($p, $pos[$i]);
                if ($pos[$i] !== '') { $this->given[$p['name']] = true; }
                if ($p['kind'] === 'voucher' && !in_array($pos[$i], ['', '-', '@env'], true)) { throw ToolError::usage(self::VOUCHER_ON_THE_COMMAND_LINE); }
            } elseif ((($p['default'] ?? '') !== '')) { $values[$p['name']] = $p['default']; }
            elseif ($p['required']) { throw ToolError::usage("Missing required argument: {$p['name']}" . ($i === 0 && $keyIsFirst ? ' (pass it, or set ZBC_KEY)' : '')); }
            else { $values[$p['name']] = ''; }
        }
        $extra = array_slice($pos, count($params));
        if (count($extra) > 2) {
            throw ToolError::usage('Unexpected extra argument ' . Body::shown($extra[2]) . ': this command takes ' . count($params) . ' arguments, then optionally [fee] [api_url]');
        }
        if ($extra !== [] && $o->fee !== null) {
            throw ToolError::usage('The fee is given twice (--fee and the positional ' . Body::shown($extra[0]) . '); give it once. If that value was meant as another field, this command '
                . 'does not take it.');
        }
        if (count($extra) > 1 && $o->apiGiven) { throw ToolError::usage('The node URL is given twice (--api and the positional ' . Body::shown($extra[1]) . '); give it once.'); }
        if ($extra !== []) {
            if (!Body::digitsOnly($extra[0]) || !self::fits63($extra[0])) {   // a negative one too
                throw ToolError::usage('Fee must be a whole number of atomic units, got ' . Body::shown($extra[0]) . '. The API endpoint is passed with --api URL, not as a positional argument.');
            }
            $o->fee = (int) $extra[0];
        }
        if (count($extra) > 1) { $o->api = $extra[1]; }
        $this->readSecrets($params, $values);
        return $values;
    }

    // ---- help --------------------------------------------------------------------------------------

    /** [description, parameters, transaction type] of a command, or null. */
    private static function command(string $cmd): ?array
    {
        if (isset(self::MESSAGE_COMMANDS[$cmd])) { return [self::MESSAGE_COMMANDS[$cmd][0], self::MESSAGE_COMMANDS[$cmd][1], 0]; }
        $h = Spec::helper($cmd);
        if ($h !== null) { return [$h['description'], $h['params'], 0]; }
        $d = Spec::command($cmd);
        return $d !== null ? [$d['description'], $d['params'], $d['type']] : null;
    }

    private function printList(): void
    {
        $entries = [];
        foreach (Spec::commands() as $c) { $entries[$c['command']] = $c['description']; }
        foreach (self::MESSAGE_COMMANDS as $k => $v) { $entries[$k] = $v[0]; }
        foreach (Spec::helpers() as $k => $h) { $entries[$k] = $h['description']; }
        ksort($entries, SORT_STRING);
        $groups = [];
        foreach ($entries as $cmd => $desc) { $groups[self::CATEGORY[$cmd] ?? 'other'][] = sprintf('  %-26s%s', $cmd, $desc); }
        $out = ['ZooBC unified transaction CLI — ' . count($entries) . ' commands.', '  Default: JSON in, JSON out.   --verbose: prompt each field + text output.',
                "  echo '{...}' | zbc-cli <cmd> --json-input     zbc-cli help <cmd>  (fields for one tx)", ''];
        foreach (['value', 'tokens', 'exchange', 'apps', 'storage', 'account', 'node', 'gateway', 'governance', 'keys', 'other'] as $g) {
            if (isset($groups[$g])) { $out = array_merge($out, ["[$g]"], $groups[$g], ['']); }
        }
        $out[] = "First param is the sender private key (or set ZBC_KEY and omit it / pass '-'); verify-message takes an address.";
        $out[] = "`zbc-cli help <cmd>` shows a command's JSON fields; `zbc-cli <cmd> --help` the options, env vars and exit codes.";
        $this->out(implode("\n", $out) . "\n");
    }

    private function printHelp(string $cmd): int
    {
        $c = self::command($cmd);
        if ($c === null) { $this->err('Unknown command: ' . Typed::without($cmd) . " (try `zbc-cli list`)\n"); return ExitCode::USAGE; }
        [$desc, $params, $type] = $c;
        $lines = ["$cmd — $desc  (tx type $type)", 'JSON fields (default: JSON in/out; --json-input reads them on stdin; positional order matches):'];
        $sample = [];
        foreach ($params as $p) {
            $lines[] = sprintf('  %-18s%s%s%s', $p['name'], $p['required'] ? '(required) ' : '(optional) ', $p['help'], (($p['default'] ?? '') !== '') ? "  [default: {$p['default']}]" : '');
            $sample[$p['name']] = (($p['default'] ?? '') !== '') ? $p['default'] : '...';
        }
        $lines[] = 'Sample: ' . Json::line((object) $sample);
        $lines[] = 'Run with --verbose to be prompted for each field and get human-readable output.';
        $this->out(implode("\n", $lines) . "\n");
        return 0;
    }

    private function printUsage(string $cmd, array $params): void
    {
        $args = ''; $rows = [];
        foreach ($params as $p) { $args .= $p['required'] ? " <{$p['name']}>" : " [{$p['name']}]"; $rows[] = sprintf('  %-22s%s', $p['name'], $p['help']); }
        $this->out("zbc-cli $cmd\n\nUsage:\n  zbc-cli $cmd [options]$args [fee] [api_url]\n\n" . self::USAGE_TEXT . "\nParameters:\n" . implode("\n", $rows) . "\n");
    }

    // ---- the message commands ----------------------------------------------------------------------

    private static function messageBytes(string $text, bool $hex): string
    {
        if (!$hex) { return $text; }
        if (!Encoding::isHex($text)) { throw ToolError::usage('--hex message is not valid hex'); }
        return (string) hex2bin($text);
    }

    private function runSignMessage(array $v, Options $o): int
    {
        if (!Encoding::isHex($v['sender_privkey'], 64)) { throw ToolError::usage('Private key must be 64 hex characters (32 bytes)'); }
        $msg = self::messageBytes($v['message'], $o->hex);
        // ZBC-MSG-v2 binds the signature to one chain: the genesis comes from a node or --genesis, as for transactions.
        $ctx = $this->signingContext($o, new Client($o->api, $o->timeout));
        if (strlen($ctx->genesisHash) !== 32) { throw ToolError::usage("ZBC-MSG-v2 binds the signature to one chain: it needs the chain's genesis (a node, or --genesis <hex>)"); }
        $s = Message::sign(KeyPair::fromHex($v['sender_privkey']), $msg, $ctx->genesisHash);
        if ($o->verbose) { $this->out("Address:   {$s['address']}\nDigest:    {$s['digest']}\nSignature: {$s['signature']}\n"); return 0; }
        $out = array_merge(['success' => true], $s);
        if (!$o->hex) { $out['message'] = $v['message']; }
        $this->json($out);
        return 0;
    }

    private function runVerifyMessage(array $v, Options $o): int
    {
        $pub = Message::publicKeyOf($v['address']);
        if ($pub === null) { throw ToolError::usage('address must be a ZBC_ account (Ed25519) address'); }
        $msg = self::messageBytes($v['message'], $o->hex);
        if (!Encoding::isHex($v['signature'])) { throw ToolError::usage('signature must be hex'); }
        if (strlen($v['signature']) !== 128) { throw ToolError::usage('signature must be 64 bytes (128 hex characters)'); }
        // v2 first (needs the chain genesis: a node, or --genesis <hex>); v1 only until its sunset.
        $genesis = '';
        try { $genesis = $this->signingContext($o, new Client($o->api, $o->timeout))->genesisHash; }
        catch (ToolError) { }   // no genesis known: only the v1 fallback can verify
        $scheme = Message::verify($v['address'], $msg, (string) hex2bin($v['signature']), $genesis !== '' ? $genesis : null);
        $valid = $scheme !== null;
        $digest = $scheme === Message::SCHEME || ($scheme === null && strlen($genesis) === 32) ? Message::digestV2($msg, $genesis) : Message::digest($msg);
        $address = Address::encode($pub, 'ZBC');
        $code = $valid ? ExitCode::OK : ExitCode::VERIFY_FAILED;
        if ($o->verbose) { $this->out(($valid ? 'VALID' : 'INVALID') . " signature for $address\n"); return $code; }
        $this->json(['success' => true, 'valid' => $valid, 'scheme' => $scheme === Message::SCHEME_V1 ? Message::SCHEME_V1_ACCEPTED : ($scheme ?? Message::SCHEME), 'address' => $address, 'digest' => bin2hex($digest),
                     'exit_code' => $code, 'error_class' => $valid ? 'ok' : 'verify_failed']);
        return $code;
    }

    private function runDecryptMessage(array $v, Options $o): int
    {
        if (!Encoding::isHex($v['sender_privkey'], 64)) { throw ToolError::usage('Private key must be 64 hex characters (32 bytes)'); }
        if (!Encoding::isHex($v['message_hex'])) { throw ToolError::usage('message_hex must be hex'); }
        $field = (string) hex2bin($v['message_hex']);
        if (!Encryption::isSealed($field)) { throw ToolError::usage('message is not encrypted (no ZBE1 prefix)'); }
        $plain = Encryption::openSealed($field, (string) hex2bin($v['sender_privkey']));
        if ($plain === null) { throw new ToolError(ExitCode::VERIFY_FAILED, 'decryption failed: the key does not open this message, or it is corrupted'); }
        $text = function_exists('mb_scrub') ? mb_scrub($plain, 'UTF-8') : $plain;
        if ($o->verbose) { $this->out("$text\n"); return 0; }
        $this->json(['success' => true, 'recipient' => KeyPair::fromHex($v['sender_privkey'])->address(), 'message' => $text, 'message_hex' => bin2hex($plain)]);
        return 0;
    }

    // ---- the chain, the sender, the price ----------------------------------------------------------

    private function signingContext(Options $o, Client $client): SigningContext
    {
        $g = $o->genesis !== '' ? $o->genesis : $this->env('ZOOBC_GENESIS_HASH');
        if ($g !== '') {
            try { return SigningContext::of($g); } catch (\InvalidArgumentException $e) { throw ToolError::usage($e->getMessage()); }
        }
        try { return $client->signingRule(); }
        catch (NoChainNamed | AnswerTooLong $e) { throw $e; }   // it answered, and is no node of a chain: the words are its own
        catch (ToolError $e) {
            if (in_array($e->getCode(), [ExitCode::NODE_UNREACHABLE, ExitCode::TIMEOUT], true) && !array_key_exists('http_code', $e->extra)) {   // no answer; an answer's status is named in its own words
                throw new ToolError($e->getCode(), ($e->getCode() === ExitCode::TIMEOUT ? 'timed out reading' : 'cannot read')
                    . " /api/v1/node/info from {$o->api} to learn which chain to sign for; pass --genesis <hex> to sign for a known chain");
            }
            throw $e;
        }
    }

    /**
     * Refuse what is wrong for the kind of node keys the chain has; a command that signs for a node asks, unless --genesis or
     * --offline says not to. ZOOBC_GENESIS_HASH alone names the chain to sign for and does not stop the question (node-keys.md 7).
     */
    private function checkChain(array $def, array $v, Options $o, Client $client, SigningContext $ctx): void
    {
        if ($o->genesis !== '' || $o->offline || !NodeKeys::isNodeCommand($def['command'])) { return; }
        $known = $ctx->typedNodeKeys;
        if ($this->env('ZOOBC_GENESIS_HASH') !== '') {   // the chain to sign for came from the environment: node/info was not read yet
            $known = NodeKeys::typedNodeKeys($client->nodeInfo());
        }
        $typed = $known ?? NodeKeys::typedNodeKeys(new \stdClass(), $client->feeParams());
        if ($typed === null) {
            throw new ToolError(ExitCode::NODE_UNREACHABLE, "cannot read /api/v1/blockchain/fee-params from {$o->api} to learn how this chain names a node's key; pass --genesis <hex> to sign for a known chain");
        }
        NodeKeys::checkLayout($def, $v, $typed);
    }

    /** The signing key pair; a typed node key makes it the node's own account, which pays no fee and takes no escrow. */
    private static function sender(array $def, array $v, Options $o): KeyPair
    {
        $text = $v[$def['sender_key']];
        $o->feeGiven = $o->fee !== null;
        if (!in_array($def['command'], NodeKeys::DUTY_COMMANDS, true) || !NodeKeys::isKeyText($text)) {
            $o->fee ??= self::DEFAULT_FEE;
            return KeyPair::fromHex($text);
        }
        try { $sender = NodeKeys::keyPair($text); } catch (\InvalidArgumentException $e) { throw ToolError::usage("{$def['sender_key']}: {$e->getMessage()}"); }
        if ($o->escrow !== null) { throw ToolError::usage("a node's own account cannot send an escrow"); }
        if (in_array($def['command'], NodeKeys::PAID_BY_THE_NODE, true)) { $o->fee ??= self::DEFAULT_FEE; return $sender; }
        if ($o->fee) { throw ToolError::usage("a node's own account pays nothing: leave the fee out (0)"); }
        $o->fee = 0;
        return $sender;
    }

    /**
     * The default fee, raised to what the node says the transaction costs at least (api.md 3c). A fee the caller gave, and a
     * duty's 0, are never changed. Without an answer the default stays, and standard error says so where it may well be too
     * little: a long transaction, a schedule of several fires, a node's own that pays. ToolError above the ceiling, before
     * anything is signed.
     */
    private function feeOfSize(int $type, Options $o, Client $client, KeyPair $sender, string $body, string $message, int $timestamp, ?Escrow $escrow, int $fee, int $actions): int
    {
        if ($o->feeGiven || $fee <= 0) { return $fee; }
        $ofNode = $sender->typedNode;
        $fires = $type === self::SCHEDULED_TRANSFER && strlen($body) >= 28 ? unpack('V', substr($body, 24, 4))[1] : 0;   // after three 8-byte fields
        $size = strlen($body) + strlen($message) + ($escrow ? strlen($escrow->bytes()) : 0);
        $doubtful = $size > self::FEE_DOUBT_BYTES || $fires > 1 || $ofNode;
        $query = ['type' => $type, 'body_length' => strlen($body), 'message_length' => strlen($message)];
        if ($type === self::ATTEST_EVENT || $ofNode) { $query['sender'] = bin2hex($sender->accountBytes()); }   // who sends decides whether it pays
        if ($fires) { $query['fires'] = $fires; }   // the node prices a schedule once per fire
        if ($type === Commands::SET_BLOCK_LINES) { $query['body'] = bin2hex($body); }   // its price is that of its lines
        if ($actions) { $query['actions'] = $actions; }
        if ($escrow) {
            $query += ['escrow' => 1, 'escrow_instruction_length' => strlen($escrow->instruction), 'escrow_lock_seconds' => max(0, $escrow->timeout - $timestamp),
                       'escrow_approver_length' => strlen($escrow->approverAccount()), 'escrow_kind' => $escrow->escrowRequestId !== 0 ? 'request' : 'single'];
        }
        $asked = $o->offline ? null : $client->estimateFee($query);
        if ($asked === null) {
            if ($doubtful) {
                $this->err('fee: ' . ($o->offline ? 'no node is asked (--offline)' : 'the node did not name one')
                    . ", so the default of $fee atomic units is assumed; this transaction can cost more: give --fee <n>\n");
            }
            return $fee;
        }
        if (Json::compare($asked, (string) $fee) <= 0) { return $fee; }
        if (Json::compare($asked, (string) self::FEE_CEILING) > 0) {
            throw ToolError::usage("the node at {$o->api} names a fee of $asked atomic units for this transaction of $size bytes, above the 5 ZBC this tool pays without being told: "
                . 'ask another node, or give --fee if it is meant; nothing was signed');
        }
        $this->err("fee: $asked atomic units, the minimum the node names for this transaction (the default, $fee, is below it)\n");
        return (int) $asked;
    }

    /**
     * The fee of the SendZBC inside a multisig when none was typed (api.md 3c): the node's price for it, at least INNER_FEE.
     * Every participant signs it, so nobody can raise it afterwards: too little where the voted fee scale is high, and the
     * inner payment stays pending for ever. --offline, or no answer: INNER_FEE, and standard error says that it is assumed.
     * ToolError above the ceiling, before anything is signed.
     */
    private function innerFee(Options $o, Client $client): int
    {
        $query = ['type' => self::SEND_ZBC, 'body_length' => 8, 'message_length' => 0];   // the outer escrow is not its
        $asked = $o->offline ? null : $client->estimateFee($query);
        if ($asked === null) {
            $this->err('inner fee: none was given and ' . ($o->offline ? 'no node is asked (--offline)' : 'the node at ' . Typed::without($o->api) . ' did not name one')
                . ', so ' . self::INNER_FEE . ' atomic units (0.1 ZBC) is assumed. This inner transaction can cost more: ask a node '
                . 'GET /api/v1/blockchain/estimate-fee?' . http_build_query($query) . " and give it as inner_fee.\n");
            return self::INNER_FEE;
        }
        if (Json::compare($asked, (string) self::INNER_FEE) <= 0) { return self::INNER_FEE; }
        if (Json::compare($asked, (string) self::FEE_CEILING) > 0) {
            throw ToolError::usage("the node at {$o->api} names a fee of $asked atomic units for this transaction of 8 bytes, above the 5 ZBC this tool pays without being told: "
                . 'ask another node, or give the inner fee if it is meant; nothing was signed');
        }
        $this->err("the inner fee: $asked atomic units, the minimum the node names for this transaction (the default, " . self::INNER_FEE . ", is below it)\n");
        return (int) $asked;
    }

    /**
     * The default fee for each of $times lines (or vouchers) of one transaction, as one fee, and a batch's fee for the lines of
     * one of its transactions (which was checked for the fullest of them before a node was asked). The product has to fit a
     * 64-bit number: PHP would make a larger one a float, which is no fee.
     */
    private static function feeTimes(int $fee, int $times): int
    {
        if ($times > 1 && $fee > intdiv(PHP_INT_MAX, $times)) {
            throw ToolError::usage("the fee of $fee atomic units for each of $times lines of one transaction is more than a fee can be (the product does not fit 64 bits): "
                . 'give a smaller --fee; nothing was signed');
        }
        return $fee * $times;
    }

    /**
     * What an error of PHP itself says, without where this tool is installed: a TypeError ends "called in <file> on line <n>",
     * and a function without a name is called by its file. The folder of the installation says nothing of the fault.
     */
    public static function internalWords(\Throwable $e): string
    {
        $words = (string) preg_replace('/,? called in .* on line [0-9]+\z/s', '', $e->getMessage());
        return str_replace(dirname(__DIR__) . DIRECTORY_SEPARATOR, '', $words);
    }

    /** The --escrow-* options as the envelope's escrow block, for whatever command they were given. */
    private static function escrowOf(Options $o): ?Escrow
    {
        return $o->escrow !== null ? new Escrow($o->escrow['approver'], $o->escrow['commission'], $o->escrow['timeout'], $o->escrow['instruction']) : null;
    }

    /** The bytes of --message; with --encrypt sealed to the recipient's key (signing.md 8). */
    private static function message(Options $o, string $recipient): string
    {
        $message = $o->message ?? '';
        if ($o->encrypt && $message !== '') {
            if (strlen($recipient) !== 36 || substr($recipient, 0, 4) !== "\0\0\0\0") { throw ToolError::usage('--encrypt is only supported for ZBC recipients'); }
            $message = Encryption::seal($message, substr($recipient, 4));
        }
        return $message;
    }

    // ---- one transaction ---------------------------------------------------------------------------

    /**
     * Sign one transaction and, unless --offline, send it: [exit code, the answer]. $held is told the outcome (offline,
     * accepted, refused, not_sent, unknown) and may add fields to the answer. $ownFee: the fee is the chain's own figure for
     * this command (a voucher's, an allowance's) and no price by size replaces it.
     * @param null|callable(string): array $held
     */
    private function send(Options $o, Client $client, SigningContext $ctx, KeyPair $sender, Built $built, int $timestamp, array $common, int $fee,
                          int $actions = 0, ?callable $held = null, bool $ownFee = false): array
    {
        $message = self::message($o, $built->recipient);
        try {
            if (!$ownFee) { $fee = $this->feeOfSize($built->type, $o, $client, $sender, $built->body, $message, $timestamp, $built->escrow, $fee, $actions); }
            $signed = Transaction::sign($built->type, $timestamp, $sender, $built->recipient, $fee, $built->body, $ctx, $built->escrow, $message);
        } catch (NodeAccountError $e) {   // a node's account that came from a node's answer or a file
            throw ToolError::usage($e->getMessage());
        } catch (\InvalidArgumentException $e) {
            throw ToolError::usage("Invalid escrow approver: {$e->getMessage()}");
        }
        $hash = bin2hex($signed->hash);
        $fields = ['transaction_hash' => $hash, 'transaction_type' => $built->type, 'sender_account_address' => $signed->payload['sender_account_address'],
                   'recipient_account_address' => $signed->payload['recipient_account_address'], 'fee' => $fee, 'timestamp' => $timestamp];
        $more = [];
        if (($o->message ?? '') !== '') { $more['message'] = $o->message; }
        if (isset($signed->payload['escrow'])) { $more['escrow'] = $signed->payload['escrow']; }
        $more = array_merge($more, $common);
        $tell = fn(string $outcome): array => $held !== null ? $held($outcome) : [];
        if ($o->offline) {
            $out = array_merge(['success' => true, 'offline' => true], $fields, ['signing_version' => $signed->signingVersion]);
            if ($signed->genesisHash !== '') { $out['genesis_hash'] = bin2hex($signed->genesisHash); }
            $out = array_merge($out, ['unsigned_bytes' => bin2hex($signed->unsigned), 'digest' => bin2hex($signed->digest), 'signature' => bin2hex($signed->signature),
                                      'transaction_bytes' => bin2hex($signed->bytes), 'payload' => $signed->payload], $more, $tell('offline'));
            return [ExitCode::OK, $out];
        }
        try {
            [$status, $answer] = $client->submit($signed->payload);
        } catch (ToolError $e) {
            $outcome = $e->extra['outcome'] ?? 'unknown';
            // this error leaves in the answer, not through emitError: it names --api, which was typed
            $err = new ToolError($e->getCode(), Typed::without($e->getMessage()),
                array_merge($e->extra, ['outcome' => $outcome, 'transaction_hash' => $hash, 'transaction_bytes' => bin2hex($signed->bytes)], $common, $tell($outcome)));
            return [$err->getCode(), $err->toArray()];
        }
        [$outcome, $code, $words] = Client::judgePost($status, $answer, $hash, $o->api, $client->location);
        if ($outcome !== 'accepted') {
            $err = new ToolError($code, Typed::without($words), array_merge(['http_code' => $status, 'api_response' => $answer, 'outcome' => $outcome,
                'transaction_hash' => $hash, 'transaction_bytes' => bin2hex($signed->bytes)], $common, $tell($outcome)));
            return [$err->getCode(), $err->toArray()];
        }
        return [ExitCode::OK, array_merge(['success' => true], $fields, ['api_response' => $answer], $more, $tell('accepted'))];
    }

    private function printAnswer(string $command, Options $o, int $code, array $out): int
    {
        if (!$o->verbose) { $this->json($out); return $code; }
        if ($code !== ExitCode::OK) {
            $this->err("FAILED: {$out['error']} (" . ExitCode::errorClass($code) . ")\n" . (($out['http_code'] ?? 0) ? "HTTP {$out['http_code']}\n" : '')
                . 'Transaction hash:  ' . ($out['transaction_hash'] ?? '') . "\nTransaction bytes: " . ($out['transaction_bytes'] ?? '') . "\n");
        } elseif (!empty($out['offline'])) {
            $this->out("OFFLINE: transaction built and signed, not submitted\n\nTransaction hash:  {$out['transaction_hash']}\nSigning version:   {$out['signing_version']}"
                . (!empty($out['genesis_hash']) ? " (genesis {$out['genesis_hash']})" : '') . "\nTimestamp:         {$out['timestamp']}\n"
                . "Unsigned bytes:    {$out['unsigned_bytes']}\nDigest:            {$out['digest']}\nSignature:         {$out['signature']}\nTransaction bytes: {$out['transaction_bytes']}\n"
                . 'Payload:           ' . Json::line($out['payload']) . "\n");
        } else {
            $this->out("SUCCESS: $command submitted!\n\nTransaction Hash: {$out['transaction_hash']}\n");
        }
        return $code;
    }

    private function runTransaction(array $def, array $v, Options $o): int
    {
        $command = $def['command']; $custom = $def['custom'] ?? '';
        $typedKeys = [];
        if (in_array($command, NodeKeys::DUTY_COMMANDS, true) && NodeKeys::isKeyText($v[$def['sender_key']] ?? '')) { $typedKeys[] = $def['sender_key']; }
        if (NodeKeys::typedLayout($command, $v)) { array_push($typedKeys, 'node_privkey', 'new_node_privkey'); }   // read as a node's key, proof line or name below
        if ($command === 'queue-attendance' && $typedKeys === []) {
            throw ToolError::usage("node_privkey: a queue attendance is signed by the node's typed key: ed25519:<64 hex characters>");
        }
        foreach ($def['params'] as $p) {
            if (($p['name'] === 'recipient' && $def['recipient'] === 'required') || $p['name'] === 'receiver') { continue; }   // the envelope's recipient is read below, with --chain
            if (in_array($p['name'], $typedKeys, true)) { continue; }   // read as a node's typed key below
            if (($v[$p['name']] ?? '') !== '' || $p['required'] || isset($p['min_bytes'])) { $v[$p['name']] = Body::validateParam($p, $v[$p['name']] ?? ''); }
        }
        self::checkCommandOptions($def, $o);
        $v = array_merge($v, $o->opts);   // a command's own options, under their names with the two dashes
        $timestamp = $o->timestamp ?? time();
        Commands::checkValues($command, $v, $timestamp);
        if ($custom === 'voucher_claim') { return $this->runVoucherClaim($def, $v, $o, $timestamp); }
        $sender = self::sender($def, $v, $o);
        NodeKeys::checkNodeArgs($def, $v, $sender);
        $recipient = ''; $extra = [];
        if ($def['recipient'] === 'required' || str_starts_with($def['recipient'], 'from:')) {   // before anything is asked of the node
            // the envelope's recipient: the parameter `recipient`, read with --chain; or another parameter, read without it
            $named = str_starts_with($def['recipient'], 'from:') ? substr($def['recipient'], 5) : 'recipient';
            try { $r = Address::parseAccount($v[$named], $named === 'recipient' ? $o->chain : '', $named); }
            catch (NodeAccountError $e) { throw ToolError::usage($e->getMessage()); }
            catch (\InvalidArgumentException $e) { throw ToolError::usage("invalid $named address: {$e->getMessage()}"); }
            $recipient = $r->bytes();
            if ($named === 'recipient') { $extra['recipient'] = $r->display; $extra['recipient_type'] = $r->typeName(); }
        }
        $files = [];
        foreach ($def['params'] as $p) {
            if ($p['kind'] === 'file') {
                $content = Files::read($v[$p['name']]);
                if ($content === null) { throw ToolError::usage("cannot read the file {$v[$p['name']]}"); }
                $files[$p['name']] = $content;
            }
        }
        $actions = $custom === 'batch' ? Commands::readBatch($command, $v['file'], $files['file'], $o->chain) : [];
        // a batch's fee is for each line, and what is signed is their sum: refused before a node is asked (commands.md 3)
        $most = min(count($actions), Commands::BATCH_MAX[$command] ?? 0);
        if ($most > 0 && $o->fee > intdiv(PHP_INT_MAX, $most)) {
            throw ToolError::usage("--fee {$o->fee} for each of the $most lines of a transaction is more than " . PHP_INT_MAX . ', the most a fee can be: nothing was signed');
        }
        if ($o->token !== null) {
            if ($command !== 'liquid-payment') { throw ToolError::usage('--token applies to liquid-payment only'); }
            // a token named twice, by the parameter and by the option, is one token or a refusal (cli-contract.md 1): never the option's alone
            $token = Body::parseInteger($o->token, 'int64', '--token');
            if (isset($this->given['token_id']) && Body::parseInteger($v['token_id'], 'int64', 'token_id') !== $token) {
                throw ToolError::usage('token_id and --token disagree; give it once');
            }
            $v['token_id'] = (string) $token;
        }
        $client = new Client($o->api, $o->timeout);
        if ($custom === 'allowance_reply' && $o->offline) { throw ToolError::usage('allowance-reply asks the node for the allowance; it does not run --offline'); }
        $ctx = $this->signingContext($o, $client);
        $this->checkChain($def, $v, $o, $client, $ctx);
        if ($custom === 'batch') { return $this->runBatch($def, $actions, $o, $client, $ctx, $sender, $timestamp); }
        if ($custom === 'voucher_create') { return $this->runVoucherCreate($def, $v, $o, $client, $ctx, $sender, $timestamp); }
        $escrow = self::escrowOf($o);
        $built = new Built($def['type'], $recipient, '', [], $escrow);
        if (in_array($custom, Commands::CUSTOM, true)) {
            $size = strlen($o->message ?? '');
            $built = Commands::build($def, $v, $sender, $ctx, $o->chain, $o->offline ? null : $client, $size + ($o->encrypt && $size ? Encryption::SEALED_OVERHEAD : 0), $o->escrow !== null,
                $o->feeGiven);
            $built->escrow ??= $escrow;
            $extra = array_merge($extra, $built->extra);
        } elseif ($custom === 'multisig' || $custom === 'settle') {
            if ($custom === 'multisig' && ($v['inner_fee'] ?? '') === '') {
                $v['inner_fee'] = (string) $this->innerFee($o, $client);   // after the chain is known: nothing is asked for a chain that is not signed for
            }
            [$built->body, $more] = Custom::body(new CustomInput($def, $v, $sender, $ctx, $timestamp));
            $extra = array_merge($extra, $more);
        } else {
            // a proof line names its own block: offline nothing is asked then; online the latest block says whether the line is too old
            $reference = NodeKeys::needsReferenceBlock($def, $v) || ($def['needs_node'] && !$o->offline) ? $client->latestBlock() : null;
            $bodyContext = new BodyContext($sender, $files);
            $extra = array_merge($extra, Custom::computeFields(new CustomInput($def, $v, $sender, $ctx, $timestamp, $reference), $bodyContext));
            $built->body = Body::build($def, $v, $bodyContext);
        }
        if ($command === 'claim-node') {
            $nodeName = in_array('node_privkey', $typedKeys, true) ? NodeKeys::nodeArg($v['node_privkey'])['hash'] : KeyPair::fromHex($v['node_privkey'])->publicKey;
            // the node's owner is the recipient; another claimer's claim carries the notice as its message (it replaces --message)
            $registry = $client->nodes();
            [$built->recipient, $o->message] = Custom::claimNotice($registry, $nodeName, $sender->accountBytes());
            if ($o->message !== '') {   // someone else's claim: the notice states the chain's own wait, asked of the node only now
                $delay = Json::digits(Json::get($client->feeParams(), 'node_claim_delay_blocks'));
                if ($delay !== null && Json::compare($delay, '0') > 0) { [$built->recipient, $o->message] = Custom::claimNotice($registry, $nodeName, $sender->accountBytes(), $delay); }
            }
        }
        foreach ($def['params'] as $p) {
            // never a private key: kind privkey, and by name too, should a description ever mis-declare one
            $name = $p['name'];
            if ($custom === 'escrow_fact' && in_array($name, ['a', 'b', 'c', 'd'], true)) { continue; }   // what the fact is made of is in body_hex (commands.md 7)
            if (!in_array($p['kind'], ['privkey', 'voucher', 'file'], true) && !str_ends_with($name, 'privkey') && !str_ends_with($name, 'privkeys')
                && !array_key_exists($name, $extra) && $name !== 'recipient') {
                $val = $v[$name];
                $extra[$name] = in_array($p['kind'], ['int64', 'uint64', 'uint32', 'uint8'], true) && Body::digitsOnly($val, true) ? Json::number($val) : $val;
            }
        }
        if ($command === 'block-set' || $command === 'block-remove') { $extra['lines'] = $built->extra['lines']; }
        if ($command === 'approve-escrow') {
            $extra['escrowed_transaction_hash'] = $v['transaction_hash'];
            $extra['transaction_id'] = Transaction::id((string) hex2bin($v['transaction_hash']));
            unset($extra['transaction_hash']);
        }
        $extra['sender'] = $custom !== 'sender_list' ? $sender->address() : ($v['sender'] ?? '');
        if (($extra['proof_verified'] ?? null) === false) { $this->err(self::PROOF_NOT_CHECKED . "\n"); }
        $fee = $o->feeGiven || $built->fee === null ? $o->fee : $built->fee;
        if (!$o->feeGiven) { $fee = self::feeTimes($fee, $built->feeTimes); }
        [$code, $out] = $this->send($o, $client, $ctx, $sender, $built, $timestamp, $extra, $fee, 0, null, $built->fee !== null);
        return $this->printAnswer($command, $o, $code, $out);
    }

    /**
     * commands.md 3: one transaction after the other; the first that is not taken stops the run. One answer for all of them.
     * @param BatchAction[] $actions
     */
    private function runBatch(array $def, array $actions, Options $o, Client $client, SigningContext $ctx, KeyPair $sender, int $timestamp): int
    {
        $command = $def['command']; $per = Commands::BATCH_MAX[$command];
        $rows = []; $code = ExitCode::OK; $sent = 0;
        foreach (array_chunk($actions, $per) as $part) {
            $row = ['index' => count($rows) + 1, 'first_line' => $part[0]->line, 'last_line' => $part[count($part) - 1]->line, 'actions' => count($part)];
            $total = Json::sum(array_map(fn(BatchAction $a) => $a->amount, $part));
            if (is_int($total)) { $row['total_amount'] = $total; }   // a sum above 2^63 - 1 is said by its absence, the same in every tool
            if ($code !== ExitCode::OK) { $row['status'] = 'not sent'; $rows[] = $row; continue; }
            $built = new Built($def['type'], '', Commands::batchBody($command, $part), [], self::escrowOf($o));
            try {
                [$rc, $out] = $this->send($o, $client, $ctx, $sender, $built, $timestamp, [], self::feeTimes($o->fee, count($part)), count($part));
            } catch (ToolError $e) {   // stopped before anything was signed: the rows before it stand, so the answer is still the summary
                $rc = $e->getCode(); $out = array_merge($e->toArray(), ['outcome' => 'not_sent']);
            }
            $row['fee'] = $out['fee'] ?? $o->fee * count($part);
            if (isset($out['transaction_hash'])) { $row['transaction_hash'] = $out['transaction_hash']; }
            if ($rc === ExitCode::OK) {
                $row['status'] = $o->offline ? 'signed (offline)' : 'submitted';
                $sent += count($part);
                if ($o->offline) { $row['transaction_bytes'] = $out['transaction_bytes']; }
                $rows[] = $row;
                continue;
            }
            $code = $rc; $outcome = $out['outcome'];
            $row['status'] = $outcome === 'unknown' ? 'unknown (check /status)' : ($outcome === 'refused' ? 'refused' : 'not sent');
            $row['exit_code'] = $rc; $row['error_class'] = ExitCode::errorClass($rc); $row['error'] = Typed::without($out['error']);
            if ($outcome === 'unknown') { $row['transaction_bytes'] = $out['transaction_bytes']; }
            $rows[] = $row;
        }
        if (!$o->verbose) {
            $out = ['success' => $code === ExitCode::OK, 'command' => $command, 'lines' => count($actions), 'lines_sent' => $sent, 'transactions' => $rows];
            if ($code !== ExitCode::OK) { $out['exit_code'] = $code; $out['error_class'] = ExitCode::errorClass($code); }
            $this->json($out);
            return $code;
        }
        $this->out("$command: " . count($actions) . ' lines, ' . count($rows) . " transaction(s)\n\n  #  lines        actions  total amount        fee         status            transaction hash\n");
        foreach ($rows as $r) {
            $this->out(sprintf("%3d  %-11s  %7d  %18s  %10d  %-16s  %s\n", $r['index'], "{$r['first_line']}-{$r['last_line']}", $r['actions'], (string) ($r['total_amount'] ?? '-'),
                $r['fee'] ?? 0, $r['status'], $r['transaction_hash'] ?? '-'));
            if (isset($r['error'])) { $this->out("     {$r['error']}\n"); }
        }
        $this->out("\n$sent of " . count($actions) . ' lines ' . ($o->offline ? 'signed' : 'submitted') . ($code === ExitCode::OK ? '' : '; stopped: ' . ExitCode::errorClass($code)) . "\n");
        return $code;
    }

    private function runVoucherCreate(array $def, array $v, Options $o, Client $client, SigningContext $ctx, KeyPair $sender, int $timestamp): int
    {
        $count = (int) $v['count']; $amount = (int) $v['amount']; $life = (int) $v['lifetime_blocks']; $tokenId = (int) (($v['token_id'] ?? '') ?: '0');
        Commands::checkVoucherAmount($amount, $tokenId);
        if ($ctx->version !== 2 || strlen($ctx->genesisHash) !== 32) {
            throw ToolError::usage("a voucher's QR text names its chain: it needs the chain's genesis (a node, or --genesis <hex>)");
        }
        $pairs = [];
        for ($i = 0; $i < $count; $i++) { $pairs[] = KeyPair::random(); }
        $first = bin2hex($pairs[0]->publicKey);
        $path = ($v['--qr-file'] ?? '') !== '' ? $v['--qr-file'] : 'vouchers-' . gmdate('Ymd-His') . '-' . substr($first, 0, 8) . '.txt';
        // Before anything is signed: a creation never reaches a chain under keys nobody holds.
        $lines = '';
        foreach ($pairs as $k) { $lines .= Commands::voucherQr($ctx->genesisHash, $k->seed) . "\t$amount\t" . bin2hex($k->publicKey) . "\n"; }
        $kept = new VoucherFile($path, $lines);
        $held = function (string $outcome) use ($kept, $timestamp): array {
            $fields = $kept->settle($outcome);
            if ($outcome === 'refused' && $timestamp <= PHP_INT_MAX - self::TRANSACTION_EXPIRATION_SECONDS) {   // an hour later is a time no number of PHP holds: the answer goes without the date
                $fields['qr_file_expires'] = gmdate('Y-m-d H:i:s', $timestamp + self::TRANSACTION_EXPIRATION_SECONDS) . ' UTC';
            }
            $this->err("{$fields['qr_file_state']}: the QR texts are in {$fields['qr_file']} (readable by you only). Each is its voucher's money: keep the file secret.\n");
            return $fields;
        };
        try {
            $body = Commands::voucherCreateBody($life, $tokenId, array_map(fn(KeyPair $k) => [$k->publicKey, $amount], $pairs));
            $extra = ['lifetime_blocks' => $life, 'token_id' => (string) $tokenId,
                      'vouchers' => array_map(fn(KeyPair $k) => ['claim_key' => bin2hex($k->publicKey), 'amount' => $amount], $pairs)];
            $built = new Built($def['type'], '', $body, [], self::escrowOf($o));
            [$code, $out] = $this->send($o, $client, $ctx, $sender, $built, $timestamp, $extra, $o->feeGiven ? $o->fee : self::feeTimes($o->fee, $count), 0, $held);
        } catch (ToolError $e) {   // thrown before anything was signed (a failed submission is returned): no creation can use these keys
            $kept->remove();
            throw $e;
        }
        // anything else that ends the run (an interrupt while the node is asked) leaves the file: the creation may be on its way
        return $this->printAnswer($def['command'], $o, $code, $out);
    }

    private function runVoucherClaim(array $def, array $v, Options $o, int $timestamp): int
    {
        [$prefix, $seed] = Commands::parseVoucherQr($v['voucher_qr']);
        $sender = new KeyPair($seed);
        if ($o->offline) { throw ToolError::usage('voucher-claim asks the node for the voucher; it does not run --offline'); }
        try { $receiver = Address::parseAccount($v['receiver'], $o->chain, 'receiver')->bytes(); }
        catch (NodeAccountError $e) { throw ToolError::usage($e->getMessage()); }
        catch (\InvalidArgumentException $e) { throw ToolError::usage("invalid receiver address: {$e->getMessage()}"); }
        $client = new Client($o->api, $o->timeout);
        $ctx = $this->signingContext($o, $client);
        if (strlen($ctx->genesisHash) !== 32 || bin2hex(substr($ctx->genesisHash, 0, 4)) !== $prefix) {
            throw ToolError::usage("this voucher is for another network (its chain's genesis begins $prefix)");
        }
        $found = Commands::openVouchers($client, $sender->publicKey, $v['--create-tx-id'] ?? '');
        $tried = []; $code = ExitCode::OK; $out = []; $i = 0;
        $o->feeGiven = $o->fee !== null;
        foreach ($found as $i => $voucher) {
            $createTxId = Body::parseInteger($voucher->create_tx_id, 'int64', 'create_tx_id');   // openVouchers has read it once: it is a number
            $fee = $o->feeGiven ? $o->fee : Commands::namedFee($voucher, ['claim_declare_fee', 'claim_allowance'], 'voucher');
            $extra = ['claim_key' => bin2hex($sender->publicKey), 'create_tx_id' => (string) $createTxId, 'amount' => Json::get($voucher, 'amount', 0),
                      'yield' => Json::get($voucher, 'claim_yield', 0), 'receiver' => $v['receiver'], 'open_vouchers' => count($found), 'tried' => $tried];
            $built = new Built($def['type'], $receiver, Encoding::le64($createTxId), [], self::escrowOf($o));
            [$code, $out] = $this->send($o, $client, $ctx, $sender, $built, $timestamp, $extra, $fee, 0, null, true);
            if ($code === ExitCode::OK || ($out['outcome'] ?? null) !== 'refused' || $i + 1 === count($found)) { break; }   // only a refusal moves on to the next open voucher
            $tried[] = ['create_tx_id' => (string) $createTxId, 'transaction_hash' => $out['transaction_hash'], 'refused' => $out['error']];
        }
        if ($code === ExitCode::OK && $i + 1 < count($found)) {
            $this->err((count($found) - $i - 1) . " more open voucher(s) under this key, yours too: run voucher-claim again for the next\n");
        }
        return $this->printAnswer($def['command'], $o, $code, $out);
    }

    /** A command of spec/helpers.json: nothing is sent to the chain (cancel-pending asks one node to forget a transaction). */
    private function runHelper(array $def, array $v, Options $o): int
    {
        foreach ($o->opts as $name => $_) {
            if (!in_array(substr((string) $name, 2), $def['options'], true)) { throw ToolError::usage("$name does not apply to {$def['command']}"); }
        }
        $v = array_merge($v, $o->opts);
        $client = new Client($o->api, $o->timeout);
        [$code, $out, $text] = Helpers::run($def['command'], $v, $client, fn(): SigningContext => $this->signingContext($o, $client), $o->offline, $o->chain, $o->timestamp ?? time());
        if ($o->verbose) {
            $this->out($text);
            $hint = is_array($out) ? ($out['hint'] ?? null) : Json::get($out, 'hint');
            if (is_string($hint)) { $this->err("Hint: $hint\n"); }
        } else {
            $this->json($out);
        }
        return $code;
    }

    private function main(array $argv): int
    {
        $argv = array_map('strval', array_values($argv));
        Typed::forget();
        Typed::note(...$argv);
        Typed::note(...array_map(fn(string $name): string => $this->env($name), self::TYPED_VARIABLES));
        if ($argv === []) {
            $this->out("ZooBC unified transaction CLI\nUsage: zbc-cli <command> <params...> [--api URL] [--fee N] [--timeout S] [--verbose] [--json-input]\n"
                . "       zbc-cli list   (show all commands)      zbc-cli <command> --help  (options, env vars, exit codes)\n");
            return ExitCode::USAGE;
        }
        $cmd = $argv[0];
        if ($cmd === 'help' && count($argv) >= 2) { return $this->printHelp($argv[1]); }
        if (in_array($cmd, ['list', '--help', '-h', 'help'], true)) { $this->printList(); return 0; }
        $c = self::command($cmd);
        if ($c === null) { $this->err('Unknown command: ' . Typed::without($cmd) . " (try `zbc-cli list`)\n"); return ExitCode::USAGE; }
        $verbose = false;
        try {
            [$positional, $o] = $this->parseArgs(array_slice($argv, 1));
            $verbose = $o->verbose;
            if ($o->help) { $this->printUsage($cmd, $c[1]); return 0; }
            try { $values = $this->resolveParams($c[1], $positional, $o); } finally { $verbose = $o->verbose; }
            // The node's URL is read once, before anything is asked (cli-contract.md 2). With --offline it is not looked at, but for
            // the one refusal that holds there too: a URL that is nothing but hex characters is a key in the wrong place.
            $refused = Client::nodeUrl($o->api)[1];
            if ($refused !== '' && (!$o->offline || Client::urlMayBeAKey($o->api))) { throw ToolError::usage("--api: $refused"); }
            return match (true) {
                $cmd === 'sign-message' => $this->runSignMessage($values, $o),
                $cmd === 'verify-message' => $this->runVerifyMessage($values, $o),
                $cmd === 'decrypt-message' => $this->runDecryptMessage($values, $o),
                Spec::helper($cmd) !== null => $this->runHelper(Spec::helper($cmd), $values, $o),
                default => $this->runTransaction(Spec::command($cmd), $values, $o),
            };
        } catch (ToolError $e) {
            return $this->emitError($e, $verbose);
        } catch (\Throwable $e) {   // anything else is an internal error, reported as such
            return $this->emitError(new ToolError(ExitCode::INTERNAL, self::internalWords($e)), $verbose);
        }
    }

    /** Run zbc-cli with these arguments (without the program's name); returns the exit code. */
    public static function run(array $argv, Io $io): int
    {
        // a warning of PHP (a missing member of a node's answer, a file that cannot be read) is an error of this run, never a line on the output
        set_error_handler(function (int $no, string $text): bool {
            if (!(error_reporting() & $no)) { return true; }
            throw new \ErrorException($text, 0, $no);
        });
        try {
            return (new self($io))->main($argv);
        } finally {
            restore_error_handler();
        }
    }
}
