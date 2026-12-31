<?php
// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
declare(strict_types=1);

namespace Zoobc\Zbc;

/**
 * The commands that send no transaction (spec/helpers.json; what each does: spec/commands.md 12).
 * Each answers [exit code, the JSON answer, the text of --verbose].
 */
final class Helpers
{
    private static function two(array $v, string $a, string $b, string $chain): array
    {
        return [Commands::account($v[$a], $chain, "not an address: {$v[$a]}"), Commands::account($v[$b], $chain, "not an address: {$v[$b]}")];
    }

    private static function entry(string $command, SigningContext $ctx, string $holder, string $sender): array
    {
        $genesis = Commands::needGenesis($ctx, Commands::ENTRY_NEEDS_CHAIN);
        $entry = bin2hex(Commands::senderEntry($genesis, $holder, $sender));
        $out = ['holder' => bin2hex($holder), 'sender' => bin2hex($sender), 'genesis_hash' => bin2hex($genesis), 'entry' => $entry];
        if ($command === 'block-entry') {
            $out['property'] = "block:funds:$entry";
            return [ExitCode::OK, $out, "Entry:    $entry\nProperty: block:<kind>:$entry\n"];
        }
        $out['accept_property'] = "senders:accept:$entry"; $out['refuse_property'] = "senders:refuse:$entry";
        return [ExitCode::OK, $out, "Entry:   $entry\nAccept:  {$out['accept_property']}\nRefuse:  {$out['refuse_property']}\n"];
    }

    private static function check(string $command, array $v, Client $client, string $chain): array
    {
        [$recipient, $sender] = self::two($v, 'recipient', 'sender', $chain);
        if ($command === 'sender-list-check') {
            $j = $client->getOrRaise('/api/v1/accounts/' . bin2hex($recipient) . '/sender-list/check?sender=' . bin2hex($sender));
            $ok = Json::get($j, 'accepted') === true;
            return [$ok ? ExitCode::OK : ExitCode::REJECTED, $j, ($ok ? 'ACCEPTED' : 'REFUSED') . ' (' . Json::str(Json::get($j, 'mode', '')) . '): ' . Json::str(Json::get($j, 'reason', '')) . "\n"];
        }
        $kind = ($v['type'] ?? '') !== '' ? $v['type'] : '1';
        if (preg_match('/\A[0-9]+\z/', $kind) !== 1) { throw ToolError::usage('the type is a transaction type number'); }
        $j = $client->getOrRaise('/api/v1/accounts/' . bin2hex($recipient) . '/block-lines/check?sender=' . bin2hex($sender) . "&type=$kind");
        $blocked = Json::get($j, 'blocked') === true;
        return [$blocked ? ExitCode::REJECTED : ExitCode::OK, $j, ($blocked ? 'BLOCKED: ' : 'ARRIVES: ') . Json::str(Json::get($j, 'reason', '')) . "\n"];
    }

    /** @param callable(): SigningContext $context */
    private static function show(string $command, array $v, Client $client, callable $context, string $chain): array
    {
        $lists = $command === 'sender-list-show';
        $account = Commands::account($v['account'], $chain, "not an address: {$v['account']}");
        [$route, $member] = $lists ? ['sender-list?limit=2001', 'entries'] : ['block-lines?limit=2000', 'lines'];
        $kinds = $lists ? ['list' => 'text', 'entry' => 'text'] : ['action' => 'text', 'kind' => 'text', 'who' => 'text'];
        $rows = []; $out = []; $after = '';
        for ($i = 0; $i < 10; $i++) {
            $page = $client->getOrRaise('/api/v1/accounts/' . bin2hex($account) . "/$route" . ($after !== '' ? "&after=$after" : ''));
            array_push($rows, ...Commands::answeredRows($page, $member, $kinds));
            if ($out === []) { $out = get_object_vars($page); }
            if (!is_string(Json::get($page, 'next'))) { break; }
            $after = $page->next;
        }
        $out[$member] = $rows;
        unset($out['next']);
        if (array_key_exists('--test', $v)) {
            $genesis = Commands::needGenesis($context(), Commands::ENTRY_NEEDS_CHAIN);
            $text = Files::read($v['--test']);
            if ($text === null) { throw ToolError::usage("--test: cannot read {$v['--test']}"); }
            $text = function_exists('mb_scrub') ? mb_scrub($text, 'UTF-8') : $text;
            $holder = Commands::answeredHolder((object) $out, 'holder');
            $out['tested'] = [];
            foreach (explode("\n", $text) as $line) {
                $address = trim($line, " \t\r");
                if ($address === '' || $address[0] === '#') { continue; }
                try { $entry = bin2hex(Commands::senderEntry($genesis, $holder, Address::parseAccount($address, $chain)->bytes())); }
                catch (\InvalidArgumentException) { $out['tested'][] = ['address' => $address, 'error' => 'not an address']; continue; }
                $row = ['address' => $address, 'entry' => $entry];
                if ($lists) {
                    $on = [];
                    foreach ($rows as $r) { if (Json::get($r, 'entry') === $entry) { $on[] = Json::get($r, 'list'); } }
                    $row['on_accept_list'] = in_array('accept', $on, true);
                    $row['on_refuse_list'] = array_filter($on, fn($x) => $x !== 'accept') !== [];
                } else {
                    $row['lines'] = [];
                    foreach ($rows as $r) { if (Json::get($r, 'who') === $entry) { $row['lines'][] = Json::str(Json::get($r, 'action', '')) . ' ' . Json::str(Json::get($r, 'kind', '')); } }
                }
                $out['tested'][] = $row;
            }
        }
        return [ExitCode::OK, $out, Json::encode($out, true) . "\n"];
    }

    private static function storageDuty(array $v, Client $client): array
    {
        $node = $v['node'] ?? '';
        if (array_key_exists('--node', $v)) {
            if ($node !== '' && $node !== $v['--node']) { throw ToolError::usage('the node is named twice (an argument and --node)'); }
            $node = $v['--node'];
        }
        if (str_starts_with($node, 'ZNK_')) {
            try { $node = bin2hex(Address::parseKey32($node)); } catch (\InvalidArgumentException $e) { throw ToolError::usage("--node: {$e->getMessage()}"); }
        }
        if ($node !== '' && preg_match('/\A[0-9]+\z/', $node) !== 1 && !Encoding::isHex($node, 64)) {
            throw ToolError::usage("--node must be a node id, its ZNK_ name or its key hash (64 hex): $node");
        }
        $j = $client->getOrRaise('/api/v1/storage/duty' . ($node !== '' ? "?node=$node" : ''));
        return [ExitCode::OK, $j, Json::encode($j, true) . "\n"];
    }

    public const CANCEL_AT_A_GATEWAY = 'this address takes no cancel (a gateway passes only GET and POST): give the API of the node that holds the transaction, --api http://<node>:8080';

    /** What the sender of a pending transaction signs to have one node drop it. */
    public static function cancelPendingDigest(string $genesisHash, string $transactionHash, int $timestamp): string
    {
        return Encoding::sha3('ZBC-CANCEL-v2', $genesisHash, $transactionHash, Encoding::le64($timestamp));
    }

    /** @param callable(): SigningContext $context */
    private static function cancelPending(array $v, Client $client, callable $context, bool $offline, int $timestamp): array
    {
        if (!Encoding::isHex($v['sender_privkey'], 64)) { throw ToolError::usage('sender_privkey must be 64 hex characters (a 32-byte private key)'); }
        $kp = KeyPair::fromHex($v['sender_privkey']);
        if (!Encoding::isHex($v['transaction_hash'], 64)) { throw ToolError::usage('transaction hash must be 64 hex characters'); }
        if ($offline) {
            throw ToolError::usage('cancel-pending asks a node to drop a transaction it holds, so it does not run --offline: run it without --offline, against the node that holds the transaction');
        }
        $genesis = Commands::needGenesis($context(), "the cancel request is bound to one chain: it needs the chain's genesis (a node, or --genesis <hex>)");
        $txHash = strtolower($v['transaction_hash']);
        $digest = self::cancelPendingDigest($genesis, (string) hex2bin($txHash), $timestamp);
        $signature = $kp->sign($digest);
        [$status, $answer] = $client->cancelPending($txHash, $signature, $timestamp);
        $code = match (true) { $status === 200 => ExitCode::OK, $status === 404 => ExitCode::NOT_FOUND, $status === 403 => ExitCode::VERIFY_FAILED,
            $status >= 500 => ExitCode::NODE_BUSY, default => ExitCode::REJECTED };
        $out = $answer instanceof \stdClass ? get_object_vars($answer) : ['raw' => $answer];
        $out['http_code'] = $status; $out['timestamp'] = $timestamp; $out['digest'] = bin2hex($digest); $out['signature'] = bin2hex($signature);
        if ($status === 405) { $out['hint'] = self::CANCEL_AT_A_GATEWAY; }   // a gateway: the way out is named, in the answer and for a person on standard error
        return [$code, $out, "Signed at: $timestamp\nDigest:    " . bin2hex($digest) . "\n" . Json::line($answer) . "\n"];
    }

    /** @param callable(): SigningContext $context */
    private static function registrationProof(array $v, callable $context): array
    {
        $kind = $v['kind'];
        if ($kind !== 'gateway' && $kind !== 'relay') { throw ToolError::usage("kind must be gateway or relay, got \"$kind\""); }
        try { $owner = Address::parseAccount($v['owner']); } catch (\InvalidArgumentException $e) { throw ToolError::usage("owner: {$e->getMessage()}"); }
        $domain = $v['domain']; $url = $v['url']; $gateway = $v['gateway_key'] ?? '';
        if (strlen($domain) < 1 || strlen($domain) > 256) { throw ToolError::usage('domain length must be 1-256'); }
        if (strlen($url) < 1 || strlen($url) > 1024) { throw ToolError::usage('url length must be 1-1024'); }
        if ($kind === 'gateway' && $gateway !== '') { throw ToolError::usage("a gateway's registration names no gateway key: leave gateway_key empty"); }
        if ($kind === 'relay' && $gateway === '') { throw ToolError::usage("a relay's registration names the gateway it serves: give gateway_key"); }
        if ($kind === 'relay') {
            try { $gateway = bin2hex(Address::parseKey32($gateway)); } catch (\InvalidArgumentException $e) { throw ToolError::usage("gateway_key: {$e->getMessage()}"); }
        }
        if (($v['registered_privkey'] ?? '') === '') { throw ToolError::usage("the $kind key's private key signs the proof: set ZBC_REGISTERED_KEY or pass - to read it from stdin"); }
        if (!Encoding::isHex($v['registered_privkey'], 64)) { throw ToolError::usage('registered_privkey: Private key must be 64 hex characters (32 bytes)'); }
        $kp = KeyPair::fromHex($v['registered_privkey']);
        $genesis = Commands::needGenesis($context(), "the key proof binds the chain's genesis hash: name the chain (--genesis <hex>, or a node), not v1");
        $registration = ["{$kind}_key" => bin2hex($kp->publicKey)];
        if ($kind === 'relay') { $registration['gateway_key'] = $gateway; }
        $registration['domain'] = $domain; $registration['url'] = $url;
        $def = Spec::command("register-$kind");
        $tag = Custom::REGISTRY_KEY_PROOF[$def['command']][1];
        $body = ''; $ctx = new BodyContext($kp);
        foreach ($def['body'] as $f) { if ($f['name'] !== 'key_proof') { $body .= Body::encodeField($f, $registration, $ctx); } }
        $message = Custom::registryKeyProofMessage($tag, $genesis, $owner->bytes(), $body);
        $proof = bin2hex($kp->sign($message));
        $registration['key_proof'] = $proof;
        $out = ['success' => true, 'kind' => $kind, 'tag' => $tag, 'genesis_hash' => bin2hex($genesis), 'owner' => $owner->display, 'owner_account_hex' => bin2hex($owner->bytes()),
                'registered_key' => bin2hex($kp->publicKey), 'signed_message_bytes' => strlen($message), 'proof' => $proof, 'registration' => $registration];
        return [ExitCode::OK, $out, "Key proof:    $proof\nRegistration: " . Json::line($registration) . "\n(the owner adds sender_privkey and sends it: zbc-cli register-$kind --json-input)\n"];
    }

    // ---- the wallet's update notice ----------------------------------------------------------------

    public const NOTICE_FUTURE_SLACK = 600, MILLISECONDS_FROM = 100000000000;

    /** An account as its 64-hex key, from ZBC_..., 64 hex or 72 hex; '' when it is none of those. */
    private static function publisherKey(mixed $text): string
    {
        if (!is_string($text)) { return ''; }
        if (str_starts_with($text, 'ZBC_')) {
            $key = Message::publicKeyOf($text);
            return $key !== null ? bin2hex($key) : '';
        }
        $h = strtolower($text);
        if (strlen($h) === 72 && str_starts_with($h, '00000000')) { $h = substr($h, 8); }
        return Encoding::isHex($h, 64) ? $h : '';
    }

    private static function httpsAddress(string $u): bool
    {
        if (strlen($u) > 512 || !str_starts_with($u, 'https://') || preg_match('/\A[\x21-\x7e]*\z/', $u) !== 1 || strpbrk($u, "\"'\\<>`") !== false) { return false; }
        $rest = substr($u, 8);
        $host = preg_split('~[/?#]~', $rest, 2)[0];
        return $rest !== '' && !in_array($rest[0], ['/', ':', '@'], true) && $host !== '' && !str_contains($host, '@');
    }

    /** ['ok', the notice's fields], ['none', why] or ['refused', why]: the newest wallet.release the publisher set on itself. */
    public static function checkWalletNotice(mixed $answer, string $publisher, int $now): array
    {
        $refused = fn(string $why): array => ['refused', ['reason' => $why]];
        $key = self::publisherKey($publisher);
        if ($key === '') { return $refused('the publisher is not an account address'); }
        if (Json::has($answer, 'found') && !Json::has($answer, 'datasets')) {
            if (!is_bool($answer->found)) { return $refused("the node's answer is not one row"); }
            if ($answer->found && !(self::publisherKey(Json::get($answer, 'setter')) === $key && $key === self::publisherKey(Json::get($answer, 'recipient')))) {
                $setter = Json::get($answer, 'setter');
                return $refused('the node answered a row the publisher did not set on itself (setter ' . Client::cut(Json::truthy($setter) ? Json::str($setter) : '', 16)
                    . "…): not the publisher's notice");
            }
            $answer = (object) ['datasets' => $answer->found ? [$answer] : []];
        }
        if (!is_array(Json::get($answer, 'datasets'))) { return $refused("the node's answer holds no datasets list"); }
        $newest = null; $newestHeight = 0; $tie = false; $others = 0;
        foreach ($answer->datasets as $row) {
            if (Json::get($row, 'property') !== 'wallet.release') { continue; }
            if (self::publisherKey(Json::get($row, 'setter')) !== $key) { $others++; continue; }
            $height = Json::get($row, 'height');
            if (!is_int($height) || $height < 0) { continue; }   // above 2^63 - 1 it is no int
            if ($newest === null || $height > $newestHeight) { $newest = $row; $newestHeight = $height; $tie = false; }
            elseif ($height === $newestHeight && Json::encode(Json::get($row, 'value', '')) !== Json::encode(Json::get($newest, 'value', ''))) { $tie = true; }
        }
        if ($newest === null) { return ['none', ['reason' => 'no wallet.release set by the publisher' . ($others ? " ($others row(s) set by other accounts ignored)" : '')]]; }
        if ($tie) { return $refused('two different notices set at one height'); }
        $value = Json::get($newest, 'value', '');
        $n = is_string($value) ? Json::decode($value)[1] : null;
        if (!$n instanceof \stdClass) { return $refused('the notice is not a JSON object'); }
        $text = fn(string $k): string => is_string(Json::get($n, $k)) ? $n->{$k} : "\x01";
        $version = $text('version'); $sha256 = $text('sha256'); $url = $text('url'); $sig = $text('sig');
        $published = Json::get($n, 'published');
        if (preg_match('/\A[A-Za-z0-9][A-Za-z0-9._-]{0,31}\z/', $version) !== 1) { return $refused("the notice's version is not a version"); }
        if (!Encoding::isHex($sha256, 64)) { return $refused("the notice's sha256 is not 64 hex"); }
        if (!self::httpsAddress($url)) { return $refused("the notice's url is not an https address"); }
        $digits = Json::digits($published);
        if ($digits === null || Json::compare($digits, '0') <= 0) { return $refused("the notice's published is not a time"); }
        if (!is_int($published) || $published >= self::MILLISECONDS_FROM) { return $refused("the notice's published time reads as milliseconds, not seconds"); }
        if ($published > $now + self::NOTICE_FUTURE_SLACK) { return $refused('the notice is published ' . ($published - $now) . " s after this box's clock (more than 10 minutes ahead)"); }
        if (!Encoding::isHex($sig, 128)) { return $refused('the notice carries no signature'); }
        $signed = 'ZBC-UPDATE-NOTICE-v1|' . $version . '|' . strtolower($sha256) . '|' . $url . '|' . $published;
        if (!KeyPair::verify($signed, (string) hex2bin($sig), (string) hex2bin($key))) { return $refused("the notice's signature is not the publisher's"); }
        return ['ok', ['version' => $version, 'sha256' => strtolower($sha256), 'url' => $url, 'published' => $published, 'height' => $newest->height]];
    }

    private static function verifyWalletNotice(array $v): array
    {
        $name = $v['answer_file'];
        $text = Files::read($name);
        if ($text === null) { throw ToolError::usage("cannot read the answer file $name"); }
        if (strlen($text) > 16 * 1024 * 1024) { throw ToolError::usage('the answer file is larger than 16 MiB'); }
        [$ok, $answer] = Json::decode($text);
        [$verdict, $fields] = self::checkWalletNotice($ok ? $answer : null, $v['publisher'], time());
        $code = ['ok' => ExitCode::OK, 'none' => ExitCode::NOT_FOUND, 'refused' => ExitCode::VERIFY_FAILED][$verdict];
        $out = array_merge(['success' => $verdict === 'ok', 'verdict' => $verdict, 'exit_code' => $code, 'error_class' => ExitCode::errorClass($code)], $fields);
        $line = $verdict === 'ok' ? "ok {$fields['version']} {$fields['sha256']} {$fields['published']} " . Json::str($fields['height']) . " {$fields['url']}" : "$verdict {$fields['reason']}";
        return [$code, $out, "$line\n"];
    }

    /**
     * Run one helper. $context: asked for the chain to sign for, only when the command needs it.
     * @param callable(): SigningContext $context
     * @return array{0: int, 1: array|\stdClass, 2: string}
     */
    public static function run(string $command, array $v, Client $client, callable $context, bool $offline, string $chain, int $timestamp): array
    {
        switch ($command) {
            case 'sender-list-entry': case 'block-entry':
                [$holder, $sender] = self::two($v, 'holder', 'sender', $chain);
                return self::entry($command, $context(), $holder, $sender);
            case 'registration-proof': return self::registrationProof($v, $context);
            case 'verify-wallet-notice': return self::verifyWalletNotice($v);
            case 'cancel-pending': return self::cancelPending($v, $client, $context, $offline, $timestamp);
        }
        if ($offline) { throw ToolError::usage("$command reads the node; it does not run --offline"); }
        switch ($command) {
            case 'sender-list-check': case 'block-check': return self::check($command, $v, $client, $chain);
            case 'sender-list-show': case 'block-show': return self::show($command, $v, $client, $context, $chain);
            case 'storage-duty': return self::storageDuty($v, $client);
        }
        throw new \InvalidArgumentException("no such helper: $command");
    }
}
