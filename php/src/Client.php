<?php
// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
declare(strict_types=1);

namespace Zoobc\Zbc;

/**
 * The node/gateway HTTP client (spec/api.md): node info, submit, status, transaction, account, latest block.
 * It speaks HTTP/1.1 over a socket of its own: PHP's stream wrapper follows redirects for some methods, says nothing of
 * an answer that ends before its Content-Length, and has one time-out for the whole call.
 */
final class Client
{
    /** An answer of a node is read up to 4 MiB; a longer one is no answer of a node (api.md). */
    public const ANSWER_LIMIT = 4 * 1024 * 1024;
    public const NO_MACHINE = 'the node URL is refused: it is nothing but %d hex characters, which names no machine. They are not repeated: they may be a key '
        . 'given in the wrong place. Nothing was asked of it';

    /** The URL as it was given: the words of an error name it so. */
    public readonly string $givenApi;
    /** The URL that is asked; '' when it is refused. */
    public readonly string $api;
    /** Why the URL is refused ('' when it is not): no request is ever made then. */
    public readonly string $refused;
    /** The header Location of the last answer: where a redirect points, which is reported and never followed. */
    public string $location = '';

    public function __construct(string $api = 'http://localhost:8080', public readonly int $timeoutSeconds = 20)
    {
        $this->givenApi = $api;
        [$this->api, $this->refused] = self::nodeUrl($api);
    }

    /** The URL is refused because its host is nothing but hex characters: so also when nothing would be asked of it (--offline). */
    public static function urlMayBeAKey(string $url): bool
    {
        return str_starts_with(self::nodeUrl($url)[1], substr(self::NO_MACHINE, 0, strpos(self::NO_MACHINE, '%d')));
    }

    /**
     * A node's URL as every tool reads it (spec/cli-contract.md 2): [the URL that is asked, ''] or ['', why it is refused].
     * http or https, and http when the text has no scheme; a host; a port from 1 to 65535 in digits, else the scheme's; a path,
     * kept as the API's prefix. Refused: another scheme, no host, '@', '?', '#', a backslash, a space or a control character,
     * a port that is no number, an IPv6 address without its closing bracket, and a host that is nothing but 48 or more hex
     * characters (a key in the place of the address: it is never looked up, and the refusal does not repeat it).
     */
    public static function nodeUrl(string $url): array
    {
        $refused = fn(string $why): array => ['', "the node URL $url $why"];
        $scheme = 'http'; $rest = $url;
        if (strtolower(substr($url, 0, 8)) === 'https://') { $scheme = 'https'; $rest = substr($url, 8); }
        elseif (strtolower(substr($url, 0, 7)) === 'http://') { $rest = substr($url, 7); }
        elseif (str_contains($url, '://')) { return $refused('is neither http:// nor https://'); }
        $slash = strpos($rest, '/');
        $authority = $slash === false ? $rest : substr($rest, 0, $slash);
        $path = $slash === false ? '' : substr($rest, $slash);
        // a byte below 0x21, 0x7f, a backslash; then the marks of each part
        if (preg_match('/[\x00-\x20\x7f\\\\@?#]/', $authority) === 1) {
            return $refused("is refused: its host part holds '@', '?', '#', a backslash, a space or a control character");
        }
        if (preg_match('/[\x00-\x20\x7f\\\\?#]/', $path) === 1) {
            return $refused("is refused: its path holds '?', '#', a backslash, a space or a control character");
        }
        $port = null;
        if (str_starts_with($authority, '[')) {
            $close = strpos($authority, ']');
            if ($close === false) { return $refused("opens an IPv6 address with '[' and does not close it"); }
            $host = substr($authority, 1, $close - 1); $after = substr($authority, $close + 1);
            if ($after !== '') {
                if ($after[0] !== ':') { return $refused('has something after its IPv6 address that is not a port'); }
                $port = substr($after, 1);
            }
            if (preg_match('/\A[0-9a-fA-F:.]*\z/', $host) !== 1) { return $refused('has a malformed IPv6 address'); }
            $named = '[' . strtolower($host) . ']';
        } else {
            $colon = strpos($authority, ':');
            $host = $colon === false ? $authority : substr($authority, 0, $colon);
            if ($colon !== false) {
                $port = substr($authority, $colon + 1);
                if (str_contains($port, ':')) { return $refused("has more than one ':' (an IPv6 address goes in brackets)"); }
            }
            $named = strtolower($host);
        }
        if ($host === '') { return $refused('names no host'); }
        if (preg_match('/\A(?:0[xX])?[0-9a-fA-F]{48,}\z/', $host) === 1) { return ['', sprintf(self::NO_MACHINE, strlen($host))]; }
        if ($port !== null && !(preg_match('/\A[0-9]{1,5}\z/', $port) === 1 && (int) $port >= 1 && (int) $port <= 65535)) {
            return $refused('has a port that is not a number from 1 to 65535');
        }
        return [$scheme . '://' . $named . ($port !== null ? ':' . (int) $port : '') . rtrim($path, '/'), ''];
    }

    /** The upper-case code of a gateway's own refusal, made before it forwards anything; '' for anything else. */
    private static function gatewayCode(mixed $answer): string
    {
        $code = $answer instanceof \stdClass && !property_exists($answer, 'success') && !property_exists($answer, 'code') ? Json::get($answer, 'error') : null;
        return is_string($code) && preg_match('/\A[A-Z][A-Z0-9_]{0,63}\z/', $code) === 1 ? $code : '';
    }

    /**
     * What the answer to a submission says (api.md 2a): [outcome, exit code, words]. $answer is the parsed JSON, or the text;
     * $api the address the submission went to and $location the header of a redirect, for the words.
     */
    public static function judgePost(int $status, mixed $answer, string $txHash = '', string $api = '', string $location = ''): array
    {
        $said = Json::get($answer, 'error');
        $said = is_string($said) ? $said : '';
        $code = self::gatewayCode($answer);
        if ($status >= 200 && $status < 300) {
            if ($txHash === '' || ($answer instanceof \stdClass && strtolower(Json::str(Json::get($answer, 'transaction_hash', ''))) === $txHash)) { return ['accepted', 0, '']; }
            return ['unknown', ExitCode::REJECTED, "the API answered HTTP $status without naming this transaction (no matching transaction_hash): it may not be a ZooBC node"];
        }
        $text = $said !== '' ? $said : (is_string($answer) ? $answer : Json::line($answer));
        if ($status >= 300 && $status < 400) {
            return ['not_sent', ExitCode::NODE_UNREACHABLE, "the API at $api answered a redirect (HTTP $status to " . ($location !== '' ? $location : 'no Location')
                . ') and took nothing; give the address it names as --api'];
        }
        if ($status >= 500) { return [$status === 503 && $said !== '' && $code === '' ? 'not_sent' : 'unknown', ExitCode::NODE_BUSY, $text]; }
        if ($status === 429) { return ['not_sent', ExitCode::NODE_BUSY, $text]; }
        if ($code !== '') {
            return ['not_sent', ExitCode::NODE_UNREACHABLE, "the gateway did not forward it (HTTP $status $code: " . Json::str(Json::get($answer, 'message', ''))
                . '): no node received it from this request'];
        }
        if ($said !== '') { return ['refused', ExitCode::classifyNodeError($status, $said), $said]; }
        return ['unknown', ExitCode::NODE_UNREACHABLE, "the API answered HTTP $status in no node's words (" . self::cut($text, 200) . '): whether a node received it is unknown'];
    }

    /** The first $n characters of a text (UTF-8), never half of one. */
    public static function cut(string $text, int $n): string
    {
        return function_exists('mb_substr') ? mb_substr($text, 0, $n, 'UTF-8') : substr($text, 0, $n);
    }

    private function failed(string $path, string $why, string $outcome = ''): ToolError
    {
        return new ToolError(ExitCode::NODE_UNREACHABLE, "Connection failed: $path on {$this->api}: $why", $outcome === '' ? [] : ['outcome' => $outcome]);
    }

    private function timedOut(string $path): ToolError
    {
        return new ToolError(ExitCode::TIMEOUT, "Timed out: $path on {$this->api}");
    }

    /** Read more of the answer into $buffer; false at its end. The time-out bounds this one wait. */
    private function more($fp, string &$buffer, string $path): bool
    {
        $part = @fread($fp, 65536);
        if ($part === false || $part === '') {
            if (stream_get_meta_data($fp)['timed_out'] ?? false) { throw $this->timedOut($path); }
            if ($part === false || feof($fp)) { return false; }
            return true;   // nothing yet, and no end: wait again
        }
        $buffer .= $part;
        return true;
    }

    /**
     * One request: [HTTP status, the body as text, the JSON or null]. A redirect is an answer, not a place to go, whatever
     * the method (api.md): the chain to sign for and the price are learned from the address that was given, never from one a
     * Location names, and a submission is not sent on. The time-out bounds each wait on the node (to connect, to send, for the
     * next part of its answer), not the whole call. An answer that ends before the length its header names was not received,
     * whatever part arrived.
     */
    public function call(string $method, string $path, ?string $body = null): Reply
    {
        if ($this->refused !== '') { throw new ToolError(ExitCode::USAGE, '--api: ' . $this->refused, ['outcome' => 'not_sent']); }
        if (!preg_match('~\A(https?)://(\[[^\]]*\]|[^:/]+)(?::([0-9]+))?(.*)\z~s', $this->api, $m)) {
            throw new ToolError(ExitCode::NODE_UNREACHABLE, "Connection failed: $path on {$this->givenApi}: no address", ['outcome' => 'not_sent']);
        }
        [, $scheme, $host, $port, $prefix] = $m;
        $port = $port !== '' ? (int) $port : ($scheme === 'https' ? 443 : 80);
        $context = stream_context_create(['ssl' => ['verify_peer' => true, 'verify_peer_name' => true, 'peer_name' => trim($host, '[]'), 'SNI_enabled' => true]]);
        $started = microtime(true); $errno = 0; $errstr = '';
        $warning = '';
        set_error_handler(function (int $no, string $text) use (&$warning): bool { $warning = $text; return true; });
        try {
            $fp = stream_socket_client(($scheme === 'https' ? 'ssl' : 'tcp') . "://$host:$port", $errno, $errstr, (float) $this->timeoutSeconds, STREAM_CLIENT_CONNECT, $context);
        } finally {
            restore_error_handler();
        }
        if ($fp === false) {
            $why = $errstr !== '' ? $errstr : ($warning !== '' ? $warning : 'no connection');
            if ($errno === 110 || str_contains(strtolower($why), 'timed out') || microtime(true) - $started >= $this->timeoutSeconds) { throw $this->timedOut($path); }
            // refused, no such host, no route, or no TLS: nothing was sent. Anything else: not known.
            $never = in_array($errno, [0, 111, 101, 113, 61, 51, 65], true);
            throw $this->failed($path, $why, $never ? 'not_sent' : 'unknown');
        }
        try {
            stream_set_timeout($fp, $this->timeoutSeconds);
            $hostHeader = $host . ($port === ($scheme === 'https' ? 443 : 80) ? '' : ":$port");
            $request = "$method $prefix$path HTTP/1.1\r\nHost: $hostHeader\r\nAccept: application/json\r\nUser-Agent: zbc-cli/1.0\r\nConnection: close\r\n";
            if ($body !== null) { $request .= "Content-Type: application/json\r\nContent-Length: " . strlen($body) . "\r\n"; }
            $request .= "\r\n" . ($body ?? '');
            for ($sent = 0; $sent < strlen($request);) {
                $n = @fwrite($fp, substr($request, $sent));
                if ($n === false || $n === 0) {
                    if (stream_get_meta_data($fp)['timed_out'] ?? false) { throw $this->timedOut($path); }
                    throw $this->failed($path, 'the connection broke while the request was sent');
                }
                $sent += $n;
            }
            [$status, $headers, $raw] = $this->answer($fp, $method, $path);
        } finally {
            fclose($fp);
        }
        $this->location = $status >= 200 && $status < 300 ? '' : ($headers['location'] ?? '');
        if (strlen($raw) > self::ANSWER_LIMIT) {   // whether a node took what was sent is not known
            throw new AnswerTooLong(ExitCode::NODE_UNREACHABLE, "the answer of {$this->givenApi} to " . explode('?', $path)[0] . ' is longer than 4 MiB ('
                . self::ANSWER_LIMIT . ' bytes) and was not read to its end: that is no answer of a ZooBC node');
        }
        // a body that is not wholly JSON (api.md) is read as one that is no JSON at all
        [$isJson, $parsed] = Json::decode($raw);
        if (!$isJson) { $parsed = null; $raw = function_exists('mb_scrub') ? mb_scrub($raw, 'UTF-8') : $raw; }
        return new Reply($status, $raw, $parsed);
    }

    /** [status, headers by lower-case name, the body: at most ANSWER_LIMIT and one byte of it]. */
    private function answer($fp, string $method, string $path): array
    {
        $buffer = '';
        do {   // an interim answer (1xx) is followed by the answer
            while (($end = strpos($buffer, "\r\n\r\n")) === false) {
                if (strlen($buffer) > 65536) { throw $this->failed($path, 'the answer has no end of its header'); }
                if (!$this->more($fp, $buffer, $path)) {
                    throw $this->failed($path, $buffer === '' ? 'the connection was closed without an answer' : 'the answer ended inside its header');
                }
            }
            $lines = explode("\r\n", substr($buffer, 0, $end));
            $buffer = substr($buffer, $end + 4);
            if (preg_match('~\AHTTP/[0-9]\.[0-9] ([0-9]{3})(?: |\z)~', (string) array_shift($lines), $m) !== 1) { throw $this->failed($path, 'the answer is no HTTP'); }
            $status = (int) $m[1];
        } while ($status >= 100 && $status < 200 && $status !== 101);
        $headers = [];
        foreach ($lines as $line) {
            $colon = strpos($line, ':');
            if ($colon !== false) { $headers[strtolower(trim(substr($line, 0, $colon)))] = trim(substr($line, $colon + 1)); }
        }
        $limit = self::ANSWER_LIMIT + 1;
        if ($method === 'HEAD' || $status === 204 || $status === 304 || $status === 101) { return [$status, $headers, '']; }   // an answer without a body owes nothing
        if (str_contains(strtolower($headers['transfer-encoding'] ?? ''), 'chunked')) {
            $body = '';
            while (true) {
                while (($eol = strpos($buffer, "\r\n")) === false) {
                    if (!$this->more($fp, $buffer, $path)) { throw $this->failed($path, 'the answer ended before its last chunk: it was not received whole'); }
                }
                $size = hexdec(preg_replace('/[^0-9a-fA-F].*\z/s', '', substr($buffer, 0, $eol)) ?: '0');
                $buffer = substr($buffer, $eol + 2);
                if ($size === 0) { return [$status, $headers, $body]; }
                while (strlen($buffer) < $size + 2) {
                    if (strlen($body) + strlen($buffer) >= $limit) { return [$status, $headers, substr($body . $buffer, 0, $limit)]; }
                    if (!$this->more($fp, $buffer, $path)) { throw $this->failed($path, 'the answer ended inside a chunk: it was not received whole'); }
                }
                $body .= substr($buffer, 0, (int) $size);
                $buffer = substr($buffer, (int) $size + 2);
                if (strlen($body) >= $limit) { return [$status, $headers, substr($body, 0, $limit)]; }
            }
        }
        $length = isset($headers['content-length']) && preg_match('/\A[0-9]+\z/', $headers['content-length']) === 1 ? (int) $headers['content-length'] : null;
        $want = $length === null ? $limit : min($length, $limit);
        while (strlen($buffer) < $want && $this->more($fp, $buffer, $path)) { }
        if ($length !== null && strlen($buffer) < $want) {
            throw $this->failed($path, 'the answer ended ' . ($length - strlen($buffer)) . " bytes before the $length its Content-Length names: it was not received whole");
        }
        return [$status, $headers, substr($buffer, 0, $want)];
    }

    /** GET a route: [HTTP status, the JSON or null]. $quiet: no answer at all is status 0 instead of an error. */
    public function getJson(string $path, bool $quiet = false): array
    {
        try { $r = $this->call('GET', $path); }
        catch (ToolError $e) { if ($quiet) { return [0, null]; } throw $e; }
        return [$r->status, $r->json];
    }

    /** GET a route whose answer is a JSON object; any other answer is an error with the contract's exit code. */
    public function getOrRaise(string $path): \stdClass
    {
        $r = $this->call('GET', $path);
        if ($r->status !== 200 || !$r->json instanceof \stdClass) {
            $why = Json::has($r->json, 'error') ? Json::line($r->json->error) : self::cut($r->text, 200);
            throw new ToolError($r->status >= 500 ? ExitCode::NODE_BUSY : ($r->status === 404 ? ExitCode::NOT_FOUND : ExitCode::REJECTED),
                "the node answered HTTP {$r->status}: $why", ['http_code' => $r->status]);
        }
        return $r->json;
    }

    /** DELETE /api/v1/transactions/pending/<hash> (commands.md 12.6): [HTTP status, the JSON or the text]. */
    public function cancelPending(string $txHash, string $signature, int $timestamp): array
    {
        $r = $this->call('DELETE', "/api/v1/transactions/pending/$txHash", Json::encode(['signature' => bin2hex($signature), 'timestamp' => $timestamp]));
        return [$r->status, $r->body()];
    }

    /** GET /api/v1/node/info: the JSON as the node gave it (an empty object when it is none). */
    public function nodeInfo(): mixed
    {
        $r = $this->call('GET', '/api/v1/node/info');
        if ($r->status !== 200) {
            throw new ToolError($r->status >= 500 ? ExitCode::NODE_BUSY : ExitCode::NODE_UNREACHABLE,
                "cannot read /api/v1/node/info from {$this->givenApi} (HTTP {$r->status}) to learn which chain to sign for; pass --genesis <hex> to sign for a known chain",
                ['http_code' => $r->status]);
        }
        return $r->json ?? new \stdClass();
    }

    /** GET /api/v1/blockchain/fee-params: which node keys the chain has (NodeKeys::typedNodeKeys); null when it cannot be read. */
    public function feeParams(): ?\stdClass
    {
        try { $r = $this->call('GET', '/api/v1/blockchain/fee-params'); } catch (ToolError) { return null; }
        return $r->status === 200 && $r->json instanceof \stdClass ? $r->json : null;
    }

    /**
     * GET /api/v1/blockchain/estimate-fee: the least fee of a transaction of these sizes (api.md 3c), in digits; null when it
     * cannot be read. A price is a whole number from 0 up that fits 64 bits, so it may fit no PHP integer: compare it with
     * Json::compare. -1, "5", 1e30, 5.5 and true are no answer, never a low price.
     */
    public function estimateFee(array $query): ?string
    {
        try { $r = $this->call('GET', '/api/v1/blockchain/estimate-fee?' . http_build_query($query)); } catch (ToolError) { return null; }
        $fee = $r->status === 200 ? Json::get($r->json, 'minimum_fee') : null;
        return self::unsigned64($fee, '0');
    }

    /** The digits of a JSON whole number from $least to 2^64 - 1, else null. */
    private static function unsigned64(mixed $v, string $least): ?string
    {
        $digits = Json::digits($v);
        return $digits !== null && Json::compare($digits, $least) >= 0 && Json::compare($digits, '18446744073709551615') <= 0 ? $digits : null;
    }

    /**
     * The chain to sign for, as the node names it (api.md 1): `signing_version`, a JSON integer of 2 or more that fits 64 bits
     * (read at its full width, never cut to 32 bits), and a genesis hash of 64 hex characters. Any other answer names no
     * chain: NoChainNamed, exit 3. Never the legacy digest: a signature over it is valid on no chain of today, and an answer
     * without signing_version 2 is not a node of one (`--genesis v1` asks for it by name).
     */
    public function signingRule(): SigningContext
    {
        $info = $this->nodeInfo();
        $version = Json::get($info, 'signing_version'); $g = Json::get($info, 'genesis_hash');
        if (self::unsigned64($version, '2') === null || !is_string($g) || !Encoding::isHex($g, 64)) {
            throw new NoChainNamed(ExitCode::NODE_UNREACHABLE, "the API at {$this->givenApi} does not name a chain to sign for (no signing_version 2 and genesis hash in "
                . '/api/v1/node/info); pass --genesis <hex> to sign for a known chain');
        }
        return new SigningContext(2, (string) hex2bin($g), NodeKeys::typedNodeKeys($info));
    }

    /** POST /api/v1/transactions -> [http code, the JSON or the text]; judgePost says what it means. Throws ToolError without an answer. */
    public function submit(array $payload): array
    {
        $r = $this->call('POST', '/api/v1/transactions', Json::encode($payload));
        return [$r->status, $r->body()];
    }

    /** The node's answer to an accepted transaction. Give its hash (hex): an answer that does not name it is no acceptance. */
    public function submitOrRaise(array $payload, string $txHash = ''): mixed
    {
        [$status, $body] = $this->submit($payload);
        [$outcome, $code, $words] = self::judgePost($status, $body, $txHash, $this->givenApi, $this->location);
        if ($outcome !== 'accepted') { throw new ToolError($code, $words, ['http_code' => $status, 'api_response' => $body, 'outcome' => $outcome]); }
        return $body;
    }

    /** GET /api/v1/transactions/<hash>/status; a 404 answers status not_found rather than throwing. */
    public function status(string $txHash): array
    {
        $r = $this->call('GET', "/api/v1/transactions/$txHash/status");
        if ($r->status !== 200 && $r->status !== 404) {
            throw new ToolError(ExitCode::classifyNodeError($r->status, $r->text), $r->text, ['http_code' => $r->status, 'api_response' => $r->body()]);
        }
        $out = ['transaction_hash' => $txHash, 'status' => $r->status === 404 ? 'not_found' : 'unknown'];
        if ($r->json instanceof \stdClass) { $out = array_merge($out, get_object_vars($r->json)); }
        $out['http_code'] = $r->status;
        return $out;
    }

    private function found(string $path, string $missing): mixed
    {
        $r = $this->call('GET', $path);
        if ($r->status !== 200) {
            throw new ToolError($r->status === 404 ? ExitCode::NOT_FOUND : ExitCode::classifyNodeError($r->status, $r->text), $r->status === 404 ? $missing : $r->text,
                ['http_code' => $r->status, 'api_response' => $r->body()]);
        }
        return $r->json;
    }

    public function transaction(string $txHash): mixed { return $this->found("/api/v1/transactions/$txHash", 'Transaction not found'); }

    public function account(string $address): mixed { return $this->found('/api/v1/accounts/' . rawurlencode($address), 'Account not found'); }

    /** GET /api/v1/nodes: the node registry, each node with its node_public_key (the key hash on a chain with typed node keys) and owner account_address (hex). */
    public function nodes(): mixed
    {
        $r = $this->call('GET', '/api/v1/nodes');
        if ($r->status !== 200) { throw new ToolError(ExitCode::INTERNAL, "Failed to fetch the registered node owner from {$this->api}", ['http_code' => $r->status]); }
        if ($r->json === null) { throw new ToolError(ExitCode::INTERNAL, 'Cannot read the registered node owner: the reply is not JSON'); }
        return $r->json;
    }

    /** The latest block, from `block_hash` (node) or `hash` (gateway), and its `height`. Both are signed (api.md 3): a text of 64 hex and a JSON integer of 32 bits, or it is no answer. */
    public function latestBlock(): ReferenceBlock
    {
        $r = $this->call('GET', '/api/v1/blocks/latest');
        $h = Json::get($r->json, 'block_hash'); if (!Json::truthy($h)) { $h = Json::get($r->json, 'hash'); }
        $height = Json::get($r->json, 'height');   // a node's key signs it as 4 bytes: what is no such number, or not there, is no answer, never a 0
        if ($r->status !== 200 || !is_string($h) || !Encoding::isHex($h, 64) || !is_int($height) || $height < 0 || $height > 0xffffffff) {
            throw new ToolError(ExitCode::INTERNAL, "Failed to fetch latest block from {$this->api}", ['http_code' => $r->status]);
        }
        return new ReferenceBlock((string) hex2bin($h), $height);
    }
}
