<?php
// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
// A stand-in for a node, for tests/run.php: it listens on 127.0.0.1, answers by the rules of a JSON file and writes every
// request to a log. Usage: php tests/standin.php <rules.json> <log file>. It prints its port and serves until it is ended.
//
// A rule is found under "METHOD /path?query", then "METHOD /path", then "/path", then "*": {"status": 200, "body": "<text>"}.
//   "declare": n   the Content-Length the header names is n bytes more than the body (the answer is cut short)
//   "pad": n       the body is filled with spaces to n bytes
//   "location": r  the answer has the header Location: http://127.0.0.1:<this port><r>, a route of this stand-in
//   "chunked": true   the body is sent with Transfer-Encoding: chunked, in two chunks and the last one of length 0;
//                     "last": false leaves that last chunk out, "cut": n ends the answer n bytes into the chunks
// In a body, {hash} is the hash of the transaction a POST carried.
declare(strict_types=1);

spl_autoload_register(function (string $class): void {
    if (str_starts_with($class, 'Zoobc\\Zbc\\')) { require __DIR__ . '/../src/' . substr($class, 10) . '.php'; }
});

use Zoobc\Zbc\Transaction;

$rules = json_decode((string) file_get_contents($argv[1]), true, 512, JSON_THROW_ON_ERROR);
$log = $argv[2];
$server = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr) ?: exit(1);
$port = explode(':', stream_socket_get_name($server, false))[1];
echo $port, "\n";
fflush(STDOUT);

while (true) {
    $conn = @stream_socket_accept($server, 3600);
    if ($conn === false) { continue; }
    stream_set_timeout($conn, 10);
    $request = '';
    while (!str_contains($request, "\r\n\r\n")) {
        $part = fread($conn, 65536);
        if ($part === false || $part === '') { break; }
        $request .= $part;
    }
    $end = strpos($request, "\r\n\r\n");
    if ($end === false) { fclose($conn); continue; }
    $head = substr($request, 0, $end); $body = substr($request, $end + 4);
    $length = preg_match('/^Content-Length:\s*([0-9]+)/mi', $head, $m) ? (int) $m[1] : 0;
    while (strlen($body) < $length) {
        $part = fread($conn, 65536);
        if ($part === false || $part === '') { break; }
        $body .= $part;
    }
    [$method, $target] = explode(' ', explode("\r\n", $head)[0]);
    $path = explode('?', $target)[0];
    file_put_contents($log, json_encode(['method' => $method, 'target' => $target, 'body' => $body, 'head' => $head]) . "\n", FILE_APPEND);
    $rule = $rules["$method $target"] ?? $rules["$method $path"] ?? $rules[$path] ?? $rules['*'] ?? ['status' => 404, 'body' => '{}'];
    $text = $rule['body'] ?? '';
    if (str_contains($text, '{hash}')) {
        $p = json_decode($body, true) ?: [];
        $unsigned = Transaction::unsignedBytes($p['transaction_type'] ?? 0, $p['timestamp'] ?? 0, (string) hex2bin($p['sender_account_address'] ?? ''),
            (string) hex2bin($p['recipient_account_address'] ?? ''), $p['fee'] ?? 0, (string) hex2bin($p['transaction_body_bytes'] ?? ''), null, (string) hex2bin($p['message_hex'] ?? ''), $p['version'] ?? 1);
        $text = str_replace('{hash}', bin2hex(Transaction::hash($unsigned, (string) hex2bin($p['signature'] ?? ''))), $text);
    }
    if (isset($rule['body_hex'])) { $text = (string) hex2bin($rule['body_hex']); }
    if (isset($rule['pad']) && strlen($text) < $rule['pad']) { $text .= str_repeat(' ', $rule['pad'] - strlen($text)); }
    $head = "HTTP/1.1 {$rule['status']} X\r\nContent-Type: application/json\r\n" . (isset($rule['location']) ? "Location: http://127.0.0.1:$port{$rule['location']}\r\n" : '');
    if (!empty($rule['chunked'])) {
        $half = intdiv(strlen($text), 2); $chunks = '';
        foreach ([substr($text, 0, $half), substr($text, $half)] as $chunk) { if ($chunk !== '') { $chunks .= dechex(strlen($chunk)) . "\r\n$chunk\r\n"; } }
        if ($rule['last'] ?? true) { $chunks .= "0\r\n\r\n"; }
        if (isset($rule['cut'])) { $chunks = substr($chunks, 0, $rule['cut']); }
        $answer = "{$head}Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n$chunks";
    } else {
        $answer = "{$head}Content-Length: " . (strlen($text) + ($rule['declare'] ?? 0)) . "\r\nConnection: close\r\n\r\n$text";
    }
    for ($sent = 0; $sent < strlen($answer);) {
        $n = @fwrite($conn, substr($answer, $sent, 65536));
        if ($n === false || $n === 0) { break; }   // the reader hung up
        $sent += $n;
    }
    @fclose($conn);
}
