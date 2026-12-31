<?php
// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
declare(strict_types=1);

namespace Zoobc\Zbc;

/**
 * The commands of spec/commands.md whose body, recipient or answer a table row cannot say. build() makes one transaction's
 * parts; what a node has to say first is asked through the Client given, and offline (no Client) nothing is asked. The
 * refusals are those of the C++ tools, with their words. $v: a command's parameters by name, and its own options under their
 * names with the two dashes.
 */
final class Commands
{
    public const SETUP_ACCOUNT_DATASET = 3, REMOVE_ACCOUNT_DATASET = 259;

    // ---- what several commands share ---------------------------------------------------------------

    /** The typed account of an address in any form; a node's name and anything else are a usage error. */
    public static function account(string $text, string $chain, string $refusal, string $role = ''): string
    {
        try { return Address::parseAccount($text, $chain, $role)->bytes(); }
        catch (NodeAccountError $e) { throw ToolError::usage($e->getMessage()); }
        catch (\InvalidArgumentException) { throw ToolError::usage($refusal); }
    }

    private static function whole(string $text, string $name, int $least = 0, int $most = PHP_INT_MAX): int
    {
        $n = Body::parseInteger($text, 'int64', $name);
        if ($text[0] === '-' && $least >= 0) { throw ToolError::usage("$name must not be negative, got: $text"); }   // the minus, not the value: -0 too (cli-contract.md 7)
        if ($n < $least || $n > $most) { throw ToolError::usage("$name must be between $least and $most"); }
        return $n;
    }

    private static function str8(string $b): string { return Encoding::len8($b); }
    private static function str16(string $b): string { return Encoding::len16($b); }
    private static function str32(string $b): string { return Encoding::le32(strlen($b)) . $b; }
    private static function printable(string $s): bool { return preg_match('/\A[\x20-\x7e]*\z/', $s) === 1; }

    public static function needGenesis(SigningContext $ctx, string $words): string
    {
        if ($ctx->version !== 2 || strlen($ctx->genesisHash) !== 32) { throw ToolError::usage($words); }
        return $ctx->genesisHash;
    }

    // ---- small checks of generic commands (spec/commands.md 1) -------------------------------------

    /** What a row does not say: an order's expiry lies ahead, an on-chain path begins with /, a spending limit has its window. */
    public static function checkValues(string $command, array $v, int $timestamp): void
    {
        if (in_array($command, ['swap-create', 'order-place', 'place-stop-order'], true)) {
            $expiry = (int) (($v['expiry'] ?? '') ?: '0');
            $market = $command === 'order-place' && ((int) (($v['flags'] ?? '') ?: '0') & 1);   // a market order never rests: its expiry does nothing
            if ($expiry !== 0 && $expiry <= $timestamp && !$market) {
                throw ToolError::usage("expiry $expiry is not after the transaction's time $timestamp: it is a Unix time in seconds (for example now + 3600), 0 = until cancelled");
            }
        }
        if (in_array($command, ['dfs-create-file', 'dfs-update-file', 'dfs-delete-file'], true) && !str_starts_with($v['path'], '/')) {
            throw ToolError::usage('path must start with /');
        }
        if ($command === 'set-member-permissions' && Json::compare(($v['spend_limit'] ?? '') ?: '0', '0') > 0 && Json::compare(($v['period_blocks'] ?? '') ?: '0', '0') === 0) {
            throw ToolError::usage('period_blocks is required with a spend_limit');
        }
    }

    // ---- what a node's answer holds (the preface of commands.md) ------------------------------------

    /**
     * Whether the members of a node's answer are of the kinds the node writes: 'text', 'int' (a JSON integer of 64 bits with a
     * sign: never a text of digits, a fraction or true) or 'bool'. A member that is not there says nothing; null is no value
     * of any kind. What a command signs is read from an answer only when this holds.
     * @param array<string, string> $kinds
     */
    public static function ofKinds(mixed $row, array $kinds): bool
    {
        if (!$row instanceof \stdClass) { return false; }
        foreach ($kinds as $name => $kind) {
            if (!property_exists($row, $name)) { continue; }
            $x = $row->{$name};
            if (!match ($kind) { 'text' => is_string($x), 'int' => is_int($x), 'bool' => is_bool($x) }) { return false; }
        }
        return true;
    }

    public static function noAnswer(string $about): ToolError
    {
        return new ToolError(ExitCode::INTERNAL, "the node's answer about the $about is not the expected JSON");
    }

    /**
     * The fee a node names for a claim (4.2) or a reply (5): the first of $members its answer holds, a whole number a fee can
     * be (0 to 2^63 - 1). Anything else is no answer, and nothing is signed with it. It has no ceiling as a price by size has:
     * it is only the most a block may take.
     * @param string[] $members
     */
    public static function namedFee(\stdClass $answer, array $members, string $about): int
    {
        foreach ($members as $m) {
            if (property_exists($answer, $m)) {
                if (!is_int($answer->{$m}) || $answer->{$m} < 0) { break; }
                return $answer->{$m};
            }
        }
        throw self::noAnswer($about);
    }

    /**
     * The rows of one page of a list: objects whose members are of these kinds (null, or not there: no rows).
     * @param array<string, string> $kinds
     * @return \stdClass[]
     */
    public static function answeredRows(mixed $page, string $name, array $kinds): array
    {
        $rows = Json::get($page, $name) ?? [];
        if (!is_array($rows)) { throw self::noAnswer('list'); }   // an object is a \stdClass, never an array
        foreach ($rows as $row) { if (!self::ofKinds($row, $kinds)) { throw self::noAnswer('list'); } }
        return $rows;
    }

    /** The account a node's answer names as the holder of a list. Its length is one byte in the entry's hash: 1 to 255 bytes. An entry made for another holder does nothing and looks as if it did. */
    public static function answeredHolder(mixed $answer, string $name): string
    {
        $holder = Json::get($answer, $name);
        if (!is_string($holder) || $holder === '' || !Encoding::isHex($holder) || strlen($holder) > 510) { throw self::noAnswer('list'); }
        return (string) hex2bin($holder);
    }

    // ---- batches from a file (3) -------------------------------------------------------------------

    public const BATCH_MAX = ['send-zbc-batch' => 25, 'transfer-token-batch' => 32];
    public const BATCH_MAX_LINES = 10000;

    /** The length of the longest run of 48 or more hex characters in $text; 0 when it holds none. */
    public static function longestHexRun(string $text): int
    {
        preg_match_all('/[0-9a-fA-F]{' . Typed::HEX_RUN . ',}/', $text, $m);
        return $m[0] === [] ? 0 : max(array_map('strlen', $m[0]));
    }

    /**
     * A blank parts two fields: a private key with a blank in it (pasted from a wrapped line) is two of them, each too short to
     * be known as one. True when the line holds a run of 48 or more hex characters that only its blanks and tabs break.
     */
    private static function blankBreaksAKey(string $line): bool
    {
        return self::longestHexRun(str_replace([' ', "\t"], '', $line)) > self::longestHexRun($line);
    }

    /**
     * Every line of the file, checked: a bad line is a usage error that names it, and nothing is sent. A line counts as typed:
     * what may be a key in it, in whatever column, is not repeated. A list saved by a spreadsheet is read as it is: the
     * byte-order mark at the start of the file is dropped, and one pair of double quotes around a field is taken off.
     * @return BatchAction[]
     */
    public static function readBatch(string $command, string $name, string $content, string $chain = ''): array
    {
        $tokens = $command === 'transfer-token-batch';
        $form = 'expected ' . ($tokens ? 'token_id,recipient,amount' : 'recipient,amount');
        $acts = [];
        if (str_starts_with($content, "\xef\xbb\xbf")) { $content = substr($content, 3); }   // the three bytes, once, and only here
        $text = function_exists('mb_scrub') ? mb_scrub($content, 'UTF-8') : $content;
        foreach (explode("\n", $text) as $i => $raw) {
            $n = $i + 1;
            $line = ltrim(str_ends_with($raw, "\r") ? substr($raw, 0, -1) : $raw, " \t");
            if ($line === '' || $line[0] === '#') { continue; }
            Typed::note($line);
            $f = [];
            foreach (preg_split('/[,\t ]/', $line) as $x) {
                if ($x !== '') { $f[] = strlen($x) > 1 && $x[0] === '"' && $x[-1] === '"' ? substr($x, 1, -1) : $x; }
            }
            try {
                if (count($f) !== ($tokens ? 3 : 2)) { throw ToolError::usage("$form (" . count($f) . ' fields given)'); }
                $token = $tokens ? Body::parseInteger($f[0], 'int64', 'token_id') : 0;
                if ($tokens && $token === 0) { throw ToolError::usage('token_id 0 is ZBC: use send-zbc-batch'); }
                $to = $tokens ? $f[1] : $f[0];
                $recipient = self::account($to, $chain, "invalid recipient $to", 'recipient');
                $amount = self::whole($f[count($f) - 1], 'amount');
                if ($amount <= 0) { throw ToolError::usage('amount must be > 0'); }
            } catch (ToolError $e) {
                // only where a line is refused: an Ethereum address, a blank and a long amount are such a run too, and that line is paid
                $why = self::blankBreaksAKey($line)
                    ? "$form; nothing of the line is repeated: without its blanks it holds 48 or more hex characters in a row, which may be a private key"
                    : Typed::without($e->getMessage());
                throw ToolError::usage("$name line $n: $why");
            }
            $acts[] = new BatchAction($n, $token, $recipient, $amount);
            if (count($acts) > self::BATCH_MAX_LINES) { throw ToolError::usage("$name: more than " . self::BATCH_MAX_LINES . ' lines; split the file'); }
        }
        if ($acts === []) { throw ToolError::usage("$name: no " . ($tokens ? 'transfers' : 'payments') . ' in the file'); }
        return $acts;
    }

    /** @param BatchAction[] $acts */
    public static function batchBody(string $command, array $acts): string
    {
        $out = Encoding::le16(count($acts));
        foreach ($acts as $a) { $out .= ($command === 'transfer-token-batch' ? Encoding::le64($a->token) : '') . self::str8($a->recipient) . Encoding::le64($a->amount); }
        return $out;
    }

    // ---- vouchers (4) ------------------------------------------------------------------------------

    public const VOUCHER_MIN_AMOUNT = 10000000;
    public const VOUCHER_CREATE = 63, VOUCHER_CLAIM = 64;

    /** A voucher's QR text. Whoever holds it can claim the voucher: it is a private key. */
    public static function voucherQr(string $genesisHash, string $seed): string
    {
        return strtoupper('ZBCV1:' . bin2hex(substr($genesisHash, 0, 4)) . ':' . bin2hex($seed));
    }

    /** [the first 8 hex digits of the voucher's chain, the claim key's seed]; a usage error that repeats nothing of the text. */
    public static function parseVoucherQr(string $text): array
    {
        if (preg_match('/\Azbcv1:([0-9a-f]{8}):([0-9a-f]{64})\z/', strtolower($text), $m) !== 1) { throw ToolError::usage("not a voucher's QR text (ZBCV1:<8 hex>:<64 hex>)"); }
        return [$m[1], (string) hex2bin($m[2])];
    }

    /** $entries: each voucher's [claim key (32 bytes, public), amount]. */
    public static function voucherCreateBody(int $lifetimeBlocks, int $tokenId, array $entries): string
    {
        $out = Encoding::le32($lifetimeBlocks) . Encoding::le16(count($entries)) . ($tokenId !== 0 ? Encoding::le64($tokenId) : '');
        foreach ($entries as [$key, $amount]) { $out .= $key . Encoding::le64($amount); }
        return $out;
    }

    public static function checkVoucherAmount(int $amount, int $tokenId): void
    {
        if ($tokenId !== 0 && $amount <= 0) { throw ToolError::usage('amount: a token voucher holds at least one step of its token'); }
        if ($tokenId === 0 && $amount < self::VOUCHER_MIN_AMOUNT) { throw ToolError::usage('amount: a voucher holds at least ' . self::VOUCHER_MIN_AMOUNT . ' units (0.1 ZBC)'); }
    }

    /**
     * The vouchers under a claim key a claim can be sent for now, in the node's order (open ones come first).
     * @return \stdClass[]
     */
    public static function openVouchers(Client $client, string $claimKey, string $createTxId = ''): array
    {
        $found = []; $why = ''; $listed = 0; $cursor = '';
        for ($page = 0; $page < 100; $page++) {
            [$status, $j] = $client->getJson('/api/v1/vouchers/' . bin2hex($claimKey) . '?limit=1000' . ($cursor !== '' ? "&cursor=$cursor" : ''));
            if ($status === 404) { throw new ToolError(ExitCode::NOT_FOUND, 'no voucher is held under this claim key (never made, or finished and forgotten)'); }
            if ($status !== 200) { throw new ToolError($status >= 500 ? ExitCode::NODE_BUSY : ExitCode::REJECTED, "the node answered HTTP $status for the voucher"); }
            if (!is_array(Json::get($j, 'vouchers'))) { throw self::noAnswer('voucher'); }
            $pastOpen = false;
            foreach ($j->vouchers as $c) {
                if (!self::ofKinds($c, ['create_tx_id' => 'text', 'status' => 'text', 'why_not' => 'text', 'claimable' => 'bool', 'blocks_left' => 'int', 'amount' => 'int', 'claim_yield' => 'int'])) {
                    throw self::noAnswer('voucher');
                }
                try { Body::parseInteger(Json::get($c, 'create_tx_id', ''), 'int64', 'create_tx_id'); }   // it is signed: a text that is no number of 64 bits is no voucher
                catch (ToolError) { throw self::noAnswer('voucher'); }
                $listed++;
                if (!(Json::get($c, 'status') === 'open' && Json::get($c, 'blocks_left', 0) > 0)) { $pastOpen = true; }
                if ($createTxId !== '' && $c->create_tx_id !== $createTxId) { continue; }
                if (Json::get($c, 'claimable', false)) { $found[] = $c; }
                elseif ($why === '') {
                    $why = Json::get($c, 'why_not', '');
                    if ($why === '') { $why = Json::get($c, 'status', ''); }
                    if ($why === '') { $why = 'not claimable'; }
                }
            }
            $next = Json::get($j, 'next_cursor');
            if (!is_string($next) || ($createTxId !== '' ? $found !== [] : $pastOpen)) { break; }
            $cursor = $next;
            if (preg_match('/\A[0-9a-f.\-]*\z/', $cursor) !== 1) { throw new ToolError(ExitCode::INTERNAL, "the node's page cursor is not the expected text"); }
        }
        if ($found === []) {
            if ($createTxId !== '') { throw new ToolError(ExitCode::REJECTED, 'the voucher cannot be claimed now: ' . ($why !== '' ? $why : 'no voucher of that creation under this key')); }
            throw new ToolError(ExitCode::REJECTED, "no voucher under this claim key can be claimed now ($listed listed" . ($why !== '' ? "; the first: $why" : '') . ')');
        }
        return $found;
    }

    // ---- sender lists and blocking lines (10, 11) --------------------------------------------------

    /** The hash that stands for $sender on the lists of $holder, on one chain only. */
    public static function senderEntry(string $genesisHash, string $holder, string $sender): string
    {
        return Encoding::sha3('ZBC-SENDERS-1', $genesisHash, self::str8($holder), self::str8($sender));
    }

    public const ENTRY_NEEDS_CHAIN = 'an entry is bound to one chain: it needs its genesis (a node, or --genesis <hex>)';

    private static function isEntry(string $s): bool { return preg_match('/\A[0-9a-f]{64}\z/', $s) === 1; }

    /** Whose list the key writes: --holder, else the node's answer for the key's account (its group for a member), else its own. */
    public static function listHolder(array $v, KeyPair $sender, string $chain, ?Client $client): string
    {
        if (array_key_exists('--holder', $v)) { return self::account($v['--holder'], $chain, '--holder is not an address'); }
        if ($client === null) { return $sender->accountBytes(); }
        $me = bin2hex($sender->accountBytes());
        $answer = $client->getOrRaise("/api/v1/sender-list/entry?holder=$me&sender=$me");
        return property_exists($answer, 'list_holder') ? self::answeredHolder($answer, 'list_holder') : $sender->accountBytes();   // a node without the member
    }

    private static function senderList(string $command, array $v, KeyPair $sender, SigningContext $ctx, string $chain, ?Client $client): Built
    {
        if ($command === 'sender-list-mode') {
            $mode = $v['mode'];
            if (!in_array($mode, ['accept', 'refuse', 'off'], true)) { throw ToolError::usage('the mode is accept, refuse or off'); }
            $off = $mode === 'off';
            $body = self::str32('senders:mode') . self::str32($off ? '' : $mode);
            return new Built($off ? self::REMOVE_ACCOUNT_DATASET : self::SETUP_ACCOUNT_DATASET, '', $body, ['property' => 'senders:mode', 'mode' => $mode]);
        }
        $which = $v['list']; $who = $v['sender'];
        if ($which !== 'accept' && $which !== 'refuse') { throw ToolError::usage('the list is accept or refuse'); }
        $extra = ['list' => $which];
        if ($command === 'sender-list-remove' && self::isEntry($who)) {
            $entry = $who;
        } else {
            $account = self::account($who, $chain, "not an address (any format the chain holds), nor a 64-hex entry: $who");
            $holder = self::listHolder($v, $sender, $chain, $client);
            $entry = bin2hex(self::senderEntry(self::needGenesis($ctx, self::ENTRY_NEEDS_CHAIN), $holder, $account));
            $extra['holder'] = bin2hex($holder);
        }
        $prop = "senders:$which:$entry";
        $extra['entry'] = $entry; $extra['property'] = $prop;
        return new Built($command === 'sender-list-add' ? self::SETUP_ACCOUNT_DATASET : self::REMOVE_ACCOUNT_DATASET, '', self::str32($prop) . self::str32(''), $extra);
    }

    public const BLOCK_KINDS = ['everything', 'funds', 'tokens', 'messages', 'games', 'trading', 'records', 'escrows', 'requests', 'nodes', 'bridge', 'governance'];
    public const BLOCK_MAX_LINES = 32;
    public const SET_BLOCK_LINES = 66;

    private static function blockLines(string $command, array $v, KeyPair $sender, SigningContext $ctx, string $chain, ?Client $client): Built
    {
        $setting = $command === 'block-set'; $holder = null;
        $lines = []; $about = [];
        foreach (explode(',', $v['lines']) as $part) {
            $w = preg_split('/[ \t\n\r\x0b\x0c]+/', $part, -1, PREG_SPLIT_NO_EMPTY);
            if ($w === []) { continue; }
            if ($setting) {
                if (count($w) !== 3 || ($w[0] !== 'block' && $w[0] !== 'allow')) { throw ToolError::usage('a line is "block|allow <kind|everything> <everybody|me|address>": ' . $part); }
                $op = $w[0] === 'block' ? 1 : 2; $opName = $w[0];
                $w = array_slice($w, 1);
            } else {
                if (count($w) !== 2) { throw ToolError::usage('a removal is "<kind|everything> <everybody|me|address|64-hex entry>": ' . $part); }
                $op = 0; $opName = 'remove';
            }
            [$kindName, $who] = $w;
            $kind = array_search($kindName, self::BLOCK_KINDS, true);
            if ($kind === false) {
                throw ToolError::usage('the kind is everything, funds, tokens, messages, games, trading, records, escrows, requests, nodes, bridge or governance: ' . $kindName);
            }
            $code = 2; $entry = ''; $text = '';
            if ($who === 'everybody') { $code = 0; $text = '*'; }
            elseif ($who === 'me') { $code = 1; $text = 'me'; }
            elseif (!$setting && self::isEntry($who)) { $entry = (string) hex2bin($who); }
            else {
                $account = self::account($who, $chain, 'not everybody, me, an address (any format the chain holds)' . ($setting ? '' : ' nor a 64-hex entry') . ": $who");
                $holder ??= self::listHolder($v, $sender, $chain, $client);
                $entry = self::senderEntry(self::needGenesis($ctx, self::ENTRY_NEEDS_CHAIN), $holder, $account);
            }
            $about[] = ['op' => $opName, 'kind' => $kindName, 'property' => "block:$kindName:" . ($text !== '' ? $text : bin2hex($entry))];
            $lines[] = [$op, $kind, $code, $entry];
        }
        $refuse = fn(string $why): ToolError => ToolError::usage("SetBlockLines: $why (rule block_lines)");
        if (count($lines) < 1 || count($lines) > self::BLOCK_MAX_LINES) { throw $refuse('a body carries 1 to ' . self::BLOCK_MAX_LINES . ' lines, not ' . count($lines)); }
        $body = chr(count($lines));
        foreach ($lines as $i => [$op, $kind, $code, $entry]) {
            if ($code === 1 && $kind === 0) { throw $refuse("line $i: an account cannot block itself from sending everything"); }
            if ($code === 1 && $op === 2) { throw $refuse("line $i: a line about the account's own sending only blocks"); }
            foreach (array_slice($lines, 0, $i) as $x) {
                if ($x[1] === $kind && $x[2] === $code && $x[3] === $entry) { throw $refuse("line $i: the body already names this line"); }
            }
            $body .= chr($op) . chr($kind) . chr($code) . $entry;
        }
        return new Built(self::SET_BLOCK_LINES, '', $body, ['lines' => $about], null, null, count($lines));
    }

    // ---- escrow requests (6) -----------------------------------------------------------------------

    public const DECLINE_REASON_MAX = 512;

    /** A bare legacy key is the ZBC account with that key. */
    private static function typed(string $who): string { return strlen($who) === 32 ? "\0\0\0\0" . $who : $who; }

    private static function hex(mixed $value): string { return is_string($value) && Encoding::isHex($value) ? (string) hex2bin($value) : ''; }

    /** The other side of a decline, read from the node: an open request's row, else the sender of the transaction named. */
    private static function counterparty(Client $client, int $targetId, string $target, string $me): string
    {
        $ask = $target === 'escrow'
            ? "name the counterparty as the 5th argument: the address of the escrowed transaction's sender (or '-' to leave it empty: it is then not told)"
            : "name the counterparty as the 5th argument: the requester's address, the account that sent escrow request $targetId (its requester_address on "
                . "/api/v1/escrow_requests?address=<you>), or '-' to leave it empty: it is then not told";
        if ($target === 'request') {
            [$status, $j] = $client->getJson('/api/v1/escrow_requests?address=' . bin2hex($me), true);
            $rows = $status === 200 ? Json::get($j, 'escrow_requests') : null;
            foreach (is_array($rows) ? $rows : [] as $row) {
                if (Json::get($row, 'id_str') === (string) $targetId && strlen(self::typed(self::hex(Json::get($row, 'requester_address')))) === 36) {
                    return self::typed(self::hex($row->requester_address));
                }
            }
        }
        [$status, $j] = $client->getJson("/api/v1/transactions/$targetId", true);
        if ($status === 0) { throw ToolError::usage("cannot reach the node at {$client->api} to read $target $targetId (who to tell): $ask"); }
        if ($status !== 200) {
            throw ToolError::usage("the node lists no open escrow request $targetId of yours and answered HTTP $status for its transaction (a node keeps a transaction for about a day): $ask");
        }
        if (!Json::has($j, 'sender_account_address') || ($target === 'request' && Json::get($j, 'transaction_type') !== 260)) {
            throw ToolError::usage("transaction $targetId on the node is not " . ($target === 'escrow' ? 'an escrowed transaction' : 'an escrow request') . ": $ask");
        }
        $who = self::typed(self::hex($j->sender_account_address));
        if (strlen($who) !== 36) { throw ToolError::usage("the node's transaction $targetId names no sender: $ask"); }
        return $who;
    }

    private static function refusesEscrow(Client $client, string $who): bool
    {
        [$status, $j] = $client->getJson('/api/v1/accounts/' . bin2hex($who), true);
        $policy = $status === 200 && $j instanceof \stdClass ? Json::get($j, 'transact_policy') : 0;
        if ($policy instanceof BigNumber) {   // a number past 64 bits: its bit 5 is that of its rest by 64
            $rest = 0;
            foreach (str_split(ltrim($policy->digits, '-')) as $digit) { $rest = ($rest * 10 + (int) $digit) % 64; }
            if ($policy->digits[0] === '-') { $rest = (64 - $rest) % 64; }
            return (($rest >> 5) & 1) === 1;
        }
        return is_int($policy) && (($policy >> 5) & 1) === 1;
    }

    private static function decline(array $v, KeyPair $sender, string $chain, ?Client $client): Built
    {
        $targetId = Body::parseInteger($v['target_id'], 'int64', 'target_id');
        $reason = $v['reason'] ?? ''; $target = ($v['target'] ?? '') !== '' ? $v['target'] : 'request'; $who = $v['counterparty'] ?? '';
        if ($target !== 'request' && $target !== 'escrow') { throw ToolError::usage("target must be 'request' or 'escrow'"); }
        if (strlen($reason) > self::DECLINE_REASON_MAX) { throw ToolError::usage('reason is longer than ' . self::DECLINE_REASON_MAX . ' bytes'); }
        $body = Encoding::le64($targetId) . self::str16($reason) . ($target === 'escrow' ? "\x01" : '');
        $recipient = ''; $note = '';
        if ($who === '-') { $note = 'left empty on purpose: the other side is not told'; }
        elseif ($who !== '') { $recipient = self::account($who, $chain, 'invalid counterparty address', 'recipient'); }
        elseif ($client === null) { $note = '--offline: the other side is not told; name it as the counterparty to tell it'; }
        else {
            $recipient = self::counterparty($client, $targetId, $target, $sender->accountBytes());
            if (self::refusesEscrow($client, $recipient)) {
                $note = 'left empty: ' . bin2hex($recipient) . ' refuses escrow transactions (its transact policy, bit 5), and a decline naming it would be refused';
                $recipient = '';
            }
        }
        $extra = ['target_id' => (string) $targetId, 'target' => $target, 'recipient' => bin2hex($recipient)];
        if ($note !== '') { $extra['recipient_note'] = $note; }
        return new Built(516, $recipient, $body, $extra);
    }

    private static function fundRequest(array $v, KeyPair $sender, ?Client $client, bool $escrowGiven): Built
    {
        $requestId = Body::parseInteger($v['request_id'], 'int64', 'request_id'); $me = $sender->address();
        if ($escrowGiven) { throw ToolError::usage('--escrow-* options are not used: the request fixes the escrow terms'); }
        $route = "/api/v1/escrow_requests?address=$me";
        if (array_key_exists('--request', $v)) {   // the node's answer, or one row of it, saved to a file
            $name = $v['--request'];
            $text = Files::read($name);
            if ($text === null) { throw ToolError::usage("--request: cannot read $name"); }
            [$ok, $j] = Json::decode($text);
            if (!$ok) { $j = null; }
            if ($j instanceof \stdClass && !property_exists($j, 'escrow_requests')) { $j = (object) ['escrow_requests' => [$j]]; }
            elseif (is_array($j)) { $j = (object) ['escrow_requests' => $j]; }
            if (!is_array(Json::get($j, 'escrow_requests'))) { throw ToolError::usage("--request: $name holds no escrow request (GET $route)"); }
        } elseif ($client === null) {
            throw ToolError::usage("fund-escrow-request --offline: the request's terms come from a node; pass --request <file> holding its answer to GET $route (or run it without --offline)");
        } else {
            [$status, $j] = $client->getJson($route);
            if ($status !== 200) { throw new ToolError($status >= 500 ? ExitCode::NODE_BUSY : ExitCode::REJECTED, "the node answered HTTP $status for the escrow requests"); }
            if (!is_array(Json::get($j, 'escrow_requests'))) { throw new ToolError(ExitCode::INTERNAL, 'unexpected escrow_requests answer from the node'); }
        }
        $row = null;
        foreach ($j->escrow_requests as $r) { if (Json::get($r, 'id_str') === (string) $requestId) { $row = $r; break; } }
        if ($row === null) { throw new ToolError(ExitCode::NOT_FOUND, "no escrow request $requestId names $me as the payer"); }
        // every part that is signed is of its kind, or nothing is signed: 1.5 is not 1, "5" is not 5, and no number is cut to fit
        $incomplete = new ToolError(ExitCode::INTERNAL, "the node's escrow request $requestId is incomplete");
        if (!self::ofKinds($row, ['status_name' => 'text', 'requester_address' => 'text', 'approver_address' => 'text', 'proposed_amount' => 'int', 'commission' => 'int', 'timeout' => 'int',
                                  'instruction_hex' => 'text', 'instruction' => 'text'])) {
            throw $incomplete;
        }
        $state = Json::get($row, 'status_name', '');
        if ($state !== 'pending') { throw new ToolError(ExitCode::REJECTED, "escrow request $requestId is $state, not pending"); }
        $requester = self::typed(self::hex(Json::get($row, 'requester_address'))); $approver = self::hex(Json::get($row, 'approver_address'));
        $amount = Json::get($row, 'proposed_amount', 0); $commission = Json::get($row, 'commission', 0); $timeout = Json::get($row, 'timeout', 0);
        $sealed = Json::get($row, 'instruction_hex', '');
        if ($requester === '' || $approver === '' || $amount <= 0 || $commission < 0 || $timeout < 0 || ($sealed !== '' && !Encoding::isHex($sealed))) { throw $incomplete; }
        $instruction = $sealed !== '' ? (string) hex2bin($sealed) : Json::get($row, 'instruction', '');
        if ($sealed !== '' && preg_match('//u', $instruction) !== 1) { throw $incomplete; }   // a payload cannot carry it
        $escrow = new Escrow('', $commission, $timeout, $instruction, $approver, $requestId);
        return new Built(Transaction::SEND_ZBC, $requester, Encoding::le64($amount),
            ['escrow_request_id' => (string) $requestId, 'amount' => $amount, 'requester' => $row->requester_address], $escrow);
    }

    // ---- an escrow approved by a fact (7) ----------------------------------------------------------

    private static function escrowFact(array $v, string $chain): Built
    {
        $refuse = fn(string $why): ToolError => ToolError::usage("ApproveEscrowWhen: $why");
        $escrowHash = (string) hex2bin($v['escrow_hash']); $until = Body::parseInteger($v['until_height'], 'uint32', 'until_height');
        $fact = $v['fact']; $a = $v['a']; $b = $v['b'] ?? ''; $c = $v['c'] ?? ''; $d = $v['d'] ?? '';
        $height = 0; $least = 0;
        switch ($fact) {
            case 'height': $code = 1; $height = self::whole($a, 'height', 0, 0xffffffff); $fields = Encoding::le32($height); break;
            case 'event': $code = 2; $fields = ''; break;
            case 'app': $code = 3; $fields = Encoding::le64(Body::parseInteger($a, 'int64', 'app_id')) . self::str8($b !== '' ? self::account($b, $chain, 'invalid winner') : ''); break;
            case 'payment':
                $code = 4; $token = Body::parseInteger($a, 'int64', 'token_id');   // of two parts that are wrong the earlier one is named
                $least = self::whole($b, 'b');
                $fields = Encoding::le64($token) . Encoding::le64($least) . self::str8(self::account($c, $chain, 'invalid payer'))
                    . self::str8(self::account($d, $chain, 'invalid payee'));
                break;
            case 'escrow':
                $code = 5;
                if (!Encoding::isHex($a, 64)) { throw ToolError::usage("the other escrow's hash must be 64 hex characters"); }
                $fields = (string) hex2bin($a);
                break;
            default: throw ToolError::usage('fact must be height, event, app, payment or escrow');
        }
        if ($until === 0) { throw $refuse('until_height is the last block the trigger waits in, above 0'); }
        if ($fact === 'height' && $height === 0) { throw $refuse('fact 1 names a height above 0'); }
        if ($fact === 'event') {
            if (strlen($a) < 1 || strlen($a) > 128) { throw $refuse('fact 2: the event id is 1 to 128 bytes'); }
            if (strlen($b) > 128) { throw $refuse('fact 2: the value is at most 128 bytes'); }
            if (!(self::printable($a) && self::printable($b))) { throw $refuse('fact 2: the event id and the value are printable ASCII (0x20-0x7e)'); }
            $fields = self::str8($a) . self::str8($b);
        }
        if ($fact === 'payment' && $least === 0) { throw $refuse("fact 4: the payment's least amount is above 0"); }
        if ($fact === 'escrow' && $fields === $escrowHash) { throw $refuse('fact 5 names another escrow, not this one'); }
        $body = $escrowHash . Encoding::le32($until) . chr($code) . $fields;
        return new Built(68, '', $body, ['escrow_hash' => $v['escrow_hash'], 'until_height' => $until, 'fact' => $fact, 'body_hex' => bin2hex($body)]);
    }

    // ---- an outside source (8) ---------------------------------------------------------------------

    /** The host a source's URL names, or '' when the URL is not one the chain takes. */
    public static function sourceHost(string $url): string
    {
        if (!str_starts_with($url, 'https://')) { return ''; }
        $rest = substr($url, 8); $slash = strpos($rest, '/');
        $host = $slash === false ? $rest : substr($rest, 0, $slash); $path = $slash === false ? '' : substr($rest, $slash + 1);
        $labels = explode('.', $host);
        if (strlen($host) > 253 || count($labels) < 2 || preg_match('/\A[0-9]+\z/', $labels[count($labels) - 1]) === 1) { return ''; }
        foreach ($labels as $x) { if (preg_match('/\A[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\z/', $x) !== 1) { return ''; } }
        return preg_match('/\A[\x21-\x7e]*\z/', $path) !== 1 || strpbrk($path, '#\\') !== false ? '' : $host;
    }

    private static function outsideSource(array $v): Built
    {
        $refuse = fn(string $why): ToolError => ToolError::usage("DeclareSource: $why");
        $url = $v['url']; $pointer = $v['pointer'];
        $first = Body::parseInteger($v['first_height'], 'uint32', 'first_height');
        $interval = Body::parseInteger($v['interval'], 'uint32', 'interval');
        $rounds = Body::parseInteger($v['rounds'], 'uint32', 'rounds');
        if ($rounds > 65535) { throw ToolError::usage('rounds must be between 1 and 1000'); }
        $decimals = Body::parseInteger(($v['decimals'] ?? '') ?: '0', 'uint8', 'decimals');
        $form = $v['form'];
        if ($form !== 'number' && $form !== 'text') { throw ToolError::usage('form must be number or text'); }
        if (strlen($url) < 1 || strlen($url) > 256) { throw $refuse('the URL is 1 to 256 bytes'); }
        if (self::sourceHost($url) === '') {
            throw $refuse("the URL is https:// and a host name (lower-case letters, digits, '-', '.'; two labels or more, the last not all digits; no IP address, "
                . "no port, no user part), then nothing or a path from '/' of printable ASCII without space or '#'");
        }
        if (strlen($pointer) > 128) { throw $refuse('the JSON pointer is at most 128 bytes'); }
        if (!self::printable($pointer) || ($pointer !== '' && $pointer[0] !== '/')) { throw $refuse("the JSON pointer is empty (the whole document) or begins with '/', in printable ASCII"); }
        if ($rounds < 1 || $rounds > 1000) { throw $refuse('rounds is 1 to 1000'); }
        if ($first === 0) { throw $refuse("the first round's height is above 0"); }
        if ($rounds === 1 && $interval !== 0) { throw $refuse('one round has interval 0'); }
        if ($rounds > 1 && $interval < 4) { throw $refuse('the rounds are at least 4 blocks apart'); }
        if ($first + $interval * ($rounds - 1) > 0xffffffff) { throw $refuse("the last round's height does not fit 4 bytes"); }
        if ($form === 'number' && $decimals > 18) { throw $refuse('a number is rounded to 0 to 18 decimals'); }
        if ($form === 'text' && $decimals !== 0) { throw $refuse('a text source has decimals 0'); }
        $body = self::str16($url) . self::str8($pointer) . Encoding::le32($first) . Encoding::le32($interval) . Encoding::le16($rounds) . chr($form === 'number' ? 0 : 1) . chr($decimals);
        return new Built(69, '', $body, ['url' => $url, 'pointer' => $pointer, 'first_height' => $first, 'interval' => $interval, 'rounds' => $rounds, 'form' => $form,
            'decimals' => $decimals, 'body_hex' => bin2hex($body)]);
    }

    // ---- account groups (9) ------------------------------------------------------------------------

    public const GROUP_CONSENT = ['link-account' => ['member', 'ZBC-GROUP-LINK', 55], 'transfer-group-control' => ['new_controller', 'ZBC-GROUP-CONTROL', 58]];

    /** What the address that joins a group, or takes its control, signs. */
    public static function groupConsentDigest(string $tag, string $genesisHash, string $controller, string $second, int $validUntilHeight, int $linkSeq): string
    {
        return Encoding::sha3($tag, $genesisHash, self::str8($controller), self::str8($second), Encoding::le32($validUntilHeight), Encoding::le32($linkSeq));
    }

    private static function groupConsent(string $command, array $v, KeyPair $sender, SigningContext $ctx): Built
    {
        [$who, $tag, $type] = self::GROUP_CONSENT[$command];
        $other = KeyPair::fromHex($v["{$who}_privkey"]);
        $until = Body::parseInteger($v['valid_until_height'], 'uint32', 'valid_until_height');
        $seq = Body::parseInteger(($v['link_seq'] ?? '') ?: '0', 'uint32', 'link_seq');
        $genesis = self::needGenesis($ctx, "a group consent is bound to one chain: it needs the chain's genesis (a node, or --genesis <hex>)");
        $signature = $other->sign(self::groupConsentDigest($tag, $genesis, $sender->accountBytes(), $other->accountBytes(), $until, $seq));
        $body = "\x01" . self::str8($other->accountBytes()) . Encoding::le32($until) . Encoding::le32($seq) . "\0" . self::str16($signature);
        return new Built($type, '', $body, [$who => $other->address(), 'valid_until_height' => $until, 'link_seq' => $seq]);
    }

    // ---- the rest ----------------------------------------------------------------------------------

    public const POLICY_CATEGORIES = ['payments', 'apps', 'tokens', 'exchange', 'data', 'escrow', 'node', 'bridge', 'governance'];

    private static function transactPolicy(array $v): Built
    {
        $mask = 0; $refused = [];
        foreach (explode(',', $v['categories']) as $c) {
            $c = trim($c, " \t");
            if ($c === '' || $c === 'none' || $c === '0') { continue; }
            $bit = array_search($c, self::POLICY_CATEGORIES, true);
            if ($bit === false) { throw ToolError::usage("unknown category '$c' (" . implode(',', self::POLICY_CATEGORIES) . ')'); }
            $mask |= 1 << $bit;
            $refused[] = $c;
        }
        return new Built(50, '', Encoding::le16($mask), ['mask' => $mask, 'refused' => $refused]);
    }

    private static function allowanceReply(array $v, ?Client $client, int $messageBytes, bool $feeGiven): Built
    {
        $offer = Body::parseInteger($v['offer_tx_id'], 'int64', 'offer_tx_id');
        if ($client === null) { throw ToolError::usage('allowance-reply asks the node for the allowance; it does not run --offline'); }
        [$status, $a] = $client->getJson("/api/v1/allowances/$offer?message_bytes=$messageBytes");
        if ($status === 404) { throw new ToolError(ExitCode::NOT_FOUND, 'no reply allowance of this offer (never offered, or finished and forgotten)'); }
        if ($status !== 200) { throw new ToolError($status >= 500 ? ExitCode::NODE_BUSY : ExitCode::REJECTED, "the node answered HTTP $status for the allowance"); }
        if (!self::ofKinds($a, ['giver' => 'text', 'can_reply' => 'bool', 'why_not' => 'text', 'left' => 'int', 'replies_left' => 'int']) || self::hex(Json::get($a, 'giver')) === '') {
            throw self::noAnswer('allowance');
        }
        if (!Json::get($a, 'can_reply', false)) {
            $why = Json::get($a, 'why_not', '');
            throw new ToolError(ExitCode::REJECTED, 'the allowance cannot pay a reply now: ' . ($why !== '' ? $why : 'unknown'));
        }
        // a fee the caller gave stands: the node's is not looked at
        return new Built(71, self::hex($a->giver), Encoding::le64($offer),
            ['offer_tx_id' => (string) $offer, 'left' => Json::get($a, 'left', 0), 'replies_left' => Json::get($a, 'replies_left', 0)], null,
            $feeGiven ? null : self::namedFee($a, ['reply_minimum_fee'], 'allowance'));
    }

    /** The labels of `custom` this class builds. batch, voucher_create and voucher_claim have their own run (Cli). */
    public const CUSTOM = ['send_message', 'sender_list', 'block_lines', 'transact_policy', 'decline', 'fund_escrow_request', 'escrow_fact', 'outside_source', 'group_consent', 'allowance_reply'];

    /** The parts of one transaction whose description has a `custom` label of CUSTOM. $client null: nothing is asked of a node. */
    public static function build(array $def, array $v, KeyPair $sender, SigningContext $ctx, string $chain = '', ?Client $client = null, int $messageBytes = 0, bool $escrowGiven = false,
                                 bool $feeGiven = false): Built
    {
        $command = $def['command'];
        switch ($def['custom'] ?? '') {
            case 'send_message':
                if ($messageBytes === 0) { throw ToolError::usage('send-message carries only its message: give --message <text> (--encrypt seals it to the recipient)'); }
                return new Built(0, self::account($v['recipient'], $chain, 'invalid recipient address: ' . Body::shown($v['recipient']), 'recipient'), '');
            case 'sender_list': return self::senderList($command, $v, $sender, $ctx, $chain, $client);
            case 'block_lines': return self::blockLines($command, $v, $sender, $ctx, $chain, $client);
            case 'transact_policy': return self::transactPolicy($v);
            case 'decline': return self::decline($v, $sender, $chain, $client);
            case 'fund_escrow_request': return self::fundRequest($v, $sender, $client, $escrowGiven);
            case 'escrow_fact': return self::escrowFact($v, $chain);
            case 'outside_source': return self::outsideSource($v);
            case 'group_consent': return self::groupConsent($command, $v, $sender, $ctx);
            case 'allowance_reply': return self::allowanceReply($v, $client, $messageBytes, $feeGiven);
        }
        throw new \InvalidArgumentException("no builder for $command");
    }
}
