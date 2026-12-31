<?php
// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
declare(strict_types=1);

namespace Zoobc\Zbc;

/** Account types, the ZBC_/ZBQ_/ZNK_/ZBS_ text form and every recipient form of spec/addresses.md. */
final class Address
{
    public const ZOOBC = 0, BITCOIN = 1, EMPTY = 2, ESTONIA_EID = 3, ETHEREUM = 4, BITCOIN_P2PKH = 5, BITCOIN_P2SH = 6, BITCOIN_P2WPKH = 7;
    public const BITCOIN_P2WSH = 8, BITCOIN_TAPROOT = 9, DATASET = 10, SOLANA = 11, POLKADOT = 12, CARDANO = 13, RIPPLE = 14, TRON = 15, TEZOS = 16;
    /** A node's own account on a chain with typed node keys (NodeKeys). */
    public const NODE = 17;
    /** An account that signs with Ed25519 and ML-DSA-44 (addresses.md 2a); these tools pay it, and do not sign for it. */
    public const QUANTUM = 18;
    private const NAMES = [0 => 'ZooBC', 1 => 'Bitcoin', 3 => 'Estonia eID', 4 => 'Ethereum', 5 => 'Bitcoin P2PKH', 6 => 'Bitcoin P2SH', 7 => 'Bitcoin P2WPKH',
        8 => 'Bitcoin P2WSH', 9 => 'Bitcoin Taproot', 10 => 'DataSet', 11 => 'Solana', 12 => 'Polkadot', 13 => 'Cardano', 14 => 'Ripple', 15 => 'Tron', 16 => 'Tezos', 17 => 'Node', 18 => 'Quantum'];
    private const CHAINS = ['zbc' => 'zbc', 'zoobc' => 'zbc', 'btc' => 'btc', 'bitcoin' => 'btc', 'eth' => 'eth', 'ethereum' => 'eth', 'evm' => 'eth',
        'sol' => 'sol', 'solana' => 'sol', 'dot' => 'dot', 'polkadot' => 'dot', 'substrate' => 'dot', 'ada' => 'ada', 'cardano' => 'ada',
        'xrp' => 'xrp', 'ripple' => 'xrp', 'trx' => 'trx', 'tron' => 'trx', 'xtz' => 'xtz', 'tezos' => 'xtz', 'zbs' => 'zbs', 'dataset' => 'zbs'];

    /** The chain each account type is written in: a --chain btc/ada/xrp/trx/xtz reading must agree with it. */
    private const CHAIN_OF_TYPE = [0 => 'zbc', 18 => 'zbc', 10 => 'zbs', 1 => 'btc', 5 => 'btc', 6 => 'btc', 7 => 'btc', 8 => 'btc', 9 => 'btc', 4 => 'eth', 11 => 'sol',
        12 => 'dot', 13 => 'ada', 14 => 'xrp', 15 => 'trx', 16 => 'xtz'];
    private const CHAIN_NAMES = ['btc' => 'Bitcoin', 'ada' => 'Cardano', 'xrp' => 'Ripple', 'trx' => 'Tron', 'xtz' => 'Tezos'];
    private const ONE_CASE = 'read as a Solana key only with the chain named (--chain solana): a Solana key is written in upper and lower case letters, '
        . 'and this text is in one case (but for at most one letter), as a mistyped Bitcoin bech32 address is';

    /** Why parseAccount() refuses a node's name where an account is only named. */
    public const NODE_NAME = "this is a node's name, not an account: name its owner's ZBC_ account";
    /** The node's own words for the two places of an envelope where a node's account may not stand (addresses.md 3). */
    public const NODE_RECEIVES_NOTHING = "a node's own account (type 17) receives nothing: name its owner's account";
    public const NODE_APPROVES_NO_ESCROW = "a node's own account (type 17) approves no escrow";
    private const ROLES = ['recipient' => self::NODE_RECEIVES_NOTHING, 'new_recipient' => self::NODE_RECEIVES_NOTHING, 'receiver' => self::NODE_RECEIVES_NOTHING,
        'proposed_sender' => self::NODE_RECEIVES_NOTHING, 'approver' => self::NODE_APPROVES_NO_ESCROW];

    public static function typeName(int $t): string { return self::NAMES[$t] ?? "type $t"; }
    public static function typed(int $t, string $payload): string { return Encoding::le32($t) . $payload; }

    /** SHA3-256(payload || prefix)[0..2]; of a ZBQ_ text the four type bytes 12000000 come first (addresses.md 2a). */
    private static function checksum(string $payload, string $prefix): string
    {
        return substr(Encoding::sha3($prefix === 'ZBQ' ? self::typed(self::QUANTUM, $payload) : $payload, $prefix), 0, 3);
    }

    /** PREFIX_ + base32(payload || checksum) in seven groups of eight. */
    public static function encode(string $payload, string $prefix = 'ZBC'): string
    {
        if (strlen($payload) !== 32 || strlen($prefix) !== 3) { throw new \InvalidArgumentException('address payload must be 32 bytes and the prefix 3 characters'); }
        $s = Encoding::base32Encode($payload . self::checksum($payload, $prefix));
        $out = $prefix;
        for ($i = 0; $i < 7; $i++) { $out .= '_' . substr($s, 8 * $i, 8); }
        return $out;
    }

    /** The 59 significant characters of a ZooBC address: separators (_ -) and whitespace dropped, upper case (addresses.md 2). */
    public static function significant(string $text): string
    {
        return strtoupper((string) preg_replace('/[-_\s]/', '', $text));
    }

    /** [upper-case prefix, 32-byte payload] of a ZooBC address in any spelling, or null. */
    public static function decode(string $text): ?array
    {
        $norm = self::significant($text);
        if (strlen($norm) < 3) { return null; }
        $prefix = substr($norm, 0, 3);
        $body = substr($norm, 3);
        if (strlen($body) !== 56) { return null; }
        $raw = Encoding::base32Decode($body);
        if ($raw === null || strlen($raw) !== 35) { return null; }
        $payload = substr($raw, 0, 32);
        return self::checksum($payload, $prefix) === substr($raw, 32) ? [$prefix, $payload] : null;
    }

    /** Shape only: PREFIX then a separator, or the bare form: 59 significant characters, ZBC/ZBQ/ZBS prefix, base32 body. */
    private static function looksZbc(string $a): bool
    {
        if (strlen($a) > 4 && ($a[3] === '_' || $a[3] === '-')) { return true; }
        $n = self::significant($a);
        return strlen($n) === 59 && (str_starts_with($n, 'ZBC') || str_starts_with($n, 'ZBQ') || str_starts_with($n, 'ZBS')) && preg_match('/\\A[A-Z2-7]{56}\\z/', substr($n, 3)) === 1;
    }

    private static function zbcForm(string $a): ParsedAddress
    {
        $d = self::decode($a);
        if ($d === null) { throw new \InvalidArgumentException('invalid ZooBC address checksum'); }
        return new ParsedAddress(['ZBS' => self::DATASET, 'ZBQ' => self::QUANTUM][$d[0]] ?? self::ZOOBC, $d[1], $a);
    }

    private static function hexN(string $s, int $n): bool { return strlen($s) === $n && ctype_xdigit($s); }
    private static function has0x(string $a): bool { return str_starts_with($a, '0x') || str_starts_with($a, '0X'); }

    /** addresses.md 3, step 5: the reading the chain named asks for, or detection. */
    private static function hinted(string $a, ?string $hint): ParsedAddress
    {
        if ($a === '') { throw new \InvalidArgumentException('empty address'); }
        switch ($hint) {
            case 'eth':
                $h = strlen($a) > 2 && self::has0x($a) ? substr($a, 2) : $a;
                if (!self::hexN($h, 40)) { throw new \InvalidArgumentException('not a 20-byte Ethereum address'); }
                return new ParsedAddress(self::ETHEREUM, hex2bin($h), $a);
            case 'sol':
                $d = Encoding::base58Decode($a);
                if ($d === null || strlen($d) !== 32) { throw new \InvalidArgumentException('not a 32-byte Solana address'); }
                return new ParsedAddress(self::SOLANA, $d, $a);
            case 'dot':
                $ss = Encoding::ss58Decode($a);
                if ($ss === null) { throw new \InvalidArgumentException('not a valid SS58 address'); }
                return new ParsedAddress(self::POLKADOT, $ss[1], $a);
            case 'zbc': case 'zbs':
                return self::zbcForm($a);
        }
        // btc, ada, xrp, trx, xtz: detection reads the address; the hint is a check, never a reading
        $p = self::auto($a);
        if ($hint !== null && (self::CHAIN_OF_TYPE[$p->type] ?? '') !== $hint) {
            throw new \InvalidArgumentException('not a ' . self::CHAIN_NAMES[$hint] . ' address: it reads as ' . self::typeName($p->type));
        }
        return $p;
    }

    private static function bech32Bitcoin(string $a): ParsedAddress
    {
        $d = Encoding::segwitDecode($a);
        if ($d === null) { throw new \InvalidArgumentException('invalid Bitcoin bech32 address'); }
        [, $version, $prog] = $d;
        if ($version === 0 && strlen($prog) === 20) { return new ParsedAddress(self::BITCOIN_P2WPKH, $prog, $a); }
        if ($version === 0 && strlen($prog) === 32) { return new ParsedAddress(self::BITCOIN_P2WSH, $prog, $a); }
        if ($version === 1 && strlen($prog) === 32) { return new ParsedAddress(self::BITCOIN_TAPROOT, $prog, $a); }
        throw new \InvalidArgumentException('unsupported Bitcoin witness program');
    }

    private static function base58Bitcoin(string $a): ?ParsedAddress
    {
        $raw = Encoding::base58Decode($a);
        if ($raw !== null && strlen($raw) === 25) {
            $body = Encoding::base58CheckDecode($a);
            if ($body !== null && strlen($body) === 21) {
                if ($body[0] === "\x00") { return new ParsedAddress(self::BITCOIN_P2PKH, substr($body, 1), $a); }
                if ($body[0] === "\x05") { return new ParsedAddress(self::BITCOIN_P2SH, substr($body, 1), $a); }
            }
        }
        return null;
    }

    /** The main network's enterprise address (addr1v...) of a 28-byte payment key hash. */
    public static function cardanoEnterprise(string $keyHash): string { return Encoding::bech32EncodePlain('addr', "\x61" . $keyHash); }

    private static function cardano(string $a): ParsedAddress
    {
        $d = Encoding::bech32DecodePlain($a);
        if ($d === null || $d[0] !== 'addr' || $d[1] === '') { throw new \InvalidArgumentException('invalid Cardano address (a typo or a wrong checksum)'); }
        $raw = $d[1]; $kind = ord($raw[0]) >> 4; $network = ord($raw[0]) & 0x0f;
        if ($network !== 1) { throw new \InvalidArgumentException("a Cardano address of another network than the main network (network id $network)"); }
        if ($kind === 6 && strlen($raw) === 29) { return new ParsedAddress(self::CARDANO, substr($raw, 1, 28), $a); }
        if (($kind === 0 || $kind === 2) && strlen($raw) === 57) {
            // a base address (payment key + stake part) is the account of its payment key, written as its enterprise address
            $shown = self::cardanoEnterprise(substr($raw, 1, 28));
            return new ParsedAddress(self::CARDANO, substr($raw, 1, 28), $shown, "$a is read as the account $shown (the enterprise address of its payment key)");
        }
        throw new \InvalidArgumentException(match (true) {
            $kind === 1 || $kind === 3 => 'a Cardano base address whose payment part is a script: no key signs for it',
            $kind === 4 => 'a Cardano pointer address: give the base (addr1q…) or enterprise (addr1v…) address of the payment key',
            $kind === 5 => 'a Cardano pointer address of a script: no key signs for it',
            $kind === 7 => 'a Cardano enterprise address of a script: no key signs for it',
            $kind === 14 || $kind === 15 => 'a Cardano reward (stake) address: it holds no payment key, so it names no account',
            default => 'invalid Cardano address (a header or a length no Cardano address has)',
        });
    }

    /**
     * Detection (addresses.md 3, step 6). A text that begins like one form's address and is refused as it goes on to the
     * forms below that carry a checksum; the forms without one (Solana, 64 hex) are never tried for such a text.
     */
    private static function auto(string $a): ParsedAddress
    {
        $refusal = [];
        if (strlen($a) === 42 && self::has0x($a) && self::hexN(substr($a, 2), 40)) { return new ParsedAddress(self::ETHEREUM, hex2bin(substr($a, 2)), $a); }
        if (self::looksZbc($a)) { return self::zbcForm($a); }
        $low5 = strtolower(substr($a, 0, 5));
        if (str_starts_with($low5, 'bc1') || str_starts_with($low5, 'tb1') || str_starts_with($low5, 'bcrt1')) {
            try { return self::bech32Bitcoin($a); } catch (\InvalidArgumentException $e) { $refusal[] = $e->getMessage(); }
        }
        if (($a[0] === '1' || $a[0] === '3') && strlen($a) >= 26 && strlen($a) <= 35) {
            $p = self::base58Bitcoin($a);
            if ($p !== null) { return $p; }
        }
        $low = strtolower(substr($a, 0, 11));
        $decided = strlen($a) > 5 && in_array(substr($a, 0, 5), ['addr1', 'ADDR1'], true);
        $cardanoNote = '';
        if (str_starts_with($low, 'addr_test1')) { $cardanoNote = "a Cardano testnet address: the account is the main network's addr1… address of the same key"; }
        elseif (str_starts_with($low, 'stake1') || str_starts_with($low, 'stake_test1')) { $cardanoNote = 'a Cardano reward (stake) address: it holds no payment key, so it names no account'; }
        elseif (!$decided && strlen($a) > 5 && str_starts_with($low, 'addr1')) { $cardanoNote = 'invalid Cardano address (a typo or a wrong checksum)'; }
        if ($decided) {
            try { return self::cardano($a); } catch (\InvalidArgumentException $e) { $refusal[] = $e->getMessage(); }
        }
        if ($a[0] === 'T' && strlen($a) === 34) {
            $body = Encoding::base58CheckDecode($a);
            if ($body !== null && strlen($body) === 21 && $body[0] === "\x41") { return new ParsedAddress(self::TRON, substr($body, 1), $a); }
            $refusal[] = 'invalid Tron address';
        }
        if ($a[0] === 'r' && strlen($a) >= 25 && strlen($a) <= 35) {
            $body = Encoding::base58CheckDecode($a, Encoding::RIPPLE_ALPHABET);
            if ($body !== null && strlen($body) === 21 && $body[0] === "\x00") { return new ParsedAddress(self::RIPPLE, substr($body, 1), $a); }
            $refusal[] = 'invalid Ripple address';
        }
        if (str_starts_with($a, 'tz1')) {
            $body = Encoding::base58CheckDecode($a);
            if ($body !== null && strlen($body) === 23 && substr($body, 0, 3) === "\x06\xa1\x9f") { return new ParsedAddress(self::TEZOS, substr($body, 3), $a); }
            $refusal[] = 'invalid Tezos address';
        }
        $ss = Encoding::ss58Decode($a);
        if ($ss !== null && strlen($ss[1]) === 32) { return new ParsedAddress(self::POLKADOT, $ss[1], $a); }
        if ($refusal === [] && strlen($a) >= 32 && strlen($a) <= 44) {
            $d = Encoding::base58Decode($a);
            if ($d !== null && strlen($d) === 32) {
                $lower = preg_match_all('/[a-z]/', $a); $upper = preg_match_all('/[A-Z]/', $a);
                if (min($lower, $upper) > 1) { return new ParsedAddress(self::SOLANA, $d, $a); }
                $refusal[] = self::ONE_CASE;
            }
        }
        if ($refusal === [] && self::hexN($a, 64)) { return new ParsedAddress(self::ZOOBC, hex2bin($a), $a); }
        if ($refusal !== []) { throw new \InvalidArgumentException(implode('; ', $refusal)); }
        $raw = Encoding::base58Decode($a);
        if ($raw !== null && strlen($raw) > 40 && substr($raw, 0, 3) === "\x82\xd8\x18") {
            throw new \InvalidArgumentException('a Cardano Byron (legacy) address: give the Shelley address (addr1…) of the account');
        }
        if ($cardanoNote !== '') { throw new \InvalidArgumentException($cardanoNote); }
        throw new \InvalidArgumentException('unrecognised address. Supported: ZooBC (ZBC_/ZBQ_/ZBS_), Bitcoin, Ethereum, Solana, Polkadot, Cardano, Ripple, Tron, Tezos. '
            . 'Use --chain to force one.');
    }

    /** Whether 40 hex digits are in mixed case and their EIP-55 checksum does not match. One case only carries no checksum. */
    public static function eip55Fails(string $digits): bool
    {
        if (!(preg_match('/[a-f]/', $digits) && preg_match('/[A-F]/', $digits))) { return false; }
        $h = bin2hex(Encoding::keccak256(strtolower($digits)));
        for ($i = 0; $i < strlen($digits); $i++) {
            $c = $digits[$i];
            if (ctype_alpha($c) && (hexdec($h[$i]) >= 8) !== ($c >= 'A' && $c <= 'F')) { return true; }
        }
        return false;
    }

    /**
     * Read an address as spec/addresses.md section 3 says; $chain names the chain (--chain; a name that is no chain's is no hint).
     * A node's name (ZNK_) reads as the node's own account, type 17: parseAccount() refuses it. What is refused is refused: there
     * is no second reading. Throws \InvalidArgumentException.
     */
    public static function parse(string $text, string $chain = ''): ParsedAddress
    {
        $a = trim($text, " \t\r\n");
        $hint = $chain === '' ? null : (self::CHAINS[strtolower($chain)] ?? null);
        $zoobcHint = $hint === 'zbc' || $hint === 'zbs';
        if (($hint === null || $zoobcHint) && self::looksZbc($a)) {
            $prefix = substr(self::significant($a), 0, 3);
            if ($prefix === 'ZTX') { throw new \InvalidArgumentException('ZTX_ is a transaction id, not an account'); }
            if ($prefix === 'ZBG') { throw new \InvalidArgumentException("ZBG_ is a gateway's machine key, not an account: pay its owner's ZBC_ address"); }
            if ($prefix === 'ZBR') { throw new \InvalidArgumentException("ZBR_ is a relay's machine key, not an account: pay its owner's ZBC_ address"); }
            if (!in_array($prefix, ['ZBC', 'ZBQ', 'ZBS', 'ZNK'], true)) {
                throw new \InvalidArgumentException("the prefix {$prefix}_ names no account (accounts are ZBC_ and ZBQ_, datasets ZBS_, node keys ZNK_)");
            }
            if ($prefix === 'ZNK') {
                $p = self::hinted($a, $hint);
                return $p->type === self::ZOOBC ? new ParsedAddress(self::NODE, $p->payload, $a) : $p;
            }
        }
        if (self::hexN($a, 64)) {
            if ($hint === 'zbc') { return new ParsedAddress(self::ZOOBC, hex2bin($a), $a); }
            if ($hint === null) {
                throw new \InvalidArgumentException('64 hex characters are a key or a hash, not an address: write the ZBC_ form, or say the chain is ZooBC '
                    . 'to pay the account of that key');
            }
        }
        if (($hint === null || $hint === 'eth') && strlen($a) === 42 && self::has0x($a) && self::hexN(substr($a, 2), 40) && self::eip55Fails(substr($a, 2))) {
            throw new \InvalidArgumentException('the Ethereum address is in mixed case, so it carries an EIP-55 checksum, and the checksum does not match: '
                . 'a character is wrong');
        }
        return self::hinted($a, $hint);
    }

    /** Whether a text is a node's name (ZNK_...), in any spelling, also with a wrong checksum. */
    public static function isNodeName(string $text): bool { return str_starts_with(self::significant($text), 'ZNK'); }

    /** Whether typed account bytes are a node's own account (type 17). */
    public static function isNodeAccount(string $account): bool { return substr($account, 0, 4) === "\x11\0\0\0"; }

    /**
     * parse() for text that names an account to pay, to approve or to write into a body: refuses a node's name (ZNK_).
     * parse() reads such a name as the node's own account (type 17), which receives nothing: the chain refuses a transfer
     * to it (spec/node-keys.md 5, addresses.md 3). $role: the parameter it is for; a recipient and an escrow approver are
     * refused in the node's own words. NodeAccountError for a node, \InvalidArgumentException for any other text that is no account.
     */
    public static function parseAccount(string $text, string $chain = '', string $role = ''): ParsedAddress
    {
        if (self::isNodeName($text)) { throw new NodeAccountError(self::ROLES[$role] ?? self::NODE_NAME); }
        $p = self::parse($text, $chain);
        if ($p->type === self::NODE) { throw new NodeAccountError(self::ROLES[$role] ?? self::NODE_NAME); }
        return $p;
    }

    /** A registry key parameter: 64 hex (optionally 0x) or a ZNK_/ZBG_/ZBR_ text address; 32 bytes. An account's address is none. */
    public static function parseKey32(string $text): string
    {
        if (strlen($text) === 66 && $text[3] === '_') {
            $prefix = strtoupper(substr($text, 0, 3));
            if (!in_array($prefix, ['ZNK', 'ZBG', 'ZBR'], true)) {   // an account's address is no registry key
                throw new \InvalidArgumentException('a registry key is a ZNK_, ZBG_ or ZBR_ address or 64 hex characters, not a ' . (preg_match('/\A[A-Z0-9]{3}\z/', $prefix) === 1 ? "{$prefix}_" : 'such') . ' address');
            }
            $d = self::decode($text);
            if ($d === null) { throw new \InvalidArgumentException('invalid address checksum'); }
            return $d[1];
        }
        $h = self::has0x($text) ? substr($text, 2) : $text;
        if (!Encoding::isHex($h, 64)) { throw new \InvalidArgumentException('key must be a 64-hex string or a ZNK_/ZBG_/ZBR_ address'); }
        return hex2bin($h);
    }
}
