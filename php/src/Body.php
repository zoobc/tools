<?php
// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
declare(strict_types=1);

namespace Zoobc\Zbc;

/** Parameter validation and the generic body serialiser driven by spec/transactions (encodings of index.json). */
final class Body
{
    // Split policy (type 54): shares are basis points, 1 = 0.01%. Integer arithmetic only — never a
    // float — so 29.5 is exactly 2950 here, in every other port, and in the C++ reference.
    public const SPLIT_POLICY_MAX_RECIPIENTS = 10;
    public const SPLIT_POLICY_SCALE = 10000;
    private const LIMITS = ['int64' => ['-9223372036854775808', '9223372036854775807'], 'uint64' => ['0', '18446744073709551615'],
        'uint32' => ['0', '4294967295'], 'uint8' => ['0', '255']];

    /** A refused value as an error text repeats it: never one that may be a private key given in the wrong place. */
    public static function shown(string $value): string
    {
        return Typed::mayBeAKey($value) ? 'a text that may be a private key (not repeated here)' : "\"$value\"";
    }

    /**
     * A whole number as it is written (spec/cli-contract.md 7): the digits 0 to 9 and nothing else, $minus: with a minus in
     * front or without. No plus sign, no space or line end before or after, no digit of another script: a pattern's \d may
     * take those digits and its $ stands before a last line end too.
     */
    public static function digitsOnly(string $text, bool $minus = false): bool
    {
        return preg_match($minus ? '/\A-?[0-9]+\z/' : '/\A[0-9]+\z/', $text) === 1;
    }

    /** A number in digits that fits 64 bits as PHP's integer: one above 2^63 - 1 as the same 8 bytes (two's complement). */
    public static function wrap(string $digits): int
    {
        if (Json::compare($digits, '9223372036854775807') <= 0) { return (int) $digits; }
        // digits - 2^63, which fits, then the top bit
        $a = str_pad(ltrim($digits, '0'), 20, '0', STR_PAD_LEFT); $b = '09223372036854775808';
        $out = ''; $borrow = 0;
        for ($i = 19; $i >= 0; $i--) {
            $d = (int) $a[$i] - (int) $b[$i] - $borrow;
            $borrow = $d < 0 ? 1 : 0;
            $out = ($d < 0 ? $d + 10 : $d) . $out;
        }
        return (int) $out + PHP_INT_MIN;
    }

    /**
     * A whole number of a kind (int64, uint64, uint32, uint8), or a usage error. A uint64 above 2^63 - 1 comes as the integer
     * with the same 8 bytes: Encoding::le64 writes it right.
     */
    public static function parseInteger(string $value, string $kind, string $name): int
    {
        if (!self::digitsOnly($value, true)) { throw ToolError::usage("$name must be a whole number, got " . self::shown($value)); }
        if ($value[0] === '-' && in_array($kind, ['uint64', 'uint32', 'uint8'], true)) {   // the minus, not the value: -0 too; before the range, which would say less
            throw ToolError::usage("$name must not be negative, got: $value");
        }
        [$lo, $hi] = self::LIMITS[$kind] ?? self::LIMITS['int64'];
        if (Json::compare($value, $lo) < 0 || Json::compare($value, $hi) > 0) { throw ToolError::usage("$name is out of range for $kind"); }
        return $value[0] === '-' ? (int) $value : self::wrap($value);
    }

    public static function percentToBasisPoints(string $pct, string $src = 'share'): int
    {
        $dot = strpos($pct, '.');
        $intPart = $dot === false ? $pct : substr($pct, 0, $dot);
        $frac = $dot === false ? '' : substr($pct, $dot + 1);
        if (strlen($frac) > 2) { throw ToolError::usage("$src: share " . self::shown($pct) . ' takes at most two decimals'); }
        $digits = ($intPart === '' ? '0' : $intPart) . str_pad($frac, 2, '0');
        if (!self::digitsOnly($digits)) { throw ToolError::usage("$src: share " . self::shown($pct) . ' is not a number'); }
        if (Json::compare($digits, '1') < 0 || Json::compare($digits, (string) self::SPLIT_POLICY_SCALE) > 0) {
            throw ToolError::usage("$src: share " . self::shown($pct) . ' must be between 0.01 and 100');
        }
        return (int) $digits;
    }

    /** The entries of a list written with commas. A line end is no space of a list: the entry is refused with it. */
    public static function splitList(string $s): array
    {
        return array_values(array_filter(array_map(fn(string $x): string => trim($x, " \t"), explode(',', $s)), fn(string $x): bool => $x !== ''));
    }

    /** Check one value against its parameter kind; returns the value to keep. */
    public static function validateParam(array $p, string $value): string
    {
        $kind = $p['kind']; $name = $p['name']; $list = !empty($p['list']);
        // the bounds of the description are data (transactions/README.md): a text's length in bytes, before its kind is looked at
        $size = strlen($value);
        if ($size < ($p['min_bytes'] ?? 0)) { throw ToolError::usage($size === 0 ? "$name must not be empty" : "$name must be at least {$p['min_bytes']} bytes long"); }
        if (isset($p['max_bytes']) && $size > $p['max_bytes']) { throw ToolError::usage("$name must be at most {$p['max_bytes']} bytes long, got $size"); }
        switch ($kind) {
            case 'privkey':
                $keys = $list ? self::splitList($value) : [$value];
                if ($keys === [] || array_filter($keys, fn($k) => !Encoding::isHex($k, 64)) !== []) {
                    throw ToolError::usage($name . ' ' . ($list ? 'must be private keys of 64 hex characters, comma separated' : 'must be 64 hex characters (a 32-byte private key)'));
                }
                break;
            case 'address':
                try { $account = Address::parseAccount($value, '', $name); }
                catch (NodeAccountError $e) { throw ToolError::usage($e->getMessage()); }
                catch (\InvalidArgumentException $e) { throw ToolError::usage("invalid $name: {$e->getMessage()}"); }
                if (!empty($p['zbc_only']) && substr($account->bytes(), 0, 4) !== "\0\0\0\0") { throw ToolError::usage("invalid $name: a ZooBC account (ZBC_...) is needed here"); }
                break;
            case 'address_list':
                foreach (self::splitList($value) as $a) {
                    try { Address::parseAccount($a); } catch (\InvalidArgumentException $e) { throw ToolError::usage("invalid $name entry $a: {$e->getMessage()}"); }
                }
                break;
            case 'split_list':   // the shares are read when the body is built; a node's name is refused here
                foreach (self::splitList($value) as $it) {
                    if (Address::isNodeName($it)) { throw ToolError::usage("invalid $name entry $it: " . Address::NODE_NAME); }
                }
                break;
            case 'key':
                try { Address::parseKey32($value); } catch (\InvalidArgumentException $e) { throw ToolError::usage("invalid $name: {$e->getMessage()}"); }
                break;
            case 'int64': case 'uint64': case 'uint32': case 'uint8':
                self::parseInteger($value, $kind, $name);
                // No number is negative (cli-contract.md 7): the minus is refused, so -0 too. An id may have one: 8 bytes of a hash
                // read with a sign, kind int64 and no `min`.
                if ($value[0] === '-' && ($kind !== 'int64' || ($p['min'] ?? -1) >= 0)) { throw ToolError::usage("$name must not be negative, got: $value"); }
                if ((isset($p['min']) && Json::compare($value, (string) $p['min']) < 0) || (isset($p['max']) && Json::compare($value, (string) $p['max']) > 0)) {
                    throw ToolError::usage(!isset($p['max']) ? "$name must be at least {$p['min']}" : "$name must be between " . ($p['min'] ?? 0) . " and {$p['max']}");
                }
                if (!empty($p['not_zero']) && Json::compare($value, '0') === 0) { throw ToolError::usage("$name must not be 0"); }
                return $value;
            case 'hex32':
                if (!Encoding::isHex($value, 64)) { throw ToolError::usage("$name must be 64 hex characters (32 bytes)"); }
                break;
            case 'hexbytes':
                if (!Encoding::isHex($value)) { throw ToolError::usage("$name must be hex"); }
                break;
        }
        return $value;
    }

    private static function holds(string $when, array $params): bool
    {
        if (!preg_match("/\\A(\\w+) != (0|'')\\z/", $when, $m)) { throw new \InvalidArgumentException("unsupported condition $when"); }
        $v = $params[$m[1]] ?? '';
        return $m[2] === '0' ? ($v !== '' && Json::compare($v, '0') !== 0) : $v !== '';
    }

    private static function hex(string $v): string
    {
        if (!Encoding::isHex($v)) { throw new \InvalidArgumentException('non-hexadecimal number found'); }
        return (string) hex2bin($v);
    }

    /** Serialise one body field. */
    public static function encodeField(array $f, array $params, BodyContext $ctx): string
    {
        if (isset($ctx->computed[$f['name']])) { return $ctx->computed[$f['name']]; }
        $src = $f['from'] ?? ''; $name = $f['name'];
        $value = $params[$src] ?? '';
        if (isset($f['when_zero']) && ($value === '' || $value[0] === '-' || Json::compare($value, '0') <= 0)) { $value = $params[$f['when_zero']] ?? '0'; }
        switch ($f['encoding']) {
            case 'u8': return chr(self::parseInteger($value, 'uint8', $name));
            case 'u16le':
                $n = self::parseInteger($value, 'uint32', $name);
                if ($n > 0xffff) { throw ToolError::usage("$name must be between 0 and 65535"); }   // refused, never cut
                return Encoding::le16($n);
            case 'u32le': return Encoding::le32(self::parseInteger($value, 'uint32', $name));
            case 'u64le': return Encoding::le64(self::parseInteger($value, 'int64', $name));
            case 'hex':
                $b = self::hex($value);
                if (isset($f['size']) && strlen($b) !== $f['size']) { throw ToolError::usage("$src must be {$f['size']} bytes (" . (2 * $f['size']) . ' hex)'); }
                return $b;
            case 'hex16': return Encoding::len16(self::hex($value), $src);
            case 'bytes32': $b = $ctx->files[$src] ?? self::hex($value); return Encoding::le32(strlen($b)) . $b;
            case 'str8': return Encoding::len8($value, $src);
            case 'str16': return Encoding::len16($value, $src);
            case 'str32': return Encoding::le32(strlen($value)) . $value;
            case 'address': return Address::parseAccount($value, '', $src)->bytes();
            case 'address32': $a = Address::parseAccount($value, '', $src)->bytes(); return Encoding::le32(strlen($a)) . $a;
            case 'address8': return Encoding::len8(Address::parseAccount($value, '', $src)->bytes());
            case 'address_list': return implode('', array_map(fn($a) => Address::parseAccount($a)->bytes(), self::splitList($value)));
            case 'address_list8':
                $items = self::splitList($value);
                if (count($items) > 255) { throw ToolError::usage("$src: at most 255 entries"); }
                return chr(count($items)) . implode('', array_map(fn($a) => Address::parseAccount($a)->bytes(), $items));
            case 'split_list8':
                $items = self::splitList($value);
                if (count($items) === 1 && in_array($items[0], ['clear', 'none'], true)) { $items = []; }
                if (count($items) > self::SPLIT_POLICY_MAX_RECIPIENTS) { throw ToolError::usage("$src: at most " . self::SPLIT_POLICY_MAX_RECIPIENTS . ' recipients'); }
                $out = chr(count($items)); $total = 0;
                foreach ($items as $it) {
                    $eq = strpos($it, '=');
                    if ($eq === false) { throw ToolError::usage("$src: " . self::shown($it) . ' is not ADDRESS=PERCENT'); }
                    $bp = self::percentToBasisPoints(trim(substr($it, $eq + 1), " \t"), $src);
                    $total += $bp;
                    $a = Address::parseAccount(trim(substr($it, 0, $eq), " \t"))->bytes();
                    $out .= Encoding::len8($a) . Encoding::le16($bp);
                }
                if ($total > self::SPLIT_POLICY_SCALE) { throw ToolError::usage("$src: shares add up to more than 100%"); }
                return $out;
            case 'sender_address': return ($ctx->sender ?? throw new \InvalidArgumentException('no sender'))->accountBytes();
            case 'pubkey_of_key':
                if (!Encoding::isHex($value, 64)) { throw ToolError::usage("$src must be 64 hex characters (a 32-byte private key)"); }
                return KeyPair::fromHex($value)->publicKey;
            case 'key32': return Address::parseKey32($value);
            case 'literal': return self::hex($f['value'] ?? '');
            case 'custom': throw new \InvalidArgumentException("field $name needs a custom hook");
        }
        throw new \InvalidArgumentException("unknown encoding {$f['encoding']}");
    }

    /** The whole body of a non-custom transaction; $ctx->computed carries what custom hooks produced. */
    public static function build(array $def, array $params, BodyContext $ctx): string
    {
        $out = '';
        foreach ($def['body'] as $f) {
            if (isset($f['when']) && !self::holds($f['when'], $params)) { continue; }
            $out .= self::encodeField($f, $params, $ctx);
        }
        return $out;
    }
}
