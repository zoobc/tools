<?php
// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
declare(strict_types=1);

namespace Zoobc\Zbc;

/**
 * JSON as a node writes it and as the tools print it. An object is a \stdClass (so that {} and [] stay what they were), a list a
 * PHP list, a whole number an int, and one that fits no 64 signed bits a BigNumber with its digits: PHP's own reader would make
 * it a float and lose them. A number written with a fraction or an exponent is a float, whatever its value.
 * JSON is RFC 8259: NaN, Infinity, bytes that are no UTF-8 and half of a surrogate pair make the whole text no JSON (spec/api.md 1).
 */
final class Json
{
    /** [true, the value] or [false, null] when the text is no JSON. */
    public static function decode(string $text): array
    {
        $a = json_decode($text, false, 512, JSON_BIGINT_AS_STRING);
        if (json_last_error() !== JSON_ERROR_NONE) { return [false, null]; }
        if (preg_match('/[0-9]{19}/', $text) === 1) {   // a number of 19 digits or more may fit no integer: find it by reading twice
            $b = json_decode($text, false, 512);
            if (json_last_error() === JSON_ERROR_NONE) { $a = self::big($a, $b); }
        }
        return [true, $a];
    }

    /** $a was read with big integers as texts, $b with them as floats: where the two differ so, the value is a big integer. */
    private static function big(mixed $a, mixed $b): mixed
    {
        if (is_string($a) && is_float($b)) { return new BigNumber($a); }
        if (is_array($a) && is_array($b)) {
            foreach ($a as $i => $x) { $a[$i] = self::big($x, $b[$i] ?? null); }
        } elseif ($a instanceof \stdClass && $b instanceof \stdClass) {
            foreach (get_object_vars($a) as $k => $x) { $a->{$k} = self::big($x, $b->{$k} ?? null); }
        }
        return $a;
    }

    /** A value as JSON text ($pretty: indented by two spaces, as the tools print an answer); bytes that are no UTF-8 are replaced, never an error. */
    public static function encode(mixed $value, bool $pretty = false): string
    {
        $flags = JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRESERVE_ZERO_FRACTION | JSON_INVALID_UTF8_SUBSTITUTE | ($pretty ? JSON_PRETTY_PRINT : 0);
        $text = json_encode($value, $flags);
        if ($text === false) { $text = json_encode($value, $flags | JSON_PARTIAL_OUTPUT_ON_ERROR) ?: 'null'; }
        if ($pretty) {   // PHP indents by four; a text of JSON holds no line end, so every line start is indentation
            $text = (string) preg_replace_callback('/^ +/m', fn(array $m): string => str_repeat(' ', intdiv(strlen($m[0]), 2)), $text);
        }
        return str_contains($text, BigNumber::mark()) ? (string) preg_replace('/"' . preg_quote(BigNumber::mark(), '/') . '(-?[0-9]+)"/', '$1', $text) : $text;
    }

    /** A value on one line, with a space after each comma and colon and everything outside ASCII escaped: how a sentence quotes JSON. */
    public static function line(mixed $v): string
    {
        if ($v instanceof BigNumber) { return $v->digits; }
        if ($v instanceof \stdClass || (is_array($v) && !array_is_list($v))) {
            $parts = [];
            foreach ((array) $v as $k => $x) { $parts[] = self::line((string) $k) . ': ' . self::line($x); }
            return '{' . implode(', ', $parts) . '}';
        }
        if (is_array($v)) { return '[' . implode(', ', array_map([self::class, 'line'], $v)) . ']'; }
        $text = json_encode($v, JSON_UNESCAPED_SLASHES | JSON_PRESERVE_ZERO_FRACTION | JSON_INVALID_UTF8_SUBSTITUTE);
        return $text === false ? 'null' : $text;
    }

    /** A value as a refusal names it: its kind, or how it is written. */
    public static function named(mixed $v): string
    {
        return $v instanceof \stdClass ? 'an object' : (is_array($v) ? 'a list' : (is_string($v) ? 'a text' : self::line($v)));
    }

    /** A member of a JSON object; $default when $v is no object or has no such member. */
    public static function get(mixed $v, string $key, mixed $default = null): mixed
    {
        return $v instanceof \stdClass && property_exists($v, $key) ? $v->{$key} : $default;
    }

    public static function has(mixed $v, string $key): bool { return $v instanceof \stdClass && property_exists($v, $key); }

    /** Whether a value is a whole number as JSON has it: an integer, of any size, and no true or false. */
    public static function isWhole(mixed $v): bool { return is_int($v) || $v instanceof BigNumber; }

    /** The digits of a whole number, or null when the value is none. */
    public static function digits(mixed $v): ?string { return is_int($v) ? (string) $v : ($v instanceof BigNumber ? $v->digits : null); }

    /** A whole number given by its digits (a minus allowed) as a value to print: an int when it fits one. */
    public static function number(string $digits): int|BigNumber
    {
        $negative = str_starts_with($digits, '-');
        $d = ltrim(ltrim($digits, '-'), '0');
        if ($d === '') { return 0; }
        $d = ($negative ? '-' : '') . $d;
        return (string) (int) $d === $d ? (int) $d : new BigNumber($d);
    }

    /** Compare two whole numbers written in digits (a minus allowed): -1, 0 or 1. */
    public static function compare(string $a, string $b): int
    {
        $na = str_starts_with($a, '-'); $nb = str_starts_with($b, '-');
        $a = ltrim(ltrim($a, '-'), '0'); $b = ltrim(ltrim($b, '-'), '0');
        if ($a === '') { $na = false; }
        if ($b === '') { $nb = false; }
        if ($na !== $nb) { return $na ? -1 : 1; }
        $c = strlen($a) <=> strlen($b) ?: strcmp($a, $b) <=> 0;
        return $na ? -$c : $c;
    }

    /** A JSON value as the text a sentence holds: a text as it is, a number in its digits, anything else on one line. */
    public static function str(mixed $v): string
    {
        if (is_string($v)) { return $v; }
        if (is_bool($v)) { return $v ? 'True' : 'False'; }
        if ($v === null) { return 'None'; }
        return is_int($v) || $v instanceof BigNumber ? (string) $v : self::line($v);
    }

    /** The sum of whole numbers that are not negative, as a value to print: an int while it fits one. */
    public static function sum(array $numbers): int|BigNumber
    {
        $digits = '0';
        foreach ($numbers as $n) {
            $carry = 0; $out = '';
            $a = strrev($digits); $b = strrev((string) $n);
            for ($i = 0; $i < max(strlen($a), strlen($b)) || $carry; $i++) {
                $d = (int) ($a[$i] ?? 0) + (int) ($b[$i] ?? 0) + $carry;
                $out .= $d % 10; $carry = intdiv($d, 10);
            }
            $digits = strrev($out);
        }
        return self::number($digits);
    }

    /** What an `if` of a script language takes as true: not null, false, 0, an empty text, list or object. */
    public static function truthy(mixed $v): bool
    {
        if ($v instanceof \stdClass) { return get_object_vars($v) !== []; }
        return !in_array($v, [null, false, 0, 0.0, '', []], true);
    }

    /** A copy of a JSON value read as PHP arrays (objects with string keys): for a table of this library, never for a node's answer. */
    public static function objects(mixed $v): mixed
    {
        if (is_array($v)) {
            $out = array_map([self::class, 'objects'], $v);
            return array_is_list($v) ? $out : (object) $out;
        }
        return $v;
    }
}
