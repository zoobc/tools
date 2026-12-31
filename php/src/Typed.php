<?php
// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
declare(strict_types=1);

namespace Zoobc\Zbc;

/**
 * What was typed for this run and may be a key (spec/cli-contract.md 4): the command line, the text of --json-input, each line
 * of a batch file, the values of the environment the tool reads. A typed value may be a key in two ways: 48 or more hex
 * characters in a row, wherever they stand; or a whole value of 60 to 130 bytes that is hex but for one or two of them, a key
 * with a slip or with its 0x. No error and no progress line repeats such a value: it may be a key given one place too far, and
 * whoever runs a tool as a child process logs its error. A hash the tool or a node names stays as it is.
 */
final class Typed
{
    public const HEX_RUN = 48;
    /** What an option or a JSON text puts around a value. */
    private const MARKS = "\"'=:,;/@?&()[]{}<>|";
    /** @var string[] runs of hex characters, lower case */
    private static array $runs = [];
    /** @var string[] whole values that are hex but for one or two characters, lower case */
    private static array $whole = [];

    /** A whole value of 60 to 130 bytes of which one or two are no hex character. */
    public static function hexButForTwo(string $value): bool
    {
        $n = strlen($value);
        if ($n < 60 || $n > 130) { return false; }
        $other = $n - (int) preg_match_all('/[0-9a-fA-F]/', $value);
        return $other >= 1 && $other <= 2;
    }

    /** One of the two limits holds for this value. */
    public static function mayBeAKey(string $value): bool
    {
        return preg_match('/[0-9a-fA-F]{' . self::HEX_RUN . ',}/', $value) === 1 || self::hexButForTwo($value);
    }

    private static function noteWhole(string $part): void
    {
        if (self::hexButForTwo($part)) { self::$whole[] = strtolower($part); }
    }

    public static function note(string ...$texts): void
    {
        foreach ($texts as $text) {
            if (preg_match_all('/[0-9a-fA-F]{' . self::HEX_RUN . ',}/', $text, $m)) {
                foreach ($m[0] as $run) { self::$runs[] = strtolower($run); }
            }
            // the value as a whole, without the dashes of an option's name, and each part of it between the marks: once with white
            // space as a mark too, once without (a key pasted as a wrapped line is one part)
            self::noteWhole($text);
            if (str_starts_with($text, '-') && ltrim($text, '-') !== '') { self::noteWhole(ltrim($text, '-')); }
            foreach ([self::MARKS . " \t\r\n", self::MARKS] as $marks) {
                $parts = preg_split('/[' . preg_quote($marks, '/') . ']/', $text);
                if (is_array($parts) && count($parts) > 1) { foreach ($parts as $part) { self::noteWhole($part); } }
            }
        }
    }

    public static function forget(): void { self::$runs = []; self::$whole = []; }

    /**
     * $text with every typed value that may be a key named, not shown: a whole value that is hex but for one or two characters,
     * and every run of 48 or more hex characters that was typed (or holds, or is held by, one that was).
     */
    public static function without(string $text): string
    {
        if (self::$runs === [] && self::$whole === []) { return $text; }
        foreach (self::$whole as $whole) {
            $text = str_ireplace($whole, '<' . strlen($whole) . ' characters, not repeated: they may be a key>', $text);
        }
        $runs = self::$runs;
        return (string) preg_replace_callback('/[0-9a-fA-F]{' . self::HEX_RUN . ',}/', function (array $m) use ($runs): string {
            $run = strtolower($m[0]);
            foreach ($runs as $typed) {
                if (str_contains($typed, $run) || str_contains($run, $typed)) { return '<' . strlen($run) . ' hex characters, not repeated: they may be a key>'; }
            }
            return $m[0];
        }, $text);
    }
}
