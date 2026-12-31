<?php
// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
declare(strict_types=1);

namespace Zoobc\Zbc;

/**
 * A line asked at a terminal (spec/cli-contract.md 1: a private key is read there without echo). Nothing here needs an
 * extension: whether a stream is a terminal is PHP's own stream_isatty, and the echo is switched off by stty, when this PHP
 * may run a command. Where it may not, a secret is not read at all: a key is never typed onto a screen that shows it. A run
 * that is interrupted while a secret is typed leaves the terminal showing what is typed again.
 */
final class Terminal
{
    /** Whether the stream is a terminal. */
    public static function isTty($stream): bool { return @stream_isatty($stream); }

    /**
     * What runs a shell command and returns its output, or null when this PHP runs none (shell_exec is switched off by
     * disable_functions on many installations).
     * @return null|callable(string): ?string
     */
    public static function shell(): ?callable
    {
        if (DIRECTORY_SEPARATOR !== '/' || !function_exists('shell_exec')) { return null; }
        return static function (string $command): ?string { $out = @shell_exec($command); return is_string($out) ? $out : null; };
    }

    /**
     * The one command of the shell that reads a secret: it switches the echo off, writes the prompt to standard error, reads a
     * line and prints it behind "read:". Its traps set the terminal back when it ends and when the run is interrupted while
     * the line is typed (Ctrl-C reaches the shell as it reaches PHP, and PHP ends without running anything). The line passes
     * through a pipe only: `read` and `printf` are the shell's own, so the secret stands on no command line.
     */
    public static function secretCommand(string $settings, string $prompt): string
    {
        return "trap 'stty $settings 2>/dev/null' EXIT; trap 'exit 130' INT TERM HUP; stty -echo 2>/dev/null || exit 1; "
            . 'printf %s ' . escapeshellarg($prompt) . ' >&2; IFS= read -r line; printf \'read:%s\' "$line"; echo >&2';
    }

    /**
     * Ask one line: the prompt on $err, the line from $in. A secret is read by the shell from the terminal that standard input
     * is, only after its echo is off, and the terminal is set back afterwards, also when the run is interrupted there.
     * null: the echo could not be switched off, and nothing was asked or read.
     * @param resource $in  @param resource $err  @param null|callable(string): ?string $shell
     */
    public static function ask(string $prompt, bool $secret, $in, $err, ?callable $shell): ?string
    {
        if (!$secret) { fwrite($err, $prompt); return (string) fgets($in); }
        if ($shell === null) { return null; }
        $before = trim((string) $shell('stty -g 2>/dev/null'));   // the terminal's settings, to set them back
        if (preg_match('/\A[0-9A-Za-z:=,.-]+\z/', $before) !== 1) { return null; }
        $out = (string) $shell(self::secretCommand($before, $prompt));
        return str_starts_with($out, 'read:') ? substr($out, 5) : null;
    }
}
