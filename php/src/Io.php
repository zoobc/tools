<?php
// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
declare(strict_types=1);

namespace Zoobc\Zbc;

/** Where a run reads and writes; tests pass buffers, bin/zbc-cli the real streams. */
final class Io
{
    /**
     * $stdin: all of standard input that was not read yet. $prompt: at a terminal, asks one line ($secret: without showing
     * what is typed, and null when the terminal's echo cannot be switched off: nothing was read then); null = lines come from $stdin.
     * @param callable(): string $stdin  @param callable(string): void $stdout  @param callable(string): void $stderr
     * @param callable(string): ?string $env  @param null|callable(string, bool): ?string $prompt
     */
    public function __construct(public $stdin, public $stdout, public $stderr, public $env, public bool $isTty, public $prompt = null) {}
}
