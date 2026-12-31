<?php
// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
declare(strict_types=1);

namespace Zoobc\Zbc;

/** The descriptions of spec/transactions and spec/helpers.json, embedded by bin/gen-commands.php into commands_gen.php. */
final class Spec
{
    private static ?array $commands = null;
    private static ?array $byName = null;
    private static ?array $helpers = null;

    private static function load(): void
    {
        if (self::$commands !== null) { return; }
        $all = require __DIR__ . '/commands_gen.php';
        self::$commands = $all['commands'];
        self::$byName = array_column(self::$commands, null, 'command');
        self::$helpers = array_column($all['helpers'], null, 'command');
    }

    /** @return array<int, array> every transaction description, in command order */
    public static function commands(): array { self::load(); return self::$commands; }

    public static function command(string $name): ?array { self::load(); return self::$byName[$name] ?? null; }

    /** @return array<string, array> the commands that send no transaction (spec/helpers.json), by name */
    public static function helpers(): array { self::load(); return self::$helpers; }

    public static function helper(string $name): ?array { self::load(); return self::$helpers[$name] ?? null; }
}
