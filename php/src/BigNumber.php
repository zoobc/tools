<?php
// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
declare(strict_types=1);

namespace Zoobc\Zbc;

/** A JSON integer that fits no PHP integer (below -2^63 or above 2^63 - 1), kept as its digits. Json reads and writes it as a number. */
final class BigNumber implements \JsonSerializable
{
    /** @var string what stands around the digits while json_encode runs: no text of a node holds it */
    private static string $mark = '';

    /** $digits: the number as it is written, a minus first when it is below 0. */
    public function __construct(public readonly string $digits) {}

    public static function mark(): string
    {
        if (self::$mark === '') { self::$mark = 'zbc-number-' . bin2hex(random_bytes(12)) . ':'; }
        return self::$mark;
    }
    public function jsonSerialize(): string { return self::mark() . $this->digits; }
    public function __toString(): string { return $this->digits; }
}
