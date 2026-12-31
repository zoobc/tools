<?php
// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
declare(strict_types=1);

namespace Zoobc\Zbc;

/** One transaction's parts. $fee: what is paid when the caller gave no fee; null = the default fee. */
final class Built
{
    /** $feeTimes: the default fee is paid so many times (one per line, payment or voucher). */
    public function __construct(public int $type, public string $recipient, public string $body, public array $extra = [], public ?Escrow $escrow = null,
                                public ?int $fee = null, public int $feeTimes = 1) {}
}
