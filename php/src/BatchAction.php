<?php
// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
declare(strict_types=1);

namespace Zoobc\Zbc;

/** One line of a batch file: where it stands, the token (0 = ZBC), the recipient's typed account and the amount. */
final class BatchAction
{
    public function __construct(public readonly int $line, public readonly int $token, public readonly string $recipient, public readonly int $amount) {}
}
