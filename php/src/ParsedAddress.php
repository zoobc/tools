<?php
// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
declare(strict_types=1);

namespace Zoobc\Zbc;

/** An address as the envelope carries it. */
final class ParsedAddress
{
    /** $note: how the text was read, when that is not obvious (a Cardano base address). */
    public function __construct(public readonly int $type, public readonly string $payload, public readonly string $display, public readonly string $note = '') {}
    /** 4-byte type LE then the payload (36 bytes for a ZooBC account). */
    public function bytes(): string { return Address::typed($this->type, $this->payload); }
    /** The recipient_type the tools print: the account type's name. */
    public function typeName(): string { return Address::typeName($this->type); }
}
