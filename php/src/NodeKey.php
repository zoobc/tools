<?php
// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
declare(strict_types=1);

namespace Zoobc\Zbc;

/** A node's public key with its type: $typed is type byte || key. ML-DSA-44 keys are data here (NodeKeys). */
final class NodeKey
{
    public const ED25519 = 1, ML_DSA_44 = 2;
    private const KINDS = [self::ED25519 => ['ed25519', 32], self::ML_DSA_44 => ['ml-dsa-44', 1312]];

    public readonly int $type;
    /** `ed25519` or `ml-dsa-44`. */
    public readonly string $typeName;

    /** Throws \InvalidArgumentException on an unknown type or a length that is not the type's. */
    public function __construct(public readonly string $typed)
    {
        if ($typed === '') { throw new \InvalidArgumentException('empty node key'); }
        $this->type = ord($typed[0]);
        [$word, $length] = self::KINDS[$this->type] ?? throw new \InvalidArgumentException("unknown node key type {$this->type}");
        if (strlen($typed) !== 1 + $length) { throw new \InvalidArgumentException("a node key of type $word has $length bytes, got " . (strlen($typed) - 1)); }
        $this->typeName = $word;
    }
    /** The key without its type byte. */
    public function key(): string { return substr($this->typed, 1); }
    /** SHA3-256('ZBC-NODE-KEY-V1' || typed key): what names the node on the chain. */
    public function hash(): string { return Encoding::sha3('ZBC-NODE-KEY-V1', $this->typed); }
    /** The node's ZNK_ text, over the key hash. */
    public function name(): string { return Address::encode($this->hash(), 'ZNK'); }
    /** The node's own account: type 17 || key hash (36 bytes). It sends duties and receives nothing. */
    public function accountBytes(): string { return Address::typed(Address::NODE, $this->hash()); }
    public function id(): int { return Encoding::readLe64($this->hash(), 0) & PHP_INT_MAX; }
}
