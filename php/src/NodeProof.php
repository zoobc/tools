<?php
// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
declare(strict_types=1);

namespace Zoobc\Zbc;

/**
 * A proof line read (spec/node-keys.md 8): the node's typed key and the proof of ownership it made. Nothing secret.
 * The line is what a node's installer writes; it lets an account register, update, claim or re-key a node whose key
 * this library cannot sign with (ML-DSA-44), or whose key never leaves the node.
 */
final class NodeProof
{
    public const WORD = 'ZBCNODE1:';
    /** How many blocks a proof of ownership stays good after the block it names. */
    public const LIFE_BLOCKS = 720;
    /** The length of a typed signature of a key type, its type byte included. */
    private const SIGNATURE = [NodeKey::ED25519 => 65, NodeKey::ML_DSA_44 => 2421];

    /** $signature is typed: its type byte first. */
    public function __construct(public readonly NodeKey $key, public readonly string $message, public readonly string $signature, public readonly int $blockHeight) {}

    /** What a body carries: message || typed signature. */
    public function proof(): string { return $this->message . $this->signature; }

    /** Whether check() verifies the signature: an Ed25519 one. An ML-DSA-44 one is for the C++ tools and the chain. */
    public function verifiedHere(): bool { return $this->key->type === NodeKey::ED25519; }
    /** Whether a text is meant as a proof line, well written or not. */
    public static function isText(string $text): bool { return str_starts_with(trim($text, " \t\n\r\x0b\x0c"), self::WORD); }

    /** The proof line of a typed key and its proof of ownership (message || typed signature). */
    public static function write(NodeKey $key, string $proof): string
    {
        $b = $key->typed . $proof;
        return self::WORD . base64_encode($b . substr(Encoding::sha3($b), 0, 4));
    }

    /** Reads a proof line; throws \InvalidArgumentException. The signature inside is not checked here: check() does that. */
    public static function read(string $line): self
    {
        $damaged = "the node's proof is damaged: copy the whole line again";
        $text = trim($line, " \t\n\r\x0b\x0c");
        if (!str_starts_with($text, self::WORD)) { throw new \InvalidArgumentException("this is not a node's proof: it begins with " . self::WORD); }
        $body = substr($text, strlen(self::WORD));
        $all = strlen($body) % 4 === 0 && preg_match('/^[A-Za-z0-9+\/]*={0,2}$/D', $body) === 1 ? base64_decode($body, true) : false;
        if ($all === false || strlen($all) < 5 || base64_encode($all) !== $body) { throw new \InvalidArgumentException($damaged); }
        $b = substr($all, 0, -4);
        if (substr(Encoding::sha3($b), 0, 4) !== substr($all, -4)) { throw new \InvalidArgumentException($damaged); }
        $sigSize = self::SIGNATURE[ord($b[0])] ?? throw new \InvalidArgumentException("the node's proof names a key type this program does not know");
        $keySize = 1 + (ord($b[0]) === NodeKey::ED25519 ? 32 : 1312);
        if (strlen($b) <= $keySize + $sigSize) { throw new \InvalidArgumentException("the node's proof is too short for its key type"); }
        $message = substr($b, $keySize, strlen($b) - $keySize - $sigSize);
        $height = strlen($message) >= 4 ? unpack('V', substr($message, -4))[1] : 0;
        return new self(new NodeKey(substr($b, 0, $keySize)), $message, substr($b, -$sigSize), $height);
    }

    /**
     * Refuse a proof that is not good for $account, the typed account that signs the transaction. Usage error: made for
     * another account, or too old for a chain at $tipHeight (null = not asked). Exit 10: the signature is not the key's.
     * An ML-DSA-44 signature is not verified here (this library does not hold that algorithm): the chain judges it.
     */
    public function check(string $account, ?int $tipHeight = null): void
    {
        if (strlen($this->message) !== strlen($account) + 36 || !str_starts_with($this->message, $account)) {
            throw ToolError::usage('this proof was made for another account than the one that signs here: make it again on the node for this account');
        }
        $good = ord($this->signature[0]) === $this->key->type;
        if ($good && $this->key->type === NodeKey::ED25519) {
            $good = KeyPair::verify(NodeKeys::OWNER_DOMAIN . "\0" . $this->message, substr($this->signature, 1), $this->key->key());
        }
        if (!$good) { throw new ToolError(ExitCode::VERIFY_FAILED, "the proof's signature is not the node key's: make it again on the node"); }
        if ($tipHeight !== null && $tipHeight + 1 > $this->blockHeight + self::LIFE_BLOCKS) {
            throw ToolError::usage("this proof names block {$this->blockHeight} and the chain is at $tipHeight: it is too old (" . self::LIFE_BLOCKS . ' blocks at most); make it again on the node');
        }
    }
}
