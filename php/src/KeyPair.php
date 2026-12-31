<?php
// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
declare(strict_types=1);

namespace Zoobc\Zbc;

/** A 32-byte seed with its public key (spec/signing.md section 1). Ed25519 comes from ext-sodium. */
final class KeyPair
{
    public readonly string $seed;
    public readonly string $publicKey;
    private readonly string $secret;

    /** $typedNode: the pair is a node on a chain with typed node keys (NodeKeys::keyPair); its account and signatures are the node's own. */
    public function __construct(string $seed, public readonly bool $typedNode = false)
    {
        if (strlen($seed) !== 32) { throw new \InvalidArgumentException('Private key must be 64 hex characters (32 bytes)'); }
        $kp = sodium_crypto_sign_seed_keypair($seed);
        $this->seed = $seed;
        $this->publicKey = sodium_crypto_sign_publickey($kp);
        $this->secret = sodium_crypto_sign_secretkey($kp);
    }
    public static function fromHex(string $seedHex): self
    {
        if (!Encoding::isHex($seedHex, 64)) { throw new \InvalidArgumentException('Private key must be 64 hex characters (32 bytes)'); }
        return new self(hex2bin($seedHex));
    }
    public static function random(): self { return new self(random_bytes(32)); }

    /** The typed key of a pair made by NodeKeys::keyPair; null for an ordinary key pair. */
    public function nodeKey(): ?NodeKey { return $this->typedNode ? new NodeKey(chr(NodeKey::ED25519) . $this->publicKey) : null; }
    /** The ZBC_ form of the public key; for a node's typed key, its name. */
    public function address(): string { return $this->nodeKey()?->name() ?? Address::encode($this->publicKey, 'ZBC'); }
    /** The ZNK_ form of the same key; for a node's typed key, its name. */
    public function nodeAddress(): string { return $this->nodeKey()?->name() ?? Address::encode($this->publicKey, 'ZNK'); }
    /** 36-byte typed account address: 00000000 || public key; for a node's typed key, the node's own account. */
    public function accountBytes(): string { return $this->nodeKey()?->accountBytes() ?? Address::typed(Address::ZOOBC, $this->publicKey); }
    /** Detached Ed25519 signature (64 bytes). */
    public function sign(string $message): string { return sodium_crypto_sign_detached($message, $this->secret); }
    /** The transaction signature over a signing digest: 64 bytes, or a node's typed signature (65). */
    public function signDigest(string $digest): string { return $this->typedNode ? NodeKeys::sign(NodeKeys::DUTY_DOMAIN, $digest, $this) : $this->sign($digest); }

    /**
     * The ten encodings of the eight points of small order (spec/signing.md 1a): a signature under one of them as the key, or with
     * one of them as R, proves nothing, so it is never taken.
     */
    public const SMALL_ORDER = [
        '0100000000000000000000000000000000000000000000000000000000000000',
        '0100000000000000000000000000000000000000000000000000000000000080',
        'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
        'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
        '0000000000000000000000000000000000000000000000000000000000000000',
        '0000000000000000000000000000000000000000000000000000000000000080',
        '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05',
        '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85',
        'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a',
        'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa',
    ];
    /** Whether these 32 bytes are a point of small order, compared with the sign bit (the top bit of the last byte) left out. */
    public static function hasSmallOrder(string $point): bool
    {
        if (strlen($point) !== 32) { return false; }
        $point[31] = chr(ord($point[31]) & 0x7f);
        foreach (self::SMALL_ORDER as $hex) {
            $p = hex2bin($hex); $p[31] = chr(ord($p[31]) & 0x7f);
            if ($p === $point) { return true; }
        }
        return false;
    }
    /**
     * What verify refuses by itself, before the library is asked: a signature or a key of another length, and a key or an R of
     * small order. Which of the ten encodings a libsodium refuses depends on its version; this comparison does not.
     */
    public static function refusedBeforeTheLibrary(string $signature, string $publicKey): bool
    {
        if (strlen($signature) !== 64 || strlen($publicKey) !== 32) { return true; }
        return self::hasSmallOrder($publicKey) || self::hasSmallOrder(substr($signature, 0, 32));
    }
    /**
     * Ed25519 verification that never throws. A key or an R of small order is refused first (refusedBeforeTheLibrary). The
     * library compares the 32 bytes of R, so an R that is no canonical encoding never verifies.
     */
    public static function verify(string $message, string $signature, string $publicKey): bool
    {
        if (self::refusedBeforeTheLibrary($signature, $publicKey)) { return false; }
        try { return sodium_crypto_sign_verify_detached($signature, $message, $publicKey); } catch (\SodiumException) { return false; }
    }
}
