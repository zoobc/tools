<?php
// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
declare(strict_types=1);

namespace Zoobc\Zbc;

/**
 * Typed node keys: the layout of a chain that has them (spec/node-keys.md). A chain with bare node keys
 * names a node by its Ed25519 public key; everything outside this class keeps that layout. ML-DSA-44 keys are data here:
 * their type, length, hash, name and account, and the bodies built from a typed key and a proof made elsewhere. This
 * library does not sign with them.
 */
final class NodeKeys
{
    public const OWNER_DOMAIN = 'ZBC-NODE-OWNER-V1', DUTY_DOMAIN = 'ZBC-DUTY-V1';
    /** The commands a node's own account may send, and those of them an ordinary account may not send on a chain with typed node keys. */
    public const DUTY_COMMANDS = ['fee-vote-commit', 'fee-vote-reveal', 'governance-vote', 'queue-attendance', 'attest-event'];
    public const NODE_ONLY_COMMANDS = ['fee-vote-commit', 'fee-vote-reveal', 'governance-vote', 'queue-attendance'];
    /** The one a node's own account pays a fee for (a queued node's comes from its stake). */
    public const PAID_BY_THE_NODE = ['queue-attendance'];
    /** The commands that take the node's key as `node_privkey` and name the node in their body. */
    public const NODE_KEY_COMMANDS = ['register-node', 'update-node', 'remove-node', 'claim-node'];

    /** What the output of a key change says. */
    public const KEY_CHANGE_NOTE = 'The change takes effect node_key_change_delay_blocks after its block (GET /api/v1/blockchain/fee-params); until then the node '
        . 'works with its old key. The replaced key can never be used again.';

    /** A typed Ed25519 signature: 01 || Ed25519(seed, domain || 00 || message). */
    public static function sign(string $domain, string $message, KeyPair $key): string { return chr(NodeKey::ED25519) . $key->sign("$domain\0$message"); }

    /** Whether a key text is meant as a typed node key, well written or not: it begins with a type word and a colon. */
    public static function isKeyText(string $text): bool { return preg_match('/\\A(ed25519|ml-dsa-44):/i', $text) === 1; }

    /**
     * Reads `ed25519:<64 hex>`: the node on a chain with typed node keys; as the sender of a transaction it is the node's own account.
     * The text is a secret: no error repeats it.
     */
    public static function keyPair(string $text): KeyPair
    {
        if (str_starts_with($text, 'ml-dsa-44:')) { throw new \InvalidArgumentException('ML-DSA-44 node keys are data only here: this tool does not sign with them'); }
        $secret = substr($text, 8);
        if (!str_starts_with($text, 'ed25519:') || !Encoding::isHex($secret, 64)) { throw new \InvalidArgumentException("a node's key must be written ed25519:<64 hex characters>"); }
        if (trim($secret, '0') === '') { throw new \InvalidArgumentException("a node's key cannot be zero"); }
        return new KeyPair(hex2bin($secret), true);
    }

    /**
     * What stands in a node's place on the command line: ['hash' => 32 bytes, 'name' => ZNK_ text, 'key' => ?NodeKey,
     * 'pair' => ?KeyPair, 'proof' => ?NodeProof]. Reads `ed25519:<64 hex>`, a proof line, or (where nothing has to be
     * proven) a `ZNK_` name. Throws \InvalidArgumentException; no error repeats the text.
     */
    public static function nodeArg(string $text, bool $nameWillDo = false): array
    {
        if (NodeProof::isText($text)) {
            $proof = NodeProof::read($text);
            return ['hash' => $proof->key->hash(), 'name' => $proof->key->name(), 'key' => $proof->key, 'pair' => null, 'proof' => $proof];
        }
        if (Address::isNodeName($text)) {
            if (!$nameWillDo) { throw new \InvalidArgumentException("a node's name proves nothing: give the node's proof line or its key"); }
            try { $hash = Address::parseKey32($text); } catch (\InvalidArgumentException) { throw new \InvalidArgumentException('not a valid ZNK_ name'); }
            return ['hash' => $hash, 'name' => Address::encode($hash, 'ZNK'), 'key' => null, 'pair' => null, 'proof' => null];
        }
        $pair = self::keyPair($text); $key = $pair->nodeKey();
        return ['hash' => $key->hash(), 'name' => $key->name(), 'key' => $key, 'pair' => $pair, 'proof' => null];
    }

    /** Whether a node argument asks for the layout with typed node keys: a typed key or a proof line. */
    public static function isTypedText(string $text): bool { return self::isKeyText($text) || NodeProof::isText($text); }

    /** Whether the parameters of a registration command ask for the layout with typed node keys (spec/node-keys.md 7). */
    public static function typedLayout(string $command, array $params): bool
    {
        if (!in_array($command, self::NODE_KEY_COMMANDS, true)) { return false; }
        $node = $params['node_privkey'] ?? '';
        return self::isTypedText($node) || Address::isNodeName($node) || ($command === 'update-node' && ($params['new_node_privkey'] ?? '') !== '');
    }

    /** Whether a proof of ownership is made here, from the latest block. A proof line names its own block. */
    public static function needsReferenceBlock(array $def, array $params): bool
    {
        if (!$def['needs_node'] || !self::typedLayout($def['command'], $params)) { return (bool) $def['needs_node']; }
        if ($def['command'] === 'claim-node') { return true; }   // the notice names the block after the latest
        $new = $def['command'] === 'update-node' ? ($params['new_node_privkey'] ?? '') : '';
        return !NodeProof::isText($new !== '' ? $new : ($params['node_privkey'] ?? ''));
    }

    /** [node, new key or null]: the node a registration command names and, in a key change, its new key. */
    private static function nodeArgs(string $command, array $params): array
    {
        $new = $command === 'update-node' ? ($params['new_node_privkey'] ?? '') : '';
        try { $node = self::nodeArg($params['node_privkey'] ?? '', $command === 'remove-node' || $new !== ''); }
        catch (\InvalidArgumentException $e) { throw ToolError::usage("node_privkey: {$e->getMessage()}"); }
        if ($new === '') { return [$node, null]; }
        try { $next = self::nodeArg($new); } catch (\InvalidArgumentException $e) { throw ToolError::usage("new_node_privkey: {$e->getMessage()}"); }
        if ($next['hash'] === $node['hash']) { throw ToolError::usage("new_node_privkey is the node's present key: nothing to change"); }
        return [$node, $next];
    }

    /** Before anything is asked of a node: refuse node arguments that cannot be right, and a proof line that is not this sender's. */
    public static function checkNodeArgs(array $def, array $params, KeyPair $sender): void
    {
        if (!self::typedLayout($def['command'], $params)) { return; }
        [$node, $next] = self::nodeArgs($def['command'], $params);
        $proving = $next ?? $node;
        if ($def['command'] !== 'remove-node' && $proving['proof'] !== null) { $proving['proof']->check($sender->accountBytes()); }
    }

    /** What a node's key signs, under ZBC-NODE-OWNER-V1, to be owned by an account. */
    public static function ownershipMessage(string $ownerAccount, ReferenceBlock $block): string { return $ownerAccount . self::hash32($block->hash) . Encoding::le32($block->height); }
    public static function proofOfOwnership(string $ownerAccount, KeyPair $node, ReferenceBlock $block): string
    {
        $msg = self::ownershipMessage($ownerAccount, $block);
        return $msg . self::sign(self::OWNER_DOMAIN, $msg, $node);
    }

    private static function hash32(string $h): string
    {
        if (strlen($h) !== 32) { throw new \InvalidArgumentException('a hash must be 32 bytes'); }
        return $h;
    }
    public static function registerBody(NodeKey $node, string $ownerAccount, int $lockedBalance, string $proof): string { return $node->typed . $ownerAccount . Encoding::le64($lockedBalance) . $proof; }
    /** $newKey changes the node's key; the proof is then the new key's. */
    public static function updateBody(string $currentKeyHash, int $lockedBalance, string $proof, ?NodeKey $newKey = null): string
    {
        return self::hash32($currentKeyHash) . Encoding::le64($lockedBalance) . ($newKey ? $newKey->typed : "\0") . $proof;
    }
    public static function removeBody(string $keyHash): string { return self::hash32($keyHash); }
    public static function claimBody(string $keyHash, string $proof): string { return self::hash32($keyHash) . $proof; }

    /**
     * Which node keys a chain has (spec/node-keys.md 6): true = typed, false = bare, null = not known. $info is the
     * node/info reply, $feeParams the fee-params reply (Client::feeParams; null = not read). No version number decides.
     */
    public static function typedNodeKeys(mixed $info, mixed $feeParams = null): ?bool
    {
        $type = Json::get($info, 'node_key_type');
        if (is_string($type) && $type !== '') { return true; }   // a text that is not empty; not there, null or empty decides nothing
        return $feeParams instanceof \stdClass ? property_exists($feeParams, 'node_key_change_delay_blocks') : null;   // there with a null value too
    }

    /** Whether a command signs for a node or names it in its body, so that it has to learn which node keys the chain has. */
    public static function isNodeCommand(string $command): bool { return in_array($command, self::NODE_KEY_COMMANDS, true) || in_array($command, self::DUTY_COMMANDS, true); }

    /** Refuse (usage error) parameters that cannot be right for a chain whose layout is known (spec/node-keys.md 7). */
    public static function checkLayout(array $def, array $params, ?bool $typed): void
    {
        if ($typed === null) { return; }
        if (!$typed) {
            foreach ($def['params'] as $p) {
                if ($p['kind'] === 'privkey' && !($p['list'] ?? false) && self::isTypedText($params[$p['name']] ?? '')) {
                    throw ToolError::usage("this chain has bare node keys: give the node's key as 64 hex characters, without a type word");
                }
            }
            if ($def['command'] === 'update-node' && ($params['new_node_privkey'] ?? '') !== '') { throw ToolError::usage("this chain has bare node keys: a node's key cannot be changed there"); }
            return;
        }
        $node = $params['node_privkey'] ?? '';
        if ((in_array($def['command'], self::NODE_KEY_COMMANDS, true) && !(self::isTypedText($node) || Address::isNodeName($node)))
            || (in_array($def['command'], self::NODE_ONLY_COMMANDS, true) && !self::isKeyText($params[$def['sender_key']] ?? ''))) {
            throw ToolError::usage("this chain has typed node keys: give the node's key as ed25519:<64 hex characters>");
        }
    }

    /** message || typed signature: made here with the node's key at the latest block, or the one of its proof line, checked. */
    private static function ownershipProof(array $a, CustomInput $in): string
    {
        if ($a['proof'] !== null) { $a['proof']->check($in->sender->accountBytes(), $in->block?->height); return $a['proof']->proof(); }
        if ($in->block === null) { throw ToolError::internal('proof of ownership needs the latest block'); }
        return self::proofOfOwnership($in->sender->accountBytes(), $a['pair'], $in->block);
    }

    /** Fill the fields of the registration bodies on a chain with typed node keys (spec/node-keys.md 4, 8 and 9); returns extra output fields. */
    public static function computeFields(CustomInput $in, BodyContext $ctx): array
    {
        $command = $in->def['command'];
        [$node, $next] = self::nodeArgs($command, $in->params);
        $ctx->computed['node_public_key'] = $command === 'register-node' ? $node['key']->typed : $node['hash'];
        $extra = ['node_znk' => $node['name']];
        if ($node['key'] !== null) { $extra += ['node_key_type' => $node['key']->typeName, 'node_key_hash' => bin2hex($node['hash'])]; }
        if ($command === 'remove-node') { return $extra; }
        $extra['owner_zbc'] = $in->sender->address();
        if ($next !== null) {   // a key change: the new key proves itself, the present one is only named
            $ctx->computed['proof_of_ownership'] = $next['key']->typed . self::ownershipProof($next, $in);
            $extra += ['new_node_znk' => $next['name'], 'new_node_key_type' => $next['key']->typeName, 'new_node_key_hash' => bin2hex($next['hash']), 'key_change' => self::KEY_CHANGE_NOTE];
            if ($next['proof'] !== null) { $extra['proof_verified'] = $next['proof']->verifiedHere(); }
            return $extra;
        }
        // an update says before the proof whether it changes the key: 00 = it does not
        $ctx->computed['proof_of_ownership'] = ($command === 'update-node' ? "\0" : '') . self::ownershipProof($node, $in);
        if ($node['proof'] !== null) { $extra['proof_verified'] = $node['proof']->verifiedHere(); }
        return $extra;
    }
}
