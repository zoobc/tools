<?php
// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
declare(strict_types=1);

namespace Zoobc\Zbc;

/** The hand-written parts the descriptions mark computed or custom (spec/transactions/README.md). */
final class Custom
{
    /**
     * owner (36) || block hash (32) || height u32le, then the NODE key's signature over those bytes (signing.md section 6):
     * the node consents to being owned by that account, and the chain verifies with the node's public key.
     */
    public static function proofOfOwnership(KeyPair $owner, ReferenceBlock $block, KeyPair $node): string
    {
        $msg = $owner->accountBytes() . $block->hash . Encoding::le32($block->height);
        return $msg . $node->sign($msg);
    }

    /** How long another account's claim on a node waits for the owner when the node does not say (node_claim_delay_blocks of fee-params). */
    public const NODE_CLAIM_DELAY_BLOCKS = 40320;

    /**
     * [recipient, message] of a claim-node transaction: the node's registered owner and the notice it is sent. $registry is
     * the reply of GET /api/v1/nodes (as Json::decode reads it), $claimer the claiming account (36 typed bytes), $delayBlocks
     * the chain's wait (node_claim_delay_blocks of GET /api/v1/blockchain/fee-params; 40320 when the node does not say). The
     * recipient is the owner account the registry lists for the node key. When the claimer is someone else, the message is
     * "Claim on your node <node key hex>. It executes D blocks after the block that carries this claim, unless you remove the
     * node with your owner key." with D written 40,320; the owner's own claim carries none. On a chain with typed node keys
     * pass the node's key hash as $nodePublicKey. Throws \InvalidArgumentException when the node key is not in the registry,
     * has no owner, or the reply cannot be read.
     */
    public static function claimNotice(mixed $registry, string $nodePublicKey, string $claimer, int|string $delayBlocks = self::NODE_CLAIM_DELAY_BLOCKS): array
    {
        if (!$registry instanceof \stdClass) { throw new \InvalidArgumentException('Cannot read the registered node owner: the reply is not a JSON object'); }
        $nodes = Json::get($registry, 'nodes');
        if (!Json::truthy($nodes)) { $nodes = []; }
        if (!is_array($nodes)) { throw new \InvalidArgumentException('Cannot read the registered node owner: nodes is not a list'); }
        $wanted = bin2hex($nodePublicKey);
        foreach ($nodes as $node) {
            if (!$node instanceof \stdClass) { throw new \InvalidArgumentException('Cannot read the registered node owner: a node is not a JSON object'); }
            if (Json::get($node, 'node_public_key', '') !== $wanted) { continue; }
            $owner = Json::get($node, 'account_address', '');
            if (!is_string($owner) || !Encoding::isHex($owner)) { throw new \InvalidArgumentException('Cannot read the registered node owner: account_address is not hex'); }
            $recipient = (string) hex2bin($owner);
            if ($recipient === $claimer) { return [$recipient, '']; }
            if ($recipient === '') { throw new \InvalidArgumentException('The registered node has no owner account'); }
            return [$recipient, "Claim on your node $wanted. It executes " . strrev(implode(',', str_split(strrev((string) $delayBlocks), 3))) . ' blocks after the block that carries this claim, unless you remove '
                . 'the node with your owner key.'];
        }
        throw new \InvalidArgumentException("The node key is not in the node's registry");
    }

    /** The commands whose body ends with the registered key's proof (rule registry_key_proof_of_possession): [what the key is, the tag it signs under]. */
    public const REGISTRY_KEY_PROOF = ['register-gateway' => ['gateway', 'ZBC-REGISTER-GATEWAY'], 'register-relay' => ['relay', 'ZBC-REGISTER-RELAY']];

    /** What the registered key signs in a RegisterGateway or RegisterRelay: tag || genesis hash || sender account || the body before the proof. */
    public static function registryKeyProofMessage(string $tag, string $genesisHash, string $senderAccount, string $body): string
    {
        if (strlen($genesisHash) !== 32) { throw new \InvalidArgumentException("the key proof binds the chain's genesis hash (32 bytes)"); }
        return $tag . $genesisHash . $senderAccount . $body;
    }

    /** The 64 bytes a RegisterGateway or RegisterRelay body ends with: signed here by the registered key, or given and checked. */
    private static function registryKeyProof(CustomInput $in, BodyContext $ctx): string
    {
        [$what, $tag] = self::REGISTRY_KEY_PROOF[$in->def['command']]; $p = $in->params;
        $keyText = $p["{$what}_privkey"] ?? ''; $given = $p['key_proof'] ?? '';
        if (($keyText !== '') === ($given !== '')) {
            throw ToolError::usage("the $what key signs its registration (rule registry_key_proof_of_possession): give {$what}_privkey or the key_proof it made, one of the two");
        }
        if ($in->ctx->version !== 2 || strlen($in->ctx->genesisHash) !== 32) { throw ToolError::usage("the $what key's proof binds the chain's genesis hash: name the chain (--genesis <hex>, or a node), not v1"); }
        $before = '';
        foreach ($in->def['body'] as $f) { if ($f['name'] !== 'key_proof') { $before .= Body::encodeField($f, $p, $ctx); } }
        $message = self::registryKeyProofMessage($tag, $in->ctx->genesisHash, $in->sender->accountBytes(), $before); $registered = substr($before, 0, 32);
        if ($keyText !== '') {
            if (!Encoding::isHex($keyText, 64)) { throw ToolError::usage("{$what}_privkey must be 64 hex characters (a 32-byte private key)"); }
            $kp = KeyPair::fromHex($keyText);
            if ($kp->publicKey !== $registered) { throw ToolError::usage("{$what}_privkey is not the private key of the $what key named; nothing was signed"); }
            return $kp->sign($message);
        }
        if (!Encoding::isHex($given, 128)) { throw ToolError::usage('key_proof must be the 64-byte proof as 128 hex characters'); }
        $proof = hex2bin($given);
        if (!KeyPair::verify($message, $proof, $registered)) {
            throw new ToolError(ExitCode::VERIFY_FAILED, "the key proof was not made by the $what key for this registration (this sender, this chain, this key, domain and url); nothing was signed");
        }
        return $proof;
    }

    /** Fill $ctx->computed for the fields the generic serialiser cannot produce; returns extra output fields. */
    public static function computeFields(CustomInput $in, BodyContext $ctx): array
    {
        $p = $in->params; $extra = [];
        if (NodeKeys::typedLayout($in->def['command'], $p)) { return NodeKeys::computeFields($in, $ctx); }
        if (isset(self::REGISTRY_KEY_PROOF[$in->def['command']])) {
            $ctx->computed['key_proof'] = self::registryKeyProof($in, $ctx);
            return ['key_proof' => bin2hex($ctx->computed['key_proof'])];
        }
        switch ($in->def['command']) {
            case 'store-file': return self::storeFile($p, $in->sender, $ctx);
            case 'escrow-request':
                $expiry = Body::parseInteger(($p['expiry'] ?? '') === '' ? '0' : $p['expiry'], 'uint64', 'expiry');
                if ($expiry === 0) {   // a number of blocks, from the real clock: the request closes at its own block's height + expiry
                    $left = max(0, Body::parseInteger($p['timeout'], 'int64', 'timeout') - time());
                    $expiry = max(1, intdiv($left + self::SMITHING_PERIOD - 1, self::SMITHING_PERIOD));
                }
                $ctx->computed['expiry'] = Encoding::le64($expiry);
                return ['expiry_blocks' => $expiry < 0 ? Json::number(sprintf('%u', $expiry)) : $expiry];
            case 'register-node': case 'update-node': case 'claim-node':
                if ($in->block === null) { throw new \InvalidArgumentException('proof of ownership needs the latest block'); }
                if (!Encoding::isHex($p['node_privkey'] ?? '', 64)) { throw ToolError::usage('node_privkey must be 64 hex characters (32 bytes)'); }
                $node = KeyPair::fromHex($p['node_privkey']);
                $ctx->computed['proof_of_ownership'] = self::proofOfOwnership($in->sender, $in->block, $node);
                $extra['node_znk'] = $node->nodeAddress();
                $extra['owner_zbc'] = $in->sender->address();
                break;
            case 'fee-vote-reveal':
                if ($in->sender->typedNode) { $ctx->computed['voter_signature'] = ''; break; }   // a chain with typed node keys: the envelope's signature is the voter's
                $info = (string) hex2bin($p['recent_block_hash']) . Encoding::le32(Body::parseInteger($p['recent_block_height'], 'uint32', 'recent_block_height'))
                    . Encoding::le64(Body::parseInteger($p['fee_vote'], 'int64', 'fee_vote'));
                $sig = $in->sender->sign($info);
                $ctx->computed['voter_signature'] = Encoding::le32(strlen($sig)) . $sig;
                break;
            case 'gateway-heartbeat':
                if (!Encoding::isHex($p['gateway_privkey'] ?? '', 64)) { throw ToolError::usage('gateway_privkey is not a valid key'); }
                $gw = KeyPair::fromHex($p['gateway_privkey']);
                $h = Body::parseInteger($p['reference_height'], 'uint32', 'reference_height');
                if (!Encoding::isHex($p['reference_block_hash'] ?? '', 64)) { throw ToolError::usage('reference_block_hash must be 32 bytes (64 hex)'); }
                $ctx->computed['signature'] = $gw->sign($gw->publicKey . Encoding::le32($h) . hex2bin($p['reference_block_hash']));
                $extra['gateway_key'] = bin2hex($gw->publicKey); $extra['reference_height'] = $h; $extra['reference_block_hash'] = $p['reference_block_hash'];
                break;
        }
        return $extra;
    }

    public const SMITHING_PERIOD = 15;            // seconds a block
    public const STORED_PIECE_SIZE = 1 << 20;     // rule stored_file_size_bound: every piece of a stored file is 1 MiB, the last may be shorter
    public const STORE_FILE_MAX_PIECES = 100000;
    public const STORE_FILE_MAX_ALLOW = 16;

    /** What the upload route returns for a file: SHA3-256(piece_size u32le || total_size u64le || the piece ids). */
    public static function storedFileManifestRoot(int $pieceSize, int $totalSize, string $pieceIds): string
    {
        return Encoding::sha3(Encoding::le32($pieceSize), Encoding::le64($totalSize), $pieceIds);
    }

    /** The root a StoreFile body carries (rule stored_file_owner_root): the manifest root bound to its owner and its access block. */
    public static function storedFileOwnerRoot(string $manifestRoot, string $owner, string $access): string
    {
        return Encoding::sha3('ZBC-STORED-FILE', $manifestRoot, Encoding::len8($owner), $access);
    }

    private static function storeFile(array $p, KeyPair $sender, BodyContext $ctx): array
    {
        $pieces = Encoding::isHex($p['piece_ids'] ?? '') ? (string) hex2bin($p['piece_ids']) : throw new \InvalidArgumentException('non-hexadecimal number found');
        if ($pieces === '' || strlen($pieces) % 32 !== 0) { throw ToolError::usage('piece_ids must be a nonzero multiple of 32 bytes'); }
        $count = intdiv(strlen($pieces), 32);
        $pieceSize = Body::parseInteger($p['piece_size'], 'uint32', 'piece_size');
        $total = Body::parseInteger($p['total_size'], 'int64', 'total_size');
        if ($pieceSize !== self::STORED_PIECE_SIZE) {
            throw ToolError::usage('piece_size must be ' . self::STORED_PIECE_SIZE . ' (1 MiB): the chain refuses another piece size (rule stored_file_size_bound)');
        }
        if ($count > self::STORE_FILE_MAX_PIECES) { throw ToolError::usage('too many pieces: at most ' . self::STORE_FILE_MAX_PIECES); }
        if (!(($count - 1) * self::STORED_PIECE_SIZE < $total && $total <= $count * self::STORED_PIECE_SIZE)) {
            throw ToolError::usage("total_size does not fit $count pieces of 1 MiB: it must be above " . (($count - 1) * self::STORED_PIECE_SIZE) . ' and at most '
                . ($count * self::STORED_PIECE_SIZE) . ' bytes (rule stored_file_size_bound)');
        }
        $private = array_key_exists('--private', $p); $allowText = $p['--allow'] ?? null;
        $access = ''; $allow = [];
        if ($private || $allowText !== null) {
            $allow = Body::splitList($allowText ?? '');
            if ($allowText !== null && $allow === []) { throw ToolError::usage('--allow needs at least one account'); }
            if (count($allow) > self::STORE_FILE_MAX_ALLOW) { throw ToolError::usage('--allow takes at most ' . self::STORE_FILE_MAX_ALLOW . ' accounts'); }
            $access = chr(($private ? 1 : 0) | ($allow !== [] ? 2 : 0));
            if ($allow !== []) {
                $access .= chr(count($allow));
                foreach ($allow as $a) {
                    try { $b = Address::parseAccount($a)->bytes(); } catch (\InvalidArgumentException $e) { throw ToolError::usage("--allow: {$e->getMessage()}"); }
                    $access .= Encoding::len8($b);
                }
            }
        }
        $manifest = self::storedFileManifestRoot($pieceSize, $total, $pieces);
        $given = $p['file_root'];
        if ($given !== 'auto' && $given !== 'AUTO') {
            if (!Encoding::isHex($given, 64)) { throw ToolError::usage("file_root must be 'auto' or the manifest root as 64 hex characters"); }
            if (hex2bin($given) !== $manifest) { throw ToolError::usage('file_root is not the manifest root of these pieces (' . bin2hex($manifest) . '): nothing was signed'); }
        }
        $root = self::storedFileOwnerRoot($manifest, $sender->accountBytes(), $access);
        $ctx->computed['file_root'] = $root; $ctx->computed['piece_count'] = Encoding::le32($count); $ctx->computed['access'] = $access;
        $extra = ['file_root' => bin2hex($root), 'manifest_root' => bin2hex($manifest), 'root_form' => 'owner-bound (rule stored_file_owner_root)', 'piece_count' => $count];
        if ($private) { $extra['access'] = 'private'; }
        if ($allow !== []) { $extra['allow'] = $allow; }
        return $extra;
    }

    /** What a participant of a multisig signs (rule multisig_participant_tag): bound to the chain and to the multisig account. */
    public static function multisigParticipantDigest(string $genesisHash, string $multisigAddress, string $inner): string
    {
        if (strlen($genesisHash) !== 32) { throw new \InvalidArgumentException("a participant's signature binds the chain's genesis hash (32 bytes)"); }
        return Encoding::sha3('ZBC-MSIG', $genesisHash, $multisigAddress, $inner);
    }

    /** SHA3-256(min u32le || nonce u64le || count u32le || sorted participant addresses). */
    public static function multisigAddress(array $participants, int $nonce, int $minSignatures): string
    {
        $sorted = $participants; sort($sorted, SORT_STRING);
        return Encoding::sha3(Encoding::le32($minSignatures) . Encoding::le64($nonce) . Encoding::le32(count($sorted)) . implode('', $sorted));
    }

    /** The two fully custom bodies: multisig and app-settle. Returns [body, extra]. */
    public static function body(CustomInput $in): array
    {
        return match ($in->def['command']) {
            'multisig' => self::multisig($in),
            'app-settle' => self::settle($in),
            default => throw new \InvalidArgumentException("no custom body for {$in->def['command']}"),
        };
    }

    private static function multisig(CustomInput $in): array
    {
        $p = $in->params;
        if (strlen($in->ctx->genesisHash) !== 32) {
            throw ToolError::usage('a multisig participant signature is bound to one chain (rule multisig_participant_tag): name the chain '
                . '(--genesis <hex>, or a node), not v1');
        }
        $participants = array_map(fn($a) => Address::parseAccount($a)->bytes(), Body::splitList($p['participants']));
        if ($participants === []) { throw ToolError::usage('Need at least one participant'); }
        $minSigs = Body::parseInteger($p['min_signatures'], 'uint32', 'min_signatures');
        $nonce = Body::parseInteger(($p['nonce'] ?? '') === '' ? '0' : $p['nonce'], 'int64', 'nonce');
        $signers = Body::splitList($p['signer_privkeys']);
        if ($signers === []) { throw ToolError::usage('Need at least one signer key'); }
        $recipient = Address::parseAccount($p['recipient'], '', 'recipient');
        $amount = Body::parseInteger($p['amount'], 'int64', 'amount');
        $innerFee = Body::parseInteger(($p['inner_fee'] ?? '') === '' ? '10000000' : $p['inner_fee'], 'int64', 'inner_fee');
        $ms = self::multisigAddress($participants, $nonce, $minSigs);
        $inner = Transaction::unsignedBytes(Transaction::SEND_ZBC, $in->timestamp, Address::typed(Address::ZOOBC, $ms), $recipient->bytes(), $innerFee, Transaction::sendZbcBody($amount));
        $innerHash = Encoding::sha3($inner);
        $innerDigest = self::multisigParticipantDigest($in->ctx->genesisHash, $ms, $inner);
        $sigs = [];
        foreach ($signers as $sk) {
            if (!Encoding::isHex($sk, 64)) { throw ToolError::usage('Invalid signer key'); }
            $kp = KeyPair::fromHex($sk);
            $sigs[] = [bin2hex($kp->accountBytes()), $kp->sign($innerDigest)];
        }
        usort($sigs, fn($a, $b) => strcmp($a[0], $b[0]) ?: strcmp($a[1], $b[1]));   // the node keeps them in a map ordered by address hex
        $body = Encoding::le32(1) . Encoding::le32($minSigs) . Encoding::le64($nonce) . Encoding::le32(count($participants)) . implode('', $participants);
        $body .= Encoding::le32(strlen($inner)) . $inner . Encoding::le32(1) . $innerHash . Encoding::le32(count($sigs));
        foreach ($sigs as [$addr, $sig]) { $body .= hex2bin($addr) . Encoding::le32(strlen($sig)) . $sig; }
        $extra = ['multisig_address' => bin2hex($ms), 'multisig_zbc_address' => Address::encode($ms, 'ZBC'), 'min_signatures' => $minSigs,
                  'inner_tx_hash' => bin2hex($innerHash), 'inner_fee' => $innerFee, 'inner_timestamp' => $in->timestamp, 'digest_form' => 'participant',
                  'participant_digest' => bin2hex($innerDigest),
                  'fund_hint' => 'send ZBC to multisig_zbc_address before the signatures complete, else the inner tx stays in mempool'];
        return [$body, $extra];
    }

    private static function settle(CustomInput $in): array
    {
        $p = $in->params;
        $appId = Body::parseInteger($p['app_id'] ?? '', 'int64', 'app_id');
        if (!Encoding::isHex($p['p0_privkey'] ?? '', 64) || !Encoding::isHex($p['p1_privkey'] ?? '', 64)) { throw ToolError::usage('seat keys must be 64 hex'); }
        $seats = [KeyPair::fromHex($p['p0_privkey']), KeyPair::fromHex($p['p1_privkey'])];
        $turn = Body::parseInteger(($p['opening_turn'] ?? '') === '' ? '0' : $p['opening_turn'], 'uint8', 'opening_turn');
        if ($turn !== 0 && $turn !== 1) { throw ToolError::usage('opening_turn must be 0 or 1'); }
        $cells = array_map(fn($c) => Body::parseInteger($c, 'uint8', 'move'), Body::splitList($p['moves'] ?? ''));
        if ($cells === []) { throw ToolError::usage('no moves given'); }
        $state = str_repeat("\0", 9); $entries = '';
        foreach ($cells as $k => $cell) {
            $seat = ($turn + $k) % 2;
            if ($cell > 8 || $state[$cell] !== "\0") { throw ToolError::usage('illegal move at seq ' . ($k + 1)); }
            $move = chr($cell);
            $digest = Encoding::sha3(Encoding::le64($appId) . Encoding::le32($k + 1) . Encoding::sha3($state) . $move);
            $entries .= chr($seat) . Encoding::len16($move) . $seats[$seat]->sign($digest);
            $state[$cell] = chr($seat + 1);
        }
        $body = Encoding::le64($appId) . Encoding::le32(count($cells)) . Encoding::le32(count($cells)) . $entries;
        return [$body, ['app_id' => $appId, 'opening_turn' => $turn, 'final_seq' => count($cells)]];
    }
}
