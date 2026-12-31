// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
package foundation.zoobc.zbc

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/** The hand-written parts the descriptions mark computed or custom (spec/transactions/README.md). */
object Custom {
    /** The block a proof of ownership refers to. */
    data class ReferenceBlock(val hash: ByteArray, val height: Int)

    class Input(val def: TxDef, val params: Map<String, String>, val sender: KeyPair, val ctx: SigningContext, val timestamp: Long, val block: ReferenceBlock? = null)

    /**
     * owner (36) || block hash (32) || height u32le, then the NODE key's signature over those bytes: the node
     * consents to being owned by that account, and the chain verifies with the node's public key (signing.md 6,
     * rule poown_required). Until 2026-10-19 this signed with the owner key.
     */
    @JvmStatic fun proofOfOwnership(owner: KeyPair, node: KeyPair, block: ReferenceBlock): ByteArray {
        val msg = owner.accountBytes + block.hash + Bytes.le32(block.height)
        return msg + node.sign(msg)
    }

    /** How long another account's claim on a node waits for the owner when the node does not say (node rule claim_notifies_owner). */
    const val NODE_CLAIM_DELAY_BLOCKS = 40320L

    private fun thousands(n: Long): String = "%,d".format(java.util.Locale.ROOT, n)

    /**
     * (recipient, message) of a claim-node transaction: the node's registered owner and the notice it is sent. [registry]
     * is the reply of GET /api/v1/nodes, [claimer] the claiming account (36 typed bytes), [delayBlocks] the chain's wait
     * (node_claim_delay_blocks of GET /api/v1/blockchain/fee-params; 40320 when the node does not say). The recipient is the
     * owner account the registry lists for the node key. When the claimer is someone else, the message is "Claim on your node
     * <node key hex>. It executes D blocks after the block that carries this claim, unless you remove the node with your
     * owner key." with D written 40,320; the owner's own claim carries none. Throws IllegalStateException when the node key is
     * not in the registry, has no owner, or the reply cannot be read. On a chain with typed node keys pass the node's key
     * hash as [nodePublicKey].
     */
    @JvmStatic @JvmOverloads
    fun claimNotice(registry: JsonElement, nodePublicKey: ByteArray, claimer: ByteArray, delayBlocks: Long = NODE_CLAIM_DELAY_BLOCKS): Pair<ByteArray, String> {
        val reply = registry as? JsonObject ?: error("Cannot read the registered node owner: the reply is not a JSON object")
        val nodes = when (val n = reply["nodes"]) {
            is JsonArray -> n
            else -> if (JsonText.given(n)) error("Cannot read the registered node owner: nodes is not a list") else JsonArray(emptyList())
        }
        val wanted = Encoding.bytesToHex(nodePublicKey)
        for (item in nodes) {
            val node = item as? JsonObject ?: error("Cannot read the registered node owner: a node is not a JSON object")
            if ((JsonText.text(node["node_public_key"]) ?: "") != wanted) continue
            val owner = if (node["account_address"] == null) "" else JsonText.text(node["account_address"]) ?: error("Cannot read the registered node owner: account_address is not hex")
            if (!Encoding.isHex(owner)) error("Cannot read the registered node owner: account_address is not hex")
            val recipient = Encoding.hexToBytes(owner)
            if (recipient.contentEquals(claimer)) return recipient to ""
            if (recipient.isEmpty()) error("The registered node has no owner account")
            return recipient to "Claim on your node $wanted. It executes ${thousands(delayBlocks)} blocks after the block that carries this claim, unless you remove the node with your owner key."
        }
        error("The node key is not in the node's registry")
    }

    /**
     * The commands whose body ends with the registered key's proof (rule registry_key_proof_of_possession): what the key
     * is, and the tag it signs under.
     */
    @JvmField val REGISTRY_KEY_PROOF = mapOf("register-gateway" to ("gateway" to "ZBC-REGISTER-GATEWAY"), "register-relay" to ("relay" to "ZBC-REGISTER-RELAY"))

    /** What the registered key signs in a RegisterGateway or RegisterRelay: tag || genesis hash || sender account || the body before the proof. */
    @JvmStatic fun registryKeyProofMessage(tag: String, genesisHash: ByteArray, senderAccount: ByteArray, body: ByteArray): ByteArray {
        require(genesisHash.size == 32) { "the key proof binds the chain's genesis hash (32 bytes)" }
        return tag.toByteArray() + genesisHash + senderAccount + body
    }

    /** The 64 bytes a RegisterGateway or RegisterRelay body ends with: signed here by the registered key, or given and checked. */
    private fun registryKeyProof(input: Input, ctx: Body.Context, what: String, tag: String): ByteArray {
        val p = input.params; val keyText = p["${what}_privkey"] ?: ""; val given = p["key_proof"] ?: ""
        if (keyText.isEmpty() == given.isEmpty())
            throw ToolError.usage("the $what key signs its registration (rule registry_key_proof_of_possession): give ${what}_privkey or the key_proof it made, one of the two")
        if (input.ctx.version != 2 || input.ctx.genesisHash.size != 32)
            throw ToolError.usage("the $what key's proof binds the chain's genesis hash: name the chain (--genesis <hex>, or a node), not v1")
        var before = ByteArray(0)
        for (f in input.def.body) if (f.name != "key_proof") before += Body.encodeField(f, p, ctx)
        val message = registryKeyProofMessage(tag, input.ctx.genesisHash, input.sender.accountBytes, before); val registered = before.copyOfRange(0, 32)
        if (keyText.isNotEmpty()) {
            if (!Encoding.isHex(keyText, 64)) throw ToolError.usage("${what}_privkey must be 64 hex characters (a 32-byte private key)")
            val kp = KeyPair.fromHex(keyText)
            if (!kp.publicKey.contentEquals(registered)) throw ToolError.usage("${what}_privkey is not the private key of the $what key named; nothing was signed")
            return kp.sign(message)
        }
        if (!Encoding.isHex(given, 128)) throw ToolError.usage("key_proof must be the 64-byte proof as 128 hex characters")
        val proof = Encoding.hexToBytes(given)
        if (!Ed25519.verify(message, proof, registered))
            throw ToolError(ExitCode.VERIFY_FAILED, "the key proof was not made by the $what key for this registration (this sender, this chain, this key, domain and url); nothing was signed")
        return proof
    }

    const val SMITHING_PERIOD = 15L            // seconds a block
    const val STORED_PIECE_SIZE = 1L shl 20    // rule stored_file_size_bound: every piece of a stored file is 1 MiB, the last may be shorter
    const val STORE_FILE_MAX_PIECES = 100000
    const val STORE_FILE_MAX_ALLOW = 16

    /** What the upload route returns for a file: SHA3-256(piece_size u32le || total_size u64le || the piece ids). */
    @JvmStatic fun storedFileManifestRoot(pieceSize: Long, totalSize: Long, pieceIds: ByteArray): ByteArray =
        Encoding.sha3(Bytes.u32(pieceSize, "piece_size"), Bytes.le64(totalSize), pieceIds)

    /** The root a StoreFile body carries (rule stored_file_owner_root): the manifest root bound to its owner and its access block. */
    @JvmStatic fun storedFileOwnerRoot(manifestRoot: ByteArray, owner: ByteArray, access: ByteArray): ByteArray =
        Encoding.sha3("ZBC-STORED-FILE".toByteArray(), manifestRoot, Bytes.str8(owner), access)

    private fun storeFile(p: Map<String, String>, sender: KeyPair, computed: MutableMap<String, ByteArray>): Map<String, JsonElement> {
        val pieces = if (Encoding.isHex(p["piece_ids"] ?: "")) Encoding.hexToBytes(p["piece_ids"]!!) else ByteArray(0)
        if (pieces.isEmpty() || pieces.size % 32 != 0) throw ToolError.usage("piece_ids must be a nonzero multiple of 32 bytes")
        val count = pieces.size / 32
        val pieceSize = Body.parseInteger(p["piece_size"] ?: "", "uint32", "piece_size")
        val total = Body.parseInteger(p["total_size"] ?: "", "int64", "total_size")
        if (pieceSize != STORED_PIECE_SIZE) throw ToolError.usage("piece_size must be $STORED_PIECE_SIZE (1 MiB): the chain refuses another piece size (rule stored_file_size_bound)")
        if (count > STORE_FILE_MAX_PIECES) throw ToolError.usage("too many pieces: at most $STORE_FILE_MAX_PIECES")
        if (!((count - 1) * STORED_PIECE_SIZE < total && total <= count * STORED_PIECE_SIZE))
            throw ToolError.usage("total_size does not fit $count pieces of 1 MiB: it must be above ${(count - 1) * STORED_PIECE_SIZE} and at most ${count * STORED_PIECE_SIZE} bytes (rule stored_file_size_bound)")
        val private = p.containsKey("--private"); val allowText = p["--allow"]
        var access = ByteArray(0); var allow = emptyList<String>()
        if (private || allowText != null) {
            allow = Body.splitList(allowText ?: "")
            if (allowText != null && allow.isEmpty()) throw ToolError.usage("--allow needs at least one account")
            if (allow.size > STORE_FILE_MAX_ALLOW) throw ToolError.usage("--allow takes at most $STORE_FILE_MAX_ALLOW accounts")
            access = byteArrayOf(((if (private) 1 else 0) or (if (allow.isNotEmpty()) 2 else 0)).toByte())
            if (allow.isNotEmpty()) {
                access += byteArrayOf(allow.size.toByte())
                for (a in allow) {
                    val b = try { Address.parseAccount(a).bytes } catch (e: IllegalArgumentException) { throw ToolError.usage("--allow: ${e.message}") }
                    access += Bytes.str8(b)
                }
            }
        }
        val manifest = storedFileManifestRoot(pieceSize, total, pieces)
        val given = p["file_root"] ?: ""
        if (given != "auto" && given != "AUTO") {
            if (!Encoding.isHex(given, 64)) throw ToolError.usage("file_root must be 'auto' or the manifest root as 64 hex characters")
            if (!Encoding.hexToBytes(given).contentEquals(manifest)) throw ToolError.usage("file_root is not the manifest root of these pieces (${Encoding.bytesToHex(manifest)}): nothing was signed")
        }
        val root = storedFileOwnerRoot(manifest, sender.accountBytes, access)
        computed["file_root"] = root; computed["piece_count"] = Bytes.le32(count); computed["access"] = access
        val extra = linkedMapOf<String, JsonElement>("file_root" to JsonPrimitive(Encoding.bytesToHex(root)), "manifest_root" to JsonPrimitive(Encoding.bytesToHex(manifest)),
            "root_form" to JsonPrimitive("owner-bound (rule stored_file_owner_root)"), "piece_count" to JsonPrimitive(count))
        if (private) extra["access"] = JsonPrimitive("private")
        if (allow.isNotEmpty()) extra["allow"] = JsonArray(allow.map { JsonPrimitive(it) })
        return extra
    }

    /**
     * Fill the context's `computed` for the fields the generic serialiser cannot produce; returns extra output fields.
     * The key proof of register-gateway and register-relay binds the genesis hash of the chain signed for.
     */
    @JvmStatic fun computeFields(input: Input, ctx: Body.Context): Map<String, JsonElement> {
        val p = input.params
        if (NodeKeys.typedLayout(input.def.command, p)) return NodeKeys.computeFields(input, ctx.computed)
        REGISTRY_KEY_PROOF[input.def.command]?.let { (what, tag) ->
            val proof = registryKeyProof(input, ctx, what, tag)
            ctx.computed["key_proof"] = proof
            return mapOf("key_proof" to JsonPrimitive(Encoding.bytesToHex(proof)))
        }
        val extra = mutableMapOf<String, JsonElement>()
        when (input.def.command) {
            "store-file" -> return storeFile(p, input.sender, ctx.computed)
            "escrow-request" -> {
                var expiry = Body.parseBig(p["expiry"].let { if (it.isNullOrEmpty()) "0" else it }, "uint64", "expiry")
                if (expiry.signum() == 0) {   // a number of blocks, from the real clock: the request closes at its own block's height + expiry
                    val left = maxOf(0L, Body.parseInteger(p["timeout"] ?: "", "int64", "timeout") - System.currentTimeMillis() / 1000)
                    expiry = java.math.BigInteger.valueOf(maxOf(1L, (left + SMITHING_PERIOD - 1) / SMITHING_PERIOD))
                }
                ctx.computed["expiry"] = Bytes.le64(expiry.toLong())
                return mapOf("expiry_blocks" to JsonText.of(expiry))
            }
            "register-node", "update-node", "claim-node" -> {
                val block = input.block ?: throw ToolError.internal("proof of ownership needs the latest block")
                if (!Encoding.isHex(p["node_privkey"] ?: "", 64)) throw ToolError.usage("node_privkey must be 64 hex characters (32 bytes)")
                val node = KeyPair.fromHex(p["node_privkey"]!!)
                ctx.computed["proof_of_ownership"] = proofOfOwnership(input.sender, node, block)
                extra["node_znk"] = JsonPrimitive(node.nodeAddress)
                extra["owner_zbc"] = JsonPrimitive(input.sender.address)
            }
            "fee-vote-reveal" -> if (input.sender is NodeKeyPair) ctx.computed["voter_signature"] = ByteArray(0)   // a chain with typed node keys: the envelope's signature is the voter's
            else {
                val info = Encoding.hexToBytes(p["recent_block_hash"]!!) + Bytes.le32(Body.parseInteger(p["recent_block_height"]!!, "uint32", "recent_block_height").toInt()) +
                    Bytes.le64(Body.parseInteger(p["fee_vote"]!!, "int64", "fee_vote"))
                val sig = input.sender.sign(info)
                ctx.computed["voter_signature"] = Bytes.le32(sig.size) + sig
            }
            "gateway-heartbeat" -> {
                if (!Encoding.isHex(p["gateway_privkey"] ?: "", 64)) throw ToolError.usage("gateway_privkey is not a valid key")
                val gw = KeyPair.fromHex(p["gateway_privkey"]!!)
                val h = Body.parseInteger(p["reference_height"]!!, "uint32", "reference_height")
                val hash = if (Encoding.isHex(p["reference_block_hash"] ?: "", 64)) Encoding.hexToBytes(p["reference_block_hash"]!!) else throw ToolError.usage("reference_block_hash must be 32 bytes (64 hex)")
                ctx.computed["signature"] = gw.sign(gw.publicKey + Bytes.le32(h.toInt()) + hash)
                extra["gateway_key"] = JsonPrimitive(Encoding.bytesToHex(gw.publicKey)); extra["reference_height"] = JsonPrimitive(h); extra["reference_block_hash"] = JsonPrimitive(p["reference_block_hash"]!!)
            }
        }
        return extra
    }

    /** SHA3-256(min u32le || nonce u64le || count u32le || sorted participant addresses). */
    @JvmStatic fun multisigAddress(participants: List<ByteArray>, nonce: Long, minSignatures: Int): ByteArray {
        val sorted = participants.sortedWith { a, b -> compareBytes(a, b) }
        return Encoding.sha3(Bytes.le32(minSignatures) + Bytes.le64(nonce) + Bytes.le32(sorted.size) + sorted.fold(ByteArray(0)) { acc, x -> acc + x })
    }
    private fun compareBytes(a: ByteArray, b: ByteArray): Int = Bytes.compare(a, b)

    /** What a participant of a multisig signs (rule multisig_participant_tag): bound to the chain and to the multisig account. */
    @JvmStatic fun multisigParticipantDigest(genesisHash: ByteArray, multisigAddress: ByteArray, inner: ByteArray): ByteArray {
        require(genesisHash.size == 32) { "a participant's signature binds the chain's genesis hash (32 bytes)" }
        return Encoding.sha3("ZBC-MSIG".toByteArray(), genesisHash, multisigAddress, inner)
    }

    /** The two fully custom bodies: multisig and app-settle. */
    @JvmStatic fun body(input: Input): Pair<ByteArray, Map<String, JsonElement>> = when (input.def.command) {
        "multisig" -> multisig(input)
        "app-settle" -> settle(input)
        else -> throw ToolError.internal("no custom body for ${input.def.command}")
    }

    private fun multisig(input: Input): Pair<ByteArray, Map<String, JsonElement>> {
        val p = input.params
        if (input.ctx.genesisHash.size != 32)
            throw ToolError.usage("a multisig participant signature is bound to one chain (rule multisig_participant_tag): name the chain (--genesis <hex>, or a node), not v1")
        val participants = Body.splitList(p["participants"] ?: "").map { a -> try { Address.parseAccount(a).bytes } catch (e: NodeAccountError) { throw ToolError.usage(e.message ?: "") }
            catch (e: IllegalArgumentException) { throw ToolError.usage("Invalid participant address: $a: ${e.message}") } }
        if (participants.isEmpty()) throw ToolError.usage("Need at least one participant")
        val minSigs = Body.parseInteger(p["min_signatures"]!!, "uint32", "min_signatures").toInt()
        val nonce = Body.parseInteger(p["nonce"].let { if (it.isNullOrEmpty()) "0" else it }, "int64", "nonce")
        val signers = Body.splitList(p["signer_privkeys"] ?: "")
        if (signers.isEmpty()) throw ToolError.usage("Need at least one signer key")
        val recipient = try { Address.parseAccount(p["recipient"]!!, "", "recipient") } catch (e: NodeAccountError) { throw ToolError.usage(e.message ?: "") }
            catch (e: IllegalArgumentException) { throw ToolError.usage("Invalid recipient: ${e.message}") }
        val amount = Body.parseInteger(p["amount"]!!, "int64", "amount")
        val innerFee = Body.parseInteger(p["inner_fee"].let { if (it.isNullOrEmpty()) "10000000" else it }, "int64", "inner_fee")
        val ms = multisigAddress(participants, nonce, minSigs)
        val inner = Transaction.unsignedBytes(Transaction.SEND_ZBC, input.timestamp, Address.typed(AccountType.ZOOBC, ms), recipient.bytes, innerFee, Transaction.sendZbcBody(amount))
        val innerHash = Encoding.sha3(inner)
        val innerDigest = multisigParticipantDigest(input.ctx.genesisHash, ms, inner)
        val sigs = signers.map { sk ->
            if (!Encoding.isHex(sk, 64)) throw ToolError.usage("Invalid signer key")
            val kp = KeyPair.fromHex(sk)
            Encoding.bytesToHex(kp.accountBytes) to kp.sign(innerDigest)
        }.sortedBy { it.first }   // the node keeps them in a map ordered by address hex
        var body = Bytes.le32(1) + Bytes.le32(minSigs) + Bytes.le64(nonce) + Bytes.le32(participants.size) + participants.fold(ByteArray(0)) { acc, x -> acc + x }
        body += Bytes.le32(inner.size) + inner + Bytes.le32(1) + innerHash + Bytes.le32(sigs.size)
        for ((addr, sig) in sigs) body += Encoding.hexToBytes(addr) + Bytes.le32(sig.size) + sig
        val extra = linkedMapOf<String, JsonElement>("multisig_address" to JsonPrimitive(Encoding.bytesToHex(ms)), "multisig_zbc_address" to JsonPrimitive(Address.encode(ms, "ZBC")),
            "min_signatures" to JsonPrimitive(minSigs), "inner_tx_hash" to JsonPrimitive(Encoding.bytesToHex(innerHash)), "inner_fee" to JsonPrimitive(innerFee),
            "inner_timestamp" to JsonPrimitive(input.timestamp), "digest_form" to JsonPrimitive("participant"), "participant_digest" to JsonPrimitive(Encoding.bytesToHex(innerDigest)),
            "fund_hint" to JsonPrimitive("send ZBC to multisig_zbc_address before the signatures complete, else the inner tx stays in mempool"))
        return body to extra
    }

    private fun settle(input: Input): Pair<ByteArray, Map<String, JsonElement>> {
        val p = input.params
        val appId = Body.parseInteger(p["app_id"]!!, "int64", "app_id")
        if (!(Encoding.isHex(p["p0_privkey"] ?: "", 64) && Encoding.isHex(p["p1_privkey"] ?: "", 64))) throw ToolError.usage("seat keys must be 64 hex")
        val seats = listOf(KeyPair.fromHex(p["p0_privkey"]!!), KeyPair.fromHex(p["p1_privkey"]!!))
        val turn = Body.parseInteger(p["opening_turn"].let { if (it.isNullOrEmpty()) "0" else it }, "uint8", "opening_turn").toInt()
        if (turn != 0 && turn != 1) throw ToolError.usage("opening_turn must be 0 or 1")
        val cells = Body.splitList(p["moves"] ?: "").map { Body.parseInteger(it, "uint8", "move").toInt() }
        if (cells.isEmpty()) throw ToolError.usage("no moves given")
        val state = ByteArray(9)
        var entries = ByteArray(0)
        cells.forEachIndexed { k, cell ->
            val seat = (turn + k) % 2
            if (cell > 8 || state[cell] != 0.toByte()) throw ToolError.usage("illegal move at seq ${k + 1}")
            val move = byteArrayOf(cell.toByte())
            val digest = Encoding.sha3(Bytes.le64(appId) + Bytes.le32(k + 1) + Encoding.sha3(state) + move)
            entries += byteArrayOf(seat.toByte()) + Bytes.le16(move.size) + move + seats[seat].sign(digest)
            state[cell] = (seat + 1).toByte()
        }
        val body = Bytes.le64(appId) + Bytes.le32(cells.size) + Bytes.le32(cells.size) + entries
        return body to mapOf("app_id" to JsonPrimitive(appId), "opening_turn" to JsonPrimitive(turn), "final_seq" to JsonPrimitive(cells.size))
    }
}
