// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
package foundation.zoobc.zbc

import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/** A node's public key with its type: [typed] is type byte || key. An unknown type or a length that is not the type's is refused. */
class NodeKey(typed: ByteArray) {
    val typed: ByteArray = typed.copyOf()
    val type: Int
    /** `ed25519` or `ml-dsa-44`. */
    val typeName: String
    init {
        require(typed.isNotEmpty()) { "empty node key" }
        type = typed[0].toInt() and 0xff
        val (word, length) = when (type) { ED25519 -> "ed25519" to 32; ML_DSA_44 -> "ml-dsa-44" to 1312; else -> throw IllegalArgumentException("unknown node key type $type") }
        require(typed.size == 1 + length) { "a node key of type $word has $length bytes, got ${typed.size - 1}" }
        typeName = word
    }
    /** The key without its type byte. */
    val key: ByteArray get() = typed.copyOfRange(1, typed.size)
    /** SHA3-256("ZBC-NODE-KEY-V1" || typed key): what names the node on the chain. */
    val hash: ByteArray get() = Encoding.sha3("ZBC-NODE-KEY-V1".toByteArray(), typed)
    /** The node's ZNK_ text, over the key hash. */
    val name: String get() = Address.encode(hash, "ZNK")
    /** The node's own account: type 17 || key hash (36 bytes). It sends duties and receives nothing. */
    val accountBytes: ByteArray get() = Address.typed(AccountType.NODE, hash)
    val id: Long get() = Bytes.readLe64(hash, 0) and Long.MAX_VALUE

    companion object { const val ED25519 = 1; const val ML_DSA_44 = 2 }
}

/** A node's Ed25519 key pair on a chain with typed node keys; as the sender of a transaction it is the node's own account. */
class NodeKeyPair(seed: ByteArray) : KeyPair(seed) {
    init { require(seed.any { it != 0.toByte() }) { "a node's key cannot be zero" } }
    val nodeKey: NodeKey = NodeKey(byteArrayOf(NodeKey.ED25519.toByte()) + publicKey)
    override val address: String get() = nodeKey.name
    override val nodeAddress: String get() = nodeKey.name
    override val accountBytes: ByteArray get() = nodeKey.accountBytes
    override fun signDigest(digest: ByteArray): ByteArray = NodeKeys.sign(NodeKeys.DUTY_DOMAIN, digest, this)

    companion object {
        /** Reads `ed25519:<64 hex>`. The text is a secret: no error repeats it. */
        @JvmStatic fun fromText(text: String): NodeKeyPair {
            require(!text.startsWith("ml-dsa-44:")) { "ML-DSA-44 node keys are data only here: this tool does not sign with them" }
            require(text.startsWith("ed25519:") && Encoding.isHex(text.substring(8), 64)) { "a node's key must be written ed25519:<64 hex characters>" }
            return NodeKeyPair(Encoding.hexToBytes(text.substring(8)))
        }
    }
}

/**
 * A proof line read (spec/node-keys.md 8): the node's typed key and the proof of ownership it made. Nothing secret.
 * [signature] is typed: its type byte first.
 */
class NodeProof(val key: NodeKey, val message: ByteArray, val signature: ByteArray, val blockHeight: Long) {
    /** What a body carries: message || typed signature. */
    val proof: ByteArray get() = message + signature
    /** Whether [check] verifies the signature: an Ed25519 one. An ML-DSA-44 one is for the C++ tools and the chain. */
    val verifiedHere: Boolean get() = key.type == NodeKey.ED25519

    /**
     * Refuse a proof that is not good for [account], the typed account that signs the transaction. Usage error: made for
     * another account, or too old for a chain at [tipHeight] (null = not asked). Exit 10: the signature is not the key's.
     * An ML-DSA-44 signature is not verified here (this library does not hold that algorithm: [verifiedHere] is false): the
     * caller says so, and the chain judges it.
     */
    @JvmOverloads fun check(account: ByteArray, tipHeight: Long? = null) {
        if (message.size != account.size + 36 || !message.copyOfRange(0, account.size).contentEquals(account))
            throw ToolError.usage("this proof was made for another account than the one that signs here: make it again on the node for this account")
        var good = (signature[0].toInt() and 0xff) == key.type
        if (good && key.type == NodeKey.ED25519)
            good = Ed25519.verify(NodeKeys.OWNER_DOMAIN.toByteArray() + byteArrayOf(0) + message, signature.copyOfRange(1, signature.size), key.key)
        if (!good) throw ToolError(ExitCode.VERIFY_FAILED, "the proof's signature is not the node key's: make it again on the node")
        if (tipHeight != null && tipHeight + 1 > blockHeight + LIFE_BLOCKS)
            throw ToolError.usage("this proof names block $blockHeight and the chain is at $tipHeight: it is too old ($LIFE_BLOCKS blocks at most); make it again on the node")
    }

    companion object {
        /** What begins a proof line. */
        const val WORD = "ZBCNODE1:"
        /** How many blocks a proof of ownership stays good after the block it names. */
        const val LIFE_BLOCKS = 720L

        /** Whether a text is meant as a proof line, well written or not. */
        @JvmStatic fun isText(text: String): Boolean = text.trim().startsWith(WORD)

        /** The proof line of a typed key and its proof of ownership (message || typed signature). */
        @JvmStatic fun write(key: NodeKey, proof: ByteArray): String {
            val b = key.typed + proof
            return WORD + java.util.Base64.getEncoder().encodeToString(b + Encoding.sha3(b).copyOfRange(0, 4))
        }

        /** Reads a proof line; IllegalArgumentException otherwise. The signature inside is not checked here: [check] does that. */
        @JvmStatic fun read(line: String): NodeProof {
            val damaged = "the node's proof is damaged: copy the whole line again"
            val text = line.trim()
            require(text.startsWith(WORD)) { "this is not a node's proof: it begins with $WORD" }
            val body = text.substring(WORD.length)
            val all = try { java.util.Base64.getDecoder().decode(body) } catch (e: IllegalArgumentException) { throw IllegalArgumentException(damaged) }
            // strict: padded to a multiple of four, no bits left over in the last character
            require(all.size >= 5 && java.util.Base64.getEncoder().encodeToString(all) == body) { damaged }
            val b = all.copyOfRange(0, all.size - 4)
            require(Encoding.sha3(b).copyOfRange(0, 4).contentEquals(all.copyOfRange(all.size - 4, all.size))) { damaged }
            val (keySize, sigSize) = when (b[0].toInt() and 0xff) {
                NodeKey.ED25519 -> 33 to 65; NodeKey.ML_DSA_44 -> 1313 to 2421
                else -> throw IllegalArgumentException("the node's proof names a key type this program does not know")
            }
            require(b.size > keySize + sigSize) { "the node's proof is too short for its key type" }
            val message = b.copyOfRange(keySize, b.size - sigSize)
            var height = 0L
            if (message.size >= 4) for (i in 3 downTo 0) height = (height shl 8) or (message[message.size - 4 + i].toLong() and 0xff)
            return NodeProof(NodeKey(b.copyOfRange(0, keySize)), message, b.copyOfRange(b.size - sigSize, b.size), height)
        }
    }
}

/** What stands in a node's place on the command line: its key ([pair]), its proof line ([proof]) or its name alone. */
class NodeArg(val hash: ByteArray, val name: String, val key: NodeKey?, val pair: NodeKeyPair?, val proof: NodeProof?)

/**
 * Typed node keys: the layout of a chain that has them (spec/node-keys.md). A chain with bare node keys
 * names a node by its Ed25519 public key; everything outside this file keeps that layout. ML-DSA-44 keys are data here:
 * their type, length, hash, name and account, and the bodies built from a typed key and a proof made elsewhere. This
 * library does not sign with them.
 */
object NodeKeys {
    const val OWNER_DOMAIN = "ZBC-NODE-OWNER-V1"
    const val DUTY_DOMAIN = "ZBC-DUTY-V1"
    /** The commands a node's own account may send, and those of them an ordinary account may not send on a chain with typed node keys. */
    @JvmField val DUTY_COMMANDS = listOf("fee-vote-commit", "fee-vote-reveal", "governance-vote", "queue-attendance", "attest-event")
    @JvmField val NODE_ONLY_COMMANDS = DUTY_COMMANDS.take(4)
    /** The one a node's own account pays a fee for (a queued node's comes from its stake). */
    @JvmField val PAID_BY_THE_NODE = listOf("queue-attendance")
    /** The commands that take the node's key as `node_privkey` and name the node in their body. */
    @JvmField val NODE_KEY_COMMANDS = listOf("register-node", "update-node", "remove-node", "claim-node")

    /** What the output of a key change says. */
    const val KEY_CHANGE_NOTE = "The change takes effect node_key_change_delay_blocks after its block (GET /api/v1/blockchain/fee-params); until then the node " +
        "works with its old key. The replaced key can never be used again."

    /** Reads `ed25519:<64 hex>`, a proof line, or (where nothing has to be proven) a `ZNK_` name. No error repeats the text. */
    @JvmStatic @JvmOverloads fun nodeArg(text: String, nameWillDo: Boolean = false): NodeArg {
        if (NodeProof.isText(text)) return NodeProof.read(text).let { NodeArg(it.key.hash, it.key.name, it.key, null, it) }
        if (Address.isNodeName(text)) {
            require(nameWillDo) { "a node's name proves nothing: give the node's proof line or its key" }
            val hash = try { Address.parseKey32(text) } catch (e: IllegalArgumentException) { throw IllegalArgumentException("not a valid ZNK_ name") }
            return NodeArg(hash, Address.encode(hash, "ZNK"), null, null, null)
        }
        val pair = NodeKeyPair.fromText(text)
        return NodeArg(pair.nodeKey.hash, pair.nodeKey.name, pair.nodeKey, pair, null)
    }

    /** Whether a node argument asks for the layout with typed node keys: a typed key or a proof line. */
    @JvmStatic fun isTypedText(text: String): Boolean = isKeyText(text) || NodeProof.isText(text)

    /** Whether the parameters of a registration command ask for the layout with typed node keys (spec/node-keys.md 7). */
    @JvmStatic fun typedLayout(command: String, params: Map<String, String>): Boolean {
        if (command !in NODE_KEY_COMMANDS) return false
        val node = params["node_privkey"] ?: ""
        return isTypedText(node) || Address.isNodeName(node) || (command == "update-node" && !params["new_node_privkey"].isNullOrEmpty())
    }

    /** Whether a proof of ownership is made here, from the latest block. A proof line names its own block. */
    @JvmStatic fun needsReferenceBlock(def: TxDef, params: Map<String, String>): Boolean {
        if (!def.needs_node || !typedLayout(def.command, params)) return def.needs_node
        if (def.command == "claim-node") return true   // the proof of ownership is made at the latest block
        val new = if (def.command == "update-node") params["new_node_privkey"] ?: "" else ""
        return !NodeProof.isText(new.ifEmpty { params["node_privkey"] ?: "" })
    }

    private fun readArg(field: String, text: String, nameWillDo: Boolean): NodeArg =
        try { nodeArg(text, nameWillDo) } catch (e: IllegalArgumentException) { throw ToolError.usage("$field: ${e.message}") }

    /** The node a registration command names and, in a key change, its new key. */
    private fun nodeArgs(command: String, params: Map<String, String>): Pair<NodeArg, NodeArg?> {
        val new = if (command == "update-node") params["new_node_privkey"] ?: "" else ""
        val node = readArg("node_privkey", params["node_privkey"] ?: "", command == "remove-node" || new.isNotEmpty())
        if (new.isEmpty()) return node to null
        val next = readArg("new_node_privkey", new, false)
        if (next.hash.contentEquals(node.hash)) throw ToolError.usage("new_node_privkey is the node's present key: nothing to change")
        return node to next
    }

    /** Before anything is asked of a node: refuse node arguments that cannot be right, and a proof line that is not this sender's. */
    @JvmStatic fun checkNodeArgs(def: TxDef, params: Map<String, String>, sender: KeyPair) {
        if (!typedLayout(def.command, params)) return
        val (node, next) = nodeArgs(def.command, params)
        if (def.command != "remove-node") (next ?: node).proof?.check(sender.accountBytes)
    }

    /** A typed Ed25519 signature: 01 || Ed25519(seed, domain || 00 || message). */
    @JvmStatic fun sign(domain: String, message: ByteArray, key: KeyPair): ByteArray =
        byteArrayOf(NodeKey.ED25519.toByte()) + key.sign(domain.toByteArray() + byteArrayOf(0) + message)

    /** Whether a key text is meant as a typed node key, well written or not: it begins with a type word and a colon. */
    @JvmStatic fun isKeyText(text: String): Boolean = text.lowercase().let { it.startsWith("ed25519:") || it.startsWith("ml-dsa-44:") }

    /** What a node's key signs, under ZBC-NODE-OWNER-V1, to be owned by an account. */
    @JvmStatic fun ownershipMessage(ownerAccount: ByteArray, block: Custom.ReferenceBlock): ByteArray = ownerAccount + hash32(block.hash) + Bytes.le32(block.height)
    @JvmStatic fun proofOfOwnership(ownerAccount: ByteArray, node: NodeKeyPair, block: Custom.ReferenceBlock): ByteArray =
        ownershipMessage(ownerAccount, block).let { it + sign(OWNER_DOMAIN, it, node) }

    private fun hash32(h: ByteArray): ByteArray { require(h.size == 32) { "a hash must be 32 bytes" }; return h }
    @JvmStatic fun registerBody(node: NodeKey, ownerAccount: ByteArray, lockedBalance: Long, proof: ByteArray): ByteArray = node.typed + ownerAccount + Bytes.le64(lockedBalance) + proof
    /** [newKey] changes the node's key; the proof is then the new key's. */
    @JvmStatic @JvmOverloads fun updateBody(currentKeyHash: ByteArray, lockedBalance: Long, proof: ByteArray, newKey: NodeKey? = null): ByteArray =
        hash32(currentKeyHash) + Bytes.le64(lockedBalance) + (newKey?.typed ?: byteArrayOf(0)) + proof
    @JvmStatic fun removeBody(keyHash: ByteArray): ByteArray = hash32(keyHash).copyOf()
    @JvmStatic fun claimBody(keyHash: ByteArray, proof: ByteArray): ByteArray = hash32(keyHash) + proof

    /**
     * Which node keys a chain has (spec/node-keys.md 6): true = typed, false = bare, null = not known. [info] is the node/info
     * reply as [Client.nodeInfo] gives it, [feeParams] the fee-params reply (null = not read). A node/info that is no JSON object is
     * no answer of a node: not known, whatever the other reply says. No version number decides.
     */
    @JvmStatic @JvmOverloads fun typedNodeKeys(info: JsonElement, feeParams: JsonElement? = null): Boolean? {
        if (info !is JsonObject) return null
        if (!JsonText.text(info["node_key_type"]).isNullOrEmpty()) return true   // a text; true, 5 or a list decides nothing
        return (feeParams as? JsonObject)?.containsKey("node_key_change_delay_blocks")
    }

    /** Whether a command signs for a node or names it in its body, so that it has to learn which node keys the chain has. */
    @JvmStatic fun isNodeCommand(command: String): Boolean = command in NODE_KEY_COMMANDS || command in DUTY_COMMANDS

    /** Refuse (usage error) parameters that cannot be right for a chain whose layout is known (spec/node-keys.md 7). */
    @JvmStatic fun checkLayout(def: TxDef, params: Map<String, String>, typed: Boolean?) {
        if (typed == null) return
        if (!typed) {
            if (def.params.any { it.kind == "privkey" && !it.list && isTypedText(params[it.name] ?: "") })
                throw ToolError.usage("this chain has bare node keys: give the node's key as 64 hex characters, without a type word")
            if (def.command == "update-node" && !params["new_node_privkey"].isNullOrEmpty()) throw ToolError.usage("this chain has bare node keys: a node's key cannot be changed there")
            return
        }
        val node = params["node_privkey"] ?: ""
        if ((def.command in NODE_KEY_COMMANDS && !(isTypedText(node) || Address.isNodeName(node))) || (def.command in NODE_ONLY_COMMANDS && !isKeyText(params[def.sender_key] ?: "")))
            throw ToolError.usage("this chain has typed node keys: give the node's key as ed25519:<64 hex characters>")
    }

    /** message || typed signature: made here with the node's key at the latest block, or the one of its proof line, checked. */
    private fun ownershipProof(a: NodeArg, input: Custom.Input): ByteArray {
        a.proof?.let { it.check(input.sender.accountBytes, input.block?.let { b -> b.height.toLong() and 0xffffffffL }); return it.proof }
        return proofOfOwnership(input.sender.accountBytes, a.pair!!, input.block ?: throw ToolError.internal("proof of ownership needs the latest block"))
    }

    /** Fill the fields of the registration bodies on a chain with typed node keys (spec/node-keys.md 4, 8 and 9); returns extra output fields. */
    internal fun computeFields(input: Custom.Input, computed: MutableMap<String, ByteArray>): Map<String, JsonElement> {
        val command = input.def.command
        val (node, next) = nodeArgs(command, input.params)
        computed["node_public_key"] = if (command == "register-node") node.key!!.typed else node.hash
        val extra = linkedMapOf<String, JsonElement>("node_znk" to JsonPrimitive(node.name))
        node.key?.let { extra["node_key_type"] = JsonPrimitive(it.typeName); extra["node_key_hash"] = JsonPrimitive(Encoding.bytesToHex(node.hash)) }
        if (command == "remove-node") return extra
        extra["owner_zbc"] = JsonPrimitive(input.sender.address)
        if (next != null) {   // a key change: the new key proves itself, the present one is only named
            computed["proof_of_ownership"] = next.key!!.typed + ownershipProof(next, input)
            extra["new_node_znk"] = JsonPrimitive(next.name); extra["new_node_key_type"] = JsonPrimitive(next.key.typeName)
            extra["new_node_key_hash"] = JsonPrimitive(Encoding.bytesToHex(next.hash)); extra["key_change"] = JsonPrimitive(KEY_CHANGE_NOTE)
            next.proof?.let { extra["proof_verified"] = JsonPrimitive(it.verifiedHere) }
            return extra
        }
        val proof = ownershipProof(node, input)
        // an update says before the proof whether it changes the key: 00 = it does not
        computed["proof_of_ownership"] = if (command == "update-node") byteArrayOf(0) + proof else proof
        node.proof?.let { extra["proof_verified"] = JsonPrimitive(it.verifiedHere) }
        return extra
    }
}
