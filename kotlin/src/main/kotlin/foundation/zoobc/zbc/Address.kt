// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
package foundation.zoobc.zbc

import foundation.zoobc.zbc.Encoding.RIPPLE_ALPHABET
import foundation.zoobc.zbc.Encoding.base58CheckDecode
import foundation.zoobc.zbc.Encoding.base58Decode
import foundation.zoobc.zbc.Encoding.bech32DecodePlain
import foundation.zoobc.zbc.Encoding.hexToBytes
import foundation.zoobc.zbc.Encoding.isHex
import foundation.zoobc.zbc.Encoding.segwitDecode
import foundation.zoobc.zbc.Encoding.ss58Decode

/** Account types (spec/addresses.md section 1). */
object AccountType {
    const val ZOOBC = 0; const val BITCOIN = 1; const val EMPTY = 2; const val ESTONIA_EID = 3; const val ETHEREUM = 4
    const val BITCOIN_P2PKH = 5; const val BITCOIN_P2SH = 6; const val BITCOIN_P2WPKH = 7; const val BITCOIN_P2WSH = 8; const val BITCOIN_TAPROOT = 9
    const val DATASET = 10; const val SOLANA = 11; const val POLKADOT = 12; const val CARDANO = 13; const val RIPPLE = 14; const val TRON = 15; const val TEZOS = 16
    /** A node's own account on a chain with typed node keys (NodeKeys.kt). */
    const val NODE = 17
    /** An account that signs with Ed25519 and ML-DSA-44 (addresses.md 2a); these tools pay it, and do not sign for it. */
    const val QUANTUM = 18

    fun name(t: Int): String = when (t) {
        0 -> "ZooBC"; 1 -> "Bitcoin"; 3 -> "Estonia eID"; 4 -> "Ethereum"; 5 -> "Bitcoin P2PKH"; 6 -> "Bitcoin P2SH"; 7 -> "Bitcoin P2WPKH"
        8 -> "Bitcoin P2WSH"; 9 -> "Bitcoin Taproot"; 10 -> "DataSet"; 11 -> "Solana"; 12 -> "Polkadot"; 13 -> "Cardano"; 14 -> "Ripple"
        15 -> "Tron"; 16 -> "Tezos"; 17 -> "Node"; 18 -> "Quantum"; else -> "type $t"
    }
}

/** An address as the envelope carries it. [note]: how the text was read, when that is not obvious (a Cardano base address). */
data class ParsedAddress(val type: Int, val payload: ByteArray, val display: String, val note: String = "") {
    /** 4-byte type LE then the payload (36 bytes for a ZooBC account). */
    val bytes: ByteArray get() = Address.typed(type, payload)
    /** The recipient_type the tools print: the account type's name. */
    val typeName: String get() = AccountType.name(type)
}

/** The ZBC_/ZBQ_/ZNK_/ZBS_ text form and every address form of spec/addresses.md. */
object Address {
    fun typed(type: Int, payload: ByteArray): ByteArray = Bytes.le32(type) + payload

    /** SHA3-256(payload || prefix)[0..2]; of a ZBQ_ text the four type bytes 12000000 come first (addresses.md 2a). */
    private fun checksum(payload: ByteArray, prefix: String): ByteArray =
        Encoding.sha3(if (prefix == "ZBQ") typed(AccountType.QUANTUM, payload) else payload, prefix.toByteArray()).copyOf(3)

    /** PREFIX_ + base32(payload || checksum) in seven groups of eight. */
    @JvmStatic @JvmOverloads
    fun encode(payload: ByteArray, prefix: String = "ZBC"): String {
        require(payload.size == 32 && prefix.length == 3) { "address payload must be 32 bytes and the prefix 3 characters" }
        val s = Encoding.base32Encode(payload + checksum(payload, prefix))
        return prefix + (0 until 7).joinToString("") { "_" + s.substring(8 * it, 8 * it + 8) }
    }

    /** The 59 significant characters of a ZooBC address: separators (_ -) and whitespace dropped, upper case (addresses.md 2). */
    @JvmStatic
    fun significant(text: String): String = text.filter { it != '_' && it != '-' && !it.isWhitespace() }.uppercase()

    /** Pair(upper-case prefix, 32-byte payload) of a ZooBC address in any spelling, or null. */
    fun decode(text: String): Pair<String, ByteArray>? {
        val norm = significant(text)
        if (norm.length < 3) return null
        val prefix = norm.substring(0, 3)
        val body = norm.substring(3)
        if (body.length != 56) return null
        val raw = Encoding.base32Decode(body) ?: return null
        if (raw.size != 35) return null
        val payload = raw.copyOf(32)
        if (!checksum(payload, prefix).contentEquals(raw.copyOfRange(32, 35))) return null
        return prefix to payload
    }

    private val chains = mapOf("zbc" to "zbc", "zoobc" to "zbc", "btc" to "btc", "bitcoin" to "btc", "eth" to "eth", "ethereum" to "eth", "evm" to "eth",
        "sol" to "sol", "solana" to "sol", "dot" to "dot", "polkadot" to "dot", "substrate" to "dot", "ada" to "ada", "cardano" to "ada",
        "xrp" to "xrp", "ripple" to "xrp", "trx" to "trx", "tron" to "trx", "xtz" to "xtz", "tezos" to "xtz", "zbs" to "zbs", "dataset" to "zbs")

    /** The chain each account type is written in: a --chain btc/ada/xrp/trx/xtz reading must agree with it. */
    private val chainOfType = mapOf(0 to "zbc", 18 to "zbc", 10 to "zbs", 1 to "btc", 5 to "btc", 6 to "btc", 7 to "btc", 8 to "btc", 9 to "btc", 4 to "eth",
        11 to "sol", 12 to "dot", 13 to "ada", 14 to "xrp", 15 to "trx", 16 to "xtz")
    private val chainNames = mapOf("btc" to "Bitcoin", "ada" to "Cardano", "xrp" to "Ripple", "trx" to "Tron", "xtz" to "Tezos")

    private fun fail(why: String): Nothing = throw IllegalArgumentException(why)
    private fun hexN(s: String, n: Int) = s.length == n && s.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }
    private fun has0x(a: String) = a.startsWith("0x") || a.startsWith("0X")

    private fun zbcForm(a: String): ParsedAddress {
        val (prefix, payload) = decode(a) ?: fail("invalid ZooBC address checksum")
        return ParsedAddress(when (prefix) { "ZBS" -> AccountType.DATASET; "ZBQ" -> AccountType.QUANTUM; else -> AccountType.ZOOBC }, payload, a)
    }

    /** addresses.md 3, step 6: the reading the chain named asks for, or detection. */
    private fun hinted(a: String, hint: String?): ParsedAddress {
        if (a.isEmpty()) fail("empty address")
        when (hint) {
            "eth" -> { val h = if (a.length > 2 && has0x(a)) a.substring(2) else a; if (!hexN(h, 40)) fail("not a 20-byte Ethereum address"); return ParsedAddress(AccountType.ETHEREUM, hexToBytes(h), a) }
            "sol" -> { val d = base58Decode(a); if (d == null || d.size != 32) fail("not a 32-byte Solana address"); return ParsedAddress(AccountType.SOLANA, d, a) }
            "dot" -> { val ss = ss58Decode(a) ?: fail("not a valid SS58 address"); return ParsedAddress(AccountType.POLKADOT, ss.second, a) }
            "zbc", "zbs" -> return zbcForm(a)
        }
        // btc, ada, xrp, trx, xtz: detection reads the address; the hint is a check, never a reading
        val p = auto(a)
        if (hint != null && chainOfType[p.type] != hint) fail("not a ${chainNames[hint]} address: it reads as ${AccountType.name(p.type)}")
        return p
    }

    private const val B32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

    /** Shape only: PREFIX then a separator, or the bare form: 59 significant characters, ZBC/ZBQ/ZBS prefix, base32 body. */
    private fun looksZbc(a: String): Boolean {
        if (a.length > 4 && (a[3] == '_' || a[3] == '-')) return true
        val n = significant(a)
        return n.length == 59 && (n.startsWith("ZBC") || n.startsWith("ZBQ") || n.startsWith("ZBS")) && n.substring(3).all { it in B32_ALPHABET }
    }

    private fun bech32Bitcoin(a: String): ParsedAddress {
        val (_, version, prog) = segwitDecode(a) ?: fail("invalid Bitcoin bech32 address")
        return when {
            version == 0 && prog.size == 20 -> ParsedAddress(AccountType.BITCOIN_P2WPKH, prog, a)
            version == 0 && prog.size == 32 -> ParsedAddress(AccountType.BITCOIN_P2WSH, prog, a)
            version == 1 && prog.size == 32 -> ParsedAddress(AccountType.BITCOIN_TAPROOT, prog, a)
            else -> fail("unsupported Bitcoin witness program")
        }
    }

    private fun base58Bitcoin(a: String): ParsedAddress? {
        val raw = base58Decode(a)
        if (raw == null || raw.size != 25) return null
        val body = base58CheckDecode(a)
        if (body == null || body.size != 21) return null
        if (body[0] == 0x00.toByte()) return ParsedAddress(AccountType.BITCOIN_P2PKH, body.copyOfRange(1, 21), a)
        if (body[0] == 0x05.toByte()) return ParsedAddress(AccountType.BITCOIN_P2SH, body.copyOfRange(1, 21), a)
        return null
    }

    /** The main network's enterprise address (addr1v...) of a 28-byte payment key hash. */
    @JvmStatic fun cardanoEnterprise(keyHash: ByteArray): String = Encoding.bech32EncodePlain("addr", byteArrayOf(0x61) + keyHash)

    private fun cardano(a: String): ParsedAddress {
        val d = bech32DecodePlain(a)
        if (d == null || d.first != "addr" || d.second.isEmpty()) fail("invalid Cardano address (a typo or a wrong checksum)")
        val raw = d.second
        val kind = (raw[0].toInt() and 0xff) shr 4; val network = raw[0].toInt() and 0x0f
        if (network != 1) fail("a Cardano address of another network than the main network (network id $network)")
        if (kind == 6 && raw.size == 29) return ParsedAddress(AccountType.CARDANO, raw.copyOfRange(1, 29), a)
        if ((kind == 0 || kind == 2) && raw.size == 57) {
            // a base address (payment key + stake part) is the account of its payment key, written as its enterprise address
            val shown = cardanoEnterprise(raw.copyOfRange(1, 29))
            return ParsedAddress(AccountType.CARDANO, raw.copyOfRange(1, 29), shown, "$a is read as the account $shown (the enterprise address of its payment key)")
        }
        when (kind) {
            1, 3 -> fail("a Cardano base address whose payment part is a script: no key signs for it")
            4 -> fail("a Cardano pointer address: give the base (addr1q…) or enterprise (addr1v…) address of the payment key")
            5 -> fail("a Cardano pointer address of a script: no key signs for it")
            7 -> fail("a Cardano enterprise address of a script: no key signs for it")
            14, 15 -> fail("a Cardano reward (stake) address: it holds no payment key, so it names no account")
        }
        fail("invalid Cardano address (a header or a length no Cardano address has)")
    }

    internal const val ONE_CASE = "read as a Solana key only with the chain named (--chain solana): a Solana key is written in upper and lower case letters, " +
        "and this text is in one case (but for at most one letter), as a mistyped Bitcoin bech32 address is"

    /**
     * Detection (addresses.md 3, step 7). A text that begins like one form's address and is refused as it goes on to the
     * forms below that carry a checksum; the forms without one (Solana, 64 hex) are never tried for such a text.
     */
    private fun auto(a: String): ParsedAddress {
        val refusal = ArrayList<String>()
        if (a.length == 42 && has0x(a) && hexN(a.substring(2), 40)) return ParsedAddress(AccountType.ETHEREUM, hexToBytes(a.substring(2)), a)
        if (looksZbc(a)) return zbcForm(a)
        if (a.take(5).lowercase().let { it.startsWith("bc1") || it.startsWith("tb1") || it.startsWith("bcrt1") })
            try { return bech32Bitcoin(a) } catch (e: IllegalArgumentException) { refusal.add(e.message ?: "") }
        if ((a[0] == '1' || a[0] == '3') && a.length in 26..35) base58Bitcoin(a)?.let { return it }
        val low = a.take(11).lowercase()
        val decided = a.length > 5 && (a.startsWith("addr1") || a.startsWith("ADDR1"))
        var cardanoNote = ""
        if (low.startsWith("addr_test1")) cardanoNote = "a Cardano testnet address: the account is the main network's addr1… address of the same key"
        else if (low.startsWith("stake1") || low.startsWith("stake_test1")) cardanoNote = "a Cardano reward (stake) address: it holds no payment key, so it names no account"
        else if (!decided && a.length > 5 && low.startsWith("addr1")) cardanoNote = "invalid Cardano address (a typo or a wrong checksum)"
        if (decided) try { return cardano(a) } catch (e: IllegalArgumentException) { refusal.add(e.message ?: "") }
        if (a[0] == 'T' && a.length == 34) {
            val body = base58CheckDecode(a)
            if (body != null && body.size == 21 && body[0] == 0x41.toByte()) return ParsedAddress(AccountType.TRON, body.copyOfRange(1, 21), a)
            refusal.add("invalid Tron address")
        }
        if (a[0] == 'r' && a.length in 25..35) {
            val body = base58CheckDecode(a, RIPPLE_ALPHABET)
            if (body != null && body.size == 21 && body[0] == 0x00.toByte()) return ParsedAddress(AccountType.RIPPLE, body.copyOfRange(1, 21), a)
            refusal.add("invalid Ripple address")
        }
        if (a.startsWith("tz1")) {
            val body = base58CheckDecode(a)
            if (body != null && body.size == 23 && body[0] == 0x06.toByte() && body[1] == 0xa1.toByte() && body[2] == 0x9f.toByte()) return ParsedAddress(AccountType.TEZOS, body.copyOfRange(3, 23), a)
            refusal.add("invalid Tezos address")
        }
        ss58Decode(a)?.let { if (it.second.size == 32) return ParsedAddress(AccountType.POLKADOT, it.second, a) }
        if (refusal.isEmpty() && a.length in 32..44) {
            val d = base58Decode(a)
            if (d != null && d.size == 32) {
                val lower = a.count { it in 'a'..'z' }; val upper = a.count { it in 'A'..'Z' }
                if (minOf(lower, upper) > 1) return ParsedAddress(AccountType.SOLANA, d, a)
                refusal.add(ONE_CASE)
            }
        }
        if (refusal.isEmpty() && hexN(a, 64)) return ParsedAddress(AccountType.ZOOBC, hexToBytes(a), a)
        if (refusal.isNotEmpty()) fail(refusal.joinToString("; "))
        val raw = base58Decode(a)
        if (raw != null && raw.size > 40 && raw[0] == 0x82.toByte() && raw[1] == 0xd8.toByte() && raw[2] == 0x18.toByte())
            fail("a Cardano Byron (legacy) address: give the Shelley address (addr1…) of the account")
        if (cardanoNote.isNotEmpty()) fail(cardanoNote)
        fail("unrecognised address. Supported: ZooBC (ZBC_/ZBQ_/ZBS_), Bitcoin, Ethereum, Solana, Polkadot, Cardano, Ripple, Tron, Tezos. Use --chain to force one.")
    }

    /** Whether 40 hex digits are in mixed case and their EIP-55 checksum does not match. One case only carries no checksum. */
    @JvmStatic fun eip55Fails(digits: String): Boolean {
        if (!(digits.any { it in 'a'..'f' } && digits.any { it in 'A'..'F' })) return false
        val h = Encoding.bytesToHex(Encoding.keccak256(digits.lowercase().toByteArray()))
        return digits.withIndex().any { (i, c) -> (c in 'a'..'f' || c in 'A'..'F') && (h[i].digitToInt(16) >= 8) != (c in 'A'..'F') }
    }

    /**
     * Read an address as spec/addresses.md section 3 says; [chain] names the chain (--chain; a name that is no chain's is no
     * hint). A node's name (ZNK_) reads as the node's own account, type 17: [parseAccount] refuses it. What is refused is
     * refused: there is no second reading. Throws IllegalArgumentException.
     */
    @JvmStatic @JvmOverloads
    fun parse(text: String, chain: String = ""): ParsedAddress {
        val a = text.trim { it == ' ' || it == '\t' || it == '\r' || it == '\n' }
        val hint = if (chain.isEmpty()) null else chains[chain.lowercase()]
        val zoobcHint = hint == "zbc" || hint == "zbs"
        if ((hint == null || zoobcHint) && looksZbc(a)) {
            val prefix = significant(a).take(3)
            when (prefix) {
                "ZTX" -> fail("ZTX_ is a transaction id, not an account")
                "ZBG" -> fail("ZBG_ is a gateway's machine key, not an account: pay its owner's ZBC_ address")
                "ZBR" -> fail("ZBR_ is a relay's machine key, not an account: pay its owner's ZBC_ address")
                "ZBC", "ZBQ", "ZBS" -> {}
                "ZNK" -> { val p = hinted(a, hint); return if (p.type == AccountType.ZOOBC) ParsedAddress(AccountType.NODE, p.payload, a) else p }
                else -> fail("the prefix ${prefix}_ names no account (accounts are ZBC_ and ZBQ_, datasets ZBS_, node keys ZNK_)")
            }
        }
        if (hexN(a, 64)) {
            if (hint == "zbc") return ParsedAddress(AccountType.ZOOBC, hexToBytes(a), a)
            if (hint == null) fail("64 hex characters are a key or a hash, not an address: write the ZBC_ form, or say the chain is ZooBC to pay the account of that key")
        }
        if ((hint == null || hint == "eth") && a.length == 42 && has0x(a) && hexN(a.substring(2), 40) && eip55Fails(a.substring(2)))
            fail("the Ethereum address is in mixed case, so it carries an EIP-55 checksum, and the checksum does not match: a character is wrong")
        return hinted(a, hint)
    }

    /** Why [parseAccount] refuses a node's name. */
    const val NODE_NAME = "this is a node's name, not an account: name its owner's ZBC_ account"
    /** The node's own words for the two places of an envelope where a node's account may not stand (addresses.md 3). */
    const val NODE_RECEIVES_NOTHING = "a node's own account (type 17) receives nothing: name its owner's account"
    const val NODE_APPROVES_NO_ESCROW = "a node's own account (type 17) approves no escrow"
    private val roles = mapOf("recipient" to NODE_RECEIVES_NOTHING, "new_recipient" to NODE_RECEIVES_NOTHING, "receiver" to NODE_RECEIVES_NOTHING,
        "proposed_sender" to NODE_RECEIVES_NOTHING, "approver" to NODE_APPROVES_NO_ESCROW)

    internal fun isNodeName(text: String): Boolean = significant(text).startsWith("ZNK")

    /** Whether typed account bytes are a node's own account (type 17). */
    @JvmStatic fun isNodeAccount(account: ByteArray): Boolean = account.size >= 4 && account.copyOf(4).contentEquals(Bytes.le32(AccountType.NODE))

    /**
     * [parse] for text that names an account to pay, to approve or to write into a body: refuses a node's name (ZNK_).
     * [parse] reads such a name as the node's own account (type 17), which receives nothing: the chain refuses a transfer to
     * it (spec/node-keys.md 5, addresses.md 3). [role]: the parameter it is for; a recipient and an escrow approver are
     * refused in the node's own words. [NodeAccountError] for a node, IllegalArgumentException for any other text that is no account.
     */
    @JvmStatic @JvmOverloads
    fun parseAccount(text: String, chain: String = "", role: String = ""): ParsedAddress {
        if (isNodeName(text)) throw NodeAccountError(roles[role] ?: NODE_NAME)
        val p = parse(text, chain)
        if (p.type == AccountType.NODE) throw NodeAccountError(roles[role] ?: NODE_NAME)
        return p
    }

    /** A registry key parameter: 64 hex (optionally 0x) or a ZNK_/ZBG_/ZBR_ text address; 32 bytes. An account's address is none. */
    @JvmStatic
    fun parseKey32(text: String): ByteArray {
        if (text.length == 66 && text[3] == '_') {
            val prefix = text.take(3).uppercase()
            if (prefix != "ZNK" && prefix != "ZBG" && prefix != "ZBR") fail("a registry key is a ZNK_, ZBG_ or ZBR_ address or 64 hex characters, not a ${prefix}_ address")
            return decode(text)?.second ?: fail("invalid address checksum")
        }
        val h = if (has0x(text)) text.substring(2) else text
        if (!isHex(h, 64)) fail("key must be a 64-hex string or a ZNK_/ZBG_/ZBR_ address")
        return hexToBytes(h)
    }
}

/** Little-endian byte helpers. */
object Bytes {
    /** What does not fit its field is refused, never cut to its last bytes. */
    fun u32(v: Long, name: String): ByteArray { if (v !in 0..0xffffffffL) throw ToolError.usage("$name must be between 0 and 4294967295"); return le32(v.toInt()) }
    /** [b] behind its length in one byte. */
    fun str8(b: ByteArray): ByteArray { if (b.size > 255) throw ToolError.usage("a value of ${b.size} bytes is longer than 255 bytes"); return byteArrayOf(b.size.toByte()) + b }
    /** [b] behind its length in two bytes. */
    fun str16(b: ByteArray): ByteArray { if (b.size > 65535) throw ToolError.usage("a value of ${b.size} bytes is longer than 65535 bytes"); return le16(b.size) + b }
    fun le32(v: Int): ByteArray = ByteArray(4) { i -> (v ushr (8 * i)).toByte() }
    fun le16(v: Int): ByteArray = ByteArray(2) { i -> (v ushr (8 * i)).toByte() }
    fun le64(v: Long): ByteArray = ByteArray(8) { i -> (v ushr (8 * i)).toByte() }
    fun readLe64(b: ByteArray, off: Int): Long { var v = 0L; for (i in 7 downTo 0) v = (v shl 8) or (b[off + i].toLong() and 0xff); return v }
    fun readLe32(b: ByteArray, off: Int): Long { var v = 0L; for (i in 3 downTo 0) v = (v shl 8) or (b[off + i].toLong() and 0xff); return v }
    /** Unsigned lexicographic order. */
    fun compare(a: ByteArray, b: ByteArray): Int {
        for (i in 0 until minOf(a.size, b.size)) { val d = (a[i].toInt() and 0xff) - (b[i].toInt() and 0xff); if (d != 0) return d }
        return a.size - b.size
    }
}
