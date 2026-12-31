// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
package foundation.zoobc.zbc.cli

import foundation.zoobc.zbc.Address
import foundation.zoobc.zbc.AnswerTooLong
import foundation.zoobc.zbc.BatchAction
import foundation.zoobc.zbc.Body
import foundation.zoobc.zbc.Built
import foundation.zoobc.zbc.Bytes
import foundation.zoobc.zbc.Client
import foundation.zoobc.zbc.Commands
import foundation.zoobc.zbc.Custom
import foundation.zoobc.zbc.Encoding
import foundation.zoobc.zbc.Encryption
import foundation.zoobc.zbc.Escrow
import foundation.zoobc.zbc.ExitCode
import foundation.zoobc.zbc.Helpers
import foundation.zoobc.zbc.JsonText
import foundation.zoobc.zbc.KeyPair
import foundation.zoobc.zbc.Message
import foundation.zoobc.zbc.NoChainNamed
import foundation.zoobc.zbc.NodeAccountError
import foundation.zoobc.zbc.NodeKeyPair
import foundation.zoobc.zbc.NodeKeys
import foundation.zoobc.zbc.ParamDef
import foundation.zoobc.zbc.SignedTransaction
import foundation.zoobc.zbc.SigningContext
import foundation.zoobc.zbc.Spec
import foundation.zoobc.zbc.ToolError
import foundation.zoobc.zbc.Transaction
import foundation.zoobc.zbc.TxDef
import foundation.zoobc.zbc.Typed
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileDescriptor
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.PrintStream
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.Paths
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.PosixFilePermissions
import java.time.DateTimeException
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter

/** zbc-cli: every transaction as a subcommand, the helpers of spec/helpers.json, and the three message commands (spec/cli-contract.md). */
object Cli {
    const val DEFAULT_FEE = 5_000_000L

    private val CATEGORY: Map<String, String> = listOf(
        "value" to "send-zbc liquid-payment liquid-payment-stop send-zbc-batch send-message voucher-create voucher-claim voucher-extend allowance-offer allowance-reply",
        "tokens" to "transfer-token issue-token mint-token burn-token finance-token transfer-token-batch",
        "exchange" to "swap-create swap-accept swap-cancel market-create order-place order-cancel place-stop-order",
        "apps" to "app-create app-join app-move app-resign app-claim app-settle",
        "storage" to "store-file add-prepaid-storage dfs-create-file dfs-update-file dfs-delete-file fund-stored-file",
        "node" to "register-node update-node remove-node claim-node governance-vote queue-attendance storage-duty",
        "gateway" to "register-gateway unregister-gateway gateway-heartbeat archival-register archival-unregister register-relay relay-unregister registration-proof",
        "governance" to "register-release revoke-release release-authority-propose release-authority-accept",
        "keys" to "sign-message verify-message decrypt-message",
        "account" to "link-account unlink-account transfer-group-control set-member-permissions set-transact-policy set-split-policy sender-list-mode sender-list-add " +
            "sender-list-remove sender-list-show sender-list-check sender-list-entry block-set block-remove block-show block-check block-entry",
    ).flatMap { (group, names) -> names.split(" ").map { it to group } }.toMap()

    private val MESSAGE_COMMANDS: Map<String, Pair<String, List<ParamDef>>> = linkedMapOf(
        "sign-message" to ("Sign a message with a private key (ZBC-MSG-v2: bound to one chain, needs --genesis <hex> or a node)" to listOf(
            ParamDef("sender_privkey", "privkey", true, null, "Sender private key (64 hex)"), ParamDef("message", "string", true, null, "text to sign (hex bytes with --hex)"))),
        "verify-message" to ("Verify a message signature against a ZBC_ address (ZBC-MSG-v2 with the chain genesis; v1 accepted until 2026-12-01)" to listOf(
            ParamDef("address", "string", true, null, "signer's ZBC_ address (or 64-hex public key)"), ParamDef("message", "string", true, null, "the signed text (hex bytes with --hex)"),
            ParamDef("signature", "string", true, null, "64-byte Ed25519 signature, 128 hex"))),
        "decrypt-message" to ("Decrypt a transaction message sealed with --encrypt, with the recipient's private key (off-chain)" to listOf(
            ParamDef("sender_privkey", "privkey", true, null, "the recipient's private key (64 hex); '-' or omitted = ZBC_KEY"),
            ParamDef("message_hex", "string", true, null, "the transaction's message field as hex: ZBE1 then the sealed box"))),
    )

    // ZBC_KEY with one positional short and a 64-hex first positional: a typed key with a later argument missing would
    // shift into the recipient (or the body) and be published on chain, so the tool refuses (cli-contract.md section 1).
    const val KEY_GIVEN_TWICE = "ZBC_KEY is set and the first argument looks like a private key: give the key one way"

    // Options that belong to single commands: a description lists the ones it takes in `options`, any other command refuses them.
    private val COMMAND_FLAGS = listOf("--private")
    private val COMMAND_OPTIONS = listOf("--allow", "--holder", "--request", "--qr-file", "--create-tx-id", "--test", "--node")
    const val VOUCHER_ON_THE_COMMAND_LINE = "voucher_qr is a private key: it is never given on the command line, where the process list and the shell history show it; set " +
        "ZBC_VOUCHER (and give @env, or nothing, in its place), pass - to read it from stdin, or give it in --json-input"
    // The environment's values this tool reads count as typed (cli-contract.md 4). ZBC_KEY and the other variables that are the place FOR a
    // secret are not among them: nothing prints those.
    private val TYPED_VARIABLES = listOf("ZBC_API", "ZBC_TIMEOUT", "ZOOBC_GENESIS_HASH")
    /** --timeout bounds each wait on the node, and no wait is longer than a day (cli-contract.md 2). */
    const val TIMEOUT_MOST = 86400L
    const val PROOF_NOT_CHECKED = "the proof's ML-DSA-44 signature was not checked here: check the line with the C++ zbc-cli before sending"
    const val NEW_KEY_NOT_NAMED = "ZBC_NEW_NODE_KEY is set, but the command names no new key: give @env to change the node's key, or unset the variable to change the stake only"
    /**
     * U+FFFD in an argument: under a locale that is not UTF-8 the Java runtime puts it in the place of every character of the command
     * line that is not ASCII, so what was typed is lost, and signing it would sign another text.
     */
    const val ARGUMENT_NOT_READ = "an argument holds U+FFFD, the mark of a character that could not be read: under a locale that is not UTF-8 (LC_ALL=C, POSIX, or none set) " +
        "the Java runtime reads every character of the command line that is not ASCII so, and the text that was typed is lost. Nothing was signed. " +
        "Run with LC_ALL=C.UTF-8 (or another UTF-8 locale), or give the values with --json-input, which is read as UTF-8 whatever the locale"
    private const val OFFLINE_NEEDS_GENESIS = "--offline needs --genesis <hex|v1> (or ZOOBC_GENESIS_HASH): nothing is asked of a node"
    private val INT64_MAX = BigInteger.valueOf(Long.MAX_VALUE)
    private val INTEGER_KINDS = listOf("int64", "uint64", "uint32", "uint8")

    private fun usage(words: String) = ToolError.usage(words)
    private fun s(text: String) = JsonPrimitive(text)
    private fun hex(b: ByteArray) = Encoding.bytesToHex(b)

    /** Where a run reads and writes. Nothing of the environment is read but through [env]. */
    class Io internal constructor(val stdin: InputStream, val stdout: PrintStream, val stderr: PrintStream, val env: (String) -> String?, terminal: () -> Boolean,
                                  /** Reads one line at the terminal that is not shown while it is typed: the prompt, and what reads a line of [stdin]. */
                                  private val hidden: (String, () -> String?) -> String) {
        constructor(stdin: InputStream, stdout: PrintStream, stderr: PrintStream, env: (String) -> String?, isTty: Boolean) :
            this(stdin, stdout, stderr, env, { isTty }, { prompt, line -> stderr.print(prompt); stderr.flush(); line() ?: "" })

        /** Standard input is a terminal; looked at only where it matters. */
        val isTty: Boolean by lazy(terminal)

        internal fun variable(name: String): String = env(name) ?: ""

        /** One line of standard input without its line end, read byte by byte so that the next reader finds the rest; null at the end. */
        internal fun line(): String? {
            val out = ByteArrayOutputStream()
            while (true) {
                val c = stdin.read()
                if (c < 0) { if (out.size() == 0) return null; break }
                if (c == '\n'.code) break
                out.write(c)
            }
            return JsonText.utf8(out.toByteArray()) ?: throw ToolError.usage("a line of standard input is no UTF-8: nothing was signed")   // never read as another text
        }

        /** A private key or a voucher's QR text asked at a terminal: nothing of it is shown while it is typed. */
        internal fun secret(prompt: String): String = hidden(prompt) { line() }
    }

    internal class EscrowTerms { var approver: String? = null; var commission: Long? = null; var timeout: Long? = null; var instruction: String? = null }

    internal class Options(io: Io) {
        var api = io.variable("ZBC_API").ifEmpty { "http://localhost:8080" }
        var apiGiven = false; var feeGiven = false
        /** null = not given: DEFAULT_FEE, or 0 when a node's own account sends. */
        var fee: Long? = null
        var timeout = 20L
        var genesis = ""; var jsonInput = false; var verbose = false; var encrypt = false; var hex = false; var offline = false; var help = false
        var message: String? = null
        var chain = ""
        var escrow: EscrowTerms? = null
        var timestamp: Long? = null
        var token: String? = null
        /** The parameter token_id was given as well, and is not empty. */
        var tokenNamed = false
        /** --rule <name>=on|off, as given. */
        val rules = LinkedHashMap<String, Boolean>()
        /** A command's own options (--private, --allow ...): the description names them. */
        val opts = LinkedHashMap<String, String>()

        init {
            val t = io.variable("ZBC_TIMEOUT")   // anything but 1 .. 86400 in digits is not used, without a word
            if (Body.digitsOnly(t) && t.length <= 18 && t.toLong() in 1..TIMEOUT_MOST) timeout = t.toLong()
        }
    }

    /** Refuse a command option the command does not take, and a rule stated as off (cli-contract.md 9). */
    private fun checkCommandOptions(def: TxDef, o: Options) {
        for (name in o.opts.keys) if (name.substring(2) !in def.options) throw usage("$name does not apply to ${def.command}")
        if (!o.message.isNullOrEmpty() && "message" !in def.options) throw usage("${def.command} carries no message")
        for ((name, on) in o.rules) if (!on && name in def.rules)
            throw usage("this tool builds the form of rule $name in force (the chains of 0.7.2): --rule $name=off asks for the form before it, which it does not build; nothing was signed")
    }

    private fun out(io: Io, v: JsonElement) { io.stdout.print(JsonText.pretty(v) + "\n"); io.stdout.flush() }

    /** Every error leaves through here, so no sentence that quotes what it refuses need know of typed keys. */
    private fun emitError(io: Io, e: ToolError, verbose: Boolean): Int {
        if (verbose) { io.stderr.print("Error: ${Typed.without(e.text)}\n"); io.stderr.flush() }
        else {
            val j = LinkedHashMap(e.toJson())
            for (k in listOf("error", "hint")) JsonText.text(j[k])?.let { j[k] = s(Typed.without(it)) }
            out(io, JsonObject(j))
        }
        return e.code
    }

    private fun checkEscrow(e: EscrowTerms): EscrowTerms {
        val approver = e.approver
        if (approver.isNullOrEmpty()) throw usage("Escrow requires --escrow-approver")
        try { Address.parseAccount(approver, "", "approver") } catch (x: NodeAccountError) { throw usage(x.message ?: "") }
        catch (x: IllegalArgumentException) { throw usage("invalid escrow approver: ${x.message}") }
        if ((e.timeout ?: 0) <= 0) throw usage("Escrow requires --escrow-timeout > 0")
        if ((e.commission ?: 0) < 0) throw usage("Escrow commission cannot be negative")
        if (e.commission == null) e.commission = 0
        if (e.instruction == null) e.instruction = ""
        return e
    }

    internal fun parseArgs(argv: List<String>, io: Io): Pair<List<String>, Options> {
        val o = Options(io)
        val positional = ArrayList<String>()
        val escrow = EscrowTerms()
        var escrowSeen = false
        var i = 0
        fun need(what: String = ""): String { if (i + 1 >= argv.size) throw usage("${argv[i]} requires a value$what"); return argv[i + 1] }
        fun integer(text: String, what: String, name: String): Long {
            if (!Body.digitsOnly(text, true)) throw usage(what)
            val n = BigInteger(text)
            if (n < BigInteger.valueOf(Long.MIN_VALUE) || n > INT64_MAX) throw usage(what)
            if (text.startsWith("-")) throw usage("$name must not be negative, got: $text")   // no number is negative (cli-contract.md 1)
            return n.toLong()
        }
        while (i < argv.size) {
            val a = argv[i]
            when {
                a == "-v" || a == "--verbose" -> o.verbose = true
                a == "--json" -> o.verbose = false
                a == "--json-input" -> o.jsonInput = true
                a == "--encrypt" -> o.encrypt = true
                a == "--hex" -> o.hex = true
                a == "--offline" -> o.offline = true
                a == "-h" || a == "--help" -> o.help = true
                a == "--message" -> { o.message = need(); i++ }
                a == "--fee" -> { o.fee = integer(need(), "--fee must be a whole number of atomic units", a); i++ }
                a == "--api" -> { o.api = need(); o.apiGiven = true; i++ }
                a == "--timeout" || a == "--timeout-seconds" -> {
                    val v = need(" (seconds)"); i++
                    if (!Body.digitsOnly(v)) throw usage("$a must be a whole number of seconds")
                    val n = BigInteger(v)
                    if (n > BigInteger.valueOf(TIMEOUT_MOST)) throw usage("$a (seconds) is out of range (at most $TIMEOUT_MOST), got: $v")
                    if (n.signum() <= 0) throw usage("$a must be > 0")
                    o.timeout = n.toLong()
                }
                a == "--genesis" -> { o.genesis = need(); i++ }
                a == "--chain" -> { o.chain = need(); i++ }
                a == "--token" -> { o.token = need(); i++ }
                a == "--rule" -> {
                    val v = need(" (<name>=on|off)"); i++
                    val name = v.substringBefore('='); val state = if ('=' in v) v.substringAfter('=') else ""
                    if (name.isEmpty() || (state != "on" && state != "off")) throw usage("--rule takes <name>=on or <name>=off")
                    if (name in o.rules) throw usage("--rule $name is given twice")
                    o.rules[name] = state == "on"
                }
                a in COMMAND_FLAGS -> o.opts[a] = ""
                a in COMMAND_OPTIONS -> { o.opts[a] = need(); i++ }
                a == "--timestamp" -> {
                    val v = need(" (Unix seconds)"); i++
                    val n = integer(v, "--timestamp must be a whole number of Unix seconds", "--timestamp (Unix seconds)")
                    if (n <= 0) throw usage("--timestamp must be > 0")
                    o.timestamp = n
                }
                a == "--escrow-approver" -> { escrow.approver = need(); escrowSeen = true; i++ }
                a == "--escrow-commission" -> { escrow.commission = integer(need(), "--escrow-commission must be a whole number of atomic units", a); escrowSeen = true; i++ }
                a == "--escrow-timeout" -> { escrow.timeout = integer(need(), "--escrow-timeout must be a Unix timestamp in seconds", "--escrow-timeout (a Unix timestamp in seconds)"); escrowSeen = true; i++ }
                a == "--escrow-instruction" -> { escrow.instruction = need(); escrowSeen = true; i++ }
                a.length > 1 && a[0] == '-' && !(Character.isDigit(a[1]) || a[1] == '.') -> throw usage("Unknown option: $a")
                else -> positional.add(a)
            }
            i++
        }
        if (o.offline && o.genesis.isEmpty() && io.variable("ZOOBC_GENESIS_HASH").isEmpty()) throw usage(OFFLINE_NEEDS_GENESIS)
        if (escrowSeen) o.escrow = checkEscrow(escrow)
        return positional to o
    }

    /**
     * A whole number of --json-input: a JSON integer, or a text of digits only. Never negative (cli-contract.md 7); no sign, no space,
     * no fraction, no exponent, and no true or null read as a number.
     */
    private fun whole(value: JsonElement, field: String): Long {
        val text = JsonText.whole(value)?.toString() ?: JsonText.text(value)
            ?: throw usage("$field must be a whole number (a JSON integer or a text of digits), got: ${named(value)}")
        if (text.startsWith("-") && Body.digitsOnly(text.substring(1))) throw usage("$field must not be negative, got: $text")
        if (!Body.digitsOnly(text) || BigInteger(text) > INT64_MAX) throw usage("$field must be a whole number (a JSON integer or a text of digits), got: ${Body.shown(text)}")
        return text.toLong()
    }

    /** A value of the JSON in a refusal: its kind, or how it is written. */
    private fun named(x: JsonElement): String = when { x is JsonObject -> "an object"; x is JsonArray -> "a list"; JsonText.text(x) != null -> "a text"; else -> JsonText.dumps(x) }

    private val LEAST_WHOLE = BigInteger.ONE.shiftLeft(63).negate()
    private val MOST_WHOLE = BigInteger.ONE.shiftLeft(64) - BigInteger.ONE

    /**
     * Every member of the object of --json-input is read or refused, never passed over (cli-contract.md 1): a payment whose "escrow"
     * is a text must not go out without its escrow, nor what says "offline": "true" to a node.
     */
    private fun checkJson(j: JsonObject, params: List<ParamDef>) {
        fun fault(name: String, what: String, x: JsonElement) = usage("$name must be $what, got: ${named(x)}")
        for ((name, x) in j) when {
            params.any { it.name == name } -> if (JsonText.text(x) == null && JsonText.whole(x).let { it == null || it < LEAST_WHOLE || it > MOST_WHOLE }) throw fault(name, "a whole number or a text (in quotes)", x)
            name == "offline" || name == "hex" || name == "verbose" -> if (!JsonText.isBool(x)) throw fault(name, "true or false", x)
            name == "api_url" || name == "message" -> if (JsonText.text(x) == null) throw fault(name, "a text (in quotes)", x)
            name == "escrow" -> {
                if (x !is JsonObject) throw fault(name, "an object with approver, commission, timeout and instruction", x)
                for ((part, y) in x) when (part) {
                    "approver", "instruction" -> if (JsonText.text(y) == null) throw fault("escrow.$part", "a text (in quotes)", y)
                    "commission", "timeout" -> {}   // whole() reads them
                    else -> throw usage("unknown field in the JSON: escrow.$part")
                }
            }
            name == "fee" || name == "timeout_seconds" || name == "timestamp" -> {}   // whole() reads them
            else -> throw usage("unknown field in the JSON: $name (an option such as --encrypt, --chain or --genesis is typed on the command line)")
        }
    }

    /** What the JSON says counts as typed, not only how it is written: "\u0063" in the middle of a key is the character c. */
    private fun noteSaid(x: JsonElement) {
        when (x) {
            is JsonObject -> for ((name, y) in x) { Typed.note(name); noteSaid(y) }
            is JsonArray -> x.forEach { noteSaid(it) }
            is JsonPrimitive -> JsonText.text(x)?.let { Typed.note(it) }
        }
    }

    /**
     * An empty text in the place of a parameter that has a default is the default (cli-contract.md 1). One with `min_bytes` is never
     * read so: a multisig's empty nonce would be the nonce 0, another account's.
     */
    private fun orDefault(p: ParamDef, value: String): String = if (value.isEmpty() && !p.default.isNullOrEmpty() && p.min_bytes == null) p.default else value

    private fun isPlaceholder(text: String) = text == "-" || text == "@env" || text == "env:ZBC_KEY"

    /**
     * The private keys besides the sender's: '-' is one line of standard input, '@env' or nothing the variable the description
     * names (cli-contract.md 1), but for update-node's new key, which has to be named. So no key has to stand on the command
     * line, where every user of the machine can read it.
     */
    internal fun readSecrets(params: List<ParamDef>, values: MutableMap<String, String>, io: Io) {
        for (p in params) {
            if (p.name == "sender_privkey" || (p.kind != "privkey" && p.env.isNullOrEmpty())) continue
            val name = p.name; val variable = p.env ?: ""
            var v = values[name] ?: ""
            if (v == "-") {
                v = (if (io.isTty) io.secret("${p.help}: ") else io.line() ?: "").trim()
                if (v.isEmpty()) throw usage("$name is '-' but nothing was read from standard input")
            } else if (v == "@env") {
                v = if (variable.isNotEmpty()) io.variable(variable) else ""
                if (v.isEmpty()) throw usage("$name is @env but ${if (variable.isNotEmpty()) "$variable is not set" else "no variable holds it: pass - and give it on standard input"}")
            } else if (v.isEmpty() && name == "new_node_privkey") {   // a variable left in the environment must not make a stake update a key change
                if (variable.isNotEmpty() && io.variable(variable).isNotEmpty()) throw usage(NEW_KEY_NOT_NAMED)
            } else if (v.isEmpty() && variable.isNotEmpty()) {
                v = io.variable(variable)
                if (v.isEmpty() && p.required) throw usage("$name is required: set $variable, pass - to give it on standard input, or use --json-input")
            }
            values[name] = v
        }
    }

    private fun resolveParams(params: List<ParamDef>, positional: List<String>, o: Options, io: Io): MutableMap<String, String> {
        val values = LinkedHashMap<String, String>()
        val keyIsFirst = params.firstOrNull()?.name == "sender_privkey"
        val envKey = if (keyIsFirst) io.variable("ZBC_KEY") else ""
        if (o.jsonInput) {
            val text = JsonText.utf8(io.stdin.readBytes())?.trim() ?: throw usage("Invalid JSON input")   // never signed with other characters in it
            Typed.note(text)
            if (text.isEmpty()) throw usage("No JSON input received on stdin")
            val j = JsonText.parse(text) as? JsonObject ?: throw usage("Invalid JSON input")
            noteSaid(j)
            checkJson(j, params)
            for (p in params) {
                val given = j[p.name]
                var v = when {
                    given != null -> orDefault(p, JsonText.text(given) ?: JsonText.whole(given).toString())   // checkJson: a text or a whole number
                    !p.default.isNullOrEmpty() -> p.default
                    p.name == "sender_privkey" && envKey.isNotEmpty() -> envKey
                    p.required && !(!p.env.isNullOrEmpty() && io.variable(p.env).isNotEmpty()) -> throw usage("Missing required field: ${p.name}")
                    else -> ""
                }
                if (keyIsFirst && p.name == "sender_privkey" && isPlaceholder(v)) {
                    if (envKey.isEmpty()) throw usage("sender_privkey is '-' but ZBC_KEY is not set")
                    v = envKey
                }
                values[p.name] = v
                if (p.name == "token_id" && given != null && JsonText.text(given) != "") o.tokenNamed = true
            }
            j["fee"]?.let { o.fee = whole(it, "fee") }
            j["timeout_seconds"]?.let { val n = whole(it, "timeout_seconds"); if (n <= 0 || n > TIMEOUT_MOST) throw usage("timeout_seconds must be 1 .. $TIMEOUT_MOST"); o.timeout = n }
            j["timestamp"]?.let { val n = whole(it, "timestamp"); if (n <= 0) throw usage("timestamp must be > 0"); o.timestamp = n }
            // an option that was typed stays, whatever the JSON says
            if (JsonText.isTrue(j["offline"])) o.offline = true
            if (JsonText.isTrue(j["hex"])) o.hex = true
            if (JsonText.isTrue(j["verbose"])) o.verbose = true
            JsonText.text(j["api_url"])?.let { o.api = it }
            if (params.none { it.name == "message" }) JsonText.text(j["message"])?.let { o.message = it }   // sign-message's message is its parameter
            (j["escrow"] as? JsonObject)?.let { e ->
                val terms = EscrowTerms()
                e["commission"]?.let { terms.commission = whole(it, "escrow.commission") }
                e["timeout"]?.let { terms.timeout = whole(it, "escrow.timeout") }
                terms.approver = JsonText.text(e["approver"]); terms.instruction = JsonText.text(e["instruction"])
                o.escrow = checkEscrow(terms)
            }
            if (o.offline && o.genesis.isEmpty() && io.variable("ZOOBC_GENESIS_HASH").isEmpty()) throw usage(OFFLINE_NEEDS_GENESIS)
            readSecrets(params, values, io)
            return values
        }
        if (positional.isEmpty() && io.isTty && o.verbose) {
            for (p in params) {
                val prompt = "  ${p.help}${if (!p.default.isNullOrEmpty()) " [${p.default}]" else ""}: "
                val answer = if (p.kind == "privkey" || p.kind == "voucher") io.secret(prompt) else { io.stdout.print(prompt); io.stdout.flush(); io.line() ?: "" }
                var v = answer.trim().ifEmpty { p.default ?: "" }
                if (p.name == "sender_privkey" && (v.isEmpty() || isPlaceholder(v))) v = envKey
                if (p.required && v.isEmpty()) throw usage("Missing required argument: ${p.name}")
                values[p.name] = v
            }
            return values
        }
        val pos = positional.toMutableList()
        if (keyIsFirst) {
            val required = params.count { it.required && it.default.isNullOrEmpty() }
            if (pos.isNotEmpty() && isPlaceholder(pos[0])) {
                if (envKey.isEmpty()) throw usage("key argument is '-' but ZBC_KEY is not set")
                pos[0] = envKey
            } else if (envKey.isNotEmpty() && pos.size + 1 == required) {
                if (pos.isNotEmpty() && (Encoding.isHex(pos[0], 64) || NodeKeys.isKeyText(pos[0]))) throw usage(KEY_GIVEN_TWICE)
                pos.add(0, envKey)
            }
        }
        params.forEachIndexed { i, p ->
            if (i < pos.size) {
                values[p.name] = orDefault(p, pos[i])
                if (p.name == "token_id" && pos[i].isNotEmpty()) o.tokenNamed = true
                if (p.kind == "voucher" && pos[i] !in listOf("", "-", "@env")) throw usage(VOUCHER_ON_THE_COMMAND_LINE)
            } else if (!p.default.isNullOrEmpty()) values[p.name] = p.default
            else if (p.required) throw usage("Missing required argument: ${p.name}${if (i == 0 && keyIsFirst) " (pass it, or set ZBC_KEY)" else ""}")
            else values[p.name] = ""
        }
        val extra = pos.drop(params.size)
        if (extra.size > 2) throw usage("Unexpected extra argument ${Body.shown(extra[2])}: this command takes ${params.size} arguments, then optionally [fee] [api_url]")
        if (extra.isNotEmpty() && o.fee != null)
            throw usage("The fee is given twice (--fee and the positional ${Body.shown(extra[0])}); give it once. If that value was meant as another field, this command does not take it.")
        if (extra.size > 1 && o.apiGiven) throw usage("The node URL is given twice (--api and the positional ${Body.shown(extra[1])}); give it once.")
        if (extra.isNotEmpty()) {
            if (!Body.digitsOnly(extra[0]) || BigInteger(extra[0]) > INT64_MAX)   // a negative one too
                throw usage("Fee must be a whole number of atomic units, got ${Body.shown(extra[0])}. The API endpoint is passed with --api URL, not as a positional argument.")
            o.fee = extra[0].toLong()
        }
        if (extra.size > 1) o.api = extra[1]
        readSecrets(params, values, io)
        return values
    }

    private fun commandOf(cmd: String): Triple<String, List<ParamDef>, Int>? {
        MESSAGE_COMMANDS[cmd]?.let { return Triple(it.first, it.second, 0) }
        Spec.helper(cmd)?.let { return Triple(it.description, it.params, 0) }
        return Spec.command(cmd)?.let { Triple(it.description, it.params, it.type) }
    }

    private fun printList(io: Io) {
        val entries = (Spec.commands.map { it.command to it.description } + MESSAGE_COMMANDS.map { it.key to it.value.first } + Spec.helpers.values.map { it.command to it.description })
            .sortedWith(compareBy({ it.first }, { it.second }))
        val groups = entries.groupBy({ CATEGORY[it.first] ?: "other" }, { "  %-26s%s".format(it.first, it.second) })
        val lines = arrayListOf("ZooBC unified transaction CLI — ${entries.size} commands.", "  Default: JSON in, JSON out.   --verbose: prompt each field + text output.",
            "  echo '{...}' | zbc-cli <cmd> --json-input     zbc-cli help <cmd>  (fields for one tx)", "")
        for (g in listOf("value", "tokens", "exchange", "apps", "storage", "account", "node", "gateway", "governance", "keys", "other")) groups[g]?.let { lines.add("[$g]"); lines.addAll(it); lines.add("") }
        lines.add("First param is the sender private key (or set ZBC_KEY and omit it / pass '-'); verify-message takes an address.")
        lines.add("`zbc-cli help <cmd>` shows a command's JSON fields; `zbc-cli <cmd> --help` the options, env vars and exit codes.")
        io.stdout.print(lines.joinToString("\n") + "\n")
    }

    private fun unknownCommand(cmd: String, io: Io): Int { io.stderr.print("Unknown command: ${Typed.without(cmd)} (try `zbc-cli list`)\n"); return ExitCode.USAGE }

    private fun printHelp(cmd: String, io: Io): Int {
        val (desc, params, type) = commandOf(cmd) ?: return unknownCommand(cmd, io)
        val lines = arrayListOf("$cmd — $desc  (tx type $type)", "JSON fields (default: JSON in/out; --json-input reads them on stdin; positional order matches):")
        val sample = LinkedHashMap<String, JsonElement>()
        for (p in params) {
            lines.add("  %-18s%s%s%s".format(p.name, if (p.required) "(required) " else "(optional) ", p.help, if (!p.default.isNullOrEmpty()) "  [default: ${p.default}]" else ""))
            sample[p.name] = s(p.default?.takeIf { it.isNotEmpty() } ?: "...")
        }
        lines.add("Sample: " + JsonText.dumps(JsonObject(sample)))
        lines.add("Run with --verbose to be prompted for each field and get human-readable output.")
        io.stdout.print(lines.joinToString("\n") + "\n")
        return 0
    }

    private const val USAGE_TEXT = """Options:
  -v, --verbose         Verbose output (default is JSON)
  --json-input          Read parameters from JSON on stdin
  --chain <name>        Read the recipient as this chain: zbc, btc, eth, sol, dot, ada, xrp, trx, xtz
  --message <text>      Optional transaction message
  --encrypt             Encrypt --message to the recipient (ZBC only)
  --genesis <hex|v1>    Sign for this chain (its genesis block hash) without asking the node; 'v1' = legacy unbound digest (transactions only: sign-message needs the hash). Default: ask --api.
  --escrow-approver <addr>   Escrow approver address
  --escrow-commission <n>    Escrow commission (atomic units)
  --escrow-timeout <n>       Escrow timeout as a FUTURE Unix timestamp (seconds)
  --escrow-instruction <s>   Escrow instruction
  --fee <n>             Transaction fee (default: 5000000 = 0.05 ZBC, or what the node says a long transaction costs; 0 for a node's typed key)
  --api <url>           API endpoint (default: ${'$'}ZBC_API, else http://localhost:8080)
  --timeout <s>         Bound for each wait on the node, seconds: to connect, to send, for the next part of
                        its answer, 1 to 86400 (default: ${'$'}ZBC_TIMEOUT, else 20; also --timeout-seconds). It is no bound for
                        the whole command, which makes several calls: the chain's identity, the price when no
                        --fee is given, the transaction itself. An answer is read up to 4 MiB.
  --hex                 sign-message/verify-message: the message is hex bytes, not text
  --offline             Build, sign and hash, print unsigned_bytes, digest, signature, transaction_bytes and transaction_hash, exit 0 without submitting. Needs --genesis.
  --timestamp <n>       Transaction timestamp, Unix seconds (default: now)

Environment:
  ZBC_KEY               Sender private key (64 hex), used when the key argument is omitted or '-'
  ZBC_NODE_KEY          A node's private key, for a node_privkey given as '@env' (ZBC_NEW_NODE_KEY: new_node_privkey, only as '@env')
  ZBC_REGISTERED_KEY    The gateway's or relay's private key, for a gateway_privkey or relay_privkey given as '@env' or left out
                        ('-' reads any private key but the sender's from standard input, one line each)
  ZBC_API, ZBC_TIMEOUT  Defaults for --api and --timeout
  ZOOBC_GENESIS_HASH    Default for --genesis

Exit codes:
  0 ok  1 internal  2 usage  3 node unreachable  4 insufficient balance  5 fee too low
  6 rejected by node  7 not found  8 timeout  9 node busy (5xx)  10 signature invalid
  JSON errors carry the same code as "exit_code" and its name as "error_class".
"""

    private fun printUsage(cmd: String, params: List<ParamDef>, io: Io) {
        val args = params.joinToString("") { if (it.required) " <${it.name}>" else " [${it.name}]" }
        val list = params.joinToString("\n") { "  %-22s%s".format(it.name, it.help) }
        io.stdout.print("zbc-cli $cmd\n\nUsage:\n  zbc-cli $cmd [options]$args [fee] [api_url]\n\n$USAGE_TEXT\nParameters:\n$list\n")
    }

    private fun messageBytes(text: String, hexInput: Boolean): ByteArray =
        if (!hexInput) text.toByteArray() else if (Encoding.isHex(text)) Encoding.hexToBytes(text) else throw usage("--hex message is not valid hex")

    private fun runSignMessage(v: Map<String, String>, o: Options, io: Io): Int {
        val key = v["sender_privkey"] ?: ""
        if (!Encoding.isHex(key, 64)) throw usage("Private key must be 64 hex characters (32 bytes)")
        val msg = messageBytes(v["message"] ?: "", o.hex)
        // ZBC-MSG-v2 binds the signature to one chain: the genesis comes from a node or --genesis, as for transactions.
        val ctx = signingContext(o, Client(o.api, o.timeout), io)
        if (ctx.genesisHash.size != 32) throw usage("ZBC-MSG-v2 binds the signature to one chain: it needs the chain's genesis (a node, or --genesis <hex>)")
        val signed = Message.sign(KeyPair.fromHex(key), msg, ctx.genesisHash)
        if (o.verbose) { io.stdout.print("Address:   ${signed.address}\nDigest:    ${signed.digest}\nSignature: ${signed.signature}\n"); return 0 }
        val m = linkedMapOf<String, JsonElement>("success" to JsonPrimitive(true), "scheme" to s(signed.scheme), "genesis_hash" to s(signed.genesisHash), "address" to s(signed.address),
            "public_key" to s(signed.publicKey), "message_hex" to s(signed.messageHex), "digest" to s(signed.digest), "signature" to s(signed.signature))
        if (!o.hex) m["message"] = s(v["message"] ?: "")
        out(io, JsonObject(m))
        return 0
    }

    private fun runVerifyMessage(v: Map<String, String>, o: Options, io: Io): Int {
        val pub = Message.publicKeyOf(v["address"] ?: "") ?: throw usage("address must be a ZBC_ account (Ed25519) address")
        val msg = messageBytes(v["message"] ?: "", o.hex)
        val signature = v["signature"] ?: ""
        if (!Encoding.isHex(signature)) throw usage("signature must be hex")
        if (signature.length != 128) throw usage("signature must be 64 bytes (128 hex characters)")
        // v2 first (needs the chain genesis: a node, or --genesis <hex>); v1 only until its sunset.
        val genesis = try { signingContext(o, Client(o.api, o.timeout), io).genesisHash.takeIf { it.size == 32 } } catch (e: ToolError) { null }   // none known: only v1 can verify
        val r = Message.check(v["address"] ?: "", msg, Encoding.hexToBytes(signature), genesis)
        val address = Address.encode(pub, "ZBC")
        val code = if (r.valid) ExitCode.OK else ExitCode.VERIFY_FAILED
        if (o.verbose) io.stdout.print("${if (r.valid) "VALID" else "INVALID"} signature for $address\n")
        else out(io, JsonObject(linkedMapOf("success" to JsonPrimitive(true), "valid" to JsonPrimitive(r.valid), "scheme" to s(r.scheme), "address" to s(address),
            "digest" to s(hex(r.digest)), "exit_code" to JsonPrimitive(code), "error_class" to s(if (r.valid) "ok" else "verify_failed"))))
        return code
    }

    private fun runDecryptMessage(v: Map<String, String>, o: Options, io: Io): Int {
        val key = v["sender_privkey"] ?: ""
        if (!Encoding.isHex(key, 64)) throw usage("Private key must be 64 hex characters (32 bytes)")
        if (!Encoding.isHex(v["message_hex"] ?: "")) throw usage("message_hex must be hex")
        val field = Encoding.hexToBytes(v["message_hex"] ?: "")
        if (!Encryption.isSealed(field)) throw usage("message is not encrypted (no ZBE1 prefix)")
        val plaintext = Encryption.openSealed(field, Encoding.hexToBytes(key)) ?: throw ToolError(ExitCode.VERIFY_FAILED, "decryption failed: the key does not open this message, or it is corrupted")
        val text = String(plaintext, Charsets.UTF_8)
        if (o.verbose) io.stdout.print(text + "\n")
        else out(io, JsonObject(linkedMapOf("success" to JsonPrimitive(true), "recipient" to s(KeyPair.fromHex(key).address), "message" to s(text), "message_hex" to s(hex(plaintext)))))
        return 0
    }

    private fun signingContext(o: Options, client: Client, io: Io): SigningContext {
        val g = o.genesis.ifEmpty { io.variable("ZOOBC_GENESIS_HASH") }
        if (g.isNotEmpty()) return try { SigningContext.of(g) } catch (e: IllegalArgumentException) { throw usage(e.message ?: "") }
        try { return client.signingRule() }
        catch (e: NoChainNamed) { throw e }     // it answered, and is no node of a chain: the words are its own
        catch (e: AnswerTooLong) { throw e }
        catch (e: ToolError) {
            if ((e.code == ExitCode.NODE_UNREACHABLE || e.code == ExitCode.TIMEOUT) && "http_code" !in e.extra)   // no answer; an answer's status is named in its own words
                throw ToolError(e.code, "${if (e.code == ExitCode.TIMEOUT) "timed out reading" else "cannot read"} /api/v1/node/info from ${o.api} to learn which chain to sign for; " +
                    "pass --genesis <hex> to sign for a known chain")
            throw e
        }
    }

    /**
     * Refuse what is wrong for the kind of node keys the chain has; a command that signs for a node asks, unless --genesis or --offline
     * says not to. ZOOBC_GENESIS_HASH alone names the chain to sign for and does not stop the question (node-keys.md 7).
     */
    private fun checkChain(def: TxDef, v: Map<String, String>, o: Options, client: Client, ctx: SigningContext, io: Io) {
        if (o.genesis.isNotEmpty() || o.offline || !NodeKeys.isNodeCommand(def.command)) return
        var known = ctx.typedNodeKeys
        if (io.variable("ZOOBC_GENESIS_HASH").isNotEmpty())   // the chain to sign for came from the environment: node/info was not read yet
            known = NodeKeys.typedNodeKeys(client.nodeInfo() as? JsonObject ?: JsonObject(emptyMap()))
        val typed = known ?: NodeKeys.typedNodeKeys(JsonObject(emptyMap()), client.feeParams())
            ?: throw ToolError(ExitCode.NODE_UNREACHABLE, "cannot read /api/v1/blockchain/fee-params from ${o.api} to learn how this chain names a node's key; pass --genesis <hex> to sign for a known chain")
        NodeKeys.checkLayout(def, v, typed)
    }

    private fun keyPair(text: String): KeyPair = try { KeyPair.fromHex(text) } catch (e: IllegalArgumentException) { throw usage(e.message ?: "") }

    /** The signing key pair; a typed node key makes it the node's own account, which pays no fee and takes no escrow. Sets the fee. */
    private fun sender(def: TxDef, v: Map<String, String>, o: Options): KeyPair {
        val text = v[def.sender_key] ?: ""
        o.feeGiven = o.fee != null
        if (def.command !in NodeKeys.DUTY_COMMANDS || !NodeKeys.isKeyText(text)) {
            o.fee = o.fee ?: DEFAULT_FEE
            return keyPair(text)
        }
        val sender = try { NodeKeyPair.fromText(text) } catch (e: IllegalArgumentException) { throw usage("${def.sender_key}: ${e.message}") }
        if (o.escrow != null) throw usage("a node's own account cannot send an escrow")
        if (def.command in NodeKeys.PAID_BY_THE_NODE) { o.fee = o.fee ?: DEFAULT_FEE; return sender }
        if ((o.fee ?: 0L) != 0L) throw usage("a node's own account pays nothing: leave the fee out (0)")
        o.fee = 0
        return sender
    }

    // The question what a transaction costs (api.md 3c).
    /** Body, message and escrow part above this may well cost more than the default fee. */
    const val FEE_DOUBT_BYTES = 256
    /** 5 ZBC: the most that is paid because a node says so. */
    const val FEE_CEILING = 500000000L
    private const val ATTEST_EVENT = 17
    private const val SCHEDULED_TRANSFER = 29
    /** A block can carry a transaction for an hour after its timestamp. */
    const val TRANSACTION_EXPIRATION_SECONDS = 3600L

    /**
     * The default fee, raised to what the node says the transaction costs at least (api.md 3c). A fee the caller gave, and a duty's 0,
     * are never changed. Without an answer the default stays, and standard error says so where it may well be too little: a long
     * transaction, a schedule of several fires, a node's own that pays. ToolError above the ceiling, before anything is signed.
     */
    internal fun feeOfSize(type: Int, o: Options, client: Client, sender: KeyPair, body: ByteArray, message: ByteArray, timestamp: Long, escrow: Escrow?, fee: Long, actions: Int, io: Io): Long {
        if (o.feeGiven || fee <= 0) return fee
        val ofNode = sender is NodeKeyPair
        var fires = 0L   // after three 8-byte fields
        if (type == SCHEDULED_TRANSFER) for (k in minOf(body.size, 28) - 1 downTo 24) fires = (fires shl 8) or (body[k].toLong() and 0xff)
        val size = body.size + message.size + (escrow?.toBytes()?.size ?: 0)
        val doubtful = size > FEE_DOUBT_BYTES || fires > 1 || ofNode
        val query = arrayListOf("type" to type.toString(), "body_length" to body.size.toString(), "message_length" to message.size.toString())
        if (type == ATTEST_EVENT || ofNode) query.add("sender" to hex(sender.accountBytes))   // who sends decides whether it pays
        if (fires != 0L) query.add("fires" to fires.toString())   // the node prices a schedule once per fire
        if (type == Commands.SET_BLOCK_LINES) query.add("body" to hex(body))   // its price is that of its lines
        if (actions != 0) query.add("actions" to actions.toString())
        if (escrow != null) {
            query.add("escrow" to "1"); query.add("escrow_instruction_length" to escrow.instruction.toByteArray().size.toString())
            query.add("escrow_lock_seconds" to maxOf(0L, escrow.timeout - timestamp).toString()); query.add("escrow_approver_length" to escrow.approverAccount().size.toString())
            query.add("escrow_kind" to if (escrow.escrowRequestId != 0L) "request" else "single")
        }
        val asked = if (o.offline) null else client.estimateFee(query)
        if (asked == null) {
            if (doubtful) io.stderr.print("fee: ${if (o.offline) "no node is asked (--offline)" else "the node did not name one"}, so the default of $fee atomic units is assumed; " +
                "this transaction can cost more: give --fee <n>\n")
            return fee
        }
        if (asked <= BigInteger.valueOf(fee)) return fee
        if (asked > BigInteger.valueOf(FEE_CEILING))
            throw usage("the node at ${o.api} names a fee of $asked atomic units for this transaction of $size bytes, above the 5 ZBC this tool pays without being told: " +
                "ask another node, or give --fee if it is meant; nothing was signed")
        io.stderr.print("fee: $asked atomic units, the minimum the node names for this transaction (the default, $fee, is below it)\n")
        return asked.toLong()
    }

    /** 0.1 ZBC: the least a multisig's inner payment is signed with when its fee is left empty. */
    const val INNER_FEE = 10000000L

    /**
     * The fee of the SendZBC inside a multisig when none was typed (api.md 3c): the node's price for it, at least INNER_FEE. Every
     * participant signs it, so nobody can raise it afterwards: too little where the voted fee scale is high, and the inner payment
     * stays pending for ever. --offline, or no answer: INNER_FEE, and standard error says that it is assumed. ToolError above the
     * ceiling, before anything is signed.
     */
    private fun innerFee(o: Options, client: Client, io: Io): Long {
        val query = listOf("type" to Transaction.SEND_ZBC.toString(), "body_length" to "8", "message_length" to "0")   // the outer escrow is not its
        val asked = if (o.offline) null else client.estimateFee(query)
        if (asked == null) {
            io.stderr.print("inner fee: none was given and ${if (o.offline) "no node is asked (--offline)" else "the node at ${Typed.without(o.api)} did not name one"}, so $INNER_FEE atomic units " +
                "(0.1 ZBC) is assumed. This inner transaction can cost more: ask a node GET /api/v1/blockchain/estimate-fee?${query.joinToString("&") { "${it.first}=${it.second}" }} and give it as inner_fee.\n")
            return INNER_FEE
        }
        if (asked <= BigInteger.valueOf(INNER_FEE)) return INNER_FEE
        if (asked > BigInteger.valueOf(FEE_CEILING))
            throw usage("the node at ${o.api} names a fee of $asked atomic units for this transaction of 8 bytes, above the 5 ZBC this tool pays without being told: " +
                "ask another node, or give the inner fee if it is meant; nothing was signed")
        io.stderr.print("the inner fee: $asked atomic units, the minimum the node names for this transaction (the default, $INNER_FEE, is below it)\n")
        return asked.toLong()
    }

    /** The --escrow-* options as the envelope's escrow block, for whatever command they were given. */
    private fun escrowOf(o: Options): Escrow? = o.escrow?.let { Escrow(it.approver ?: "", it.commission ?: 0, it.timeout ?: 0, it.instruction ?: "") }

    /** The bytes of --message; with --encrypt sealed to the recipient's key (signing.md 8). */
    private fun messageOf(o: Options, recipient: ByteArray): ByteArray {
        val message = (o.message ?: "").toByteArray()
        if (!o.encrypt || message.isEmpty()) return message
        if (recipient.size != 36 || (0..3).any { recipient[it] != 0.toByte() }) throw usage("--encrypt is only supported for ZBC recipients")
        return Encryption.seal(message, recipient.copyOfRange(4, 36))
    }

    private class Run(val o: Options, val client: Client, val ctx: SigningContext, val sender: KeyPair, val timestamp: Long, val io: Io)

    /**
     * Sign one transaction and, unless --offline, send it: (exit code, the answer). [held] is told the outcome and the hash first
     * (offline, accepted, refused, not_sent, unknown) and may add fields to the answer. [ownFee]: the fee is the chain's own
     * figure for this command (a voucher's, an allowance's) and no price by size replaces it.
     */
    private fun send(r: Run, built: Built, common: Map<String, JsonElement>, givenFee: Long, actions: Int = 0,
                     held: ((String, SignedTransaction) -> Map<String, JsonElement>)? = null, ownFee: Boolean = false): Pair<Int, LinkedHashMap<String, JsonElement>> {
        val o = r.o
        val message = messageOf(o, built.recipient)
        var fee = givenFee
        val signed = try {
            if (!ownFee) fee = feeOfSize(built.type, o, r.client, r.sender, built.body, message, r.timestamp, built.escrow, fee, actions, r.io)
            Transaction.sign(built.type, r.timestamp, r.sender, built.recipient, fee, built.body, r.ctx, built.escrow, message)
        } catch (e: NodeAccountError) { throw usage(e.message ?: "") }   // a node's account that came from a node's answer or a file
        catch (e: IllegalArgumentException) { throw usage("Invalid escrow approver: ${e.message}") }
        val hash = hex(signed.hash)
        val fields = linkedMapOf<String, JsonElement>("transaction_hash" to s(hash), "transaction_type" to JsonPrimitive(built.type),
            "sender_account_address" to signed.payload["sender_account_address"]!!, "recipient_account_address" to signed.payload["recipient_account_address"]!!,
            "fee" to JsonPrimitive(fee), "timestamp" to JsonPrimitive(r.timestamp))
        val more = LinkedHashMap<String, JsonElement>()
        if (!o.message.isNullOrEmpty()) more["message"] = s(o.message!!)
        signed.payload["escrow"]?.let { more["escrow"] = it }
        more.putAll(common)
        fun tell(outcome: String): Map<String, JsonElement> = held?.invoke(outcome, signed) ?: emptyMap()
        if (o.offline) {
            val out = linkedMapOf<String, JsonElement>("success" to JsonPrimitive(true), "offline" to JsonPrimitive(true))
            out.putAll(fields); out["signing_version"] = JsonPrimitive(signed.signingVersion)
            if (signed.genesisHash.isNotEmpty()) out["genesis_hash"] = s(hex(signed.genesisHash))
            out["unsigned_bytes"] = s(hex(signed.unsigned)); out["digest"] = s(hex(signed.digest)); out["signature"] = s(hex(signed.signature))
            out["transaction_bytes"] = s(hex(signed.bytes)); out["payload"] = signed.payload
            out.putAll(more); out.putAll(tell("offline"))
            return ExitCode.OK to out
        }
        fun failed(code: Int, words: String, extra: Map<String, JsonElement>, outcome: String): Pair<Int, LinkedHashMap<String, JsonElement>> {
            val all = LinkedHashMap(extra)
            all["outcome"] = s(outcome); all["transaction_hash"] = s(hash); all["transaction_bytes"] = s(hex(signed.bytes))
            all.putAll(common); all.putAll(tell(outcome))
            // this error leaves in the answer, not through emitError: it names --api, which was typed
            return code to LinkedHashMap(ToolError(code, Typed.without(words), all).toJson())
        }
        val reply = try { r.client.submit(signed.payload) }
        catch (e: ToolError) { return failed(e.code, e.text, e.extra, JsonText.text(e.extra["outcome"]) ?: "unknown") }
        val (outcome, code, words) = Client.judgePost(reply.status, reply.body(), hash, o.api, r.client.location)
        if (outcome != "accepted") return failed(code, words, linkedMapOf("http_code" to JsonPrimitive(reply.status), "api_response" to reply.body()), outcome)
        val out = linkedMapOf<String, JsonElement>("success" to JsonPrimitive(true))
        out.putAll(fields); out["api_response"] = reply.body(); out.putAll(more); out.putAll(tell("accepted"))
        return ExitCode.OK to out
    }

    private fun printAnswer(command: String, o: Options, io: Io, answer: Pair<Int, Map<String, JsonElement>>): Int {
        val (code, out) = answer
        fun word(k: String) = out[k]?.let { JsonText.words(it) } ?: ""
        if (!o.verbose) out(io, JsonObject(out))
        else if (code != ExitCode.OK)
            io.stderr.print("FAILED: ${word("error")} (${ExitCode.errorClass(code)})\n${if (JsonText.given(out["http_code"])) "HTTP ${word("http_code")}\n" else ""}" +
                "Transaction hash:  ${word("transaction_hash")}\nTransaction bytes: ${word("transaction_bytes")}\n")
        else if (JsonText.given(out["offline"]))
            io.stdout.print("OFFLINE: transaction built and signed, not submitted\n\nTransaction hash:  ${word("transaction_hash")}\nSigning version:   ${word("signing_version")}" +
                "${if (JsonText.given(out["genesis_hash"])) " (genesis ${word("genesis_hash")})" else ""}\nTimestamp:         ${word("timestamp")}\n" +
                "Unsigned bytes:    ${word("unsigned_bytes")}\nDigest:            ${word("digest")}\nSignature:         ${word("signature")}\nTransaction bytes: ${word("transaction_bytes")}\n" +
                "Payload:           ${JsonText.dumps(out["payload"]!!)}\n")
        else io.stdout.print("SUCCESS: $command submitted!\n\nTransaction Hash: ${word("transaction_hash")}\n")
        return code
    }

    private fun runTransaction(def: TxDef, v: MutableMap<String, String>, o: Options, io: Io): Int {
        val typedKeys = ArrayList<String>()
        if (def.command in NodeKeys.DUTY_COMMANDS && NodeKeys.isKeyText(v[def.sender_key] ?: "")) typedKeys.add(def.sender_key)
        if (NodeKeys.typedLayout(def.command, v)) { typedKeys.add("node_privkey"); typedKeys.add("new_node_privkey") }   // read as a node's key, proof line or name below
        if (def.command == "queue-attendance" && typedKeys.isEmpty()) throw usage("node_privkey: a queue attendance is signed by the node's typed key: ed25519:<64 hex characters>")
        for (p in def.params) {
            if ((p.name == "recipient" && def.recipient == "required") || p.name == "receiver") continue   // the envelope's recipient is read below, with --chain
            if (p.name in typedKeys) continue   // read as a node's typed key below
            val current = v[p.name] ?: ""
            if (current.isNotEmpty() || p.required || p.min_bytes != null) v[p.name] = Body.validateParam(p, current)
        }
        checkCommandOptions(def, o)
        v.putAll(o.opts)   // a command's own options, under their names with the two dashes
        val timestamp = o.timestamp ?: (System.currentTimeMillis() / 1000)
        Commands.checkValues(def.command, v, timestamp)
        if (def.custom == "voucher_claim") return runVoucherClaim(def, v, o, timestamp, io)
        val sender = sender(def, v, o)
        NodeKeys.checkNodeArgs(def, v, sender)
        var recipient = ByteArray(0)
        val extra = LinkedHashMap<String, JsonElement>()
        if (def.recipient == "required" || def.recipient.startsWith("from:")) {   // before anything is asked of the node
            // the envelope's recipient: the parameter `recipient`, read with --chain; or another parameter, read without it
            val named = if (def.recipient.startsWith("from:")) def.recipient.substring(5) else "recipient"
            val r = try { Address.parseAccount(v[named] ?: "", if (named == "recipient") o.chain else "", named) } catch (e: NodeAccountError) { throw usage(e.message ?: "") }
            catch (e: IllegalArgumentException) { throw usage("invalid $named address: ${e.message}") }
            recipient = r.bytes
            if (named == "recipient") { extra["recipient"] = s(r.display); extra["recipient_type"] = s(r.typeName) }
        }
        val files = HashMap<String, ByteArray>()
        for (p in def.params) if (p.kind == "file") files[p.name] = try { File(v[p.name] ?: "").readBytes() } catch (e: IOException) { throw usage("cannot read the file ${v[p.name]}") }
        val actions = if (def.custom == "batch") Commands.readBatch(def.command, v["file"] ?: "", files["file"] ?: ByteArray(0), o.chain) else emptyList()
        val most = minOf(actions.size, Commands.BATCH_MAX[def.command] ?: 0)   // the fee is paid per line, and what is signed is their sum
        if (BigInteger.valueOf(o.fee!!) * BigInteger.valueOf(most.toLong()) > INT64_MAX)
            throw usage("--fee ${o.fee} for each of the $most lines of a transaction is more than $INT64_MAX, the most a fee can be: nothing was signed")
        o.token?.let {
            if (def.command != "liquid-payment") throw usage("--token applies to liquid-payment only")
            val token = Body.parseInteger(it, "int64", "--token")
            if (o.tokenNamed && Body.parseInteger(v["token_id"] ?: "", "int64", "token_id") != token) throw usage("token_id and --token disagree; give it once")
            v["token_id"] = token.toString()
        }
        val client = Client(o.api, o.timeout)
        if (def.custom == "allowance_reply" && o.offline) throw usage("allowance-reply asks the node for the allowance; it does not run --offline")
        val ctx = signingContext(o, client, io)
        checkChain(def, v, o, client, ctx, io)
        val run = Run(o, client, ctx, sender, timestamp, io)
        if (def.custom == "batch") return runBatch(def, actions, run)
        if (def.custom == "voucher_create") return runVoucherCreate(def, v, run)
        val escrow = escrowOf(o)
        var built = Built(def.type, recipient, ByteArray(0), escrow = escrow)
        if (def.custom in Commands.CUSTOM) {
            val size = (o.message ?: "").toByteArray().size
            built = Commands.build(def, v, sender, ctx, o.chain, if (o.offline) null else client, size + (if (o.encrypt && size > 0) Encryption.SEALED_OVERHEAD else 0), o.escrow != null, o.feeGiven)
            built.escrow = built.escrow ?: escrow
            extra.putAll(built.extra)
        } else if (def.custom == "multisig" || def.custom == "settle") {
            if (def.custom == "multisig" && v["inner_fee"].isNullOrEmpty()) v["inner_fee"] = innerFee(o, client, io).toString()   // after the chain is known: nothing is asked for a chain that is not signed for
            val (body, more) = Custom.body(Custom.Input(def, v, sender, ctx, timestamp))
            built.body = body; extra.putAll(more)
        } else {
            // a proof line names its own block: offline nothing is asked then; online the latest block says whether the line is too old
            val reference = if (NodeKeys.needsReferenceBlock(def, v) || (def.needs_node && !o.offline)) client.latestBlock() else null
            val context = Body.Context(sender, files)
            extra.putAll(Custom.computeFields(Custom.Input(def, v, sender, ctx, timestamp, reference), context))
            built.body = Body.build(def, v, context)
        }
        if (def.command == "claim-node") {
            val nodeName = (v["node_privkey"] ?: "").let { if ("node_privkey" in typedKeys) NodeKeys.nodeArg(it).hash else keyPair(it).publicKey }
            // the node's owner is the recipient; another claimer's claim carries the notice as its message (it replaces --message)
            val registry = client.nodes()
            var notice = claimNotice(registry, nodeName, sender.accountBytes, Custom.NODE_CLAIM_DELAY_BLOCKS)
            if (notice.second.isNotEmpty()) {   // someone else's claim: the notice states the chain's own wait, asked of the node only now
                val delay = JsonText.whole(client.feeParams()?.get("node_claim_delay_blocks"))
                if (delay != null && delay.signum() > 0 && delay <= INT64_MAX) notice = claimNotice(registry, nodeName, sender.accountBytes, delay.toLong())
            }
            built.recipient = notice.first; o.message = notice.second
        }
        for (p in def.params) {
            // never a private key: kind privkey, and by name too, should a description ever mis-declare one
            if (p.kind in listOf("privkey", "voucher", "file") || p.name.endsWith("privkey") || p.name.endsWith("privkeys") || p.name in extra || p.name == "recipient") continue
            if (def.custom == "escrow_fact" && p.name in listOf("a", "b", "c", "d")) continue   // what the fact is made of is in body_hex (commands.md 7)
            val value = v[p.name] ?: ""
            extra[p.name] = if (p.kind in INTEGER_KINDS && Body.digitsOnly(value, true)) JsonText.of(BigInteger(value)) else s(value)
        }
        if (def.command == "block-set" || def.command == "block-remove") extra["lines"] = built.extra["lines"]!!
        if (def.command == "approve-escrow") {
            extra["escrowed_transaction_hash"] = s(v["transaction_hash"] ?: "")
            extra["transaction_id"] = JsonPrimitive(Transaction.id(Encoding.hexToBytes(v["transaction_hash"] ?: "")))
            extra.remove("transaction_hash")
        }
        extra["sender"] = s(if (def.custom != "sender_list") sender.address else v["sender"] ?: "")
        if (extra["proof_verified"] == JsonPrimitive(false)) io.stderr.print(PROOF_NOT_CHECKED + "\n")
        var fee = if (o.feeGiven || built.fee == null) o.fee!! else built.fee
        if (!o.feeGiven) fee *= built.feeTimes
        return printAnswer(def.command, o, io, send(run, built, extra, fee, ownFee = built.fee != null))
    }

    private fun claimNotice(registry: JsonElement, node: ByteArray, claimer: ByteArray, delay: Long): Pair<ByteArray, String> =
        try { Custom.claimNotice(registry, node, claimer, delay) } catch (e: IllegalStateException) { throw ToolError.internal(e.message ?: "") }

    /** commands.md 3: one transaction after the other; the first that is not taken stops the run. One answer for all of them. */
    private fun runBatch(def: TxDef, actions: List<BatchAction>, r: Run): Int {
        val o = r.o; val io = r.io
        val command = def.command; val per = Commands.BATCH_MAX[command]!!
        val rows = ArrayList<LinkedHashMap<String, JsonElement>>()
        var code = ExitCode.OK; var sent = 0
        for (part in actions.chunked(per)) {
            val row = linkedMapOf<String, JsonElement>("index" to JsonPrimitive(rows.size + 1), "first_line" to JsonPrimitive(part.first().line), "last_line" to JsonPrimitive(part.last().line),
                "actions" to JsonPrimitive(part.size))
            val total = part.fold(BigInteger.ZERO) { acc, a -> acc + BigInteger.valueOf(a.amount) }
            if (total <= INT64_MAX) row["total_amount"] = JsonText.of(total)   // a greater sum is said by its absence, the same in every tool
            rows.add(row)
            if (code != ExitCode.OK) { row["status"] = s("not sent"); continue }
            val fee = o.fee!! * part.size
            val built = Built(def.type, ByteArray(0), Commands.batchBody(command, part), escrow = escrowOf(o))
            val (rc, out) = try { send(r, built, emptyMap(), fee, actions = part.size) }
            catch (e: ToolError) {   // stopped before anything was signed: the rows before it stand, so the answer is still the summary
                e.code to LinkedHashMap(e.toJson()).also { it["outcome"] = s("not_sent") }
            }
            row["fee"] = out["fee"] ?: JsonPrimitive(fee)
            out["transaction_hash"]?.let { row["transaction_hash"] = it }
            if (rc == ExitCode.OK) {
                row["status"] = s(if (o.offline) "signed (offline)" else "submitted")
                sent += part.size
                if (o.offline) row["transaction_bytes"] = out["transaction_bytes"]!!
                continue
            }
            code = rc
            val outcome = JsonText.text(out["outcome"]) ?: "unknown"
            row["status"] = s(when (outcome) { "unknown" -> "unknown (check /status)"; "refused" -> "refused"; else -> "not sent" })
            row["exit_code"] = JsonPrimitive(rc); row["error_class"] = s(ExitCode.errorClass(rc)); row["error"] = out["error"] ?: s("")
            if (outcome == "unknown") out["transaction_bytes"]?.let { row["transaction_bytes"] = it }
        }
        if (!o.verbose) {
            val out = linkedMapOf<String, JsonElement>("success" to JsonPrimitive(code == ExitCode.OK), "command" to s(command), "lines" to JsonPrimitive(actions.size),
                "lines_sent" to JsonPrimitive(sent), "transactions" to JsonArray(rows.map { JsonObject(it) }))
            if (code != ExitCode.OK) { out["exit_code"] = JsonPrimitive(code); out["error_class"] = s(ExitCode.errorClass(code)) }
            out(io, JsonObject(out))
            return code
        }
        fun word(row: Map<String, JsonElement>, k: String, or: String = "") = row[k]?.let { JsonText.words(it) } ?: or
        io.stdout.print("$command: ${actions.size} lines, ${rows.size} transaction(s)\n\n  #  lines        actions  total amount        fee         status            transaction hash\n")
        for (row in rows) {
            io.stdout.print("%3s  %-11s  %7s  %18s  %10s  %-16s  %s\n".format(word(row, "index"), "${word(row, "first_line")}-${word(row, "last_line")}", word(row, "actions"),
                word(row, "total_amount", "-"), word(row, "fee", "0"), word(row, "status"), word(row, "transaction_hash", "-")))
            row["error"]?.let { io.stdout.print("     ${JsonText.words(it)}\n") }
        }
        io.stdout.print("\n$sent of ${actions.size} lines ${if (o.offline) "signed" else "submitted"}${if (code == ExitCode.OK) "" else "; stopped: " + ExitCode.errorClass(code)}\n")
        return code
    }

    /** commands.md 4.1: the QR texts, written before anything is signed, owner-only, as <path>.unconfirmed; the node's answer names it. */
    private class VoucherFile(val final: String, lines: String) {
        var path = "$final.unconfirmed"

        init {
            if (Files.exists(Paths.get(final), LinkOption.NOFOLLOW_LINKS))
                throw ToolError.usage("cannot write the vouchers' QR texts: $final is there already (never overwritten): nothing was signed; name another place with --qr-file")
            var made = false
            try {
                Files.newByteChannel(Paths.get(path), setOf(StandardOpenOption.WRITE, StandardOpenOption.CREATE_NEW),
                    PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))).use { ch ->
                    made = true
                    val buf = ByteBuffer.wrap(lines.toByteArray())
                    while (buf.hasRemaining()) ch.write(buf)
                    (ch as FileChannel).force(true)
                }
                syncFolder()
            } catch (e: Exception) {
                if (made) try { Files.delete(Paths.get(path)) } catch (x: IOException) { /* nothing more to do */ }
                throw ToolError.usage("cannot write the vouchers' QR texts to $path (a new file, owner-only): nothing was signed; name another place with --qr-file")
            }
        }

        private fun syncFolder() {   // the name too, not only the bytes, has to be on the disk
            val folder: Path = Paths.get(final).parent ?: Paths.get(".")
            FileChannel.open(folder, StandardOpenOption.READ).use { it.force(true) }
        }

        private fun name(to: String): Boolean {   // link and unlink, never rename: a rename would replace a file that is there
            try { Files.createLink(Paths.get(to), Paths.get(path)); Files.delete(Paths.get(path)); syncFolder() } catch (e: Exception) { return false }
            path = to
            return true
        }

        fun settle(outcome: String): LinkedHashMap<String, JsonElement> {
            val state = when (outcome) {
                "accepted" -> if (name(final)) "accepted" else "accepted, not renamed"
                "refused" -> { name("$final.refused"); "refused: not created; the keys of this refused attempt are kept in case the same signed transaction is sent again" }
                else -> "unconfirmed"
            }
            return linkedMapOf("qr_file" to JsonPrimitive(path), "qr_file_state" to JsonPrimitive(state))
        }

        fun remove() { Files.delete(Paths.get(path)) }
    }

    private fun utc(pattern: String, seconds: Long): String = DateTimeFormatter.ofPattern(pattern).withZone(ZoneOffset.UTC).format(Instant.ofEpochSecond(seconds))

    /** When a refused transaction can no longer enter a block; null when no calendar holds the time (a --timestamp far away). */
    internal fun refusedUntil(timestamp: Long): String? = try {
        val t = Instant.ofEpochSecond(Math.addExact(timestamp, TRANSACTION_EXPIRATION_SECONDS)).atOffset(ZoneOffset.UTC)
        "%04d-%02d-%02d %02d:%02d:%02d UTC".format(java.util.Locale.ROOT, t.year, t.monthValue, t.dayOfMonth, t.hour, t.minute, t.second)
    } catch (e: ArithmeticException) { null } catch (e: DateTimeException) { null }

    private fun runVoucherCreate(def: TxDef, v: Map<String, String>, r: Run): Int {
        val o = r.o
        val count = (v["count"] ?: "").toInt(); val amount = (v["amount"] ?: "").toLong(); val life = (v["lifetime_blocks"] ?: "").toLong()
        val tokenId = v["token_id"].let { if (it.isNullOrEmpty()) 0L else it.toLong() }
        Commands.checkVoucherAmount(amount, tokenId)
        if (r.ctx.version != 2 || r.ctx.genesisHash.size != 32) throw usage("a voucher's QR text names its chain: it needs the chain's genesis (a node, or --genesis <hex>)")
        val pairs = List(count) { KeyPair.random() }
        val first = hex(pairs[0].publicKey)
        val path = v["--qr-file"].let { if (it.isNullOrEmpty()) "vouchers-${utc("yyyyMMdd-HHmmss", System.currentTimeMillis() / 1000)}-${first.take(8)}.txt" else it }
        // Before anything is signed: a creation never reaches a chain under keys nobody holds.
        val kept = VoucherFile(path, pairs.joinToString("") { "${Commands.voucherQr(r.ctx.genesisHash, it.seed)}\t$amount\t${hex(it.publicKey)}\n" })
        val held = { outcome: String, _: SignedTransaction ->
            val fields = kept.settle(outcome)
            if (outcome == "refused") refusedUntil(r.timestamp)?.let { fields["qr_file_expires"] = s(it) }
            r.io.stderr.print("${JsonText.words(fields["qr_file_state"])}: the QR texts are in ${JsonText.words(fields["qr_file"])} (readable by you only). Each is its voucher's money: keep the file secret.\n")
            fields
        }
        val answer = try {
            val body = Commands.voucherCreateBody(life, tokenId, pairs.map { it.publicKey to amount })
            val extra = linkedMapOf<String, JsonElement>("lifetime_blocks" to JsonPrimitive(life), "token_id" to s(tokenId.toString()),
                "vouchers" to JsonArray(pairs.map { JsonObject(linkedMapOf("claim_key" to s(hex(it.publicKey)), "amount" to JsonPrimitive(amount))) }))
            send(r, Built(def.type, ByteArray(0), body, escrow = escrowOf(o)), extra, if (o.feeGiven) o.fee!! else o.fee!! * count, held = held)
        } catch (e: ToolError) {   // raised before anything was signed (a failed submission is returned): no creation can use these keys
            kept.remove()
            throw e
        }
        // anything else that ends the run (an interrupt while the node is asked) leaves the file: the creation may be on its way
        return printAnswer(def.command, o, r.io, answer)
    }

    private fun runVoucherClaim(def: TxDef, v: Map<String, String>, o: Options, timestamp: Long, io: Io): Int {
        val (prefix, seed) = Commands.parseVoucherQr(v["voucher_qr"] ?: "")
        val sender = KeyPair(seed)
        if (o.offline) throw usage("voucher-claim asks the node for the voucher; it does not run --offline")
        val receiver = try { Address.parseAccount(v["receiver"] ?: "", o.chain, "receiver").bytes } catch (e: NodeAccountError) { throw usage(e.message ?: "") }
        catch (e: IllegalArgumentException) { throw usage("invalid receiver address: ${e.message}") }
        val client = Client(o.api, o.timeout)
        val ctx = signingContext(o, client, io)
        if (ctx.genesisHash.size != 32 || hex(ctx.genesisHash.copyOf(4)) != prefix) throw usage("this voucher is for another network (its chain's genesis begins $prefix)")
        val found = Commands.openVouchers(client, sender.publicKey, v["--create-tx-id"] ?: "")
        val tried = ArrayList<JsonElement>()
        o.feeGiven = o.fee != null
        val run = Run(o, client, ctx, sender, timestamp, io)
        var answer: Pair<Int, Map<String, JsonElement>>? = null
        var at = 0
        for ((i, voucher) in found.withIndex()) {
            at = i
            val createTxId = Body.parseInteger(JsonText.text(voucher["create_tx_id"]) ?: "", "int64", "create_tx_id")
            val fee = if (o.feeGiven) o.fee!! else Commands.namedFee(voucher, listOf("claim_declare_fee", "claim_allowance"), "voucher")
            val extra = linkedMapOf<String, JsonElement>("claim_key" to s(hex(sender.publicKey)), "create_tx_id" to s(createTxId.toString()), "amount" to (voucher["amount"] ?: JsonPrimitive(0)),
                "yield" to (voucher["claim_yield"] ?: JsonPrimitive(0)), "receiver" to s(v["receiver"] ?: ""), "open_vouchers" to JsonPrimitive(found.size), "tried" to JsonArray(tried.toList()))
            val built = Built(def.type, receiver, Bytes.le64(createTxId), escrow = escrowOf(o))
            val (code, out) = send(run, built, extra, fee, ownFee = true)
            answer = code to out
            if (code == ExitCode.OK || JsonText.text(out["outcome"]) != "refused" || i + 1 == found.size) break   // only a refusal moves on to the next open voucher
            tried.add(JsonObject(linkedMapOf("create_tx_id" to s(createTxId.toString()), "transaction_hash" to (out["transaction_hash"] ?: s("")), "refused" to (out["error"] ?: s("")))))
        }
        if (answer!!.first == ExitCode.OK && at + 1 < found.size) io.stderr.print("${found.size - at - 1} more open voucher(s) under this key, yours too: run voucher-claim again for the next\n")
        return printAnswer(def.command, o, io, answer)
    }

    /** A command of spec/helpers.json: nothing is sent to the chain (cancel-pending asks one node to forget a transaction). */
    private fun runHelper(command: String, options: List<String>, v: MutableMap<String, String>, o: Options, io: Io): Int {
        for (name in o.opts.keys) if (name.substring(2) !in options) throw usage("$name does not apply to $command")
        v.putAll(o.opts)
        val client = Client(o.api, o.timeout)
        val timestamp = o.timestamp ?: (System.currentTimeMillis() / 1000)
        val answer = Helpers.run(command, v, client, { signingContext(o, client, io) }, o.offline, o.chain, timestamp)
        if (o.verbose) {
            io.stdout.print(answer.text)
            JsonText.text(answer.json["hint"])?.let { io.stderr.print("Hint: $it\n") }
        } else out(io, answer.json)
        return answer.code
    }

    /** The combined command; returns the exit code. */
    @JvmStatic fun run(args: List<String>, io: Io): Int {
        Typed.forget()
        Typed.note(*args.toTypedArray())
        Typed.note(*TYPED_VARIABLES.map { io.variable(it) }.toTypedArray())
        try {
            if (args.isEmpty()) {
                io.stdout.print("ZooBC unified transaction CLI\nUsage: zbc-cli <command> <params...> [--api URL] [--fee N] [--timeout S] [--verbose] [--json-input]\n" +
                    "       zbc-cli list   (show all commands)      zbc-cli <command> --help  (options, env vars, exit codes)\n")
                return ExitCode.USAGE
            }
            // before the command is looked up: a file name, a message or a reason that lost its letters is no usable argument anywhere
            if (args.any { '\uFFFD' in it }) return emitError(io, usage(ARGUMENT_NOT_READ), "-v" in args || "--verbose" in args)
            val cmd = args[0]
            if (cmd == "help" && args.size >= 2) return printHelp(args[1], io)
            if (cmd in listOf("list", "--help", "-h", "help")) { printList(io); return 0 }
            val (_, params, _) = commandOf(cmd) ?: return unknownCommand(cmd, io)
            var verbose = false
            return try {
                val (positional, o) = parseArgs(args.drop(1), io)
                verbose = o.verbose
                if (o.help) { printUsage(cmd, params, io); return 0 }
                val values = resolveParams(params, positional, o, io)
                verbose = o.verbose
                // The node's URL is read once, before anything is asked (cli-contract.md 2). With --offline it is not looked at, but for the
                // one refusal that holds there too: a URL that is nothing but hex characters is a key in the wrong place.
                val refused = Client.nodeUrl(o.api).second
                if (refused.isNotEmpty() && (!o.offline || Client.urlMayBeAKey(o.api))) throw usage("--api: $refused")
                val helper = Spec.helper(cmd)
                when {
                    cmd == "sign-message" -> runSignMessage(values, o, io)
                    cmd == "verify-message" -> runVerifyMessage(values, o, io)
                    cmd == "decrypt-message" -> runDecryptMessage(values, o, io)
                    helper != null -> runHelper(cmd, helper.options, values, o, io)
                    else -> runTransaction(Spec.command(cmd)!!, values, o, io)
                }
            } catch (e: ToolError) { emitError(io, e, verbose) }
            catch (e: Exception) { emitError(io, ToolError.internal(e.message ?: e.javaClass.simpleName), verbose) }   // anything else is an internal error, reported as such
        } finally {
            io.stdout.flush(); io.stderr.flush()
        }
    }
}

fun main(args: Array<String>) {
    // UTF-8 out, whatever the locale: the answers are JSON
    val stdout = PrintStream(FileOutputStream(FileDescriptor.out), false, "UTF-8")
    val stderr = PrintStream(FileOutputStream(FileDescriptor.err), false, "UTF-8")
    val terminal = Terminal(stderr)
    val code = Cli.run(args.toList(), Cli.Io(System.`in`, stdout, stderr, { System.getenv(it) }, terminal::isThere, terminal::hidden))
    stdout.flush(); stderr.flush()
    kotlin.system.exitProcess(code)
}
