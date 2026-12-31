# SPDX-License-Identifier: MIT
# Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
"""zbc-cli: every transaction as a subcommand, plus sign-message and verify-message (spec/cli-contract.md)."""
import getpass
import json
import os
import struct
import sys
import time
from typing import Dict, List, Optional, Tuple

from . import commands, helpers
from ._commands import COMMANDS, COMMAND_BY_NAME, HELPERS
from .address import NodeAccountError, encode_zbc_address, is_hex, parse_account
from .api import AnswerTooLong, Client, NoChainNamed, judge_post, node_url, url_may_be_a_key
from .body import build_body, digits_only, parse_integer, shown, validate_param
from .node_key import DUTY_COMMANDS, NODE_KEY_COMMANDS, PAID_BY_THE_NODE, NodeKeyPair, check_layout, is_node_command, is_node_key_text, node_arg, node_key_pair, typed_node_keys
from .custom import check_node_args, claim_notice, compute_fields, custom_body, needs_reference_block, typed_node_layout
from .encoding import read_json
from .errors import INTERNAL, NODE_UNREACHABLE, OK, TIMEOUT, USAGE, VERIFY_FAILED, ToolError, error_class, forget_typed, note_typed, usage, without_typed_keys
from .encryption import SEALED_OVERHEAD, is_sealed, open_sealed, seal
from .keys import key_pair
from .message import SCHEME, message_digest, message_digest_v1, public_key_of_address, sign_message, verify_message_scheme
from .transaction import Escrow, SigningContext, sign_transaction, transaction_id

DEFAULT_FEE = 5000000
CATEGORY = {
    "send-zbc": "value", "liquid-payment": "value", "liquid-payment-stop": "value",
    "transfer-token": "tokens", "issue-token": "tokens", "mint-token": "tokens", "burn-token": "tokens", "finance-token": "tokens",
    "swap-create": "exchange", "swap-accept": "exchange", "swap-cancel": "exchange", "market-create": "exchange", "order-place": "exchange", "order-cancel": "exchange",
    "app-create": "apps", "app-join": "apps", "app-move": "apps", "app-resign": "apps", "app-claim": "apps", "app-settle": "apps",
    "store-file": "storage", "add-prepaid-storage": "storage", "dfs-create-file": "storage",
    "register-node": "node", "update-node": "node", "remove-node": "node", "claim-node": "node", "governance-vote": "node",
    "register-gateway": "gateway", "unregister-gateway": "gateway", "gateway-heartbeat": "gateway", "archival-register": "gateway",
    "archival-unregister": "gateway", "register-relay": "gateway", "relay-unregister": "gateway",
    "register-release": "governance", "revoke-release": "governance", "release-authority-propose": "governance", "release-authority-accept": "governance",
    "sign-message": "keys", "verify-message": "keys", "decrypt-message": "keys",
    "send-zbc-batch": "value", "send-message": "value", "voucher-create": "value", "voucher-claim": "value", "voucher-extend": "value",
    "allowance-offer": "value", "allowance-reply": "value", "transfer-token-batch": "tokens", "place-stop-order": "exchange",
    "dfs-update-file": "storage", "dfs-delete-file": "storage", "fund-stored-file": "storage", "queue-attendance": "node", "storage-duty": "node",
    "registration-proof": "gateway", "link-account": "account", "unlink-account": "account", "transfer-group-control": "account",
    "set-member-permissions": "account", "set-transact-policy": "account", "set-split-policy": "account",
    "sender-list-mode": "account", "sender-list-add": "account", "sender-list-remove": "account", "sender-list-show": "account",
    "sender-list-check": "account", "sender-list-entry": "account", "block-set": "account", "block-remove": "account", "block-show": "account",
    "block-check": "account", "block-entry": "account",
}
MESSAGE_COMMANDS = {
    "sign-message": ("Sign a message with a private key (ZBC-MSG-v2: bound to one chain, needs --genesis <hex> or a node)", [
        {"name": "sender_privkey", "kind": "privkey", "required": True, "help": "Sender private key (64 hex)"},
        {"name": "message", "kind": "string", "required": True, "help": "text to sign (hex bytes with --hex)"}]),
    "verify-message": ("Verify a message signature against a ZBC_ address (ZBC-MSG-v2 with the chain genesis; v1 accepted until 2026-12-01)", [
        {"name": "address", "kind": "string", "required": True, "help": "signer's ZBC_ address (or 64-hex public key)"},
        {"name": "message", "kind": "string", "required": True, "help": "the signed text (hex bytes with --hex)"},
        {"name": "signature", "kind": "string", "required": True, "help": "64-byte Ed25519 signature, 128 hex"}]),
    "decrypt-message": ("Decrypt a transaction message sealed with --encrypt, with the recipient's private key (off-chain)", [
        {"name": "sender_privkey", "kind": "privkey", "required": True, "help": "the recipient's private key (64 hex); '-' or omitted = ZBC_KEY"},
        {"name": "message_hex", "kind": "string", "required": True, "help": "the transaction's message field as hex: ZBE1 then the sealed box"}]),
}
# ZBC_KEY with one positional short and a 64-hex first positional: a typed key with a later argument missing would
# shift into the recipient (or the body) and be published on chain, so the tool refuses (cli-contract.md section 1).
KEY_GIVEN_TWICE = "ZBC_KEY is set and the first argument looks like a private key: give the key one way"


# Options that belong to single commands: a description lists the ones it takes in `options`, any other command refuses them.
COMMAND_FLAGS = ("--private",)
COMMAND_OPTIONS = ("--allow", "--holder", "--request", "--qr-file", "--create-tx-id", "--test", "--node")
VOUCHER_ON_THE_COMMAND_LINE = ("voucher_qr is a private key: it is never given on the command line, where the process list and the shell history show it; set "
                               "ZBC_VOUCHER (and give @env, or nothing, in its place), pass - to read it from stdin, or give it in --json-input")
# The environment's values this tool reads count as typed (cli-contract.md 4). ZBC_KEY and the other variables that are the place FOR a
# secret are not among them: nothing prints those.
TYPED_VARIABLES = ("ZBC_API", "ZBC_TIMEOUT", "ZOOBC_GENESIS_HASH")
TIMEOUT_MOST = 86400   # --timeout bounds each wait on the node, and no wait is longer than a day (cli-contract.md 2)
PROOF_NOT_CHECKED = "the proof's ML-DSA-44 signature was not checked here: check the line with the C++ zbc-cli before sending"
RULE_OFF = ("this tool builds the form of rule %s in force (the chains of 0.7.2): --rule %s=off asks for the form before it, "
            "which it does not build; nothing was signed")


def check_command_options(spec: dict, o: "Options") -> None:
    """Refuse a command option the command does not take, and a rule stated as off (cli-contract.md 9)."""
    for name in o.opts:
        if name[2:] not in spec["options"]:
            raise usage("%s does not apply to %s" % (name, spec["command"]))
    if o.message and "message" not in spec["options"]:
        raise usage("%s carries no message" % spec["command"])
    for name, on in o.rules.items():
        if not on and name in spec.get("rules", []):
            raise usage(RULE_OFF % (name, name))


class Options:
    def __init__(self):
        self.api = os.environ.get("ZBC_API") or "http://localhost:8080"
        self.api_given = self.fee_given = False
        self.fee: Optional[int] = None   # not given: DEFAULT_FEE, or 0 when a node's own account sends
        self.timeout = 20
        env_to = os.environ.get("ZBC_TIMEOUT", "")
        if digits_only(env_to) and 0 < int(env_to) <= TIMEOUT_MOST:   # anything else is not used, without a word
            self.timeout = int(env_to)
        self.genesis = ""
        self.json_input = self.verbose = self.encrypt = self.hex = self.offline = self.help = False
        self.message: Optional[str] = None
        self.chain = ""
        self.escrow: Optional[dict] = None
        self.timestamp: Optional[int] = None
        self.token: Optional[str] = None
        self.token_named = False   # the parameter token_id was given as well, and is not empty
        self.rules: Dict[str, bool] = {}     # --rule <name>=on|off, as given
        self.opts: Dict[str, str] = {}       # a command's own options (--private, --allow ...): the description names them


def _out(obj) -> None:
    sys.stdout.write(json.dumps(obj, indent=2, ensure_ascii=False) + "\n")


def _emit_error(e: ToolError, verbose: bool) -> int:
    """Every error leaves through here, so no sentence that quotes what it refuses need know of typed keys."""
    if verbose:
        sys.stderr.write("Error: %s\n" % without_typed_keys(e.message))
    else:
        j = e.to_json()
        for k in ("error", "hint"):
            if isinstance(j.get(k), str):
                j[k] = without_typed_keys(j[k])
        _out(j)
    return e.code


def parse_args(argv: List[str]) -> Tuple[List[str], Options]:
    o, positional, escrow = Options(), [], {}
    i = 0

    def need(what=""):
        if i + 1 >= len(argv):
            raise usage("%s requires a value%s" % (argv[i], what))
        return argv[i + 1]

    def integer(s, what, name=None):
        if not digits_only(s, minus=True) or not -(1 << 63) <= int(s) < 1 << 63:
            raise usage(what)
        if s.startswith("-"):   # no number is negative (cli-contract.md 1)
            raise usage("%s must not be negative, got: %s" % (name or argv[i], s))
        return int(s)

    while i < len(argv):
        a = argv[i]
        if a in ("-v", "--verbose"):
            o.verbose = True
        elif a == "--json":
            o.verbose = False
        elif a == "--json-input":
            o.json_input = True
        elif a == "--encrypt":
            o.encrypt = True
        elif a == "--hex":
            o.hex = True
        elif a == "--offline":
            o.offline = True
        elif a in ("-h", "--help"):
            o.help = True
        elif a == "--message":
            o.message = need(); i += 1
        elif a == "--fee":
            o.fee = integer(need(), "--fee must be a whole number of atomic units"); i += 1
        elif a == "--api":
            o.api, o.api_given = need(), True; i += 1
        elif a in ("--timeout", "--timeout-seconds"):
            v = need(" (seconds)"); i += 1
            if not digits_only(v):
                raise usage("%s must be a whole number of seconds" % a)
            o.timeout = int(v)
            if o.timeout > TIMEOUT_MOST:
                raise usage("%s (seconds) is out of range (at most %d), got: %s" % (a, TIMEOUT_MOST, v))
            if o.timeout <= 0:
                raise usage("%s must be > 0" % a)
        elif a == "--genesis":
            o.genesis = need(); i += 1
        elif a == "--chain":
            o.chain = need(); i += 1
        elif a == "--token":
            o.token = need(); i += 1
        elif a == "--rule":
            name, eq, state = need(" (<name>=on|off)").partition("="); i += 1
            if not name or state not in ("on", "off"):
                raise usage("--rule takes <name>=on or <name>=off")
            if name in o.rules:
                raise usage("--rule %s is given twice" % name)
            o.rules[name] = state == "on"
        elif a in COMMAND_FLAGS:
            o.opts[a] = ""
        elif a in COMMAND_OPTIONS:
            o.opts[a] = need(); i += 1
        elif a == "--timestamp":
            v = need(" (Unix seconds)"); i += 1
            o.timestamp = integer(v, "--timestamp must be a whole number of Unix seconds", "--timestamp (Unix seconds)")
            if o.timestamp <= 0:
                raise usage("--timestamp must be > 0")
        elif a == "--escrow-approver":
            escrow["approver"] = need(); i += 1
        elif a == "--escrow-commission":
            escrow["commission"] = integer(need(), "--escrow-commission must be a whole number of atomic units"); i += 1
        elif a == "--escrow-timeout":
            escrow["timeout"] = integer(need(), "--escrow-timeout must be a Unix timestamp in seconds", "--escrow-timeout (a Unix timestamp in seconds)"); i += 1
        elif a == "--escrow-instruction":
            escrow["instruction"] = need(); i += 1
        elif len(a) > 1 and a[0] == "-" and not (a[1].isdigit() or a[1] == "."):
            raise usage("Unknown option: " + a)
        else:
            positional.append(a)
        i += 1
    if o.offline and not o.genesis and not os.environ.get("ZOOBC_GENESIS_HASH"):
        raise usage("--offline needs --genesis <hex|v1> (or ZOOBC_GENESIS_HASH): nothing is asked of a node")
    if escrow:
        o.escrow = _check_escrow(escrow)
    return positional, o


def _check_escrow(e: dict) -> dict:
    if not e.get("approver"):
        raise usage("Escrow requires --escrow-approver")
    try:
        parse_account(e["approver"], role="approver")
    except NodeAccountError as x:
        raise usage(str(x))
    except ValueError as x:
        raise usage("invalid escrow approver: %s" % x)
    if not e.get("timeout") or e["timeout"] <= 0:
        raise usage("Escrow requires --escrow-timeout > 0")
    if e.get("commission", 0) < 0:
        raise usage("Escrow commission cannot be negative")
    e.setdefault("commission", 0)
    e.setdefault("instruction", "")
    return e


def _named(x) -> str:
    """A value of the JSON in a refusal: its kind, or how it is written."""
    return {dict: "an object", list: "a list", str: "a text"}.get(type(x)) or json.dumps(x)


def _whole(value, field: str) -> int:
    """A whole number of --json-input: a JSON integer, or a text of digits only. Never negative (cli-contract.md 7); no sign, no space,
    no fraction, no exponent, and no true or null read as a number."""
    if isinstance(value, int) and not isinstance(value, bool):
        s = str(value)
    elif isinstance(value, str):
        s = value
    else:
        raise usage("%s must be a whole number (a JSON integer or a text of digits), got: %s" % (field, _named(value)))
    if s.startswith("-") and digits_only(s[1:]):
        raise usage("%s must not be negative, got: %s" % (field, s))
    if not digits_only(s) or int(s) >= 1 << 63:
        raise usage("%s must be a whole number (a JSON integer or a text of digits), got: %s" % (field, shown(s)))
    return int(s)


def _is_placeholder(s: str) -> bool:
    return s in ("-", "@env", "env:ZBC_KEY")


NEW_KEY_NOT_NAMED = ("ZBC_NEW_NODE_KEY is set, but the command names no new key: give @env to change the node's key, "
                     "or unset the variable to change the stake only")


def read_secrets(params: List[dict], values: Dict[str, str]) -> None:
    """The private keys besides the sender's: '-' is one line of standard input, '@env' or nothing the variable the description
    names (cli-contract.md 1), but for update-node's new key, which has to be named. So no key has to stand on the command line, where every user of the machine can read it."""
    for p in params:
        if p["name"] == "sender_privkey" or (p["kind"] != "privkey" and not p.get("env")):
            continue
        name, var, v = p["name"], p.get("env"), values.get(p["name"], "")
        if v == "-":
            v = (getpass.getpass("%s: " % p["help"]) if sys.stdin.isatty() else sys.stdin.readline()).strip()
            if not v:
                raise usage("%s is '-' but nothing was read from standard input" % name)
        elif v == "@env":
            v = os.environ.get(var, "") if var else ""
            if not v:
                raise usage("%s is @env but %s" % (name, var + " is not set" if var else "no variable holds it: pass - and give it on standard input"))
        elif v == "" and name == "new_node_privkey":   # a variable left in the environment must not make a stake update a key change
            if var and os.environ.get(var):
                raise usage(NEW_KEY_NOT_NAMED)
        elif v == "" and var:
            v = os.environ.get(var, "")
            if not v and p["required"]:
                raise usage("%s is required: set %s, pass - to give it on standard input, or use --json-input" % (name, var))
        values[name] = v


def _check_json(j: dict, params: List[dict]) -> None:
    """Every member of the object of --json-input is read or refused, never passed over (cli-contract.md 1): a payment whose "escrow" is
    a text must not go out without its escrow, nor what says "offline": "true" to a node. A parameter is a text or a whole number of
    64 bits: a list, an object or a fraction is written differently by every JSON library, and one input is one transaction."""
    def fault(name: str, what: str, x) -> ToolError:
        return usage("%s must be %s, got: %s" % (name, what, _named(x)))
    names = {p["name"] for p in params}
    for name, x in j.items():
        if name in names:
            if not isinstance(x, str) and not (type(x) is int and -(1 << 63) <= x < 1 << 64):
                raise fault(name, "a whole number or a text (in quotes)", x)
        elif name in ("offline", "hex", "verbose"):
            if not isinstance(x, bool):
                raise fault(name, "true or false", x)
        elif name in ("api_url", "message"):
            if not isinstance(x, str):
                raise fault(name, "a text (in quotes)", x)
        elif name == "escrow":
            if not isinstance(x, dict):
                raise fault(name, "an object with approver, commission, timeout and instruction", x)
            for part, y in x.items():
                if part not in ("approver", "commission", "timeout", "instruction"):
                    raise usage("unknown field in the JSON: escrow." + part)
                if part in ("approver", "instruction") and not isinstance(y, str):
                    raise fault("escrow." + part, "a text (in quotes)", y)
        elif name not in ("fee", "timeout_seconds", "timestamp"):
            raise usage("unknown field in the JSON: %s (an option such as --encrypt, --chain or --genesis is typed on the command line)" % name)


def _note_said(x) -> None:
    """What the JSON says counts as typed, not only how it is written: "\\u0063" in the middle of a key is the character c."""
    if isinstance(x, str):
        note_typed(x)
    elif isinstance(x, dict):
        note_typed(*x)
        for y in x.values():
            _note_said(y)
    elif isinstance(x, list):
        for y in x:
            _note_said(y)


def _or_default(p: dict, value: str) -> str:
    """An empty text in the place of a parameter that has a default is the default (cli-contract.md 1). One with `min_bytes` is never
    read so: a multisig's empty nonce would be the nonce 0, another account's."""
    return p["default"] if value == "" and p.get("default") and "min_bytes" not in p else value


def resolve_params(params: List[dict], positional: List[str], o: Options) -> Dict[str, str]:
    values: Dict[str, str] = {}
    key_is_first = bool(params) and params[0]["name"] == "sender_privkey"
    env_key = os.environ.get("ZBC_KEY", "") if key_is_first else ""
    if o.json_input:
        text = sys.stdin.read().strip()
        note_typed(text)
        if not text:
            raise usage("No JSON input received on stdin")
        try:
            j = read_json(text)
        except ValueError:
            raise usage("Invalid JSON input")
        if not isinstance(j, dict):
            raise usage("Invalid JSON input")
        _note_said(j)
        _check_json(j, params)
        for p in params:
            if p["name"] in j:
                v = j[p["name"]]
                values[p["name"]] = _or_default(p, v if isinstance(v, str) else json.dumps(v))
                o.token_named = o.token_named or (p["name"] == "token_id" and v != "")
            elif p.get("default"):
                values[p["name"]] = p["default"]
            elif p["name"] == "sender_privkey" and env_key:
                values[p["name"]] = env_key
            elif p["required"] and not (p.get("env") and os.environ.get(p["env"])):
                raise usage("Missing required field: " + p["name"])
            else:
                values[p["name"]] = ""
            if key_is_first and p["name"] == "sender_privkey" and _is_placeholder(values[p["name"]]):
                if not env_key:
                    raise usage("sender_privkey is '-' but ZBC_KEY is not set")
                values[p["name"]] = env_key

        def num(k, what):
            return _whole(j[k], what) if k in j else None

        fee = num("fee", "fee")
        if fee is not None:
            o.fee = fee
        to = num("timeout_seconds", "timeout_seconds")
        if to is not None:
            if to <= 0 or to > TIMEOUT_MOST:
                raise usage("timeout_seconds must be 1 .. %d" % TIMEOUT_MOST)
            o.timeout = to
        ts = num("timestamp", "timestamp")
        if ts is not None:
            if ts <= 0:
                raise usage("timestamp must be > 0")
            o.timestamp = ts
        names = {p["name"] for p in params}   # a parameter of the same name is that parameter: sign-message's message
        o.offline = o.offline or j.get("offline") is True   # a typed --offline is never taken back
        o.hex, o.verbose = o.hex or j.get("hex") is True, o.verbose or j.get("verbose") is True
        o.api = j.get("api_url", o.api)
        if "message" not in names:
            o.message = j.get("message", o.message)
        if "escrow" in j:
            e = dict(j["escrow"])
            for k in ("commission", "timeout"):
                if k in e:
                    e[k] = _whole(e[k], "escrow." + k)
            o.escrow = _check_escrow(e)
        if o.offline and not o.genesis and not os.environ.get("ZOOBC_GENESIS_HASH"):
            raise usage("--offline needs --genesis <hex|v1> (or ZOOBC_GENESIS_HASH): nothing is asked of a node")
        read_secrets(params, values)
        return values
    if not positional and sys.stdin.isatty() and o.verbose:
        for p in params:
            prompt = "  %s%s: " % (p["help"], " [%s]" % p["default"] if p.get("default") else "")
            answer = (getpass.getpass(prompt) if p["kind"] in ("privkey", "voucher") else input(prompt)).strip()   # neither is shown while it is typed
            values[p["name"]] = answer or p.get("default", "")
            if p["name"] == "sender_privkey" and (not values[p["name"]] or _is_placeholder(values[p["name"]])):
                values[p["name"]] = env_key
            if p["required"] and not values[p["name"]]:
                raise usage("Missing required argument: " + p["name"])
        return values
    pos = list(positional)
    if key_is_first:
        required = sum(1 for p in params if p["required"] and not p.get("default"))
        if pos and _is_placeholder(pos[0]):
            if not env_key:
                raise usage("key argument is '-' but ZBC_KEY is not set")
            pos[0] = env_key
        elif env_key and len(pos) + 1 == required:
            if pos and (is_hex(pos[0], 64) or is_node_key_text(pos[0])):
                raise usage(KEY_GIVEN_TWICE)
            pos.insert(0, env_key)
    for i, p in enumerate(params):
        if i < len(pos):
            values[p["name"]] = _or_default(p, pos[i])
            o.token_named = o.token_named or (p["name"] == "token_id" and pos[i] != "")
            if p["kind"] == "voucher" and pos[i] not in ("", "-", "@env"):
                raise usage(VOUCHER_ON_THE_COMMAND_LINE)
        elif p.get("default"):
            values[p["name"]] = p["default"]
        elif p["required"]:
            raise usage("Missing required argument: " + p["name"] + (" (pass it, or set ZBC_KEY)" if i == 0 and key_is_first else ""))
        else:
            values[p["name"]] = ""
    extra = pos[len(params):]
    if len(extra) > 2:
        raise usage("Unexpected extra argument %s: this command takes %d arguments, then optionally [fee] [api_url]" % (shown(extra[2]), len(params)))
    if extra and o.fee is not None:
        raise usage("The fee is given twice (--fee and the positional %s); give it once. If that value was meant as another field, this command "
                    "does not take it." % shown(extra[0]))
    if len(extra) > 1 and o.api_given:
        raise usage("The node URL is given twice (--api and the positional %s); give it once." % shown(extra[1]))
    if extra:
        if not digits_only(extra[0]) or not int(extra[0]) < 1 << 63:   # a negative one too
            raise usage("Fee must be a whole number of atomic units, got %s. The API endpoint is passed with --api URL, not as a positional argument." % shown(extra[0]))
        o.fee = int(extra[0])
    if len(extra) > 1:
        o.api = extra[1]
    read_secrets(params, values)
    return values


def _command(cmd: str):
    if cmd in MESSAGE_COMMANDS:
        desc, params = MESSAGE_COMMANDS[cmd]
        return desc, params, 0
    if cmd in HELPERS:
        return HELPERS[cmd]["description"], HELPERS[cmd]["params"], 0
    d = COMMAND_BY_NAME.get(cmd)
    return (d["description"], d["params"], d["type"]) if d else None


def print_list() -> None:
    groups: Dict[str, List[str]] = {}
    entries = [(c["command"], c["description"]) for c in COMMANDS] + [(k, v[0]) for k, v in MESSAGE_COMMANDS.items()] + [(k, v["description"]) for k, v in HELPERS.items()]
    for cmd, desc in sorted(entries):
        groups.setdefault(CATEGORY.get(cmd, "other"), []).append("  %-26s%s" % (cmd, desc))
    out = ["ZooBC unified transaction CLI — %d commands." % len(entries), "  Default: JSON in, JSON out.   --verbose: prompt each field + text output.",
           "  echo '{...}' | zbc-cli <cmd> --json-input     zbc-cli help <cmd>  (fields for one tx)", ""]
    for g in ("value", "tokens", "exchange", "apps", "storage", "account", "node", "gateway", "governance", "keys", "other"):
        if g in groups:
            out += ["[%s]" % g] + groups[g] + [""]
    out += ["First param is the sender private key (or set ZBC_KEY and omit it / pass '-'); verify-message takes an address.",
            "`zbc-cli help <cmd>` shows a command's JSON fields; `zbc-cli <cmd> --help` the options, env vars and exit codes."]
    sys.stdout.write("\n".join(out) + "\n")


def print_help(cmd: str) -> int:
    c = _command(cmd)
    if not c:
        sys.stderr.write("Unknown command: %s (try `zbc-cli list`)\n" % without_typed_keys(cmd))
        return USAGE
    desc, params, tx_type = c
    lines = ["%s — %s  (tx type %d)" % (cmd, desc, tx_type), "JSON fields (default: JSON in/out; --json-input reads them on stdin; positional order matches):"]
    sample = {}
    for p in params:
        lines.append("  %-18s%s%s%s" % (p["name"], "(required) " if p["required"] else "(optional) ", p["help"], "  [default: %s]" % p["default"] if p.get("default") else ""))
        sample[p["name"]] = p.get("default") or "..."
    lines += ["Sample: " + json.dumps(sample), "Run with --verbose to be prompted for each field and get human-readable output."]
    sys.stdout.write("\n".join(lines) + "\n")
    return 0


USAGE_TEXT = """Options:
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
  --api <url>           API endpoint (default: $ZBC_API, else http://localhost:8080)
  --timeout <s>         Bound for each wait on the node, seconds: to connect, to send, for the next part of
                        its answer, 1 to 86400 (default: $ZBC_TIMEOUT, else 20; also --timeout-seconds). It is no bound for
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


def print_usage(cmd: str, params: List[dict]) -> None:
    args = "".join(" <%s>" % p["name"] if p["required"] else " [%s]" % p["name"] for p in params)
    sys.stdout.write("zbc-cli %s\n\nUsage:\n  zbc-cli %s [options]%s [fee] [api_url]\n\n%s\nParameters:\n%s\n" % (
        cmd, cmd, args, USAGE_TEXT, "\n".join("  %-22s%s" % (p["name"], p["help"]) for p in params)))


def _message_bytes(text: str, hex_input: bool) -> bytes:
    if not hex_input:
        return text.encode()
    if not is_hex(text):
        raise usage("--hex message is not valid hex")
    return bytes.fromhex(text)


def run_sign_message(v: Dict[str, str], o: Options) -> int:
    if not is_hex(v["sender_privkey"], 64):
        raise usage("Private key must be 64 hex characters (32 bytes)")
    msg = _message_bytes(v["message"], o.hex)
    # ZBC-MSG-v2 binds the signature to one chain: the genesis comes from a node or --genesis, as for transactions.
    ctx = _signing_context(o, Client(o.api, o.timeout))
    if len(ctx.genesis_hash) != 32:
        raise usage("ZBC-MSG-v2 binds the signature to one chain: it needs the chain's genesis (a node, or --genesis <hex>)")
    s = sign_message(v["sender_privkey"], msg, ctx.genesis_hash)
    if o.verbose:
        sys.stdout.write("Address:   %s\nDigest:    %s\nSignature: %s\n" % (s["address"], s["digest"], s["signature"]))
    else:
        out = {"success": True, **s}
        if not o.hex:
            out["message"] = v["message"]
        _out(out)
    return 0


def run_verify_message(v: Dict[str, str], o: Options) -> int:
    pub = public_key_of_address(v["address"])
    if pub is None:
        raise usage("address must be a ZBC_ account (Ed25519) address")
    msg = _message_bytes(v["message"], o.hex)
    if not is_hex(v["signature"]):
        raise usage("signature must be hex")
    if len(v["signature"]) != 128:
        raise usage("signature must be 64 bytes (128 hex characters)")
    # v2 first (needs the chain genesis: a node, or --genesis <hex>); v1 only until its sunset.
    genesis = b""
    try:
        genesis = _signing_context(o, Client(o.api, o.timeout)).genesis_hash
    except ToolError:
        pass  # no genesis known: only the v1 fallback can verify
    scheme = verify_message_scheme(v["address"], msg, v["signature"], genesis or None)
    valid = scheme is not None
    if scheme == SCHEME or (scheme is None and len(genesis) == 32):
        digest = message_digest(msg, genesis)
    else:
        digest = message_digest_v1(msg)
    address = encode_zbc_address(pub)
    code = OK if valid else VERIFY_FAILED
    if o.verbose:
        sys.stdout.write("%s signature for %s\n" % ("VALID" if valid else "INVALID", address))
    else:
        _out({"success": True, "valid": valid, "scheme": scheme or SCHEME, "address": address, "digest": digest.hex(),
              "exit_code": code, "error_class": "ok" if valid else "verify_failed"})
    return code


def run_decrypt_message(v: Dict[str, str], o: Options) -> int:
    if not is_hex(v["sender_privkey"], 64):
        raise usage("Private key must be 64 hex characters (32 bytes)")
    if not is_hex(v["message_hex"]):
        raise usage("message_hex must be hex")
    field = bytes.fromhex(v["message_hex"])
    if not is_sealed(field):
        raise usage("message is not encrypted (no ZBE1 prefix)")
    plaintext = open_sealed(field, bytes.fromhex(v["sender_privkey"]))
    if plaintext is None:
        raise ToolError(VERIFY_FAILED, "decryption failed: the key does not open this message, or it is corrupted")
    text = plaintext.decode("utf-8", "replace")
    if o.verbose:
        sys.stdout.write(text + "\n")
    else:
        _out({"success": True, "recipient": key_pair(v["sender_privkey"]).address, "message": text, "message_hex": plaintext.hex()})
    return 0


def _signing_context(o: Options, client: Client) -> SigningContext:
    g = o.genesis or os.environ.get("ZOOBC_GENESIS_HASH", "")
    if g:
        try:
            return SigningContext.of(g)
        except ValueError as e:
            raise usage(str(e))
    try:
        return client.signing_rule()
    except (NoChainNamed, AnswerTooLong):   # it answered, and is no node of a chain: the words are its own
        raise
    except ToolError as e:
        if e.code in (NODE_UNREACHABLE, TIMEOUT) and "http_code" not in e.extra:   # no answer; an answer's status is named in its own words
            raise ToolError(e.code, "%s /api/v1/node/info from %s to learn which chain to sign for; pass --genesis <hex> to sign for a known chain"
                            % ("timed out reading" if e.code == TIMEOUT else "cannot read", o.api))
        raise


def _check_chain(spec: dict, v: Dict[str, str], o: Options, client: Client, ctx: SigningContext) -> None:
    """Refuse what is wrong for the kind of node keys the chain has; a command that signs for a node asks, unless --genesis or --offline
    says not to. ZOOBC_GENESIS_HASH alone names the chain to sign for and does not stop the question (node-keys.md 7)."""
    if o.genesis or o.offline or not is_node_command(spec["command"]):
        return
    known = ctx.typed_node_keys
    if os.environ.get("ZOOBC_GENESIS_HASH"):   # the chain to sign for came from the environment: node/info was not read yet
        info = client.node_info()
        known = typed_node_keys(info if isinstance(info, dict) else {})
    typed = known if known is not None else typed_node_keys({}, client.fee_params())
    if typed is None:
        raise ToolError(NODE_UNREACHABLE, "cannot read /api/v1/blockchain/fee-params from %s to learn how this chain names a node's key; pass --genesis <hex> to sign for a known chain" % o.api)
    check_layout(spec, v, typed)


def _sender(spec: dict, v: Dict[str, str], o: Options):
    """The signing key pair; a typed node key makes it the node's own account, which pays no fee and takes no escrow."""
    text = v[spec["sender_key"]]
    o.fee_given = o.fee is not None
    if spec["command"] not in DUTY_COMMANDS or not is_node_key_text(text):
        o.fee = DEFAULT_FEE if o.fee is None else o.fee
        return key_pair(text)
    try:
        sender = node_key_pair(text)
    except ValueError as e:
        raise usage("%s: %s" % (spec["sender_key"], e))
    if o.escrow:
        raise usage("a node's own account cannot send an escrow")
    if spec["command"] in PAID_BY_THE_NODE:
        o.fee = DEFAULT_FEE if o.fee is None else o.fee
        return sender
    if o.fee:
        raise usage("a node's own account pays nothing: leave the fee out (0)")
    o.fee = 0
    return sender


# The question what a transaction costs (api.md 3c).
FEE_DOUBT_BYTES = 256      # body, message and escrow part above this may well cost more than the default fee
FEE_CEILING = 500000000    # 5 ZBC: the most that is paid because a node says so
SEND_ZBC, ATTEST_EVENT, SCHEDULED_TRANSFER = 1, 17, 29
TRANSACTION_EXPIRATION_SECONDS = 3600   # a block can carry a transaction for an hour after its timestamp


def _fee_of_size(tx_type: int, o: Options, client: Client, sender, body: bytes, message: bytes, timestamp: int, escrow: Optional[Escrow], fee: int, actions: int) -> int:
    """The default fee, raised to what the node says the transaction costs at least (api.md 3c). A fee the caller gave, and a duty's 0,
    are never changed. Without an answer the default stays, and standard error says so where it may well be too little: a long transaction,
    a schedule of several fires, a node's own that pays. ToolError above the ceiling, before anything is signed."""
    if o.fee_given or fee <= 0:
        return fee
    of_node = isinstance(sender, NodeKeyPair)
    fires = int.from_bytes(body[24:28], "little") if tx_type == SCHEDULED_TRANSFER else 0   # after three 8-byte fields
    size = len(body) + len(message) + (len(escrow.to_bytes()) if escrow else 0)
    doubtful = size > FEE_DOUBT_BYTES or fires > 1 or of_node
    query = {"type": tx_type, "body_length": len(body), "message_length": len(message)}
    if tx_type == ATTEST_EVENT or of_node:
        query["sender"] = sender.account_bytes.hex()   # who sends decides whether it pays
    if fires:
        query["fires"] = fires   # the node prices a schedule once per fire
    if tx_type == commands.SET_BLOCK_LINES:
        query["body"] = body.hex()   # its price is that of its lines
    if actions:
        query["actions"] = actions
    if escrow:
        query.update(escrow=1, escrow_instruction_length=len(escrow.instruction.encode()), escrow_lock_seconds=max(0, escrow.timeout - timestamp),
                     escrow_approver_length=len(escrow.approver_account()), escrow_kind="request" if escrow.escrow_request_id else "single")
    asked = None if o.offline else client.estimate_fee(**query)
    if asked is None:
        if doubtful:
            sys.stderr.write("fee: %s, so the default of %d atomic units is assumed; this transaction can cost more: give --fee <n>\n" % (
                "no node is asked (--offline)" if o.offline else "the node did not name one", fee))
        return fee
    if asked <= fee:
        return fee
    if asked > FEE_CEILING:
        raise usage("the node at %s names a fee of %d atomic units for this transaction of %d bytes, above the 5 ZBC this tool pays without being told: "
                    "ask another node, or give --fee if it is meant; nothing was signed" % (o.api, asked, size))
    sys.stderr.write("fee: %d atomic units, the minimum the node names for this transaction (the default, %d, is below it)\n" % (asked, fee))
    return asked


INNER_FEE = 10000000   # 0.1 ZBC: the least a multisig's inner payment is signed with when its fee is left empty


def _inner_fee(o: Options, client: Client) -> int:
    """The fee of the SendZBC inside a multisig when none was typed (api.md 3c): the node's price for it, at least INNER_FEE. Every
    participant signs it, so nobody can raise it afterwards: too little where the voted fee scale is high, and the inner payment stays
    pending for ever. --offline, or no answer: INNER_FEE, and standard error says that it is assumed. ToolError above the ceiling,
    before anything is signed."""
    query = "type=%d&body_length=8&message_length=0" % SEND_ZBC   # the outer escrow is not its
    asked = None if o.offline else client.estimate_fee(type=SEND_ZBC, body_length=8, message_length=0)
    if asked is None:
        sys.stderr.write("inner fee: none was given and %s, so %d atomic units (0.1 ZBC) is assumed. This inner transaction can cost more: ask a node "
                         "GET /api/v1/blockchain/estimate-fee?%s and give it as inner_fee.\n" % (
                             "no node is asked (--offline)" if o.offline else "the node at %s did not name one" % without_typed_keys(o.api), INNER_FEE, query))
        return INNER_FEE
    if asked <= INNER_FEE:
        return INNER_FEE
    if asked > FEE_CEILING:
        raise usage("the node at %s names a fee of %d atomic units for this transaction of 8 bytes, above the 5 ZBC this tool pays without being told: "
                    "ask another node, or give the inner fee if it is meant; nothing was signed" % (o.api, asked))
    sys.stderr.write("the inner fee: %d atomic units, the minimum the node names for this transaction (the default, %d, is below it)\n" % (asked, INNER_FEE))
    return asked


def _escrow_of(o: Options) -> Optional[Escrow]:
    """The --escrow-* options as the envelope's escrow block, for whatever command they were given."""
    return Escrow(o.escrow["approver"], o.escrow["commission"], o.escrow["timeout"], o.escrow["instruction"]) if o.escrow else None


def _message(o: Options, recipient: bytes) -> bytes:
    """The bytes of --message; with --encrypt sealed to the recipient's key (signing.md 8)."""
    message = (o.message or "").encode()
    if o.encrypt and message:
        if len(recipient) != 36 or any(recipient[:4]):
            raise usage("--encrypt is only supported for ZBC recipients")
        message = seal(message, recipient[4:])
    return message


def _send(command: str, o: Options, client: Client, ctx: SigningContext, sender, built: commands.Built, timestamp: int, common: dict, fee: int,
          actions: int = 0, held=None, own_fee: bool = False) -> Tuple[int, dict]:
    """Sign one transaction and, unless --offline, send it: (exit code, the answer). `held` is told the outcome and the hash first
    (offline, accepted, refused, not_sent, unknown) and may add fields to the answer. `own_fee`: the fee is the chain's own
    figure for this command (a voucher's, an allowance's) and no price by size replaces it."""
    message = _message(o, built.recipient)
    try:
        if not own_fee:
            fee = _fee_of_size(built.type, o, client, sender, built.body, message, timestamp, built.escrow, fee, actions)
        signed = sign_transaction(built.type, timestamp, sender, built.recipient, fee, built.body, ctx, built.escrow, message)
    except NodeAccountError as e:   # a node's account that came from a node's answer or a file
        raise usage(str(e))
    except ValueError as e:
        raise usage("Invalid escrow approver: %s" % e)
    fields = {"transaction_hash": signed.hash.hex(), "transaction_type": built.type, "sender_account_address": signed.payload["sender_account_address"],
              "recipient_account_address": signed.payload["recipient_account_address"], "fee": fee, "timestamp": timestamp}
    more = {}
    if o.message:
        more["message"] = o.message
    if "escrow" in signed.payload:
        more["escrow"] = signed.payload["escrow"]
    more.update(common)
    tell = (lambda outcome: held(outcome, signed)) if held else (lambda outcome: {})
    if o.offline:
        out = {"success": True, "offline": True, **fields, "signing_version": signed.signing_version}
        if signed.genesis_hash:
            out["genesis_hash"] = signed.genesis_hash.hex()
        out.update(unsigned_bytes=signed.unsigned.hex(), digest=signed.digest.hex(), signature=signed.signature.hex(),
                   transaction_bytes=signed.bytes.hex(), payload=signed.payload, **{**more, **tell("offline")})
        return OK, out
    try:
        status, answer = client.submit(signed.payload)
    except ToolError as e:
        outcome = e.extra.get("outcome", "unknown")
        e.message = without_typed_keys(e.message)   # this error leaves in the answer, not through _emit_error: it names --api, which was typed
        e.extra = {**e.extra, "outcome": outcome, "transaction_hash": signed.hash.hex(), "transaction_bytes": signed.bytes.hex(), **common, **tell(outcome)}
        return e.code, e.to_json()
    outcome, code, words = judge_post(status, answer, signed.hash.hex(), o.api, client.location)
    if outcome != "accepted":
        err = ToolError(code, without_typed_keys(words), http_code=status, api_response=answer, outcome=outcome,
                        transaction_hash=signed.hash.hex(), transaction_bytes=signed.bytes.hex(), **{**common, **tell(outcome)})
        return err.code, err.to_json()
    return OK, {"success": True, **fields, "api_response": answer, **{**more, **tell("accepted")}}


def _print_answer(command: str, o: Options, code: int, out: dict) -> int:
    if not o.verbose:
        _out(out)
    elif code != OK:
        sys.stderr.write("FAILED: %s (%s)\n%sTransaction hash:  %s\nTransaction bytes: %s\n" % (
            out["error"], error_class(code), "HTTP %d\n" % out["http_code"] if out.get("http_code") else "", out.get("transaction_hash", ""), out.get("transaction_bytes", "")))
    elif out.get("offline"):
        sys.stdout.write("OFFLINE: transaction built and signed, not submitted\n\nTransaction hash:  %s\nSigning version:   %d%s\nTimestamp:         %d\n"
                         "Unsigned bytes:    %s\nDigest:            %s\nSignature:         %s\nTransaction bytes: %s\nPayload:           %s\n" % (
                             out["transaction_hash"], out["signing_version"], " (genesis %s)" % out["genesis_hash"] if out.get("genesis_hash") else "", out["timestamp"],
                             out["unsigned_bytes"], out["digest"], out["signature"], out["transaction_bytes"], json.dumps(out["payload"])))
    else:
        sys.stdout.write("SUCCESS: %s submitted!\n\nTransaction Hash: %s\n" % (command, out["transaction_hash"]))
    return code


def run_transaction(spec: dict, v: Dict[str, str], o: Options) -> int:
    typed_keys = [name for name, commands_ in ((spec["sender_key"], DUTY_COMMANDS),) if spec["command"] in commands_ and is_node_key_text(v.get(name, ""))]
    if typed_node_layout(spec["command"], v):
        typed_keys += ["node_privkey", "new_node_privkey"]   # read as a node's key, proof line or name below
    if spec["command"] == "queue-attendance" and not typed_keys:
        raise usage("node_privkey: a queue attendance is signed by the node's typed key: ed25519:<64 hex characters>")
    for p in spec["params"]:
        if p["name"] == "recipient" and spec["recipient"] == "required" or p["name"] == "receiver":
            continue   # the envelope's recipient is read below, with --chain
        if p["name"] in typed_keys:
            continue   # read as a node's typed key below
        if v.get(p["name"], "") != "" or p["required"] or "min_bytes" in p:
            v[p["name"]] = validate_param(p, v.get(p["name"], ""))
    check_command_options(spec, o)
    v.update(o.opts)   # a command's own options, under their names with the two dashes
    timestamp = o.timestamp if o.timestamp is not None else int(time.time())
    commands.check_values(spec["command"], v, timestamp)
    if spec["custom"] == "voucher_claim":
        return run_voucher_claim(spec, v, o, timestamp)
    sender = _sender(spec, v, o)
    check_node_args(spec, v, sender)
    recipient, extra = b"", {}
    if spec["recipient"] == "required" or spec["recipient"].startswith("from:"):   # before anything is asked of the node
        # the envelope's recipient: the parameter `recipient`, read with --chain; or another parameter, read without it
        named = spec["recipient"][5:] if spec["recipient"].startswith("from:") else "recipient"
        try:
            r = parse_account(v[named], o.chain if named == "recipient" else "", named)
        except NodeAccountError as e:
            raise usage(str(e))
        except ValueError as e:
            raise usage("invalid %s address: %s" % (named, e))
        recipient = r.bytes
        if named == "recipient":
            extra["recipient"], extra["recipient_type"] = r.display, r.type_name
    files = {}
    for p in spec["params"]:
        if p["kind"] == "file":
            try:
                with open(v[p["name"]], "rb") as fh:
                    files[p["name"]] = fh.read()
            except OSError:
                raise usage("cannot read the file " + v[p["name"]])
    actions = commands.read_batch(spec["command"], v["file"], files["file"], o.chain) if spec["custom"] == "batch" else []
    most = min(len(actions), commands.BATCH_MAX.get(spec["command"], 0))   # the fee is paid per line, and what is signed is their sum
    if o.fee * most >= 1 << 63:
        raise usage("--fee %d for each of the %d lines of a transaction is more than %d, the most a fee can be: nothing was signed" % (o.fee, most, (1 << 63) - 1))
    if o.token is not None:
        if spec["command"] != "liquid-payment":
            raise usage("--token applies to liquid-payment only")
        token = str(parse_integer(o.token, "int64", "--token"))
        if o.token_named and parse_integer(v["token_id"], "int64", "token_id") != int(token):
            raise usage("token_id and --token disagree; give it once")
        v["token_id"] = token
    client = Client(o.api, o.timeout)
    if spec["custom"] == "allowance_reply" and o.offline:
        raise usage("allowance-reply asks the node for the allowance; it does not run --offline")
    ctx = _signing_context(o, client)
    _check_chain(spec, v, o, client, ctx)
    if spec["custom"] == "batch":
        return run_batch(spec, actions, o, client, ctx, sender, timestamp)
    if spec["custom"] == "voucher_create":
        return run_voucher_create(spec, v, o, client, ctx, sender, timestamp)
    escrow = _escrow_of(o)
    built = commands.Built(spec["type"], recipient, b"", escrow=escrow)
    if spec["custom"] in commands.CUSTOM:
        size = len((o.message or "").encode())
        built = commands.build(spec, v, sender, ctx, o.chain, None if o.offline else client, size + (SEALED_OVERHEAD if o.encrypt and size else 0), bool(o.escrow), o.fee_given)
        built.escrow = built.escrow or escrow
        extra.update(built.extra)
    elif spec["custom"] in ("multisig", "settle"):
        if spec["custom"] == "multisig" and v.get("inner_fee", "") == "":
            v["inner_fee"] = str(_inner_fee(o, client))   # after the chain is known: nothing is asked for a chain that is not signed for
        built.body, more = custom_body(spec, v, sender, ctx, timestamp)
        extra.update(more)
    else:
        # a proof line names its own block: offline nothing is asked then; online the latest block says whether the line is too old
        reference = client.latest_block() if needs_reference_block(spec, v) or (spec["needs_node"] and not o.offline) else None
        computed: Dict[str, bytes] = {}
        extra.update(compute_fields(spec, v, sender, computed, reference, ctx))
        built.body = build_body(spec, v, sender, files, computed)
    if spec["command"] == "claim-node":
        node_name = node_arg(v["node_privkey"]).hash if "node_privkey" in typed_keys else key_pair(v["node_privkey"]).public_key
        # the node's owner is the recipient; another claimer's claim carries the notice as its message (it replaces --message)
        registry = client.nodes()
        built.recipient, o.message = claim_notice(registry, node_name, sender.account_bytes)
        if o.message:   # someone else's claim: the notice states the chain's own wait, asked of the node only now
            delay = (client.fee_params() or {}).get("node_claim_delay_blocks")
            if isinstance(delay, int) and not isinstance(delay, bool) and delay > 0:
                built.recipient, o.message = claim_notice(registry, node_name, sender.account_bytes, delay)
    for p in spec["params"]:
        # never a private key: kind privkey, and by name too, should a description ever mis-declare one
        if spec["custom"] == "escrow_fact" and p["name"] in ("a", "b", "c", "d"):
            continue   # what the fact is made of is in body_hex (commands.md 7)
        if p["kind"] not in ("privkey", "voucher", "file") and not p["name"].endswith(("privkey", "privkeys")) and p["name"] not in extra and p["name"] != "recipient":
            val = v[p["name"]]
            extra[p["name"]] = int(val) if p["kind"] in ("int64", "uint64", "uint32", "uint8") and digits_only(val, minus=True) else val
    if spec["command"] == "block-set" or spec["command"] == "block-remove":
        extra["lines"] = built.extra["lines"]
    if spec["command"] == "approve-escrow":
        extra["escrowed_transaction_hash"] = v["transaction_hash"]
        extra["transaction_id"] = transaction_id(bytes.fromhex(v["transaction_hash"]))
        extra.pop("transaction_hash", None)
    extra["sender"] = sender.address if spec["custom"] != "sender_list" else v.get("sender", "")
    if extra.get("proof_verified") is False:
        sys.stderr.write(PROOF_NOT_CHECKED + "\n")
    fee = o.fee if o.fee_given or built.fee is None else built.fee
    if not o.fee_given:
        fee *= built.fee_times
    return _print_answer(spec["command"], o, *_send(spec["command"], o, client, ctx, sender, built, timestamp, extra, fee, own_fee=built.fee is not None))


def run_batch(spec: dict, actions: List[commands.BatchAction], o: Options, client: Client, ctx: SigningContext, sender, timestamp: int) -> int:
    """commands.md 3: one transaction after the other; the first that is not taken stops the run. One answer for all of them."""
    command, per = spec["command"], commands.BATCH_MAX[spec["command"]]
    rows, code, sent = [], OK, 0
    for start in range(0, len(actions), per):
        part = actions[start:start + per]
        row = {"index": len(rows) + 1, "first_line": part[0].line, "last_line": part[-1].line, "actions": len(part)}
        total = sum(a.amount for a in part)
        if total < 1 << 63:   # a greater sum is said by its absence, the same in every tool
            row["total_amount"] = total
        rows.append(row)
        if code != OK:
            row["status"] = "not sent"
            continue
        built = commands.Built(spec["type"], b"", commands.batch_body(command, part), escrow=_escrow_of(o))
        try:
            rc, out = _send(command, o, client, ctx, sender, built, timestamp, {}, o.fee * len(part), actions=len(part))
        except ToolError as e:   # stopped before anything was signed: the rows before it stand, so the answer is still the summary
            rc, out = e.code, {**e.to_json(), "outcome": "not_sent"}
        row["fee"] = out.get("fee", o.fee * len(part))
        if "transaction_hash" in out:
            row["transaction_hash"] = out["transaction_hash"]
        if rc == OK:
            row["status"] = "signed (offline)" if o.offline else "submitted"
            sent += len(part)
            if o.offline:
                row["transaction_bytes"] = out["transaction_bytes"]
            continue
        code, outcome = rc, out["outcome"]
        row.update(status="unknown (check /status)" if outcome == "unknown" else "refused" if outcome == "refused" else "not sent",
                   exit_code=rc, error_class=error_class(rc), error=out["error"])
        if outcome == "unknown":
            row["transaction_bytes"] = out["transaction_bytes"]
    if not o.verbose:
        out = {"success": code == OK, "command": command, "lines": len(actions), "lines_sent": sent, "transactions": rows}
        if code != OK:
            out.update(exit_code=code, error_class=error_class(code))
        _out(out)
        return code
    sys.stdout.write("%s: %d lines, %d transaction(s)\n\n  #  lines        actions  total amount        fee         status            transaction hash\n" % (command, len(actions), len(rows)))
    for r in rows:
        sys.stdout.write("%3d  %-11s  %7d  %18s  %10d  %-16s  %s\n" % (r["index"], "%d-%d" % (r["first_line"], r["last_line"]), r["actions"], r.get("total_amount", "-"),
                                                                       r.get("fee", 0), r["status"], r.get("transaction_hash", "-")))
        if "error" in r:
            sys.stdout.write("     %s\n" % r["error"])
    sys.stdout.write("\n%d of %d lines %s%s\n" % (sent, len(actions), "signed" if o.offline else "submitted", "" if code == OK else "; stopped: " + error_class(code)))
    return code


class VoucherFile:
    """commands.md 4.1: the QR texts, written before anything is signed, owner-only, as <path>.unconfirmed; the node's answer names it."""

    def __init__(self, path: str, lines: str):
        self.final, self.path = path, path + ".unconfirmed"
        if os.path.lexists(path):
            raise usage("cannot write the vouchers' QR texts: %s is there already (never overwritten): nothing was signed; name another place with --qr-file" % path)
        made = False
        try:
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            made = True
            with os.fdopen(fd, "wb") as fh:
                fh.write(lines.encode())
                fh.flush()
                os.fsync(fh.fileno())
            self._sync_folder()
        except OSError:
            if made:
                os.unlink(self.path)
            raise usage("cannot write the vouchers' QR texts to %s (a new file, owner-only): nothing was signed; name another place with --qr-file" % self.path)

    def _sync_folder(self) -> None:   # the name too, not only the bytes, has to be on the disk
        if os.name != "posix":
            return
        fd = os.open(os.path.dirname(self.final) or ".", os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def _name(self, to: str) -> bool:   # link and unlink, never rename: a rename would replace a file that is there
        try:
            os.link(self.path, to)
            os.unlink(self.path)
            self._sync_folder()
        except OSError:
            return False
        self.path = to
        return True

    def settle(self, outcome: str) -> dict:
        if outcome == "accepted":
            state = "accepted" if self._name(self.final) else "accepted, not renamed"
        elif outcome == "refused":
            self._name(self.final + ".refused")
            state = "refused: not created; the keys of this refused attempt are kept in case the same signed transaction is sent again"
        else:
            state = "unconfirmed"
        return {"qr_file": self.path, "qr_file_state": state}

    def remove(self) -> None:
        os.unlink(self.path)


def run_voucher_create(spec: dict, v: Dict[str, str], o: Options, client: Client, ctx: SigningContext, sender, timestamp: int) -> int:
    count, amount, life, token_id = int(v["count"]), int(v["amount"]), int(v["lifetime_blocks"]), int(v["token_id"] or "0")
    commands.check_voucher_amount(amount, token_id)
    if ctx.version != 2 or len(ctx.genesis_hash) != 32:
        raise usage("a voucher's QR text names its chain: it needs the chain's genesis (a node, or --genesis <hex>)")
    pairs = [key_pair(os.urandom(32).hex()) for _ in range(count)]
    first = pairs[0].public_key.hex()
    path = v.get("--qr-file") or "vouchers-%s-%s.txt" % (time.strftime("%Y%m%d-%H%M%S", time.gmtime()), first[:8])
    # Before anything is signed: a creation never reaches a chain under keys nobody holds.
    kept = VoucherFile(path, "".join("%s\t%d\t%s\n" % (commands.voucher_qr(ctx.genesis_hash, k.seed), amount, k.public_key.hex()) for k in pairs))

    def held(outcome, signed):
        fields = kept.settle(outcome)
        if outcome == "refused":
            try:
                fields["qr_file_expires"] = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(timestamp + TRANSACTION_EXPIRATION_SECONDS))
            except (OverflowError, OSError, ValueError):   # a --timestamp no calendar holds: the answer goes without the date
                pass
        sys.stderr.write("%s: the QR texts are in %s (readable by you only). Each is its voucher's money: keep the file secret.\n" % (fields["qr_file_state"], fields["qr_file"]))
        return fields
    try:
        body = commands.voucher_create_body(life, token_id, [(k.public_key, amount) for k in pairs])
        extra = {"lifetime_blocks": life, "token_id": str(token_id), "vouchers": [{"claim_key": k.public_key.hex(), "amount": amount} for k in pairs]}
        built = commands.Built(spec["type"], b"", body, escrow=_escrow_of(o))
        code, out = _send(spec["command"], o, client, ctx, sender, built, timestamp, extra, o.fee if o.fee_given else o.fee * count, held=held)
    except ToolError:   # raised before anything was signed (a failed submission is returned): no creation can use these keys
        kept.remove()
        raise
    # anything else that ends the run (an interrupt while the node is asked) leaves the file: the creation may be on its way
    return _print_answer(spec["command"], o, code, out)


def run_voucher_claim(spec: dict, v: Dict[str, str], o: Options, timestamp: int) -> int:
    prefix, seed = commands.parse_voucher_qr(v["voucher_qr"])
    sender = key_pair(seed.hex())
    if o.offline:
        raise usage("voucher-claim asks the node for the voucher; it does not run --offline")
    try:
        receiver = parse_account(v["receiver"], o.chain, "receiver").bytes
    except NodeAccountError as e:
        raise usage(str(e))
    except ValueError as e:
        raise usage("invalid receiver address: %s" % e)
    client = Client(o.api, o.timeout)
    ctx = _signing_context(o, client)
    if len(ctx.genesis_hash) != 32 or ctx.genesis_hash[:4].hex() != prefix:
        raise usage("this voucher is for another network (its chain's genesis begins %s)" % prefix)
    found = commands.open_vouchers(client, sender.public_key, v.get("--create-tx-id", ""))
    tried: List[dict] = []
    o.fee_given = o.fee is not None
    for i, voucher in enumerate(found):
        create_tx_id = int(voucher["create_tx_id"])
        fee = o.fee if o.fee_given else commands.named_fee(voucher, ("claim_declare_fee", "claim_allowance"), "voucher")
        extra = {"claim_key": sender.public_key.hex(), "create_tx_id": str(create_tx_id), "amount": voucher.get("amount", 0), "yield": voucher.get("claim_yield", 0),
                 "receiver": v["receiver"], "open_vouchers": len(found), "tried": list(tried)}
        built = commands.Built(spec["type"], receiver, struct.pack("<q", create_tx_id), escrow=_escrow_of(o))
        code, out = _send(spec["command"], o, client, ctx, sender, built, timestamp, extra, fee, own_fee=True)
        if code == OK or out.get("outcome") != "refused" or i + 1 == len(found):   # only a refusal moves on to the next open voucher
            break
        tried.append({"create_tx_id": str(create_tx_id), "transaction_hash": out["transaction_hash"], "refused": out["error"]})
    if code == OK and i + 1 < len(found):
        sys.stderr.write("%d more open voucher(s) under this key, yours too: run voucher-claim again for the next\n" % (len(found) - i - 1))
    return _print_answer(spec["command"], o, code, out)


def run_helper(spec: dict, v: Dict[str, str], o: Options) -> int:
    """A command of spec/helpers.json: nothing is sent to the chain (cancel-pending asks one node to forget a transaction)."""
    for name in o.opts:
        if name[2:] not in spec["options"]:
            raise usage("%s does not apply to %s" % (name, spec["command"]))
    v.update(o.opts)
    client = Client(o.api, o.timeout)
    timestamp = o.timestamp if o.timestamp is not None else int(time.time())
    code, out, text = helpers.run(spec["command"], v, client, lambda: _signing_context(o, client), o.offline, o.chain, timestamp)
    if o.verbose:
        sys.stdout.write(text)
        if isinstance(out.get("hint"), str):
            sys.stderr.write("Hint: %s\n" % out["hint"])
    else:
        _out(out)
    return code


def main(argv: Optional[List[str]] = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    forget_typed()
    note_typed(*argv)
    note_typed(*(os.environ.get(name, "") for name in TYPED_VARIABLES))
    if not argv:
        sys.stdout.write("ZooBC unified transaction CLI\nUsage: zbc-cli <command> <params...> [--api URL] [--fee N] [--timeout S] [--verbose] [--json-input]\n"
                         "       zbc-cli list   (show all commands)      zbc-cli <command> --help  (options, env vars, exit codes)\n")
        return USAGE
    cmd = argv[0]
    if cmd == "help" and len(argv) >= 2:
        return print_help(argv[1])
    if cmd in ("list", "--help", "-h", "help"):
        print_list()
        return 0
    c = _command(cmd)
    if not c:
        sys.stderr.write("Unknown command: %s (try `zbc-cli list`)\n" % without_typed_keys(cmd))
        return USAGE
    verbose = False
    try:
        positional, o = parse_args(argv[1:])
        verbose = o.verbose
        if o.help:
            print_usage(cmd, c[1])
            return 0
        values = resolve_params(c[1], positional, o)
        verbose = o.verbose
        # The node's URL is read once, before anything is asked (cli-contract.md 2). With --offline it is not looked at, but for the one
        # refusal that holds there too: a URL that is nothing but hex characters is a key in the wrong place.
        refused = node_url(o.api)[1]
        if refused and (not o.offline or url_may_be_a_key(o.api)):
            raise usage("--api: " + refused)
        if cmd == "sign-message":
            return run_sign_message(values, o)
        if cmd == "verify-message":
            return run_verify_message(values, o)
        if cmd == "decrypt-message":
            return run_decrypt_message(values, o)
        if cmd in HELPERS:
            return run_helper(HELPERS[cmd], values, o)
        return run_transaction(COMMAND_BY_NAME[cmd], values, o)
    except ToolError as e:
        return _emit_error(e, verbose)
    except Exception as e:  # noqa: BLE001 - anything else is an internal error, reported as such
        return _emit_error(ToolError(INTERNAL, str(e)), verbose)


if __name__ == "__main__":
    sys.exit(main())
