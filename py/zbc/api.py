# SPDX-License-Identifier: MIT
# Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
"""The node/gateway HTTP client (spec/api.md), on urllib: node info, submit, status, transaction, account, latest block."""
import errno
import http.client
import json
import re
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Optional, Tuple

from .address import is_hex
from .encoding import read_json
from .errors import INTERNAL, NODE_BUSY, NODE_UNREACHABLE, NOT_FOUND, REJECTED, TIMEOUT, USAGE, ToolError, classify_node_error
from .node_key import typed_node_keys
from .transaction import SigningContext

_HEADERS = {"Accept": "application/json", "User-Agent": "zbc-cli/1.0"}
ANSWER_LIMIT = 4 * 1024 * 1024   # an answer of a node is read up to 4 MiB; a longer one is no answer of a node (api.md)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect is an answer, not a place to go, whatever the method (api.md): the chain to sign for and the price are learned from the
    address that was given, never from one a Location names, and a submission is not sent on (urllib would turn the POST into a GET)."""

    def redirect_request(self, req, *args):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


# A host that is nothing but hex characters, 48 or more, with or without 0x before them, names no machine: it is a value from another
# place, and asking it would carry it to a name server (cli-contract.md 2).
_HEX_HOST = re.compile(r"(?:0[xX])?[0-9a-fA-F]{48,}")
NO_MACHINE = ("the node URL is refused: it is nothing but %d hex characters, which names no machine. They are not repeated: they may be a key "
              "given in the wrong place. Nothing was asked of it")


def url_may_be_a_key(url: str) -> bool:
    """The URL is refused because its host is nothing but hex characters: so also when nothing would be asked of it (--offline)."""
    return node_url(url)[1].startswith(NO_MACHINE[:NO_MACHINE.index("%d")])


def node_url(url: str) -> Tuple[str, str]:
    """A node's URL as every tool reads it (cli-contract.md 2): (the URL that is asked, "") or ("", why it is refused, in the C++ tools'
    words). http or https, and http when the text has no scheme; a host; a port from 1 to 65535 in digits, else the scheme's; a path, kept as
    the API's prefix. Refused: another scheme (urllib would open a file for file://), no host, '@', '?', '#', a backslash, a space or a
    control character, a port that is no number, an IPv6 address without its closing bracket, and a host that is nothing but 48 or more
    hex characters (a key in the place of the address: it is never looked up, and the refusal does not repeat it)."""
    def refused(why: str) -> Tuple[str, str]:
        return "", "the node URL %s %s" % (url, why)
    scheme, rest = "http", url
    if url[:8].lower() == "https://":
        scheme, rest = "https", url[8:]
    elif url[:7].lower() == "http://":
        rest = url[7:]
    elif "://" in url:
        return refused("is neither http:// nor https://")
    authority, slash, path = rest.partition("/")
    path = slash + path

    def bad(c: str) -> bool:
        return ord(c) < 0x21 or ord(c) == 0x7f or c == "\\"
    if any(bad(c) or c in "@?#" for c in authority):
        return refused("is refused: its host part holds '@', '?', '#', a backslash, a space or a control character")
    if any(bad(c) or c in "?#" for c in path):
        return refused("is refused: its path holds '?', '#', a backslash, a space or a control character")
    port: Optional[str] = None
    if authority.startswith("["):
        host, closed, after = authority[1:].partition("]")
        if not closed:
            return refused("opens an IPv6 address with '[' and does not close it")
        if after:
            if after[0] != ":":
                return refused("has something after its IPv6 address that is not a port")
            port = after[1:]
        if not re.fullmatch(r"[0-9a-fA-F:.]*", host):
            return refused("has a malformed IPv6 address")
        named = "[%s]" % host.lower()
    else:
        host, colon, text = authority.partition(":")
        if colon:
            port = text
            if ":" in port:
                return refused("has more than one ':' (an IPv6 address goes in brackets)")
        named = host.lower()
    if not host:
        return refused("names no host")
    if _HEX_HOST.fullmatch(host):
        return "", NO_MACHINE % len(host)
    if port is not None and not (re.fullmatch(r"[0-9]{1,5}", port) and 1 <= int(port) <= 65535):
        return refused("has a port that is not a number from 1 to 65535")
    return "%s://%s%s%s" % (scheme, named, ":%d" % int(port) if port is not None else "", path.rstrip("/")), ""


def _read(res: Any) -> bytes:
    """The body of an answer, at most ANSWER_LIMIT and one byte of it. An answer that ends before the length its header names was not
    received, whatever part arrived: read() with a size returns that part and says nothing, so what is still owed is looked at here
    (`length`: the bytes of the named length that did not come; 0 for an answer that has no body, as a 204)."""
    raw = res.read(ANSWER_LIMIT + 1)
    owed = getattr(res, "length", None)
    if len(raw) <= ANSWER_LIMIT and owed:
        raise http.client.IncompleteRead(raw, owed)
    return raw


def _never_connected(reason: Any) -> bool:
    return isinstance(reason, (ConnectionRefusedError, socket.gaierror, ssl.SSLError)) or getattr(reason, "errno", None) in (errno.ENETUNREACH, errno.EHOSTUNREACH)


def _gateway_code(answer: Any) -> str:
    """The upper-case code of a gateway's own refusal, made before it forwards anything; '' for anything else."""
    code = answer.get("error") if isinstance(answer, dict) and "success" not in answer and "code" not in answer else None
    return code if isinstance(code, str) and re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", code) else ""


def judge_post(status: int, answer: Any, tx_hash: str = "", api: str = "", location: str = "") -> Tuple[str, int, str]:
    """What the answer to a submission says (api.md 2a): (outcome, exit code, words). `answer` is the parsed JSON, or the text;
    `api` the address the submission went to and `location` the header of a redirect, for the words."""
    said = answer.get("error") if isinstance(answer, dict) else None
    said = said if isinstance(said, str) else ""
    code = _gateway_code(answer)
    if 200 <= status < 300:
        if not tx_hash or isinstance(answer, dict) and str(answer.get("transaction_hash", "")).lower() == tx_hash:
            return "accepted", 0, ""
        return "unknown", REJECTED, "the API answered HTTP %d without naming this transaction (no matching transaction_hash): it may not be a ZooBC node" % status
    text = said or (answer if isinstance(answer, str) else json.dumps(answer))
    if 300 <= status < 400:
        return "not_sent", NODE_UNREACHABLE, "the API at %s answered a redirect (HTTP %d to %s) and took nothing; give the address it names as --api" % (
            api, status, location or "no Location")
    if status >= 500:
        return "not_sent" if status == 503 and said and not code else "unknown", NODE_BUSY, text
    if status == 429:
        return "not_sent", NODE_BUSY, text
    if code:
        return "not_sent", NODE_UNREACHABLE, "the gateway did not forward it (HTTP %d %s: %s): no node received it from this request" % (status, code, answer.get("message", ""))
    if said:
        return "refused", classify_node_error(status, said), said
    return "unknown", NODE_UNREACHABLE, "the API answered HTTP %d in no node's words (%s): whether a node received it is unknown" % (status, text[:200])


class NoChainNamed(ToolError):
    """The API answered node/info and named no chain to sign for."""


class AnswerTooLong(ToolError):
    """The API's answer is longer than ANSWER_LIMIT: it was not read to its end."""


class Client:
    def __init__(self, api: str = "http://localhost:8080", timeout_seconds: int = 20):
        self.given_api = api   # as it was given: the words of an error name it so
        self.location = ""    # the header Location of the last answer: where a redirect points, which is reported and never followed
        self.api, self.refused = node_url(api)   # the URL that is asked; refused: no request is ever made
        self.timeout = timeout_seconds

    def _call(self, method: str, path: str, body: Optional[bytes] = None) -> Tuple[int, str, Any]:
        if self.refused:
            raise ToolError(USAGE, "--api: " + self.refused, outcome="not_sent")
        headers = dict(_HEADERS)
        if body is not None:
            headers["Content-Type"] = "application/json"
        try:
            req = urllib.request.Request(self.api + path, data=body, method=method, headers=headers)
        except ValueError as e:   # no address after all
            raise ToolError(NODE_UNREACHABLE, "Connection failed: %s on %s: %s" % (path, self.given_api, e), outcome="not_sent")
        # The timeout bounds each wait on the node (to connect, to send, for the next part of its answer), not the whole call.
        try:
            try:
                with _OPENER.open(req, timeout=self.timeout) as res:
                    status, raw = res.status, _read(res)
                    self.location = ""
            except urllib.error.HTTPError as e:
                try:
                    self.location = (e.headers.get("Location") or "") if e.headers else ""
                    status, raw = e.code, _read(e)
                finally:
                    e.close()
            if len(raw) > ANSWER_LIMIT:   # whether a node took what was sent is not known
                raise AnswerTooLong(NODE_UNREACHABLE, "the answer of %s to %s is longer than 4 MiB (%d bytes) and was not read to its end: "
                                "that is no answer of a ZooBC node" % (self.given_api, path.split("?")[0], ANSWER_LIMIT))
        except ToolError:
            raise
        except (socket.timeout, TimeoutError) as e:
            raise ToolError(TIMEOUT, "Timed out: %s on %s" % (path, self.api))
        except urllib.error.URLError as e:
            reason = e.reason
            if isinstance(reason, (socket.timeout, TimeoutError)) or "timed out" in str(reason):
                raise ToolError(TIMEOUT, "Timed out: %s on %s" % (path, self.api))
            raise ToolError(NODE_UNREACHABLE, "Connection failed: %s on %s: %s" % (path, self.api, reason), outcome="not_sent" if _never_connected(reason) else "unknown")
        except (OSError, http.client.HTTPException) as e:   # it broke after connecting
            raise ToolError(NODE_UNREACHABLE, "Connection failed: %s on %s: %s" % (path, self.api, e))
        except ValueError as e:   # a host that is no host (letters no host name has): nothing left for it
            raise ToolError(NODE_UNREACHABLE, "Connection failed: %s on %s: %s" % (path, self.given_api, e), outcome="not_sent")
        # a body that is not wholly JSON (api.md) is read as one that is no JSON at all
        try:
            text = raw.decode("utf-8")
            parsed = read_json(text)
        except ValueError:   # a UnicodeDecodeError is one
            text, parsed = raw.decode("utf-8", "replace"), None
        return status, text, parsed

    def get_json(self, path: str, quiet: bool = False) -> Tuple[int, Any]:
        """GET a route: (HTTP status, the JSON or None). `quiet`: no answer at all is status 0 instead of an error."""
        try:
            status, _, j = self._call("GET", path)
        except ToolError:
            if quiet:
                return 0, None
            raise
        return status, j

    def get_or_raise(self, path: str) -> Dict[str, Any]:
        """GET a route whose answer is a JSON object; any other answer is an error with the contract's exit code."""
        status, text, j = self._call("GET", path)
        if status != 200 or not isinstance(j, dict):
            why = json.dumps(j["error"]) if isinstance(j, dict) and "error" in j else text[:200]
            raise ToolError(NODE_BUSY if status >= 500 else NOT_FOUND if status == 404 else REJECTED, "the node answered HTTP %d: %s" % (status, why), http_code=status)
        return j

    def cancel_pending(self, tx_hash: str, signature: bytes, timestamp: int) -> Tuple[int, Any]:
        """DELETE /api/v1/transactions/pending/<hash> (commands.md 12.6): (HTTP status, the JSON or the text)."""
        status, text, j = self._call("DELETE", "/api/v1/transactions/pending/" + tx_hash, json.dumps({"signature": signature.hex(), "timestamp": timestamp}).encode())
        return status, j if j is not None else text

    def node_info(self) -> Any:
        """GET /api/v1/node/info: the JSON as the node gave it ({} when it is none)."""
        status, text, j = self._call("GET", "/api/v1/node/info")
        if status != 200:
            raise ToolError(NODE_BUSY if status >= 500 else NODE_UNREACHABLE,
                            "cannot read /api/v1/node/info from %s (HTTP %d) to learn which chain to sign for; pass --genesis <hex> to sign for a known chain" % (self.given_api, status),
                            http_code=status)
        return j if j is not None else {}

    def fee_params(self) -> Optional[Dict[str, Any]]:
        """GET /api/v1/blockchain/fee-params: which node keys the chain has (node_key.typed_node_keys); None when it cannot be read."""
        try:
            status, _, j = self._call("GET", "/api/v1/blockchain/fee-params")
        except ToolError:
            return None
        return j if status == 200 and isinstance(j, dict) else None

    def estimate_fee(self, **query: Any) -> Optional[int]:
        """GET /api/v1/blockchain/estimate-fee: the least fee of a transaction of these sizes (api.md 3c); None when it cannot be read."""
        try:
            status, _, j = self._call("GET", "/api/v1/blockchain/estimate-fee?" + urllib.parse.urlencode(query))
        except ToolError:
            return None
        fee = j.get("minimum_fee") if status == 200 and isinstance(j, dict) else None
        # a price is a whole number from 0 up that fits 64 bits: -1, "5", 1e30, 5.5, true are no answer, never a low price
        return fee if isinstance(fee, int) and not isinstance(fee, bool) and 0 <= fee < 1 << 64 else None

    def signing_rule(self) -> SigningContext:
        """The chain to sign for, as the node names it (api.md 1): `signing_version`, a JSON integer of 2 or more that fits 64 bits (read at
        its full width, never cut to 32 bits), and a genesis hash of 64 hex characters. Any other answer names no chain: NoChainNamed, exit 3. Never the legacy digest: a signature over it is valid on no chain
        of today, and an answer without signing_version 2 is not a node of one (`--genesis v1` asks for it by name)."""
        info = self.node_info()
        version, g = (info.get("signing_version"), info.get("genesis_hash")) if isinstance(info, dict) else (None, None)
        if not (isinstance(version, int) and not isinstance(version, bool) and 2 <= version < 1 << 64 and isinstance(g, str) and is_hex(g, 64)):
            raise NoChainNamed(NODE_UNREACHABLE, "the API at %s does not name a chain to sign for (no signing_version 2 and genesis hash in "
                               "/api/v1/node/info); pass --genesis <hex> to sign for a known chain" % self.given_api)
        return SigningContext(2, bytes.fromhex(g), typed_node_keys(info))

    def submit(self, payload: dict) -> Tuple[int, Any]:
        """POST /api/v1/transactions -> (http code, the JSON or the text); judge_post says what it means. Raises ToolError without an answer."""
        status, text, j = self._call("POST", "/api/v1/transactions", json.dumps(payload).encode())
        return status, j if j is not None else text

    def submit_or_raise(self, payload: dict, tx_hash: str = "") -> Any:
        """The node's answer to an accepted transaction. Give its hash (hex): an answer that does not name it is no acceptance."""
        status, body = self.submit(payload)
        outcome, code, words = judge_post(status, body, tx_hash, self.given_api, self.location)
        if outcome != "accepted":
            raise ToolError(code, words, http_code=status, api_response=body, outcome=outcome)
        return body

    def status(self, tx_hash: str) -> Dict[str, Any]:
        """GET /api/v1/transactions/<hash>/status; a 404 answers status not_found rather than raising."""
        status, text, j = self._call("GET", "/api/v1/transactions/%s/status" % tx_hash)
        if status not in (200, 404):
            raise ToolError(classify_node_error(status, text), text, http_code=status, api_response=j if j is not None else text)
        out = {"transaction_hash": tx_hash, "status": "not_found" if status == 404 else "unknown"}
        out.update(j or {})
        out["http_code"] = status
        return out

    def transaction(self, tx_hash: str) -> Dict[str, Any]:
        status, text, j = self._call("GET", "/api/v1/transactions/%s" % tx_hash)
        if status != 200:
            raise ToolError(NOT_FOUND if status == 404 else classify_node_error(status, text), "Transaction not found" if status == 404 else text,
                            http_code=status, api_response=j if j is not None else text)
        return j

    def account(self, address: str) -> Dict[str, Any]:
        status, text, j = self._call("GET", "/api/v1/accounts/%s" % urllib.request.quote(address, safe=""))
        if status != 200:
            raise ToolError(NOT_FOUND if status == 404 else classify_node_error(status, text), "Account not found" if status == 404 else text,
                            http_code=status, api_response=j if j is not None else text)
        return j

    def nodes(self) -> Any:
        """GET /api/v1/nodes: the node registry, each node with its node_public_key (the key hash on a chain with typed node keys) and owner account_address (hex)."""
        status, text, j = self._call("GET", "/api/v1/nodes")
        if status != 200:
            raise ToolError(INTERNAL, "Failed to fetch the registered node owner from " + self.api, http_code=status)
        if j is None:
            raise ToolError(INTERNAL, "Cannot read the registered node owner: the reply is not JSON")
        return j

    def latest_block(self) -> Tuple[bytes, int]:
        """(hash, height) of the latest block, from `block_hash` (node) or `hash` (gateway). Both are signed: 32 bytes and a whole number
        of 32 bits, or it is no answer."""
        status, _, j = self._call("GET", "/api/v1/blocks/latest")
        j = j if isinstance(j, dict) else {}
        h, height = j.get("block_hash"), j.get("height")
        if h is None or h == "":
            h = j.get("hash")
        if status != 200 or not isinstance(h, str) or not is_hex(h, 64) or type(height) is not int or not 0 <= height < 1 << 32:
            raise ToolError(INTERNAL, "Failed to fetch latest block from " + self.api, http_code=status)
        return bytes.fromhex(h), height
