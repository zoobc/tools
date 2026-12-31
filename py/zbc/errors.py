# SPDX-License-Identifier: MIT
# Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
"""Exit codes and error classes of spec/cli-contract.md section 5."""
import re

OK, INTERNAL, USAGE, NODE_UNREACHABLE, INSUFFICIENT_BALANCE, FEE_TOO_LOW = 0, 1, 2, 3, 4, 5
REJECTED, NOT_FOUND, TIMEOUT, NODE_BUSY, VERIFY_FAILED = 6, 7, 8, 9, 10
NAMES = {0: "ok", 1: "internal", 2: "usage", 3: "node_unreachable", 4: "insufficient_balance", 5: "fee_too_low",
         6: "rejected", 7: "not_found", 8: "timeout", 9: "node_busy", 10: "verify_failed"}


def error_class(code: int) -> str:
    return NAMES.get(code, "internal")


class ToolError(Exception):
    """An error that carries its exit code; `extra` is merged into the JSON error object."""

    def __init__(self, code: int, message: str, **extra):
        super().__init__(message)
        self.code, self.message, self.extra = code, message, extra

    def to_json(self) -> dict:
        return {"success": False, "error": self.message, "exit_code": self.code, "error_class": error_class(self.code), **self.extra}


# What was typed for this run (the command line, the text of --json-input, the values of the environment the tool reads) and may be a
# key (cli-contract.md 4): 48 or more hex characters in a row, wherever they stand; or a whole value of 60 to 130 characters that is hex
# but for one or two of them, a key with a slip or with its 0x. No error and no progress line repeats such a value: it may be a key given
# one place too far, and whoever runs a tool as a child process logs its error. A hash the tool or a node names stays as it is.
HEX_RUN = 48
_HEX_RUN = re.compile(r"[0-9a-fA-F]{%d,}" % HEX_RUN)
_HEX = frozenset("0123456789abcdefABCDEF")
_MARKS = "\"'=:,;/@?&()[]{}<>|"   # what an option or a JSON text puts around a value
_typed: list = []   # runs of hex characters, lower case
_whole: list = []   # whole values that are hex but for one or two characters, lower case


def hex_but_for_two(value: str) -> bool:
    """A whole value of 60 to 130 characters of which one or two are no hex character."""
    raw = value.encode("utf-8", "surrogatepass")
    return 60 <= len(raw) <= 130 and 1 <= sum(1 for c in value if c not in _HEX) + (len(raw) - len(value)) <= 2


def may_be_a_key(value: str) -> bool:
    """One of the two limits holds for this value."""
    return _HEX_RUN.search(value) is not None or hex_but_for_two(value)


def longest_hex_run(text: str) -> int:
    """The length of the longest run of 48 or more hex characters in `text`; 0 when it holds none."""
    return max((len(run) for run in _HEX_RUN.findall(text)), default=0)


def _note_whole(part: str) -> None:
    if hex_but_for_two(part):
        _whole.append(part.lower())


def note_typed(*texts: str) -> None:
    for text in texts:
        _typed.extend(run.lower() for run in _HEX_RUN.findall(text))
        # the value as a whole, without the dashes of an option's name, and each part of it between the marks: once with white space as
        # a mark too, once without (a key pasted as a wrapped line is one part)
        _note_whole(text)
        if text.startswith("-") and text.lstrip("-"):
            _note_whole(text.lstrip("-"))
        for marks in (_MARKS + " \t\r\n", _MARKS):
            parts = re.split("[%s]" % re.escape(marks), text)
            if len(parts) > 1:
                for part in parts:
                    _note_whole(part)


def forget_typed() -> None:
    del _typed[:]
    del _whole[:]


def without_typed_keys(text: str) -> str:
    """`text` with every typed value that may be a key named, not shown: a whole value that is hex but for one or two characters, and every
    run of 48 or more hex characters that was typed (or holds, or is held by, one that was)."""
    if not _typed and not _whole:
        return text
    for whole in _whole:
        text = re.sub(re.escape(whole), "<%d characters, not repeated: they may be a key>" % len(whole), text, flags=re.IGNORECASE)

    def named(m):
        run = m.group(0).lower()
        if any(run in typed or typed in run for typed in _typed):
            return "<%d hex characters, not repeated: they may be a key>" % len(run)
        return m.group(0)
    return _HEX_RUN.sub(named, text)


def usage(message: str) -> ToolError:
    return ToolError(USAGE, message)


def classify_node_error(http_code: int, text: str) -> int:
    """Classify a node's rejection into an exit code (spec/api.md section 2)."""
    if http_code == 0:
        return NODE_UNREACHABLE
    if http_code >= 500:
        return NODE_BUSY
    t = text.lower()
    if "fee too low" in t:
        return FEE_TOO_LOW
    if "insufficient balance" in t or "insufficient spendable" in t or "account does not exist" in t:
        return INSUFFICIENT_BALANCE
    if "not found" in t or "unknown token" in t or "unknown or expired token" in t or "unknown app" in t:
        return NOT_FOUND
    return REJECTED
