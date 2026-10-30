#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Small shared helpers used across the BinTopsy scripts.

Keep this file dependency-free (stdlib only) so it never breaks an import
chain. If a helper requires an external package, add it locally to the
script that needs it instead.
"""

import os
import sys

# --- ANSI colors ---
# Set BINTOPSY_NO_COLOR=1 to strip them (useful for piping to files).
if os.environ.get("BINTOPSY_NO_COLOR") or not sys.stderr.isatty():
    RED = GREEN = YELLOW = CYAN = MAGENTA = BOLD = RESET = ""
else:
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    CYAN = "\033[96m"
    MAGENTA = "\033[95m"
    BOLD = "\033[1m"
    RESET = "\033[0m"


def log(msg):
    """Info log to stderr — never pollutes stdout (which carries data)."""
    sys.stderr.write(f"{GREEN}[+]{RESET} {msg}\n")


def warn(msg):
    sys.stderr.write(f"{YELLOW}[!]{RESET} {msg}\n")


def error(msg):
    sys.stderr.write(f"{RED}[-]{RESET} {msg}\n")


def die(msg, code=1):
    error(msg)
    sys.exit(code)


def parse_int(text):
    """
    Accepts decimal, hex (0x...), octal (0o...) or binary (0b...).
    Used by argparse type= for offset/base parameters.
    """
    return int(text, 0)


def r2_addr(obj, default=0):
    """
    Address of a radare2 JSON record (function, flag, basic block, op).
    radare2 >= 5.9 emits `addr`; older releases emit `offset`.
    """
    addr = obj.get("addr")
    if addr is None:
        addr = obj.get("offset")
    return default if addr is None else addr


# Feature weights for structural_distance(). Callees dominate: two functions
# with the same CFG shape but different APIs are rarely the same code, while
# the same callee set with a slightly different CFG usually is (recompile,
# small patch). Scalars are compared as relative differences in [0, 1].
_STRUCT_WEIGHTS = (
    ("ninstrs", 0.15),
    ("nbbs", 0.15),
    ("edges", 0.10),
    ("cc", 0.10),
    ("nargs", 0.10),
    ("nlocals", 0.05),
    ("stackframe", 0.05),
)
_CALLEES_WEIGHT = 0.30


def structural_distance(sa, sb):
    """
    Distance in [0.0, 1.0] between two `structure` blocks emitted by
    r2-dissector.py (0 = structurally identical). Returns None if either
    side has no structure block (JSON produced by an older dissector).
    """
    if not sa or not sb:
        return None
    total = 0.0
    for key, w in _STRUCT_WEIGHTS:
        a, b = sa.get(key, 0) or 0, sb.get(key, 0) or 0
        hi = max(abs(a), abs(b))
        total += w * (abs(a - b) / hi if hi else 0.0)
    ca, cb = set(sa.get("callees") or ()), set(sb.get("callees") or ())
    union = ca | cb
    total += _CALLEES_WEIGHT * (len(union - (ca & cb)) / len(union) if union else 0.0)
    return round(total, 4)


def open_r2(path, *, deep=True, quiet=True, extra_flags=()):
    """
    Centralised r2pipe.open with the flags every BinTopsy script wants:
      -2: silence r2's own logs to stderr
      aaa: deep analysis (skip with deep=False if speed matters)
    `extra_flags` are passed through (e.g. ['-m', '0x400000', '-b', '64']
    for headerless memory regions).

    Imported lazily so non-r2 scripts don't pull r2pipe at import time.
    """
    import r2pipe  # noqa: WPS433  (lazy import on purpose)

    flags = (['-2'] if quiet else []) + list(extra_flags)
    r2 = r2pipe.open(path, flags=flags)
    if deep:
        r2.cmd("aaa")
    return r2
