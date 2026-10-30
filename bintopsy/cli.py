#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
`bintopsy <subcommand> [args]` — one entry point for every tool.

Modules are imported lazily so `bintopsy strings` does not need capstone,
yara or r2pipe installed.
"""

import importlib
import sys

from . import __version__

SUBCOMMANDS = {
    # name:        (module,        one-line help)
    "report":     ("report",     "Full pipeline on one binary → HTML report (one r2 session)"),
    "memory":     ("memory",     "Process dump from memory forensics → resolve IAT → pipeline"),
    "dissect":    ("dissector",  "Structural JSON / CFG PDFs / call graph (radare2)"),
    "calls":      ("calltracer", "Direct + indirect API calls per function (radare2)"),
    "behavior":   ("behavior",   "Behavioural matrix + ATT&CK layer from a call trace"),
    "strings":    ("strings",    "Strings → IoCs, XOR brute force, STIX 2.1"),
    "hashes":     ("hashes",     "Enrich dissector JSON with TLSH / ssdeep"),
    "cluster":    ("cluster",    "Cluster similar functions across JSONs"),
    "diff":       ("diff",       "Structural diff between two dissector JSONs"),
    "callgraph":  ("callgraph",  "Targeted call graph rooted at a function"),
    "xrefs":      ("xrefs",      "CFGs of every function calling a given API"),
    "entropy":    ("entropy",    "2D Shannon-entropy heatmap"),
    "disasm":     ("disasm",     "Capstone disassembler for files / hex strings"),
    "yara":       ("yarascan",   "Chunked, recursive YARA scanner"),
    "vt":         ("vtscan",     "VirusTotal / MalwareBazaar hash triage of a folder"),
}


def usage():
    width = max(len(n) for n in SUBCOMMANDS)
    lines = [f"BinTopsy {__version__} — usage: bintopsy <command> [options]", ""]
    for name, (_, text) in SUBCOMMANDS.items():
        lines.append(f"  {name:<{width}}  {text}")
    lines += ["", "Run `bintopsy <command> --help` for the options of each tool."]
    return "\n".join(lines)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help"):
        print(usage())
        return 0
    if argv[0] in ("-V", "--version"):
        print(__version__)
        return 0
    name = argv[0]
    if name not in SUBCOMMANDS:
        print(f"[-] Unknown command: {name}\n\n{usage()}", file=sys.stderr)
        return 2
    module = importlib.import_module(f"bintopsy.{SUBCOMMANDS[name][0]}")
    sys.argv[0] = f"bintopsy {name}"   # argparse prog name in --help output
    return module.main(argv[1:])


if __name__ == "__main__":
    sys.exit(main())
