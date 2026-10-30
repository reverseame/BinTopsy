#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
------------------------------------------------------------------------------
Script Name:   bintopsy-diff.py
Description:   Structural diff between two binaries based on their dissector
               JSON output (`r2-dissector.py`). Reports:
                 - Added functions   (in B but not in A)
                 - Removed functions (in A but not in B)
                 - Modified         (same name, different size, entropy
                                     or structure)
                 - Identical        (same name, same size, same entropy)

               Matching is by function name. Functions only present on one
               side are then paired as likely RENAMES using two signals:
                 - TLSH distance (if both inputs were enriched with
                   `sda-hashes.py`), and
                 - structural distance (CC, basic blocks, edges, args,
                   locals, callee set — the `structure` block emitted by
                   `r2-dissector.py`), which also covers functions too
                   small for TLSH.
               When both signals exist a pair must satisfy both thresholds.

Author:        Ricardo J. Rodríguez
Created:       2026-05-07
Version:       1.1

Requirements:  Standard Python 3.
               Optional: python-tlsh (only for the TLSH rename signal).
------------------------------------------------------------------------------
"""

import argparse
import json
import os
import sys

from .common import structural_distance

try:
    import tlsh
    HAS_TLSH = True
except ImportError:
    HAS_TLSH = False


# ANSI colors
GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
BOLD = "\033[1m"
RESET = "\033[0m"


def err(msg):
    sys.stderr.write(f"[-] {msg}\n")


def load_json(path):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        err(f"Cannot load {path}: {e}")
        sys.exit(1)


def index_functions(data):
    """name -> {size, entropy, tlsh, addr, structure}."""
    out = {}
    for fn in data.get("functions", []):
        name = fn.get("name")
        if not name:
            continue
        out[name] = {
            "size": fn.get("size", 0),
            "entropy": fn.get("entropy", 0.0),
            "addr": fn.get("address_hex") or hex(fn.get("address", 0)),
            "tlsh": (fn.get("fuzzy_hashes") or {}).get("tlsh", ""),
            "structure": fn.get("structure"),
        }
    return out


def tlsh_distance(a, b):
    """TLSH distance or None if either side lacks a usable digest."""
    if not HAS_TLSH or not a["tlsh"].startswith("T1") or not b["tlsh"].startswith("T1"):
        return None
    return tlsh.diff(a["tlsh"], b["tlsh"])


def rename_score(a, b, tlsh_max, struct_max):
    """
    (score, tlsh_d, struct_d) for a candidate rename pair, or None if the
    pair fails any available threshold. score is in [0, 1] relative to the
    thresholds so TLSH-only, structure-only and combined pairs rank together.
    """
    td = tlsh_distance(a, b)
    sd = structural_distance(a["structure"], b["structure"])
    if td is None and sd is None:
        return None
    if td is not None and td > tlsh_max:
        return None
    if sd is not None and sd > struct_max:
        return None
    parts = []
    if td is not None:
        parts.append(td / tlsh_max if tlsh_max else 0.0)
    if sd is not None:
        parts.append(sd / struct_max if struct_max else 0.0)
    return sum(parts) / len(parts), td, sd


def detect_renames(idx_a, only_a, idx_b, only_b, tlsh_max, struct_max):
    """Greedy best-match pairing of orphans; each B function used once."""
    renames = []
    used_b = set()
    for an in sorted(only_a):
        best = None
        for bn in only_b:
            if bn in used_b:
                continue
            scored = rename_score(idx_a[an], idx_b[bn], tlsh_max, struct_max)
            if scored and (best is None or scored[0] < best[1][0]):
                best = (bn, scored)
        if best:
            bn, (_, td, sd) = best
            renames.append((an, bn, td, sd))
            used_b.add(bn)
    return renames


def fmt_change(old, new):
    """Format an old→new arrow only if values differ."""
    return f"{old} → {new}" if old != new else str(old)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Diff two dissector JSONs.")
    parser.add_argument("a", help="Baseline JSON (e.g. older sample)")
    parser.add_argument("b", help="Comparison JSON (e.g. newer sample)")
    parser.add_argument("--entropy-eps", type=float, default=0.05,
                        help="Treat |Δentropy| <= eps as unchanged (default 0.05).")
    parser.add_argument("--rename-threshold", type=int, default=60,
                        help="Max TLSH distance to flag as rename (default 60).")
    parser.add_argument("--struct-threshold", type=float, default=0.25,
                        help="Max structural distance (0-1) to flag as rename (default 0.25).")
    parser.add_argument("--no-rename-detection", action="store_true",
                        help="Skip the rename-detection pass.")
    parser.add_argument("--json", dest="json_out", help="Also write the diff as JSON.")
    args = parser.parse_args(argv)

    data_a = load_json(args.a)
    data_b = load_json(args.b)

    name_a = data_a.get("metadata", {}).get("filename", os.path.basename(args.a))
    name_b = data_b.get("metadata", {}).get("filename", os.path.basename(args.b))

    idx_a = index_functions(data_a)
    idx_b = index_functions(data_b)

    only_a = set(idx_a) - set(idx_b)
    only_b = set(idx_b) - set(idx_a)
    common = set(idx_a) & set(idx_b)

    modified, identical = [], []
    for name in common:
        a, b = idx_a[name], idx_b[name]
        same_size = a["size"] == b["size"]
        same_entropy = abs(a["entropy"] - b["entropy"]) <= args.entropy_eps
        sd = structural_distance(a["structure"], b["structure"])
        if same_size and same_entropy and not sd:
            identical.append(name)
        else:
            modified.append((name, a, b, sd))

    renames = []
    if not args.no_rename_detection:
        if not HAS_TLSH:
            sys.stderr.write(f"{YELLOW}[!] python-tlsh not installed; "
                             f"rename detection uses structure only.{RESET}\n")
        renames = detect_renames(idx_a, only_a, idx_b, only_b,
                                 args.rename_threshold, args.struct_threshold)
        for an, bn, _, _ in renames:
            only_a.discard(an)
            only_b.discard(bn)

    # ------- Print report -------
    print(f"\n{BOLD}=== BinTopsy diff: {name_a}  vs  {name_b} ==={RESET}")
    print(f"  Functions in A: {len(idx_a)}    in B: {len(idx_b)}")
    print(f"  {GREEN}Added:    {len(only_b)}{RESET}   "
          f"{RED}Removed:  {len(only_a)}{RESET}   "
          f"{YELLOW}Modified: {len(modified)}{RESET}   "
          f"{CYAN}Renamed:  {len(renames)}{RESET}   "
          f"Identical: {len(identical)}")

    if only_b:
        print(f"\n{GREEN}--- Added (only in {name_b}) ---{RESET}")
        for n in sorted(only_b):
            b = idx_b[n]
            print(f"  + {n}  (addr {b['addr']}, size {b['size']})")

    if only_a:
        print(f"\n{RED}--- Removed (only in {name_a}) ---{RESET}")
        for n in sorted(only_a):
            a = idx_a[n]
            print(f"  - {n}  (addr {a['addr']}, size {a['size']})")

    if modified:
        print(f"\n{YELLOW}--- Modified (same name, different bytes) ---{RESET}")
        for n, a, b, sd in sorted(modified):
            print(f"  ~ {n}")
            print(f"      size:    {fmt_change(a['size'], b['size'])}")
            print(f"      entropy: {fmt_change(round(a['entropy'],3), round(b['entropy'],3))}")
            print(f"      addr:    {fmt_change(a['addr'], b['addr'])}")
            if sd:
                sa, sb = a["structure"], b["structure"]
                print(f"      struct:  distance {sd}  "
                      f"cc {fmt_change(sa.get('cc'), sb.get('cc'))}, "
                      f"bbs {fmt_change(sa.get('nbbs'), sb.get('nbbs'))}, "
                      f"callees {fmt_change(len(sa.get('callees') or ()), len(sb.get('callees') or ()))}")

    if renames:
        print(f"\n{CYAN}--- Likely renames (TLSH ≤ {args.rename_threshold}, "
              f"struct ≤ {args.struct_threshold}) ---{RESET}")
        for an, bn, td, sd in renames:
            signals = []
            if td is not None:
                signals.append(f"TLSH {td}")
            if sd is not None:
                signals.append(f"struct {sd}")
            print(f"  → {an}  →  {bn}   ({', '.join(signals)})")

    if args.json_out:
        out = {
            "a": name_a, "b": name_b,
            "added": sorted(only_b), "removed": sorted(only_a),
            "modified": [{"name": n,
                          "size_a": a["size"], "size_b": b["size"],
                          "entropy_a": a["entropy"], "entropy_b": b["entropy"],
                          "struct_distance": sd}
                         for n, a, b, sd in modified],
            "renamed": [{"from": an, "to": bn, "tlsh_distance": td, "struct_distance": sd}
                        for an, bn, td, sd in renames],
            "identical": sorted(identical),
        }
        with open(args.json_out, 'w') as f:
            json.dump(out, f, indent=2)
        sys.stderr.write(f"[+] Diff written to {args.json_out}\n")


if __name__ == "__main__":
    main()
