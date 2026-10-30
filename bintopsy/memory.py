#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
------------------------------------------------------------------------------
Script Name:   bintopsy-memory.py  (bintopsy memory)
Description:   Makes process images carved from memory analysable by the
               rest of BinTopsy.

               A PE dumped from RAM (Volatility 3 `windows.pslist --dump`,
               `windows.procdump`, ...) has an IAT full of absolute addresses
               into the DLLs that were loaded in that process, and very often
               no usable import directory (packers, reflective loaders,
               injected images). radare2 then sees `call qword [0x140002000]`
               and nothing else, so the call tracer / behaviour matrix are
               empty.

               This module rebuilds the names:
                 1. Module map   — Volatility `windows.dlllist -r json`
                    (or `ldrmodules`), i.e. which DLL sat at which base.
                 2. Export map   — RVAs per DLL, parsed with radare2 from the
                    DLL files (`--dll-dir`: `windows.dlllist --dump` output
                    or copies of the victim's System32) or loaded from a
                    cached `--exports` JSON (`--save-exports` writes one).
                 3. Pointer scan — every pointer-sized slot in the dump's
                    sections that lands on a known export gets a
                    `sym.imp.<DLL>_<Func>` flag in the r2 session; slots
                    landing inside a module but not on an export get
                    `sym.imp.<DLL>_+0x<off>`.
               Then the normal pipeline runs on the same session.

               Headerless regions (`windows.vadinfo --dump`, shellcode) can
               be loaded with `--base/--bits` (r2 raw mode) — resolution
               works the same, function discovery needs `--entry`.

Author:        Ricardo J. Rodríguez
Created:       2026-10-29
Version:       1.0

Requirements:  r2pipe + radare2.
------------------------------------------------------------------------------
"""

import argparse
import json
import os
import re
import sys

from .common import open_r2, parse_int, log, warn, die, r2_addr


# --- Module map --------------------------------------------------------------

def load_modules(path):
    """
    [{name, base, size, path}] from a Volatility 3 JSON listing
    (`windows.dlllist -r json`, `windows.ldrmodules -r json`) or from a
    minimal hand-written list [{"name":..., "base":..., "size":...}].
    Base/size accept ints or hex strings.
    """
    with open(path) as f:
        data = json.load(f)
    rows = data if isinstance(data, list) else data.get("modules") or data.get("rows") or []
    modules = []
    for row in rows:
        # Volatility 3 renders nested trees as {"__children": [...], ...}
        rows_here = [row] + list(row.get("__children", [])) if isinstance(row, dict) else []
        for r in rows_here:
            name = r.get("Name") or r.get("name") or r.get("MappedPath") or r.get("Path") or r.get("path")
            base = r.get("Base") if "Base" in r else r.get("base")
            size = r.get("Size") if "Size" in r else r.get("size")
            if name is None or base in (None, "", "N/A"):
                continue
            name = os.path.basename(str(name).replace("\\", "/"))
            base = parse_int(base) if isinstance(base, str) else int(base)
            size = (parse_int(size) if isinstance(size, str) else int(size or 0)) if size not in (None, "", "N/A") else 0
            modules.append({"name": name, "base": base, "size": size,
                            "path": r.get("Path") or r.get("path") or r.get("MappedPath") or ""})
    if not modules:
        die(f"No modules found in {path}")
    return modules


# --- Export map --------------------------------------------------------------

def _find_dll_file(module, dll_dir):
    """Locate a module's file in dll_dir by name (any case) or by base address."""
    wanted = module["name"].lower()
    base_hex = f"{module['base']:x}"
    for fn in sorted(os.listdir(dll_dir)):
        low = fn.lower()
        # Volatility 3 names dumps like `pid.1234.KERNEL32.DLL.0x7ff8a0000000.dmp`
        if low == wanted or (wanted in low and (base_hex in low or low.endswith(".dmp"))):
            return os.path.join(dll_dir, fn)
    return None


def parse_exports(dll_path):
    """{export_name: rva} using radare2 (works on dumps and on disk files)."""
    r2 = open_r2(dll_path, deep=False)
    try:
        info = r2.cmdj("iIj") or {}
        baddr = info.get("baddr", 0)
        exports = {}
        for e in r2.cmdj("iEj") or []:
            name = e.get("realname") or e.get("name") or ""
            vaddr = e.get("vaddr")
            if vaddr is None or not name:
                continue
            # r2 prefixes exports with the module name; keep the bare symbol.
            name = re.sub(r"^(sym\.)?([A-Za-z0-9_]+\.(dll|DLL)_)?", "", name)
            if name.lower().startswith("ordinal_"):
                continue
            exports[name] = vaddr - baddr
        return exports
    finally:
        r2.quit()


def load_exports(modules, dll_dir=None, exports_file=None):
    """{module_name_lower: {export: rva}} from a cache file and/or a DLL directory."""
    exports = {}
    if exports_file:
        with open(exports_file) as f:
            exports = {k.lower(): v for k, v in json.load(f).items()}
        log(f"Exports cache: {len(exports)} module(s) from {exports_file}")
    if dll_dir:
        found = 0
        for m in modules:
            key = m["name"].lower()
            if key in exports:
                continue
            path = _find_dll_file(m, dll_dir)
            if not path:
                continue
            exports[key] = parse_exports(path)
            found += 1
            log(f"  {m['name']}: {len(exports[key])} exports from {os.path.basename(path)}")
        log(f"Parsed exports for {found} module(s) from {dll_dir}")
    return exports


def build_address_map(modules, exports):
    """{absolute_address: (module_name, export_name)} for every known export."""
    amap = {}
    for m in modules:
        for name, rva in exports.get(m["name"].lower(), {}).items():
            amap[m["base"] + rva] = (m["name"], name)
    return amap


# --- Pointer scan ------------------------------------------------------------

def module_for(addr, modules):
    for m in modules:
        if m["size"] and m["base"] <= addr < m["base"] + m["size"]:
            return m
    return None


def scan_pointers(r2, modules, amap, ptr_size=None, only=None):
    """
    [{addr, value, module, name, rva}] for every pointer-sized slot in the
    loaded sections whose value points into a known module. `name` is None
    when the value is inside a module but not on an export. `only` limits
    the scan to sections overlapping the given [(lo, hi), ...] ranges.
    """
    info = r2.cmdj("iIj") or {}
    ptr_size = ptr_size or (8 if info.get("bits", 64) == 64 else 4)
    sections = [s for s in (r2.cmdj("iSj") or []) if s.get("vsize") or s.get("size")]
    if not sections:   # headerless region loaded raw: use the io maps instead
        sections = [{"name": m.get("name", "map"), "vaddr": m["from"], "vsize": m["to"] - m["from"]}
                    for m in (r2.cmdj("omj") or []) if m.get("to", 0) > m.get("from", 0)]
    if only:
        sections = [s for s in sections
                    if any(s["vaddr"] < hi and s["vaddr"] + (s.get("vsize") or s.get("size")) > lo
                           for lo, hi in only)]

    lo = min(m["base"] for m in modules)
    hi = max(m["base"] + max(m["size"], 1) for m in modules)
    hits = []
    for s in sections:
        vaddr = s.get("vaddr", 0)
        size = s.get("vsize") or s.get("size")
        raw = bytes.fromhex(r2.cmd(f"p8 {size} @ {vaddr}").strip() or "")
        for off in range(0, len(raw) - ptr_size + 1, ptr_size):
            value = int.from_bytes(raw[off:off + ptr_size], "little")
            if not (lo <= value < hi):
                continue
            m = module_for(value, modules)
            if m is None:
                continue
            mod, name = amap.get(value, (m["name"], None))
            hits.append({"addr": vaddr + off, "value": value, "module": mod,
                         "name": name, "rva": value - m["base"]})
    return hits


def flag_name(hit):
    func = hit["name"] or f"unk_0x{hit['rva']:x}"
    return "sym.imp." + re.sub(r"[^A-Za-z0-9_.]", "_", f"{hit['module']}_{func}")


def apply_flags(r2, hits):
    """Create sym.imp.* flags for resolved slots; skip ones r2 already named."""
    named = {r2_addr(f) for f in (r2.cmdj("fj") or [])
             if (f.get("name") or "").startswith(("sym.imp.", "reloc."))}
    applied = []
    r2.cmd("fs imports")
    for hit in hits:
        if hit["addr"] in named:
            continue
        r2.cmd(f"f {flag_name(hit)} @ {hit['addr']}")
        applied.append(hit)
    r2.cmd("fs *")
    return applied


def r2_script(hits):
    lines = ["fs imports"] + [f"f {flag_name(h)} @ {h['addr']:#x}" for h in hits] + ["fs *"]
    return "\n".join(lines) + "\n"


# --- Memory Slice (.msl) input ------------------------------------------------

MSL_MAGIC = b"MEMSLICE"


def is_msl(path):
    with open(path, "rb") as f:
        return f.read(8) == MSL_MAGIC


def slice_maps(r2):
    """
    (modules, amap, image) from a session opened through radare2's `bin.msl`
    plugin: module entries come back as OBJ symbols (name, vaddr, size) and
    the PE exports it parsed from the captured DLL pages as FUNC symbols
    flagged `sym.<lib>_<name>`. `image` is the module holding the captured
    entry point (the process executable), or the first module.
    """
    modules, amap = [], {}
    for s in r2.cmdj("isj") or []:
        if s.get("type") == "OBJ" and s.get("size"):
            modules.append({"name": s.get("realname") or s["name"], "base": s["vaddr"],
                            "size": s["size"], "path": s.get("realname") or s["name"]})
        elif s.get("type") == "FUNC":
            lib = s.get("lib") or re.sub(r"^sym\.(.+?)_[^_]+$", r"\1", s.get("flagname", ""))
            name = s.get("realname") or s.get("name")
            if lib and name and s.get("vaddr"):
                amap[s["vaddr"]] = (lib, name)
    if not modules:
        die("The slice carries no module list (Module List Index block); nothing to resolve against.")
    entries = r2.cmdj("iej") or []
    image = next((module_for(e.get("vaddr", 0), modules) for e in entries
                  if module_for(e.get("vaddr", 0), modules)), modules[0])
    return modules, amap, image


def carve_image(r2, image, path):
    """Write the captured bytes of `image` to `path`; returns the byte count."""
    raw = bytes.fromhex(r2.cmd(f"p8 {image['size']} @ {image['base']}").strip() or "")
    with open(path, "wb") as f:
        f.write(raw)
    return len(raw)


# --- CLI ---------------------------------------------------------------------

def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Resolve the IAT of a process image from memory forensics (Volatility dump or "
                    "Memory Slice .msl), then (optionally) run the BinTopsy pipeline on it.")
    parser.add_argument("dump", help="Process image (Volatility pslist --dump / procdump), raw region, "
                                     "or .msl slice (needs the radare2 msl plugins)")
    parser.add_argument("--modules",
                        help="Volatility 3 JSON of windows.dlllist / ldrmodules for the process "
                             "(not needed for .msl: the slice carries its module list)")
    parser.add_argument("--dll-dir", help="Directory with the DLL files (dumped or from the victim)")
    parser.add_argument("--exports", help="Cached exports JSON (see --save-exports)")
    parser.add_argument("--save-exports", metavar="FILE", help="Write the parsed exports as JSON cache")
    parser.add_argument("--ptr-size", type=int, choices=(4, 8), help="Pointer size (default: from r2 bits)")
    parser.add_argument("--base", type=parse_int, help="Load as raw at this address (headerless region)")
    parser.add_argument("--bits", type=int, choices=(32, 64), help="With --base: 32 or 64")
    parser.add_argument("--entry", type=parse_int, action="append", default=[],
                        help="With --base: address(es) to define functions at (repeatable)")
    parser.add_argument("--image", type=parse_int, metavar="BASE",
                        help=".msl: base of the module to treat as the sample (default: the one "
                             "holding the captured entry point)")
    parser.add_argument("--scan-all", action="store_true",
                        help=".msl: scan every captured region for IAT-like pointers, not just the image")
    parser.add_argument("--json", dest="json_out", metavar="FILE", help="Write resolved pointers as JSON")
    parser.add_argument("--r2-script", metavar="FILE", help="Write the flag commands as an r2 script")
    parser.add_argument("-o", "--output-dir", help="Run the full pipeline into this directory")
    parser.add_argument("--xor", action="store_true", help="Pipeline: XOR brute force in the IoC step")
    parser.add_argument("--behavior", metavar="FILE",
                        help="Pipeline: memslicer-behavior JSON graph of this slice (emulated API "
                             "calls become dynamic evidence)")
    parser.add_argument("--yara", help="Pipeline: YARA rules file or directory")
    parser.add_argument("--no-graph-all", action="store_true", help="Pipeline: skip per-function CFGs")
    parser.add_argument("--no-call-graph", action="store_true", help="Pipeline: skip global call graph")
    parser.add_argument("--write-findings", action="store_true",
                        help=".msl with -o: append the findings (techniques, IoCs, resolved IAT) to the "
                             "slice as an extension segment (spec 4.6); the capture is left untouched")
    parser.add_argument("--list-findings", action="store_true",
                        help=".msl: print the BinTopsy findings segments already in the slice and exit")
    args = parser.parse_args(argv)

    if not os.path.isfile(args.dump):
        die(f"Dump not found: {args.dump}")
    slice_mode = is_msl(args.dump)
    if not slice_mode and not args.modules:
        die("--modules is required unless the input is a .msl slice.")
    if not slice_mode and not args.dll_dir and not args.exports:
        warn("Neither --dll-dir nor --exports given: pointers resolve to module+offset only.")
    if args.list_findings:
        if not slice_mode:
            die("--list-findings needs a .msl slice")
        from .mslext import read_findings
        found = read_findings(args.dump)
        if not found:
            log("No BinTopsy findings segment in this slice.")
        for seg in found:
            f = seg["findings"] or {}
            print(f"[{'verified' if seg['verified'] else 'UNVERIFIED'}] @ {seg['offset']:#x} {seg['producer']} "
                  f"{seg.get('schema', '')} "
                  f"sample={f.get('sample')} techniques={len(f.get('techniques', []))} "
                  f"iocs={len(f.get('iocs', []))} iat={len(f.get('iat', []))}")
            for t in f.get("techniques", []):
                print(f"    {t['id']} x{t['score']}  {t['name']}")
        return

    extra = []
    if args.base is not None:
        extra += ["-m", hex(args.base), "-a", "x86"]
        if args.bits:
            extra += ["-b", str(args.bits)]
    try:
        r2 = open_r2(args.dump, deep=False, extra_flags=extra)
    except Exception as e:
        die(f"radare2 could not open {args.dump}: {e}")

    image = None
    only = None
    if slice_mode:
        if (r2.cmdj("iIj") or {}).get("bintype") != "msl":
            die("This is a Memory Slice but radare2 did not load it with bin.msl; install the msl "
                "plugins from radare2-extras (zstd-compressed and encrypted slices are not supported).")
        modules, amap, image = slice_maps(r2)
        if args.image is not None:
            image = module_for(args.image, modules) or die(f"No module at {args.image:#x}")
        log(f"Slice: {len(modules)} module(s), {len(amap)} exports; sample image "
            f"{image['name']} @ {image['base']:#x} ({image['size']} bytes)")
        if not args.scan_all:
            only = [(image["base"], image["base"] + image["size"])]
    else:
        modules = load_modules(args.modules)
        log(f"Module map: {len(modules)} module(s), e.g. "
            + ", ".join(f"{m['name']}@{m['base']:#x}" for m in modules[:3]))
        exports = load_exports(modules, args.dll_dir, args.exports)
        if args.save_exports:
            with open(args.save_exports, "w") as f:
                json.dump(exports, f, indent=1)
            log(f"Exports cache written to {args.save_exports}")
        amap = build_address_map(modules, exports)
        log(f"Address map: {len(amap)} export addresses")

    try:
        # Pointers into the sample's own image are not imports.
        targets = [m for m in modules if m is not image]
        hits = scan_pointers(r2, targets, amap, args.ptr_size, only=only)
        resolved = [h for h in hits if h["name"]]
        log(f"Pointer scan: {len(hits)} slot(s) into known modules, {len(resolved)} on exports")
        applied = apply_flags(r2, hits)
        log(f"Flags applied: {len(applied)} (skipped {len(hits) - len(applied)} already named by r2)")

        for h in resolved[:15]:
            print(f"  {h['addr']:#x} -> {h['module']}!{h['name']}")
        if len(resolved) > 15:
            print(f"  ... {len(resolved) - 15} more")

        if args.json_out:
            with open(args.json_out, "w") as f:
                json.dump({"dump": os.path.basename(args.dump), "modules": modules,
                           "resolved": hits}, f, indent=2)
            log(f"Resolved pointers written to {args.json_out}")
        if args.r2_script:
            with open(args.r2_script, "w") as f:
                f.write(r2_script(hits))
            log(f"r2 script written to {args.r2_script}  (use: r2 -i {args.r2_script} {args.dump})")

        if args.output_dir:
            from .report import run_pipeline, step
            step("0/7 radare2 analysis (aaa) on the fixed-up dump")
            for entry in args.entry:
                r2.cmd(f"af @ {entry:#x}")
            r2.cmd("aaa")
            os.makedirs(args.output_dir, exist_ok=True)
            iat_json = os.path.join(args.output_dir, "iat_resolved.json")
            with open(iat_json, "w") as f:
                json.dump({"dump": os.path.basename(args.dump), "modules": modules,
                           "resolved": hits}, f, indent=2)
            artifacts = [("Resolved IAT", iat_json,
                          f"{len(resolved)} IAT slots mapped to DLL exports from the memory module map.")]
            info = [("Memory modules", f"{len(modules)} from "
                                       f"{'the slice' if slice_mode else os.path.basename(args.modules)}"),
                    ("IAT resolved", f"{len(resolved)} export(s), "
                                     f"{len(hits) - len(resolved)} module-only slot(s)")]
            bytes_path, vaddr_of, sample = None, None, None
            if slice_mode:
                # Hashes, strings, entropy and YARA must see the sample, not
                # the whole slice with every DLL in it: carve the image out.
                bytes_path = os.path.join(args.output_dir, "image.bin")
                size = carve_image(r2, image, bytes_path)
                base = image["base"]
                vaddr_of = lambda off: base + off  # noqa: E731
                sample = f"{image['name']} @ {base:#x} (from {os.path.basename(args.dump)})"
                artifacts.append(("Carved image", bytes_path,
                                  f"{size} bytes of {image['name']} as captured in memory."))
                info.append(("Image base", f"{base:#x}"))
            from .report import load_behavior
            result = run_pipeline(r2, args.dump, args.output_dir, sample=sample, xor=args.xor,
                                  yara=args.yara, graph_all=not args.no_graph_all,
                                  call_graph=not args.no_call_graph,
                                  extra_artifacts=artifacts, extra_info=info,
                                  bytes_path=bytes_path, vaddr_of=vaddr_of,
                                  behavior_graph=load_behavior(args.behavior))
            if args.write_findings:
                if not slice_mode:
                    warn("--write-findings only applies to .msl slices; skipped.")
                else:
                    from .mslext import append_findings
                    from .behavior import technique_summary
                    payload = {
                        "sample": result["sample"], "image_base": image["base"],
                        "image_sha256": result["sha256"],
                        "techniques": technique_summary(result["hits"]),
                        "findings": result["findings"],
                        "iocs": [{k: v for k, v in e.items() if k != "strings"} for e in result["iocs"]],
                        "iat": [{"addr": h["addr"], "module": h["module"], "name": h["name"], "rva": h["rva"]}
                                for h in hits],
                        "report": os.path.abspath(os.path.join(args.output_dir, "index.html")),
                    }
                    off, block_uuid = append_findings(args.dump, payload)
                    log(f"Findings segment appended to {args.dump} at {off:#x} (block {block_uuid})")
    finally:
        r2.quit()


if __name__ == "__main__":
    main()
