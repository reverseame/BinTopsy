#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
------------------------------------------------------------------------------
Script Name:   bintopsy-report.py  (bintopsy report)
Description:   Single-command pipeline that runs the full BinTopsy stack on
               one binary and produces a self-contained HTML report.

               Everything runs in-process on ONE radare2 session (one `aaa`),
               instead of re-opening the binary per tool:

                 1. dissector.dissect          → structural JSON + entropy
                 2. hashes.enrich              → TLSH per function
                 3. calltracer.trace_calls     → call trace JSON
                 4. strings.extract            → IoCs (+ STIX 2.1)
                 5. behavior.analyze           → matrix + ATT&CK layer
                                                 (APIs + IoC strings)
                 6. entropy.render_heatmap     → heatmap PDF
                 7. dissector graphs           → CFG gallery / call graph
                 8. (optional) yarascan        → YARA hits

               `run_pipeline()` is also the entry point used by
               bintopsy-memory.py once it has fixed up a process dump.

Author:        Ricardo J. Rodríguez
Created:       2026-05-07
Version:       2.0
------------------------------------------------------------------------------
"""

import argparse
import contextlib
import hashlib
import json
import os
import sys
import time

from .common import open_r2, log, warn, die


def step(msg):
    print(f"\n\033[1;96m=== {msg} ===\033[0m")


@contextlib.contextmanager
def timed(label):
    start = time.time()
    yield
    print(f"  ({time.time() - start:.1f}s)")


def write_json(path, data):
    with open(path, "w") as f:
        json.dump(data, f, indent=2)
    return path


def load_behavior(path):
    """memslicer-behavior graph JSON (or None when no path was given)."""
    if not path:
        return None
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        die(f"Cannot load behavior graph {path}: {e}")


def run_pipeline(r2, binary, output_dir, *, sample=None, xor=False, yara=None,
                 graph_all=True, call_graph=True, extra_artifacts=(), extra_info=(),
                 bytes_path=None, vaddr_of=None, behavior_graph=None):
    """
    Full pipeline on an already-open, already-analysed r2 session for
    `binary`. Writes every artifact under `output_dir` and index.html.
    `bytes_path` is the file whose raw bytes feed hashing, strings, entropy
    and YARA (default: `binary`); set it with `vaddr_of` when the session is
    a container (memory slice) and the sample is an image carved from it.
    Returns {"artifacts": [(label, path_or_None, description)], "sample",
    "sha256", "findings", "hits", "iocs", "calls", "dissected"}.
    """
    from . import dissector, hashes, calltracer, strings, behavior, entropy, htmlreport

    os.makedirs(output_dir, exist_ok=True)
    sample = sample or os.path.basename(binary)
    out = lambda name: os.path.join(output_dir, name)  # noqa: E731
    artifacts = list(extra_artifacts)

    step("1/7 Dissector → structural JSON")
    with timed("dissect"):
        dissected = dissector.dissect(r2, binary)
        write_json(out("dissect.json"), dissected)
    artifacts.append(("Dissector JSON", out("dissect.json"), "Per-function metadata, entropy, raw bytes, structure."))

    step("2/7 Fuzzy hashing (TLSH)")
    if hashes.HAS_TLSH:
        with timed("tlsh"):
            hashes.enrich(dissected, use_ssdeep=False, use_tlsh=True)
            write_json(out("dissect_enriched.json"), dissected)
        artifacts.append(("TLSH-enriched JSON", out("dissect_enriched.json"),
                          "Same as dissector + TLSH per function. Use bintopsy-cluster on it."))
    else:
        warn("python-tlsh not installed; skipping enrichment.")
        artifacts.append(("TLSH-enriched JSON", None, "Skipped (python-tlsh missing)."))

    step("3/7 Call tracer")
    with timed("trace"):
        calls = calltracer.trace_calls(r2, binary)
        write_json(out("calls.json"), calls)
    artifacts.append(("Call trace JSON", out("calls.json"), "API + internal calls per function."))

    step("4/7 Strings / IoC extraction")
    with timed("strings"):
        with open(bytes_path or binary, "rb") as f:
            data = f.read()
        sha256 = hashlib.sha256(data).hexdigest()
        iocs, _ = strings.extract(data, xor=xor, r2=r2, vaddr_of=vaddr_of)
        with open(out("iocs.txt"), "w") as f:
            strings.print_report(sample, iocs, out=f)
        strings.write_outputs(sample, sha256, iocs, None, out("iocs.json"), out("iocs.stix.json"),
                              meta={"size": len(data), "xor": xor, "r2": True})
    artifacts.append(("IoCs (text)", out("iocs.txt"), "URLs, IPs, domains, paths, registry keys, commands."))
    artifacts.append(("IoCs (JSON)", out("iocs.json"), "Same, with sources, offsets and referencing functions."))
    artifacts.append(("IoCs (STIX 2.1)", out("iocs.stix.json"), "Indicator bundle for MISP / OpenCTI."))

    step("5/7 Behavioural analysis + ATT&CK mapping")
    with timed("behavior"):
        with open(out("behaviour.txt"), "w") as f:
            name, findings, hits = behavior.analyze(calls, {"iocs": iocs}, out=f,
                                                    behavior_graph=behavior_graph)
        behavior.write_findings(out("behaviour.json"), name, findings, hits)
        behavior.emit_attack_layer(hits, out("attack_layer.json"), name)
        log(f"{len(findings)} interesting functions, {len(hits)} ATT&CK techniques with evidence")
    artifacts.append(("Behaviour matrix (text)", out("behaviour.txt"),
                      "Capability buckets + ATT&CK techniques with evidence per function."))
    artifacts.append(("Behaviour findings (JSON)", out("behaviour.json"), "Same data, machine-readable."))
    artifacts.append(("ATT&CK Navigator layer", out("attack_layer.json"),
                      "Drag into https://mitre-attack.github.io/attack-navigator/"))

    step("6/7 Entropy heatmap")
    with timed("entropy"):
        try:
            entropy.render_heatmap(bytes_path or binary, out("entropy.pdf"))
            artifacts.append(("Entropy heatmap", out("entropy.pdf"),
                              "Per-page Shannon entropy. High blocks may indicate packing/encryption."))
        except Exception as e:  # matplotlib backend / empty file
            warn(f"entropy heatmap failed: {e}")
            artifacts.append(("Entropy heatmap", None, f"Failed: {e}"))

    graphs_dir = out("graphs")
    if graph_all or call_graph:
        os.makedirs(graphs_dir, exist_ok=True)
    gallery = []
    if graph_all:
        step("7/7a Per-function CFG gallery")
        with timed("cfgs"):
            gallery = dissector.generate_all_function_graphs(r2, graphs_dir, sample)
        artifacts.append(("CFG gallery", graphs_dir, "One PDF per function (sorted by CC)."))
    else:
        artifacts.append(("CFG gallery", None, "Skipped (--no-graph-all)."))
    if call_graph:
        step("7/7b Global call graph")
        with timed("callgraph"):
            dissector.generate_call_graph(r2, graphs_dir)
        artifacts.append(("Global call graph", os.path.join(graphs_dir, "global_call_graph.pdf"),
                          "Whole-binary who-calls-whom map."))
    else:
        artifacts.append(("Global call graph", None, "Skipped (--no-call-graph)."))

    yara_hits = None
    if yara:
        step("8/7 YARA scan (optional)")
        from . import yarascan
        with timed("yara"), open(out("yara.txt"), "w") as f, contextlib.redirect_stdout(f):
            rules = yarascan.compile_rules(yara)
            yara_hits = [x for x in yarascan.scan_file(bytes_path or binary, rules, 4096, 1024)
                         if "_error" not in x]
            yarascan.print_file_findings(yara_hits)
            print(f"[+] Total Detections: {len(yara_hits)}")
        artifacts.append(("YARA matches", out("yara.txt"), f"Hits from rules at {yara}"))

    step("Report")
    info = list(extra_info)
    if yara_hits is not None:
        info.append(("YARA", ", ".join(sorted({h["rule"] for h in yara_hits})) or "no match"))
    page = htmlreport.render(sample=sample, out_dir=output_dir, data=data, r2=r2, dissected=dissected,
                             calls=calls, iocs=iocs, findings=findings, hits=hits, artifacts=artifacts,
                             gallery=gallery, extra_info=info)
    with open(out("index.html"), "w") as f:
        f.write(page)
    log(f"Report written to {out('index.html')}")
    return {"artifacts": artifacts, "sample": sample, "sha256": sha256, "findings": findings,
            "hits": hits, "iocs": iocs, "calls": calls, "dissected": dissected}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Run the full BinTopsy pipeline on one binary.")
    parser.add_argument("binary", help="Binary to analyse")
    parser.add_argument("-o", "--output-dir", required=True, help="Where to write all artifacts")
    parser.add_argument("--yara", help="Optional YARA rules file or directory.")
    parser.add_argument("--xor", action="store_true",
                        help="Also brute-force single-byte XOR in the strings/IoC step.")
    parser.add_argument("--behavior", metavar="FILE",
                        help="memslicer-behavior JSON graph: emulated API calls as dynamic evidence.")
    parser.add_argument("--no-call-graph", action="store_true",
                        help="Skip the global call-graph step (slow on big binaries).")
    parser.add_argument("--no-graph-all", action="store_true",
                        help="Skip per-function CFG batch generation.")
    parser.add_argument("--write-findings", action="store_true",
                        help=".msl input only: append the findings to the slice as an extension segment.")
    args = parser.parse_args(argv)

    if not os.path.isfile(args.binary):
        die(f"Binary not found: {args.binary}")

    from .memory import is_msl, main as memory_main
    if is_msl(args.binary):
        # A slice needs its IAT rebuilt first; `bintopsy memory` does that and
        # then runs this same pipeline on the carved image.
        log("Memory Slice detected: delegating to `bintopsy memory`")
        return memory_main([args.binary, "-o", args.output_dir]
                           + (["--yara", args.yara] if args.yara else [])
                           + (["--xor"] if args.xor else [])
                           + (["--behavior", args.behavior] if args.behavior else [])
                           + (["--no-call-graph"] if args.no_call_graph else [])
                           + (["--no-graph-all"] if args.no_graph_all else [])
                           + (["--write-findings"] if args.write_findings else []))
    if args.write_findings:
        warn("--write-findings only applies to .msl slices; ignored.")

    step("0/7 radare2 analysis (aaa)")
    with timed("aaa"):
        try:
            r2 = open_r2(args.binary)
        except Exception as e:
            die(f"Could not open {args.binary} with radare2: {e}")
    try:
        run_pipeline(r2, args.binary, args.output_dir, xor=args.xor, yara=args.yara,
                     graph_all=not args.no_graph_all, call_graph=not args.no_call_graph,
                     behavior_graph=load_behavior(args.behavior))
    finally:
        r2.quit()


if __name__ == "__main__":
    main()
