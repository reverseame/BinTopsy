#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
------------------------------------------------------------------------------
Script Name:   bintopsy-cluster.py
Description:   Reads one or more JSON files produced by `r2-dissector.py`
               (enriched with `sda-hashes.py` for the fuzzy-hash metrics)
               and groups similar functions across all of them by:
                 - TLSH distance (default, needs enriched JSON),
                 - ssdeep distance (`--ssdeep`, needs enriched JSON), or
                 - structural distance (`--struct`): CC, basic blocks,
                   edges, args, locals and callee set. Hash-free, so it
                   also covers tiny functions that TLSH refuses to hash.

               Useful for:
                 - Finding shared code between malware samples (variant
                   detection / family clustering).
                 - Spotting near-duplicate functions inside one binary
                   (often statically-linked libraries or unrolled loops).

               Output:
                 - Plain text clusters to stdout.
                 - Optional CSV with the full pairwise edge list
                   (`--csv FILE`).
                 - Optional PDF dendrogram if SciPy + Matplotlib are
                   installed (`--dendrogram FILE.pdf`).

Author:        Ricardo J. Rodríguez
Created:       2026-05-07
Version:       1.1

Requirements:  python-tlsh  (or ssdeep with --ssdeep; nothing for --struct)
               Optional: scipy, matplotlib (only for --dendrogram)
------------------------------------------------------------------------------
"""

import argparse
import json
import os
import sys
from collections import defaultdict

from .common import structural_distance

try:
    import tlsh
    HAS_TLSH = True
except ImportError:
    HAS_TLSH = False

try:
    import ssdeep
    HAS_SSDEEP = True
except ImportError:
    HAS_SSDEEP = False


def log(msg):
    sys.stderr.write(f"[+] {msg}\n")


def err(msg):
    sys.stderr.write(f"[-] {msg}\n")


def load_functions(json_paths, metric):
    """
    Returns list of {sample, name, size, key} dicts, one per function that
    carries the data the metric needs: a usable hash digest for tlsh /
    ssdeep, a `structure` block for struct.
    """
    out = []
    for path in json_paths:
        try:
            with open(path) as f:
                data = json.load(f)
        except (OSError, json.JSONDecodeError) as e:
            err(f"Skipping {path}: {e}")
            continue

        sample = data.get("metadata", {}).get("filename", os.path.basename(path))
        for fn in data.get("functions", []):
            if metric == "struct":
                key = fn.get("structure")
                if not key:
                    continue
            else:
                key = (fn.get("fuzzy_hashes") or {}).get(metric, "")
                if metric == "tlsh" and (not key.startswith("T1") or len(key) < 70):
                    continue
                if metric == "ssdeep" and ":" not in key:
                    continue
            out.append({
                "sample": sample,
                "name": fn.get("name", "unknown"),
                "key": key,
                "size": fn.get("size", 0),
            })
    return out


def distance(metric, a, b):
    """
    Distance between two items; smaller is more similar, 0 = identical.
      - tlsh:   native TLSH distance (unbounded, typically 0-300).
      - ssdeep: 100 - similarity, so 0-100.
      - struct: structural_distance() scaled to 0-100 so thresholds stay
                integers like the other two metrics.
    """
    if metric == "tlsh":
        return tlsh.diff(a["key"], b["key"])
    if metric == "ssdeep":
        return 100 - ssdeep.compare(a["key"], b["key"])
    return round(100 * structural_distance(a["key"], b["key"]))


def pairwise_distances(items, metric, threshold):
    """
    Return list of (i, j, distance) for pairs whose distance is at most
    `threshold`. Naive O(N^2) — fine up to a few thousand functions.
    """
    edges = []
    for i in range(len(items)):
        for j in range(i + 1, len(items)):
            d = distance(metric, items[i], items[j])
            if d <= threshold:
                edges.append((i, j, d))
    return edges


def union_find_clusters(n, edges):
    """Group items into clusters by union-find over the surviving edges."""
    parent = list(range(n))

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a, b):
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[ra] = rb

    for i, j, _ in edges:
        union(i, j)

    clusters = defaultdict(list)
    for idx in range(n):
        clusters[find(idx)].append(idx)
    return list(clusters.values())


def write_csv(path, items, edges, metric):
    import csv
    with open(path, 'w', newline='') as f:
        w = csv.writer(f)
        w.writerow(["sample_a", "function_a", "sample_b", "function_b",
                    "distance", "metric"])
        for i, j, d in edges:
            a, b = items[i], items[j]
            w.writerow([a["sample"], a["name"], b["sample"], b["name"], d, metric])
    log(f"Edges written to {path}")


def maybe_dendrogram(path, items, metric):
    """Optional: full hierarchical clustering using SciPy."""
    try:
        import numpy as np
        from scipy.cluster.hierarchy import linkage, dendrogram
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError as e:
        err(f"--dendrogram requires scipy + matplotlib: {e}")
        return

    n = len(items)
    if n < 2:
        err("Need at least 2 functions for a dendrogram.")
        return

    log(f"Computing full {n}x{n} distance matrix for dendrogram...")
    dist = np.zeros((n * (n - 1)) // 2)
    k = 0
    for i in range(n):
        for j in range(i + 1, n):
            dist[k] = distance(metric, items[i], items[j])
            k += 1

    Z = linkage(dist, method="average")
    labels = [f"{x['sample']}::{x['name']}" for x in items]

    plt.figure(figsize=(max(8, n * 0.18), 6))
    dendrogram(Z, labels=labels, leaf_rotation=90, leaf_font_size=7)
    plt.title(f"BinTopsy function similarity ({metric})")
    plt.tight_layout()
    plt.savefig(path)
    log(f"Dendrogram written to {path}")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Cluster similar functions across enriched JSONs.")
    parser.add_argument("inputs", nargs='+', help="One or more dissector / *_enriched.json files")
    metric_group = parser.add_mutually_exclusive_group()
    metric_group.add_argument("--ssdeep", action="store_true",
                              help="Use ssdeep instead of TLSH (requires the ssdeep library).")
    metric_group.add_argument("--struct", action="store_true",
                              help="Use structural distance (CC, blocks, edges, callees); "
                                   "no fuzzy hashes needed.")
    parser.add_argument("-t", "--threshold", type=int,
                        help="Max distance to consider similar. Defaults: TLSH=70, "
                             "ssdeep=80 (=20 sim), struct=20 (=0.20).")
    parser.add_argument("--min-size", type=int, default=0,
                        help="Ignore functions smaller than N bytes (filters import stubs / "
                             "thunks, which are structurally identical). Default: 0.")
    parser.add_argument("--min-cluster-size", type=int, default=2,
                        help="Hide clusters smaller than this in the text output (default: 2).")
    parser.add_argument("--csv", help="Also write the surviving edges as CSV.")
    parser.add_argument("--dendrogram", help="Optional PDF dendrogram (needs scipy+matplotlib).")
    args = parser.parse_args(argv)

    metric = "ssdeep" if args.ssdeep else "struct" if args.struct else "tlsh"
    if metric == "tlsh" and not HAS_TLSH:
        err("python-tlsh not installed. pip install python-tlsh")
        sys.exit(1)
    if metric == "ssdeep" and not HAS_SSDEEP:
        err("ssdeep not installed. pip install ssdeep")
        sys.exit(1)

    if args.threshold is None:
        args.threshold = {"tlsh": 70, "ssdeep": 80, "struct": 20}[metric]

    log(f"Metric: {metric}  |  Threshold: <= {args.threshold}")

    items = load_functions(args.inputs, metric)
    if args.min_size > 0:
        before = len(items)
        items = [it for it in items if it["size"] >= args.min_size]
        log(f"--min-size {args.min_size}: dropped {before - len(items)} small functions.")
    log(f"Loaded {len(items)} usable functions across {len(args.inputs)} files.")
    if not items:
        if metric == "struct":
            err("No functions with a 'structure' block. Re-run r2-dissector.py (>= 2.3).")
        else:
            err("No functions with valid hashes. Did you run sda-hashes.py first?")
        sys.exit(1)

    edges = pairwise_distances(items, metric, args.threshold)
    log(f"Found {len(edges)} similar pairs under threshold.")

    clusters = union_find_clusters(len(items), edges)
    clusters = [c for c in clusters if len(c) >= args.min_cluster_size]
    clusters.sort(key=len, reverse=True)

    print(f"\n=== Clusters (>= {args.min_cluster_size} members) ===")
    if not clusters:
        print("(none)")
    for ci, cluster in enumerate(clusters, 1):
        # Cross-sample clusters are usually the interesting ones — flag them.
        samples = {items[i]["sample"] for i in cluster}
        cross = " (cross-sample)" if len(samples) > 1 else ""
        print(f"\n# Cluster {ci}: {len(cluster)} functions across {len(samples)} sample(s){cross}")
        for i in cluster:
            it = items[i]
            print(f"  - {it['sample']}  ::  {it['name']}  (size={it['size']})")

    if args.csv:
        write_csv(args.csv, items, edges, metric)
    if args.dendrogram:
        maybe_dendrogram(args.dendrogram, items, metric)


if __name__ == "__main__":
    main()
