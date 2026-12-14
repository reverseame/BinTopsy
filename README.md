# BinTopsy

<p align="center">
  <img src="assets/logo.png" alt="BinTopsy Logo" width="400"/>
</p>

**BinTopsy** (*Binary Autopsy*) is a Python toolkit that assists in the
early stages of static malware analysis and reverse engineering.

The toolkit lets you visualise file entropy, disassemble code snippets on the
fly, scan binaries with YARA rules (paginated for large dumps), automate
threat-intelligence lookups via VirusTotal / MalwareBazaar, and dissect
binaries with radare2 — extracting structural data, generating control-flow /
call graphs, tracing API usage, extracting IoCs, mapping evidence to MITRE
ATT&CK, clustering functions via fuzzy / structural hashes, and rebuilding
the imports of process images carved from memory.

The code lives in the `bintopsy/` package; every tool is a module with a
`main()`, reachable three ways that behave identically:

```bash
python r2-dissector.py sample.exe          # thin wrapper scripts at the repo root
python -m bintopsy.dissector sample.exe    # module
bintopsy dissect sample.exe                # after `pip install .`
```

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](https://www.gnu.org/licenses/gpl-3.0)

---

## Tools at a glance

| #  | Script                       | Purpose                                                       | Key deps              |
|----|------------------------------|---------------------------------------------------------------|-----------------------|
| 1  | `entropy-viz.py`             | 2D Shannon-entropy heatmap of a binary                        | numpy, matplotlib     |
| 2  | `disasm.py`                  | CLI disassembler (x86/x64/ARM/MIPS) for files & hex strings   | capstone              |
| 3  | `yara-chunk-scanner.py`      | Chunked, recursive YARA scanner; parallel directory mode      | yara-python           |
| 4  | `vt-folder-scan.py`          | Hash-only VirusTotal / MalwareBazaar triage of a folder, cached | requests, dotenv    |
| 5  | `r2-dissector.py`            | Radare2 dissector → JSON (+structure) + CFG / call-graph PDFs | r2pipe, graphviz      |
| 6  | `sda-hashes.py`              | Enriches dissector JSON with TLSH / ssdeep fuzzy hashes       | python-tlsh, ssdeep   |
| 7  | `r2-call-tracer.py`          | Brute-force call tracer (also resolves indirect IAT calls)    | r2pipe                |
| 8  | `json-behavior-analyzer.py`  | Behavioural matrix + evidence-based MITRE ATT&CK layer       | stdlib                |
| 9  | `r2-call-graph.py`           | Targeted call graph rooted at a specific function (BFS depth) | r2pipe, graphviz      |
| 10 | `r2-xref-grapher.py`         | CFGs of every function calling a given API                    | r2pipe, graphviz      |
| 11 | `bintopsy-cluster.py`        | Cluster similar functions (TLSH / ssdeep / structural)        | python-tlsh / ssdeep (opt.) |
| 12 | `bintopsy-diff.py`           | Structural diff between two dissector JSONs + rename detection| python-tlsh (opt.)    |
| 13 | `bintopsy-report.py`         | Single-command pipeline → self-contained HTML report          | all of the above      |
| 14 | `bintopsy-strings.py`        | Strings → IoCs (URL/IP/domain/path/registry/cmd), XOR, STIX 2.1 | stdlib (r2pipe opt.) |
| 15 | `bintopsy-memory.py`         | Process dump from memory forensics → rebuild IAT → pipeline  | r2pipe                |

---

## Installation

### 1. System dependencies

Python **3.10 or newer**. Some Python packages wrap native libraries that
must be present **before** `pip install`:

| Tool / Library | Required by                                  | Debian / Ubuntu              | macOS (Homebrew)         |
|----------------|----------------------------------------------|------------------------------|--------------------------|
| Radare2        | `r2-*.py`, `bintopsy-strings.py --r2`, `bintopsy-memory.py`, `bintopsy-report.py` | `apt install radare2` | `brew install radare2` |
| Graphviz       | `r2-dissector.py`, `r2-call-graph.py`, `r2-xref-grapher.py` | `apt install graphviz` | `brew install graphviz`  |
| libfuzzy       | `sda-hashes.py --ssdeep` (optional)          | `apt install libfuzzy-dev`   | `brew install ssdeep`    |
| radare2 `msl` plugins | `bintopsy-memory.py` on `.msl` slices (optional) | [radare2-extras/msl](https://github.com/radareorg/radare2-extras/tree/master/msl) | same |

### 2. Clone & install

```bash
git clone https://github.com/reverseame/BinTopsy.git
cd BinTopsy
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[test]"             # `bintopsy` command + pytest
```

Optional extras: `pip install -e ".[dendrogram]"` (SciPy, for
`bintopsy-cluster.py --dendrogram`) and ssdeep. The `ssdeep` wheel builds
against libfuzzy without build isolation; on macOS point it at Homebrew:

```bash
pip install setuptools wheel cffi six
CPATH="$(brew --prefix ssdeep)/include:$(xcrun --show-sdk-path)/usr/include" \
LIBRARY_PATH="$(brew --prefix ssdeep)/lib" pip install --no-build-isolation ssdeep
```

`pip install -r requirements.txt` still works for running the scripts in
place without installing the package.

### 3. Configure threat-intel keys (optional)

Only needed if you intend to use `vt-folder-scan.py`.

Create a file named `secrets.env` in the repo root (already gitignored):

```env
VT_API_KEY=your_64_character_api_key_here   # VirusTotal (--source vt, default)
MB_API_KEY=your_abusech_auth_key            # MalwareBazaar (--source mb / both)
```

The MalwareBazaar key is free: <https://auth.abuse.ch/>. Unlike the VT free
tier it has no per-minute quota (fair use only).

---

## Usage examples

### 1. Entropy visualizer (`entropy-viz.py`)

**A. Quick overview of a packed executable** — default 4 KB window, default
64-column grid:
```bash
python entropy-viz.py samples/malware.exe -o overview.pdf
```

**B. High-resolution analysis (shellcode / steganography)** — 256-byte window
plus a wider grid for a denser map:
```bash
python entropy-viz.py suspicious_image.png -w 256 -W 128 -o high_res_map.pdf
```

> Padding at the end of the file is now **masked** (transparent), so it no
> longer looks like a fake low-entropy region.

### 2. Capstone disassembler (`disasm.py`)

**A. Shellcode from a hex dump** — disassemble inline, no file needed:
```bash
python disasm.py -s "55 48 89 e5 48 83 ec 20" -a x64
```

**B. IoT firmware (MIPS, big-endian)** — set base address and endianness:
```bash
python disasm.py -f firmware_bootloader.bin -a mips --big-endian --base 0x80001000
```

**C. Limit output** — first 30 instructions only:
```bash
python disasm.py -f sample.bin -a x86 -n 30
```

### 3. Chunk-based YARA scanner (`yara-chunk-scanner.py`)

**A. Memory dump** — scan an 8 GB raw dump in 4 MB chunks:
```bash
python yara-chunk-scanner.py memory_dump.raw ./rules/malware.yar -p 4194304
```

**B. Bulk directory scan** — recursive directory of files vs. directory of
rules, in parallel across 8 workers:
```bash
python yara-chunk-scanner.py ./extracted_files/ ./rules_repo/ -p 4096 -j 8
```

**C. Disable cross-chunk overlap** — for performance when rules have only
short strings:
```bash
python yara-chunk-scanner.py ./big_blob.bin ./rules.yar -p 65536 -O 0
```

> The default 1 KB overlap catches strings that straddle the boundary
> between two chunks; the previous version silently missed them.

### 4. VirusTotal / MalwareBazaar folder scanner (`vt-folder-scan.py`)

**A. Triage a `Downloads` folder**, ignoring common media files:
```bash
python vt-folder-scan.py ~/Downloads --avoid .jpg .jpeg .png .mp4 .log .txt
```

**B. Premium key + JSON report**:
```bash
python vt-folder-scan.py ./incident_response_data --premium -o triage.json
```

**C. Limit by file size** to save quota:
```bash
python vt-folder-scan.py ./suspicious --max-size 10485760   # skip > 10 MB
```

**D. Cache** — results are persisted to `.vt_cache.json` (TTL 7 days by
default), so re-running on the same folder is free. Tweak with
`--cache-ttl 30` or disable with `--no-cache`.

**E. MalwareBazaar instead of (or in addition to) VirusTotal** — no rate
limiter, and every hit comes with a malware family + tags:
```bash
python vt-folder-scan.py ./suspicious --source mb          # abuse.ch only
python vt-folder-scan.py ./suspicious --source both -o t.json
```
With `--source both` the JSON output holds one record per file *and*
source (`"source": "vt"` / `"mb"`). MalwareBazaar only knows confirmed
malware, so a miss there is not a clean verdict.

### 5. Radare2 dissector (`r2-dissector.py`)

**A. Full JSON export** — metadata, entropy and basic blocks per function:
```bash
python r2-dissector.py samples/malware.exe --blocks > structural_analysis.json
```

**B. Visualization (call graph)** — global map of who-calls-whom:
```bash
python r2-dissector.py samples/malware.exe --call-graph -od ./graphs
```

**C. CFG of a single function**:
```bash
python r2-dissector.py samples/malware.exe -g sym.main -od ./graphs
```

**D. Interprocedural CFG** — basic blocks of a function and of every function
it calls in one graph, in the style of angr-utils `plot_cfg` (radare2's `agf`
draws one function at a time). Blocks are split after each call; edges:
green/red = conditional taken/not taken, blue = jump or fall-through,
black = call, grey = return, dashed grey = fake return (call site → next
instruction). Import stubs are not expanded; `--icfg-depth N` limits how many
calls deep it goes (`0` = the function alone). Context-insensitive: a function
called from several sites returns to all of them.
```bash
python r2-dissector.py ./sample --icfg main -od ./graphs   # → graphs/icfg_main.pdf
```

### 6. Fuzzy-hash enricher (`sda-hashes.py`)

Adds TLSH and ssdeep hashes to the JSON produced by `r2-dissector.py`:
```bash
python sda-hashes.py structural_analysis.json
# → writes structural_analysis_enriched.json
```

Use only one algorithm:
```bash
python sda-hashes.py structural_analysis.json --tlsh
```

### 7. Brute-force call tracer (`r2-call-tracer.py`)

Walks every function and records direct + indirect (IAT) calls:
```bash
python r2-call-tracer.py samples/obfuscated.bin > call_trace.json
```

Compact JSON (smaller, no indentation):
```bash
python r2-call-tracer.py samples/obfuscated.bin --compact > call_trace.json
```

### 8. Behavioural matrix (`json-behavior-analyzer.py`)

**A. Triage** — only show functions with interesting capabilities:
```bash
python json-behavior-analyzer.py call_trace.json
```

One row per function with API calls, one column per capability bucket
(`FILE NET PROC INJ MEM REG SVC PERS CRYPT LDR AA GUI`) counting the calls
in it, then the ATT&CK techniques the function evidences.

Output highlights (colours):
- Yellow → file + network (downloader / dropper)
- Red → file + crypto (ransomware-like)
- Magenta → process injection (`VirtualAllocEx`, `WriteProcessMemory`, etc.)
- Cyan → heavy anti-analysis (≥3 such APIs)

**B. Verbose audit** — show every function, including GUI-only / generic
ones:
```bash
python json-behavior-analyzer.py call_trace.json --verbose
```

**C. ATT&CK Navigator layer + machine-readable findings**:
```bash
python json-behavior-analyzer.py call_trace.json \
    --json findings.json --attack-layer attack_layer.json
```
Drag `attack_layer.json` into <https://mitre-attack.github.io/attack-navigator/>
to visualise techniques observed in the sample.

Techniques are **evidence-based**: a rule fires only when every API group
it needs co-occurs *inside one function* (e.g. T1055.002 needs
`VirtualAllocEx` + `WriteProcessMemory` + a remote-thread primitive in the
same function; T1486 needs file enumeration + encryption + overwrite).
Each technique's `score` is the number of functions providing evidence and
its `comment` lists them with the APIs matched, so the layer can be
defended in a report. APIs that every benign program uses (`memcpy`,
`stat`, `Sleep`, `GetTickCount`, `GetSystemInfo`, …) never count as
evidence nor flag a function on their own. `findings.json` carries the
same data per function (`techniques[].evidence`) plus a `techniques`
summary.

**D. String-backed rules** — feed the IoC JSON from `bintopsy-strings.py`
and rules can require strings as well as APIs:
```bash
python bintopsy-strings.py samples/malware.exe --r2 --json iocs.json
python json-behavior-analyzer.py call_trace.json --iocs iocs.json \
    --attack-layer attack_layer.json
```
Examples: T1547.001 = `RegSetValue`/`RegCreateKey` **plus** a
`CurrentVersion\Run` string in the same function; T1490 = `vssadmin delete
shadows` / `wmic shadowcopy delete`; T1053.005 = `schtasks /create`;
T1543.001/.004 = `LaunchAgents/` / `LaunchDaemons/`; T1543.002 = systemd
units; T1059.001/.003/.004 = PowerShell / `cmd /c` / `sh -c` command
lines; T1218.005/.010/.011 = mshta / regsvr32 / rundll32; T1070.001 =
`wevtutil cl`. A string counts for the function that references it when
the extractor ran with `--r2`; otherwise (plain scan, XOR- or
stack-decoded) it is binary-wide and string-only rules are reported once
under the pseudo-function `<strings>`. Strings in evidence are quoted.

**E. Dynamic evidence from emulation** — feed the graph that
[`memslicer-behavior`](https://github.com/MemorySlice/memslicer) extracts
by emulating a memory slice (Unicorn / Speakeasy), and the APIs the code
was *observed* calling join the static ones:
```bash
memslicer-behavior evidence.msl --stublib -o graph.json
python json-behavior-analyzer.py calls.json --behavior graph.json --json findings.json
```
Each emulated API is attributed to the traced function whose address
range holds the calling block (from the graph's `invoke`/`syscall` links);
calls made from code radare2 has no function for (unpacked stub, injected
region) are evaluated once under `<dynamic>`. Evidence is tagged
`(dyn)` when only emulation saw the call and `(static+dyn)` when both did,
so a rule like T1055.002 can complete with `VirtualAllocEx` +
`WriteProcessMemory` found statically and `CreateRemoteThread` resolved
only at run time (hash-resolved imports, `GetProcAddress`). The findings
JSON carries `emulated_calls` per function and `dynamic` per technique;
the HTML report tags such techniques **emulated**. The arguments the stubs
decode (`RegOpenKeyExA(subkey='Software\\…\\CurrentVersion\\Run')`,
`WinExec(cmd='cmd.exe /c vssadmin …')`) are harvested from the graph's
event log lines and fed to the `str:` rules as dynamic strings, quoted
and tagged `(dyn)` in the evidence: a Run key or a `vssadmin` command
*observed at run time* scores even when the literal is built on the fly
and never appears in the strings scan.

> POSIX equivalents (`open`, `socket`, `ptrace`, `mmap`, `dlopen`, …) are
> mapped alongside the Windows API names, so the analyser is useful for
> Linux and macOS samples too.

### 9. Targeted call graph (`r2-call-graph.py`)

Generates a focused call graph rooted at a specific function. Complements
`r2-dissector.py --call-graph`, which produces the *global* graph.

**A. From `main`, depth 4**:
```bash
python r2-call-graph.py samples/malware.exe main_subgraph.pdf -s main -d 4
```

**B. From an address**:
```bash
python r2-call-graph.py samples/malware.exe entry.pdf -s 0x401000 -d 5
```

Nodes are coloured by cyclomatic complexity (CC):
green = root, blue ≤ 10, yellow > 10, orange > 20, red > 50.

### 10. API xref grapher (`r2-xref-grapher.py`)

**A. List every import** with its xref count and the maximum CC of its
callers (rapid triage of "where is the danger?"):
```bash
python r2-xref-grapher.py samples/malware.exe -l
```

**B. Generate a CFG per caller of a specific API**:
```bash
python r2-xref-grapher.py samples/malware.exe VirtualAllocEx -o ./xref_graphs
```

**C. Substring matching** (e.g. catch both `RegOpenKey` and `RegOpenKeyEx`):
```bash
python r2-xref-grapher.py samples/malware.exe RegOpenKey --partial
```

> Default matching is **exact** (case-insensitive) to avoid false positives.

### 11. Function similarity clustering (`bintopsy-cluster.py`)

Group near-duplicate functions across one or more dissector JSONs. Useful
for finding shared code between malware variants or detecting
statically-linked libraries. Three metrics:

| Flag       | Needs                           | Distance                     | Default `-t` |
|------------|---------------------------------|------------------------------|--------------|
| (default)  | `sda-hashes.py` TLSH            | TLSH diff                    | 70           |
| `--ssdeep` | `sda-hashes.py` ssdeep          | 100 − similarity             | 80           |
| `--struct` | plain `r2-dissector.py` ≥ 2.3   | structural, 0–100            | 20           |

`--struct` compares the `structure` block the dissector emits per function
(cyclomatic complexity, basic blocks, edges, instructions, args, locals,
stack frame and the set of callees). It needs no fuzzy hashes, so it also
covers functions under 50 bytes that TLSH refuses to digest. Import stubs
(`sym.imp.*`) are structurally identical and will cluster together; drop
them with `--min-size N` (bytes).

**A. Single-binary cluster** — find duplicate functions inside one sample:
```bash
python bintopsy-cluster.py samples/malware_enriched.json -t 60
```

**B. Cross-sample family detection** — feed several enriched JSONs:
```bash
python bintopsy-cluster.py family/*_enriched.json -t 70 \
    --csv shared_code.csv --dendrogram tree.pdf
```

**C. Structural clustering** straight from dissector output, ignoring
import stubs / thunks under 32 bytes:
```bash
python bintopsy-cluster.py family/*.json --struct -t 15 --min-size 32
```

Cross-sample clusters are tagged `(cross-sample)`, surfacing the most
interesting matches first. The `--dendrogram` flag is optional and needs
SciPy + Matplotlib.

### 12. Structural diff between binaries (`bintopsy-diff.py`)

Compare two dissector JSONs side by side: added / removed / modified /
identical functions. A function counts as modified if its size, entropy
**or structure** (CC, blocks, callees, …) changed.

Functions present on only one side are then paired as likely **renames**
using two signals:

- TLSH distance (`--rename-threshold`, default 60) when both inputs were
  enriched with `sda-hashes.py`;
- structural distance (`--struct-threshold`, default 0.25, range 0–1).

When both signals exist a pair must pass both thresholds (structure vetoes
TLSH look-alikes with different call graphs); when TLSH is missing — e.g.
functions under 50 bytes — structure alone decides.

```bash
python bintopsy-diff.py samples/v1_enriched.json samples/v2_enriched.json
```

Save the diff as JSON for downstream tooling:
```bash
python bintopsy-diff.py v1.json v2.json --json diff.json
```
Each `renamed` entry carries `tlsh_distance` (may be `null`) and
`struct_distance`; each `modified` entry carries `struct_distance`.

### 13. End-to-end pipeline (`bintopsy-report.py`)

One command runs the full BinTopsy stack on a binary and produces a
self-contained HTML report (`index.html`, no external assets):

```bash
python bintopsy-report.py samples/malware.exe -o ./report
open ./report/index.html
```

The pipeline runs in-process on **one radare2 session** (a single `aaa`):
dissector → fuzzy hashing → call tracer → strings / IoCs (+ STIX) →
behavioural matrix + ATT&CK layer (APIs + IoC strings) → entropy heatmap →
CFG gallery → global call graph. `bintopsy.report.run_pipeline(r2, ...)`
is also what `bintopsy-memory.py` calls once it has fixed up a dump.

The report page contains:
- **Sample**: size, MD5/SHA1/SHA256, whole-file TLSH, imphash (when the
  import table is readable), r2 header facts (format, arch, compiler, NX,
  PIC, stripped, signed, …), function count, entropy summary, YARA rules
  hit, and a one-line verdict derived from the techniques found.
- **ATT&CK coverage**: a kill-chain strip (techniques under their tactic,
  hottest ones highlighted) and a table with every technique, its tactic,
  score and the functions + APIs/strings that are the evidence.
- **Functions with interesting behaviour**: matrix merged with CC, size,
  entropy, callee count and a link to each function's CFG PDF; sortable.
- **Indicators of compromise** by category with source (xor key, stack)
  and referencing function.
- **Most complex functions** and the **artifact** list (JSON, STIX, PDFs).

Sample-controlled strings are HTML-escaped, so a malicious string cannot
inject markup into the report.

Useful flags:
- `--no-graph-all` skip the per-function CFG batch (slow on big binaries).
- `--no-call-graph` skip the global call graph.
- `--yara rules.yar` add a YARA scan to the pipeline.
- `--xor` brute-force single-byte XOR in the IoC step.

### 14. Strings & IoC extraction (`bintopsy-strings.py`)

Pulls printable strings (ASCII + UTF-16LE) out of a file and keeps the
ones that are indicators: `url`, `ipv4`, `domain`, `email`, `win_path`,
`unix_path`, `registry`, `pipe_mutex`, `user_agent`, `command`
(`cmd /c`, `vssadmin`, `schtasks`, `/bin/sh -c`, `launchctl`, …) and
`bitcoin` (Base58Check-validated). Vendor/schema URLs and OS paths are
filtered unless `--keep-noise`.

**A. Plain scan + STIX 2.1 bundle** for MISP / OpenCTI:
```bash
python bintopsy-strings.py samples/malware.exe --json iocs.json --stix iocs.stix.json
```

**B. Hidden strings** — single-byte XOR brute force (only IoC hits are
reported, so 255 decodings don't drown the output):
```bash
python bintopsy-strings.py samples/malware.exe --xor
```

**C. Evidence** — with radare2, each IoC is annotated with the function(s)
referencing it (one pointer hop followed) and x86/x64 stack strings built
from `mov [mem], imm` runs are recovered:
```bash
python bintopsy-strings.py samples/malware.exe --r2
#   https://c2.example.ru/gate.php  [in fcn.00401a20]
#   http://stk.bad.ru/x             [stack; in main]
```

`--all-strings` dumps every string (with offset and source) as well.

### 15. Process images from memory forensics (`bintopsy-memory.py`)

A PE dumped from RAM (Volatility 3 `windows.pslist --dump`, `procdump`,
`windows.vadinfo --dump`, …) has an IAT full of absolute addresses into the
DLLs loaded in that process and, after a packer or reflective loader, no
usable import directory. radare2 then shows `call qword [0x140002000]` and
the call tracer / behaviour matrix see nothing. This tool rebuilds the
names and runs the pipeline on the result:

1. **Module map** — `windows.dlllist -r json` (or `ldrmodules`) of the
   process: which DLL sat at which base.
2. **Exports** — parsed with radare2 from the DLL files (`--dll-dir`: the
   output of `windows.dlllist --dump`, or copies of the victim's
   `System32`), or loaded from a cached JSON (`--exports`;
   `--save-exports` writes one so a profile is parsed once per OS build).
3. **Pointer scan** — every pointer-sized slot in the dump's sections whose
   value lands on a known export gets a `sym.imp.<DLL>_<Func>` flag in the
   r2 session (slots inside a module but off any export get
   `sym.imp.<DLL>_unk_0x<rva>`). Slots r2 already named are left alone.

```bash
# From a Volatility 3 case directory
vol -f mem.raw -r json windows.dlllist --pid 1234 > dlllist.json
vol -f mem.raw windows.dlllist --pid 1234 --dump   # DLL images into ./
vol -f mem.raw windows.pslist --pid 1234 --dump    # pid.1234.<base>.dmp

# Resolve + full report
python bintopsy-memory.py pid.1234.0x400000.dmp --modules dlllist.json \
    --dll-dir . --save-exports win10-21h2.exports.json -o ./report_1234

# Later samples from the same OS build: reuse the cache, no DLLs needed
python bintopsy-memory.py other.dmp --modules dlllist2.json \
    --exports win10-21h2.exports.json -o ./report_other

# Only emit the names for use in an interactive r2 session
python bintopsy-memory.py pid.1234.0x400000.dmp --modules dlllist.json \
    --exports win10-21h2.exports.json --r2-script iat.r2 --json iat.json
r2 -i iat.r2 pid.1234.0x400000.dmp
```

Headerless regions (VAD dumps, shellcode) load with `--base 0x… --bits 64`
and need `--entry 0x…` for function discovery; pointer resolution works the
same. Without `--dll-dir`/`--exports` the tool still names the *module*
each pointer belongs to, which already separates `KERNEL32` calls from
`WS2_32` ones in the matrix.

**Memory Slices (`.msl`, [memslicer](https://github.com/MemorySlice/memslicer)).**
A slice already carries the module list and the captured pages of every
DLL, and radare2's `bin.msl` plugin parses the PE export tables out of
those pages. So nothing external is needed:

```bash
memslicer 4892 -o evidence.msl -c lz4        # on the victim (Frida/GDB/LLDB)
python bintopsy-memory.py evidence.msl -o ./report_4892
python bintopsy-report.py evidence.msl -o ./report_4892   # same thing
```

The sample is the module holding the captured thread's entry point
(`--image 0x…` to pick another); only its regions are scanned for IAT
pointers (`--scan-all` for everything, e.g. reflectively loaded code in a
heap), and the image is carved to `report/image.bin` so hashes, strings,
entropy and YARA see the sample rather than the whole slice. Requires the
radare2 `msl` plugins from
[radare2-extras](https://github.com/radareorg/radare2-extras/tree/master/msl);
slices must be `-c none`/`-c lz4` and unencrypted (the plugins decode
neither zstd nor AES).

Add `--behavior graph.json` (output of `memslicer-behavior` on the same
slice) to merge the emulated API calls as dynamic evidence; see
section 8.E.

**Writing findings back into the slice.** `--write-findings` appends the
result — techniques with evidence, per-function findings, IoCs, the
resolved IAT, image hash and the report path — to the `.msl` as an
**extension segment** (spec §4.6): one **Analysis Findings** block
(`0x1B70`, spec §5.12, schema `bintopsy-findings/1`, JSON payload) sealed
by an End-of-Extension block whose segment hash and `PrevHash` chain
continue from the capture. The header and capture segment are never
rewritten, so the evidence hash chain stays intact, radare2 and memslicer
keep reading the file, and the findings travel with the evidence.

```bash
python bintopsy-memory.py evidence.msl -o ./report --write-findings
python bintopsy-memory.py evidence.msl --list-findings
#   [verified] @ 0xd708 bintopsy/2.0.0 bintopsy-findings/1 sample=svchost.exe … techniques=3 iocs=12 iat=41
```

`--list-findings` re-verifies the chain and each segment hash; a tampered
or truncated segment is shown as `UNVERIFIED`. BLAKE3-chained slices (the
memslicer default) need `pip install bintopsy[msl]`; SHA-256 / SHA-512/256
slices need nothing extra. Encrypted slices are refused (extension
segments would have to be sealed inside the AEAD container).

---

## Running the test suite

```bash
pip install pytest
pytest tests/ -v
```

The suite is split in four:
- `tests/test_smoke.py` — every script must run `--help` cleanly.
- `tests/test_fixtures.py` — runs `json-behavior-analyzer.py`,
  `bintopsy-diff.py`, `bintopsy-cluster.py` and `bintopsy-strings.py`
  against recorded JSON in `tests/fixtures/` (dissector / call-tracer
  output of two tiny C programs plus a hand-written injector trace) and
  synthetic blobs. Needs nothing but Python.
- `tests/test_memory.py` — builds a minimal import-stripped PE64 "dump" and
  export-only DLLs (`tests/pe_builder.py`), then checks that
  `bintopsy-memory.py` names the IAT slots and that the pipeline's call
  tracer / behaviour matrix pick them up. Needs radare2.
- `tests/test_memory_msl.py` — same on a Memory Slice
  (`tests/fixtures/proc.msl`, regenerated with
  `tests/fixtures/make_proc_msl.py` + memslicer). Needs the radare2 `msl`
  plugins; skips otherwise.
- `tests/test_mslext.py` — extension segments appended to a slice:
  round-trip, chain/segment-hash verification, tamper detection, refusal
  on unterminated or encrypted input. Needs `blake3`.
- `tests/test_functional.py` — compiles a tiny C program once per session
  (skipped if no compiler is on `PATH`) and runs each tool against it,
  verifying outputs are well-formed.

Tests that depend on `radare2`, `dot` or `yara` skip cleanly when those
binaries are missing. CI (`.github/workflows/tests.yml`) runs `pyflakes`
and the suite on Python 3.10 and 3.12 with the latest radare2 release,
Graphviz, YARA and ssdeep installed; only the Memory Slice tests (radare2
`msl` plugins) skip there.

---

## Suggested pipeline

The radare2 toolchain is designed to compose. A typical analysis flow is:

```text
                      ┌─────────────────────┐
   binary ──────────► │   r2-dissector.py   │ ──► structural_analysis.json
                      └─────────────────────┘             │
                                                          ▼
                                              ┌─────────────────────┐
                                              │    sda-hashes.py    │ ──► *_enriched.json
                                              └─────────────────────┘   (TLSH / ssdeep
                                                                         per function)

                      ┌─────────────────────┐
   binary ──────────► │  r2-call-tracer.py  │ ──► call_trace.json
                      └─────────────────────┘             │
                                                          ▼
                                            ┌────────────────────────────┐
                                            │ json-behavior-analyzer.py  │ ──► capability matrix
                                            └────────────────────────────┘     + ATT&CK layer

                      ┌─────────────────────┐
   binary ──────────► │ bintopsy-strings.py │ ──► IoCs (JSON / STIX 2.1)
                      └─────────────────────┘

                      ┌─────────────────────┐
   binary ──────────► │  r2-xref-grapher.py │ ──► per-API caller CFGs (PDF)
                      └─────────────────────┘
                      ┌─────────────────────┐
                      │  r2-call-graph.py   │ ──► targeted call graph (PDF)
                      └─────────────────────┘
```

For one-shot analysis of a single binary, `bintopsy-report.py` orchestrates
the whole tree and emits a self-contained HTML report:

```text
   binary ──► bintopsy-report.py ──► report/index.html
                                      ├── dissect.json
                                      ├── dissect_enriched.json
                                      ├── calls.json
                                      ├── behaviour.json
                                      ├── attack_layer.json   ← MITRE Navigator
                                      ├── iocs.json / iocs.stix.json / iocs.txt
                                      ├── entropy.pdf
                                      └── graphs/             ← CFGs + call graph
                                          └── index.html
```

Process images from memory go through the same pipeline after their IAT
is rebuilt from the Volatility module map:

```text
   pid.1234.dmp + dlllist.json (+ DLLs / exports cache)
        ──► bintopsy-memory.py ──► sym.imp.* flags in the r2 session
                                    ──► report/ (+ iat_resolved.json)
```

For comparing or clustering several samples:

```text
   *_enriched.json (N files) ──► bintopsy-cluster.py ──► clusters / dendrogram
   v1.json + v2.json         ──► bintopsy-diff.py    ──► added/removed/renamed
```

---

## Methodology & reference

The methodology behind **BinTopsy** is detailed in:

> **Toward Structured Memory Forensics: A MITRE ATT&CK-Aligned Workflow for Malware Investigation** (Ricardo J. Rodríguez)
> Published in: 16th International Conference on Digital Forensics & Cyber Crime (ICDF2C 2025)
> [Web repository](https://webdiis.unizar.es/~ricardo/files/papers/Rodriguez-ICDF2C-25.pdf)

#### BibTeX
```bibtex
@InProceedings{Rodriguez-ICDF2C-25,
  author    = {Ricardo J. Rodríguez},
  booktitle = {Proceedings of the 16th EAI International Conference on Digital Forensics & Cyber Crime},
  title     = {{Toward Structured Memory Forensics: A MITRE ATT\&CK-Aligned Workflow for Malware Investigation}},
  year      = {2025},
  note      = {Accepted for publication. To appear.},
  number    = {PP},
  pages     = {PP},
  publisher = {Springer},
  volume    = {PP},
  abstract  = {Memory forensics is emerging as an essential technique for detecting malware-related volatile indicators of compromise (IoCs) that traditional disk analysis may miss. However, the lack of standardized best practices for analyzing memory-resident malware evidence continues to limit the effectiveness and reproducibility of forensic investigations. In this work, we propose a structured five-phase workflow that formalizes best practices for the extraction and analysis of malware-related IoCs, from initial evidence preservation to binary program investigation. Our methodology is explicitly aligned with the MITRE ATT\&CK framework, allowing analysts to correlate volatile memory artifacts with known adversarial tactics and techniques. Additionally, we examine technical challenges (such as paging, on-demand paging, memory inconsistencies, and runtime binary transformations) that threaten the integrity and reliability of memory evidence. We further propose practical recommendations and outline future research directions for addressing these challenges, with the goal of improving the reliability, consistency, and forensic robustness of memory-based malware analysis.},
  keywords  = {digital forensics, memory forensics, methodology, indicators of compromise, malware analysis},
  url       = {https://webdiis.unizar.es/~ricardo/files/papers/Rodriguez-ICDF2C-25.pdf},
}
```

---

## AI transparency & credits

This repository is an example of **human-AI collaboration**.

* **Code:** the Python scripts were drafted by **Google Gemini**, then
  rigorously reviewed, refactored and tested by **R. J. Rodríguez** to
  ensure accuracy and safety.
* **Visual assets:** the **BinTopsy** logo was designed and generated with
  **Google Gemini**'s image-generation capabilities.
* **Architecture & methodology:** the tool selection, scanning logic and
  research methodology were defined by **R. J. Rodríguez**.

*Disclaimer: while AI was used to accelerate the development process, every
line of code has been manually audited by the author. The resulting tools
represent a verified implementation of the concepts described in the
methodology.*

---

## Funding support

Part of this research was supported by the Spanish National Cybersecurity
Institute (INCIBE) under *Proyecto Estratégico de Ciberseguridad —
CIBERSEGURIDAD EINA UNIZAR* and by the Recovery, Transformation and
Resilience Plan funds, financed by the European Union (Next Generation).

![INCIBE_logos](assets/INCIBE_logos.jpg)
