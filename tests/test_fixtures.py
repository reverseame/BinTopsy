"""
Tests for the JSON-consuming tools, driven by recorded fixtures so they run
without radare2 / a C compiler.

tests/fixtures/
  tiny_v1_enriched.json   r2-dissector + sda-hashes --tlsh of tests/conftest.py's
                          tiny C program (functions: main, triple).
  tiny_v2_enriched.json   same program with `triple` renamed to `times_three`
                          (`x*3` instead of `x+x+x`) and a new static
                          `greet_count` helper calling strlen.
  tiny_v2_calls.json      r2-call-tracer of the v2 binary.
  calls_injector.json     hand-written call trace in the tracer schema
                          exercising INJECTION, FILES+NETWORK and GUI buckets.
"""

import csv
import json
import os
import subprocess
import sys

import pytest

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")


def fx(name):
    return os.path.join(FIXTURES, name)


def run(repo_root, script, *args, timeout=60):
    cmd = [sys.executable, os.path.join(repo_root, script), *args]
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                          env={**os.environ, "BINTOPSY_NO_COLOR": "1", "NO_COLOR": "1"})


def load(path):
    with open(path) as f:
        return json.load(f)



# ---------- classify_api ----------

@pytest.mark.parametrize("api,bucket", [
    # Most specific keyword wins over a shorter bucket-mate.
    ("KERNEL32.dll_VirtualAllocEx", "INJECTION"),
    ("KERNEL32.dll_VirtualAlloc", "MEMORY"),
    ("ntdll.dll_NtCreateThreadEx", "INJECTION"),
    ("KERNEL32.dll_CreateThread", "PROCESS"),
    ("WININET.dll_InternetReadFile", "NETWORK"),
    # Short POSIX names only match whole symbols, never Windows Create*/Get*.
    ("KERNEL32.dll_CreateRemoteThread", "INJECTION"),
    ("KERNEL32.dll_CreateProcessW", "PROCESS"),
    ("KERNEL32.dll_GetSystemInfo", "ANTI_ANALYSIS"),
    ("USER32.dll_GetAsyncKeyState", "GUI_USER"),
    ("WINHTTP.dll_WinHttpOpenRequest", "NETWORK"),
    ("KERNEL32.dll_CreateMutexA", "OTHER"),
    ("sym.imp.creat", "FILES"),
    ("sym.imp.open", "FILES"),
    ("sym.imp.stat64", "FILES"),
    ("sym.imp.system", "PROCESS"),
    ("sym.imp.__memcpy_chk", "MEMORY"),
    ("sym.imp.MD5_Init", "CRYPTO"),
    ("sym.imp.CC_SHA256_Init", "CRYPTO"),
    ("sym.imp.strlen", "OTHER"),
])
def test_classify_api(api, bucket):
    from bintopsy import behavior
    assert behavior.classify_api(api) == bucket


# ---------- json-behavior-analyzer.py ----------

def test_analyzer_buckets_and_attack_layer(repo_root, tmp_path):
    findings = tmp_path / "findings.json"
    layer = tmp_path / "layer.json"
    r = run(repo_root, "json-behavior-analyzer.py", fx("calls_injector.json"),
            "--json", str(findings), "--attack-layer", str(layer))
    assert r.returncode == 0, r.stderr

    by_name = {f["function"]: f["buckets"] for f in load(findings)["findings"]}
    assert by_name["fcn.inject"]["INJECTION"] == 3
    assert by_name["fcn.inject"]["PROCESS"] == 1
    assert by_name["fcn.download"] == {"NETWORK": 2, "FILES": 2}
    # GUI-only and call-less functions are hidden without --verbose.
    assert "fcn.gui_only" not in by_name
    assert "fcn.leaf" not in by_name

    by_tid = {t["techniqueID"]: t for t in load(layer)["techniques"]}
    assert set(by_tid) == {"T1055.002", "T1071.001"}
    inj = by_tid["T1055.002"]
    assert inj["score"] == 1
    assert "fcn.inject: VirtualAllocEx, WriteProcessMemory, CreateRemoteThread" in inj["comment"]
    # Per-function evidence also lands in the findings JSON.
    fn = next(f for f in load(findings)["findings"] if f["function"] == "fcn.inject")
    assert fn["techniques"][0]["id"] == "T1055.002"
    assert fn["techniques"][0]["evidence"] == ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"]


def _trace(*functions):
    return {"metadata": {"filename": "synthetic"},
            "functions": [{"name": n, "addr": "0x0", "cc": 1, "internal_calls": [],
                           "api_calls": [{"offset": "0x0", "instruction": "", "target": a} for a in apis]}
                          for n, apis in functions]}


def test_analyzer_rules_need_cooccurrence_and_ignore_weak_apis(repo_root, tmp_path):
    trace = tmp_path / "calls.json"
    trace.write_text(json.dumps(_trace(
        # Benign-looking main: generic APIs only -> hidden, no technique.
        ("main", ["sym.imp.stat", "sym.imp.clock_gettime", "sym.imp.memcpy", "sym.imp.nanosleep"]),
        # Enumerate + encrypt + overwrite in one function -> ransomware rules.
        ("fcn.encrypt_tree", ["sym.imp.fts_open", "sym.imp.fts_read",
                              "sym.imp.EVP_EncryptUpdate", "sym.imp.fwrite", "sym.imp.unlink"]),
        # Encrypt API without file enumeration must NOT fire T1486.
        ("fcn.hash_only", ["sym.imp.EVP_EncryptUpdate", "sym.imp.fwrite"]),
        # Same group twice across *different* functions must not combine.
        ("fcn.alloc", ["KERNEL32.dll_VirtualAllocEx"]),
        ("fcn.write", ["KERNEL32.dll_WriteProcessMemory", "KERNEL32.dll_CreateRemoteThread"]),
    )))
    findings = tmp_path / "findings.json"
    layer = tmp_path / "layer.json"
    r = run(repo_root, "json-behavior-analyzer.py", str(trace),
            "--json", str(findings), "--attack-layer", str(layer))
    assert r.returncode == 0, r.stderr

    out = load(findings)
    names = [f["function"] for f in out["findings"]]
    assert "main" not in names
    tids = {t["id"]: t for t in out["techniques"]}
    assert set(tids) == {"T1083", "T1486"}
    assert tids["T1486"]["functions"] == [{"function": "fcn.encrypt_tree",
                                           "evidence": ["EVP_EncryptUpdate", "fts_open", "fts_read",
                                                        "fwrite", "unlink"]}]
    # Timer + sleep is not evidence of anything; weak APIs never count.
    assert all(not t.startswith("T1497") for t in tids)
    assert "T1055.002" not in tids
    assert load(layer)["gradient"]["maxValue"] == 1


def test_analyzer_string_backed_rules(repo_root, tmp_path):
    trace = tmp_path / "calls.json"
    trace.write_text(json.dumps(_trace(
        ("fcn.persist", ["ADVAPI32.dll_RegCreateKeyExW", "ADVAPI32.dll_RegSetValueExW"]),
        ("fcn.cleanup", ["KERNEL32.dll_WinExec"]),
        ("fcn.other", ["ADVAPI32.dll_RegSetValueExW"]),
    )))
    iocs = tmp_path / "iocs.json"
    iocs.write_text(json.dumps({"iocs": [
        # Attributed to fcn.persist -> pairs with its registry APIs.
        {"category": "registry", "value": "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
         "functions": ["fcn.persist"]},
        # Attributed: string-only rule fires under fcn.cleanup, not elsewhere.
        {"category": "command", "value": "vssadmin delete shadows /all /quiet",
         "functions": ["fcn.cleanup"]},
        # Unattributed (XOR-decoded): string-only rule fires once under <strings>.
        {"category": "command", "value": "schtasks /create /sc minute /tn upd /tr c:\\x.exe"},
        # Unattributed plain IoC that matches no rule.
        {"category": "ipv4", "value": "185.220.101.45"},
    ]}))
    findings = tmp_path / "findings.json"
    layer = tmp_path / "layer.json"
    r = run(repo_root, "json-behavior-analyzer.py", str(trace), "--iocs", str(iocs),
            "--json", str(findings), "--attack-layer", str(layer))
    assert r.returncode == 0, r.stderr

    out = load(findings)
    tids = {t["id"]: t for t in out["techniques"]}
    assert set(tids) == {"T1547.001", "T1490", "T1053.005", "T1059", "T1112"}
    assert tids["T1547.001"]["functions"] == [{
        "function": "fcn.persist",
        "evidence": ["RegSetValueExW", "RegCreateKeyExW",
                     '"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"']}]
    assert [f["function"] for f in tids["T1490"]["functions"]] == ["fcn.cleanup"]
    assert [f["function"] for f in tids["T1053.005"]["functions"]] == ["<strings>"]
    # fcn.other has RegSetValue but the Run-key string is not in its scope.
    other = next(f for f in out["findings"] if f["function"] == "fcn.other")
    assert [t["id"] for t in other["techniques"]] == ["T1112"]
    by_tid = {t["techniqueID"]: t for t in load(layer)["techniques"]}
    assert "<strings>: \"schtasks /create" in by_tid["T1053.005"]["comment"]


def test_analyzer_without_iocs_ignores_string_rules(repo_root, tmp_path):
    trace = tmp_path / "calls.json"
    trace.write_text(json.dumps(_trace(
        ("fcn.persist", ["ADVAPI32.dll_RegCreateKeyExW", "ADVAPI32.dll_RegSetValueExW"]),
    )))
    findings = tmp_path / "findings.json"
    r = run(repo_root, "json-behavior-analyzer.py", str(trace), "--json", str(findings))
    assert r.returncode == 0, r.stderr
    assert [t["id"] for t in load(findings)["techniques"]] == ["T1112"]


def test_analyzer_verbose_includes_gui_only(repo_root, tmp_path):
    findings = tmp_path / "findings.json"
    r = run(repo_root, "json-behavior-analyzer.py", fx("calls_injector.json"),
            "--verbose", "--json", str(findings))
    assert r.returncode == 0, r.stderr
    by_name = {f["function"]: f["buckets"] for f in load(findings)["findings"]}
    assert by_name["fcn.gui_only"] == {"GUI_USER": 1}
    assert "fcn.leaf" not in by_name        # still nothing to classify


def test_analyzer_real_trace_is_benign(repo_root, tmp_path):
    layer = tmp_path / "layer.json"
    r = run(repo_root, "json-behavior-analyzer.py", fx("tiny_v2_calls.json"),
            "--attack-layer", str(layer))
    assert r.returncode == 0, r.stderr
    assert "Found 0 functions" in r.stdout
    assert load(layer)["techniques"] == []


def test_analyzer_behavior_graph_adds_dynamic_evidence(repo_root, tmp_path):
    trace = tmp_path / "calls.json"
    trace.write_text(json.dumps({"metadata": {"filename": "x.exe"}, "functions": [
        {"name": "fcn.a", "addr": "0x401000", "size": 256, "cc": 3, "internal_calls": [],
         "api_calls": [{"offset": "0x401010", "instruction": "", "target": "KERNEL32.dll_VirtualAllocEx"},
                       {"offset": "0x401020", "instruction": "", "target": "KERNEL32.dll_WriteProcessMemory"}]},
        {"name": "fcn.b", "addr": "0x401100", "size": 64, "cc": 1, "internal_calls": [], "api_calls": []},
    ]}))
    # memslicer-behavior graph: api/syscall nodes, `invoke`/`syscall` links from
    # the calling block. (events[].site is the API's own address: not usable.)
    def api(label, cat=None):
        return {"id": f"api:{label}", "kind": "api", "label": label, "addr": 0, "hits": 1,
                "attrs": {"category": cat} if cat else {}}

    def link(src, target, kind="invoke"):
        return {"source": src, "target": target, "type": kind, "count": 1}

    graph = tmp_path / "graph.json"
    graph.write_text(json.dumps({"meta": {}, "nodes": [
        {"id": "0x401000", "kind": "block", "label": "x.exe+0x1000", "addr": 0x401000, "hits": 1, "attrs": {}},
        api("KERNEL32.dll!CreateRemoteThread", "process"),
        api("KERNEL32.dll!WriteProcessMemory", "memory"),
        api("ADVAPI32.dll!OpenSCManagerA", "system"),
        api("ADVAPI32.dll!CreateServiceA", "system"),
        api("ntdll.dll+0x1234"),                                             # unresolved: ignored
        {"id": "syscall:NtProtectVirtualMemory", "kind": "syscall", "label": "NtProtectVirtualMemory",
         "addr": 0, "hits": 1, "attrs": {}},
        api("KERNEL32.dll!IsDebuggerPresent"),
    ], "links": [
        link("0x401080", "api:KERNEL32.dll!CreateRemoteThread"),
        link("0x401020", "api:KERNEL32.dll!WriteProcessMemory"),
        link("0x401110", "api:ADVAPI32.dll!OpenSCManagerA"),
        link("0x401120", "api:ADVAPI32.dll!CreateServiceA"),
        link("0x401130", "api:ntdll.dll+0x1234"),
        link("0x7ff000001000", "syscall:NtProtectVirtualMemory", "syscall"),
        link("0x7ff000001010", "api:KERNEL32.dll!IsDebuggerPresent"),
        link("0x401000", "0x401080", "call"),
    ], "events": [
        {"seq": 1, "kind": "api", "name": "KERNEL32.dll!CreateRemoteThread", "site": "0x7ff8a0001000"}]}))
    findings = tmp_path / "f.json"
    r = run(repo_root, "json-behavior-analyzer.py", str(trace), "--behavior", str(graph),
            "--json", str(findings))
    assert r.returncode == 0, r.stderr
    out = load(findings)
    tids = {t["id"]: t for t in out["techniques"]}

    # Static pair + emulated third API in the same function completes the rule.
    assert tids["T1055.002"]["functions"] == [{
        "function": "fcn.a",
        "evidence": ["VirtualAllocEx", "WriteProcessMemory (static+dyn)", "CreateRemoteThread (dyn)"]}]
    assert tids["T1055.002"]["dynamic"] == 1
    # A function with no static API calls at all scores on emulated calls alone.
    assert [f["function"] for f in tids["T1543.003"]["functions"]] == ["fcn.b"]
    assert next(f for f in out["findings"] if f["function"] == "fcn.b")["emulated_calls"] == \
        ["OpenSCManagerA", "CreateServiceA"]
    # Calls from code outside every traced function land in <dynamic>.
    assert [f["function"] for f in tids["T1622"]["functions"]] == ["<dynamic>"]
    assert next(f for f in out["findings"] if f["function"] == "<dynamic>")["emulated_calls"] == \
        ["NtProtectVirtualMemory", "IsDebuggerPresent"]
    assert "ntdll" not in r.stdout


def test_analyzer_behavior_graph_nodes_only_fallback(repo_root, tmp_path):
    trace = tmp_path / "calls.json"
    trace.write_text(json.dumps(_trace(("main", ["sym.imp.puts"]))))
    graph = tmp_path / "graph.json"   # api nodes nobody links to: no call sites known
    graph.write_text(json.dumps({"nodes": [
        {"id": "api:user32!OpenClipboard", "kind": "api", "label": "user32!OpenClipboard", "hits": 1, "attrs": {}},
        {"id": "api:user32!GetClipboardData", "kind": "api", "label": "user32!GetClipboardData", "hits": 3, "attrs": {}},
        {"id": "0x401000", "kind": "block", "label": "0x401000", "hits": 1, "attrs": {}},
    ], "links": []}))
    findings = tmp_path / "f.json"
    r = run(repo_root, "json-behavior-analyzer.py", str(trace), "--behavior", str(graph),
            "--json", str(findings))
    assert r.returncode == 0, r.stderr
    tids = {t["id"]: t for t in load(findings)["techniques"]}
    assert tids["T1115"]["functions"] == [{"function": "<dynamic>",
                                          "evidence": ["OpenClipboard (dyn)", "GetClipboardData (dyn)"]}]


def test_analyzer_behavior_graph_argument_strings_feed_str_rules(repo_root, tmp_path):
    trace = tmp_path / "calls.json"
    trace.write_text(json.dumps({"metadata": {"filename": "x.exe"}, "functions": [
        {"name": "fcn.persist", "addr": "0x401000", "size": 256, "cc": 2, "internal_calls": [],
         "api_calls": [{"offset": "0x401010", "instruction": "", "target": "ADVAPI32.dll_RegSetValueExA"}]}]}))
    graph = tmp_path / "graph.json"
    graph.write_text(json.dumps({"nodes": [
        {"id": "api:ADVAPI32.dll!RegOpenKeyExA", "kind": "api", "label": "ADVAPI32.dll!RegOpenKeyExA",
         "hits": 1, "attrs": {"category": "registry"}},
        {"id": "api:KERNEL32.dll!WinExec", "kind": "api", "label": "KERNEL32.dll!WinExec",
         "hits": 1, "attrs": {"category": "process"}}],
        "links": [{"source": "0x401020", "target": "api:ADVAPI32.dll!RegOpenKeyExA", "type": "invoke", "count": 1},
                  {"source": "0x7ff0000", "target": "api:KERNEL32.dll!WinExec", "type": "invoke", "count": 1}],
        # Stub log lines carry the decoded arguments (Python repr quoting).
        "events": [
            {"seq": 1, "kind": "api", "name": "ADVAPI32.dll!RegOpenKeyExA", "site": "0x1",
             "log": "RegOpenKeyExA(subkey='Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run') -> hkey"},
            {"seq": 2, "kind": "api", "name": "KERNEL32.dll!WinExec", "site": "0x2",
             "log": "WinExec(cmd='cmd.exe /c vssadmin delete shadows /all /quiet')"}]}))
    findings = tmp_path / "f.json"
    r = run(repo_root, "json-behavior-analyzer.py", str(trace), "--behavior", str(graph),
            "--json", str(findings))
    assert r.returncode == 0, r.stderr
    out = load(findings)
    tids = {t["id"]: t for t in out["techniques"]}
    # Static RegSetValue + Run key observed as an emulated argument, same function.
    assert tids["T1547.001"]["functions"] == [{"function": "fcn.persist", "evidence": [
        "RegSetValueExA", '"Software\\Microsoft\\Windows\\CurrentVersion\\Run" (dyn)']}]
    # Command line observed from unattributed code: string-only rules under <dynamic>.
    assert [f["function"] for f in tids["T1490"]["functions"]] == ["<dynamic>"]
    dyn = next(f for f in out["findings"] if f["function"] == "<dynamic>")
    assert dyn["emulated_strings"] == ["cmd.exe /c vssadmin delete shadows /all /quiet"]


# ---------- bintopsy-diff.py ----------

def test_diff_structural_rename_of_tlsh_less_function(repo_root, tmp_path):
    out = tmp_path / "diff.json"
    r = run(repo_root, "bintopsy-diff.py", fx("tiny_v1_enriched.json"),
            fx("tiny_v2_enriched.json"), "--json", str(out))
    assert r.returncode == 0, r.stderr
    d = load(out)

    # `triple` is 36 bytes: no TLSH. Only the structure block can pair it.
    assert d["renamed"] == [{"from": "sym._triple", "to": "sym._times_three",
                             "tlsh_distance": None,
                             "struct_distance": pytest.approx(0.0333, abs=1e-4)}]
    assert "sym._triple" not in d["removed"]
    assert set(d["added"]) == {"sym._greet_count", "sym.imp.strlen"}
    # main gained a callee (greet_count): modified, with a structural delta.
    main = next(m for m in d["modified"] if m["name"] == "main")
    assert main["struct_distance"] > 0


def test_diff_struct_threshold_vetoes_rename(repo_root, tmp_path):
    out = tmp_path / "diff.json"
    r = run(repo_root, "bintopsy-diff.py", fx("tiny_v1_enriched.json"),
            fx("tiny_v2_enriched.json"), "--struct-threshold", "0.01",
            "--json", str(out))
    assert r.returncode == 0, r.stderr
    d = load(out)
    assert d["renamed"] == []
    assert "sym._triple" in d["removed"]
    assert "sym._times_three" in d["added"]


def test_diff_rename_with_both_signals(repo_root, tmp_path):
    pytest.importorskip("tlsh")
    # Same binary, `main` renamed: TLSH and structure both say distance 0.
    renamed = load(fx("tiny_v2_enriched.json"))
    for fn in renamed["functions"]:
        if fn["name"] == "main":
            fn["name"] = "sym._entry"
    b = tmp_path / "b.json"
    b.write_text(json.dumps(renamed))
    out = tmp_path / "diff.json"
    r = run(repo_root, "bintopsy-diff.py", fx("tiny_v2_enriched.json"), str(b),
            "--json", str(out))
    assert r.returncode == 0, r.stderr
    d = load(out)
    assert d["renamed"] == [{"from": "main", "to": "sym._entry",
                             "tlsh_distance": 0, "struct_distance": 0.0}]
    assert d["added"] == [] and d["removed"] == []


def test_diff_identical_requires_same_structure(repo_root, tmp_path):
    # Same size & entropy but one callee swapped must not count as identical.
    data = load(fx("tiny_v2_enriched.json"))
    for fn in data["functions"]:
        if fn["name"] == "main":
            fn["structure"]["callees"][0] = "sym.imp.system"
    b = tmp_path / "b.json"
    b.write_text(json.dumps(data))
    out = tmp_path / "diff.json"
    r = run(repo_root, "bintopsy-diff.py", fx("tiny_v2_enriched.json"), str(b),
            "--json", str(out))
    assert r.returncode == 0, r.stderr
    d = load(out)
    assert "main" not in d["identical"]
    assert [m["name"] for m in d["modified"]] == ["main"]


# ---------- bintopsy-cluster.py ----------

def test_cluster_struct_groups_renamed_function_across_samples(repo_root, tmp_path):
    csv_path = tmp_path / "edges.csv"
    r = run(repo_root, "bintopsy-cluster.py", fx("tiny_v1_enriched.json"),
            fx("tiny_v2_enriched.json"), "--struct", "--csv", str(csv_path))
    assert r.returncode == 0, r.stderr

    with open(csv_path, newline="") as f:
        edges = {(e["function_a"], e["function_b"]): int(e["distance"]) for e in csv.DictReader(f)}
    assert edges[("sym._triple", "sym._times_three")] == 3
    assert edges[("main", "main")] == 19
    # Things that are not alike must not be joined at the default threshold.
    assert ("main", "sym._triple") not in edges
    assert "(cross-sample)" in r.stdout


def test_cluster_struct_threshold_filters_edges(repo_root, tmp_path):
    csv_path = tmp_path / "edges.csv"
    r = run(repo_root, "bintopsy-cluster.py", fx("tiny_v1_enriched.json"),
            fx("tiny_v2_enriched.json"), "--struct", "-t", "5", "--csv", str(csv_path))
    assert r.returncode == 0, r.stderr
    with open(csv_path, newline="") as f:
        pairs = {(e["function_a"], e["function_b"]) for e in csv.DictReader(f)}
    assert ("sym._triple", "sym._times_three") in pairs
    assert ("main", "main") not in pairs


def test_cluster_tlsh_skips_functions_without_digest(repo_root):
    pytest.importorskip("tlsh")
    r = run(repo_root, "bintopsy-cluster.py", fx("tiny_v1_enriched.json"), "-t", "300")
    assert r.returncode == 0, r.stderr
    # Only `main` has a real TLSH; the three others are T_TOO_SHORT.
    assert "Loaded 1 usable functions" in r.stderr


def test_cluster_struct_rejects_json_without_structure(repo_root, tmp_path):
    data = load(fx("tiny_v1_enriched.json"))
    for fn in data["functions"]:
        del fn["structure"]
    old = tmp_path / "old.json"
    old.write_text(json.dumps(data))
    r = run(repo_root, "bintopsy-cluster.py", str(old), "--struct")
    assert r.returncode == 1
    assert "structure" in r.stderr


def test_cluster_min_size_drops_import_stubs(repo_root, tmp_path):
    csv_path = tmp_path / "edges.csv"
    r = run(repo_root, "bintopsy-cluster.py", fx("tiny_v1_enriched.json"),
            fx("tiny_v2_enriched.json"), "--struct", "--min-size", "20", "--csv", str(csv_path))
    assert r.returncode == 0, r.stderr
    assert "dropped 5 small functions" in r.stderr     # 12/16/12/12/16-byte stubs
    with open(csv_path, newline="") as f:
        names = {n for e in csv.DictReader(f) for n in (e["function_a"], e["function_b"])}
    assert names == {"main", "sym._triple", "sym._times_three"}


# ---------- bintopsy-strings.py ----------

def _blob(*parts):
    """Printable-free filler around each part so string runs are isolated."""
    out = bytearray(b"\x00\x01\x02" * 8)
    for p in parts:
        out += p + b"\x00\x01\x02" * 8
    return bytes(out)


def test_strings_iocs_raw_utf16_and_noise(repo_root, tmp_path):
    blob = _blob(
        b"http://evil-c2.panel.ru:8080/gate.php",
        "cmd.exe /c vssadmin delete shadows /all /quiet".encode("utf-16le"),
        b"HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        b"185.220.101.45", b"10.0.0.1", b"1.2.3",
        b"https://schemas.microsoft.com/foo", b"kernel32.dll", b"libSystem.B.dylib",
        b"1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2",      # valid base58check (genesis)
        b"1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN3",      # bad checksum
    )
    sample = tmp_path / "blob.bin"
    sample.write_bytes(blob)
    out = tmp_path / "iocs.json"
    stix = tmp_path / "iocs.stix.json"
    r = run(repo_root, "bintopsy-strings.py", str(sample), "--json", str(out), "--stix", str(stix))
    assert r.returncode == 0, r.stderr

    iocs = {(e["category"], e["value"]): e for e in load(out)["iocs"]}
    assert ("url", "http://evil-c2.panel.ru:8080/gate.php") in iocs
    assert ("domain", "evil-c2.panel.ru") not in iocs          # covered by the URL
    assert iocs[("command", "cmd.exe /c vssadmin delete shadows /all /quiet")]["sources"] == ["utf16"]
    assert ("registry", "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run") in iocs
    assert iocs[("ipv4", "185.220.101.45")]["attrs"] == {"private": False}
    assert iocs[("ipv4", "10.0.0.1")]["attrs"] == {"private": True}
    assert ("ipv4", "1.2.3") not in iocs
    assert ("bitcoin", "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2") in iocs
    assert ("bitcoin", "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN3") not in iocs
    assert not any(c == "domain" for c, _ in iocs)              # .dll / .dylib are not domains
    assert not any("schemas.microsoft.com" in v for _, v in iocs)

    bundle = load(stix)
    assert bundle["type"] == "bundle"
    patterns = {o["pattern"] for o in bundle["objects"]}
    assert "[url:value = 'http://evil-c2.panel.ru:8080/gate.php']" in patterns
    assert "[windows-registry-key:key = 'HKLM\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run']" in patterns
    assert all(o["type"] == "indicator" and o["spec_version"] == "2.1" for o in bundle["objects"])


def test_strings_xor_recovers_hidden_url_only(repo_root, tmp_path):
    hidden = b"https://hidden.darkc2.ru/panel/gate.php"
    blob = _blob(b"plain text only", bytes(b ^ 0x5A for b in hidden))
    sample = tmp_path / "x.bin"
    sample.write_bytes(blob)
    out = tmp_path / "iocs.json"
    r = run(repo_root, "bintopsy-strings.py", str(sample), "--xor", "--json", str(out))
    assert r.returncode == 0, r.stderr
    iocs = load(out)["iocs"]
    assert [(e["category"], e["value"], e["sources"]) for e in iocs] == \
        [("url", "https://hidden.darkc2.ru/panel/gate.php", ["xor:0x5a"])]


def test_strings_xor_respects_size_cap(repo_root, tmp_path):
    sample = tmp_path / "big.bin"
    sample.write_bytes(_blob(bytes(b ^ 0x11 for b in b"http://c2.example.net/x")))
    r = run(repo_root, "bintopsy-strings.py", str(sample), "--xor", "--xor-max-size", "10")
    assert r.returncode == 0, r.stderr
    assert "--xor skipped" in r.stderr
    assert "(no IoCs found)" in r.stdout


# ---------- bintopsy.htmlreport ----------

def test_html_report_escapes_sample_strings_and_lays_out_tactics(tmp_path):
    from bintopsy import htmlreport
    evil = '<script>alert(1)</script>'
    dissected = {"functions": [
        {"name": "fcn.inject", "address_hex": "0x401000", "size": 120, "entropy": 5.1,
         "structure": {"cc": 4, "nbbs": 6, "callees": ["sym.imp.VirtualAllocEx"]}}]}
    calls = {"functions": [{"name": "fcn.inject", "api_calls": [{"target": "x"}]}]}
    iocs = [{"category": "url", "value": f"http://c2.evil.ru/{evil}", "attrs": {},
             "sources": ["xor:0x5a"], "offsets": [1], "strings": [], "functions": ["fcn.inject"]}]
    findings = [{"function": "fcn.inject", "cc": 4, "buckets": {"INJECTION": 3},
                 "techniques": [{"id": "T1055.002", "name": "PE Injection", "evidence": ["VirtualAllocEx"]}]}]
    hits = {"T1055.002": {"name": "PE Injection", "functions": [("fcn.inject", ["VirtualAllocEx"])]},
            "T1486": {"name": "Data Encrypted for Impact", "functions": [("a", ["x"]), ("b", ["y"])]}}
    page = htmlreport.render(sample=f"bad{evil}.exe", out_dir=str(tmp_path), data=b"MZ" * 40, r2=None,
                             dissected=dissected, calls=calls, iocs=iocs, findings=findings, hits=hits,
                             artifacts=[("Call trace JSON", str(tmp_path / "calls.json"), "d"),
                                        ("CFG gallery", None, "Skipped")],
                             gallery=[{"name": "fcn.inject", "pdf": "cfg_fcn.inject.pdf"}])
    # Malware-controlled strings must never become markup.
    assert evil not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    # Kill-chain strip: each technique under its tactic, hottest one highlighted.
    assert "<b>Defense Evasion</b><a class='tech'" in page and "T1055.002 ×1" in page
    assert "<b>Impact</b><a class='tech hot'" in page and "T1486 ×2" in page
    assert "graphs/cfg_fcn.inject.pdf" in page
    assert "process injection, ransomware-like" in page
    assert "<td class='empty'>(skipped)</td>" in page
    assert "sha256" in page and "tlsh" in page
