"""
bintopsy-memory.py: rebuild import names for a process image whose import
directory is gone, from a Volatility-style module map + DLL exports.

Uses synthetic PE64 files (tests/pe_builder.py); needs radare2.
"""

import json
import os
import shutil
import subprocess
import sys

import pytest

from pe_builder import build_pe64_dump, build_pe64_dll

pytestmark = pytest.mark.skipif(shutil.which("r2") is None, reason="radare2 not installed")

K32_BASE, WS2_BASE = 0x7FF8A0000000, 0x7FF8B0000000
K32_EXPORTS = {"CreateFileW": 0x1234, "WriteFile": 0x1300}
WS2_EXPORTS = {"connect": 0x5678}


def run(repo_root, *args):
    cmd = [sys.executable, os.path.join(repo_root, "bintopsy-memory.py"), *args]
    return subprocess.run(cmd, capture_output=True, text=True, timeout=120,
                          env={**os.environ, "BINTOPSY_NO_COLOR": "1"})


@pytest.fixture
def case(tmp_path):
    dump = tmp_path / "pid.1234.dmp.exe"
    dump.write_bytes(build_pe64_dump([
        K32_BASE + K32_EXPORTS["CreateFileW"],
        WS2_BASE + WS2_EXPORTS["connect"],
        K32_BASE + 0x9999,                      # inside kernel32, not an export
        0x1122334455667788,                     # garbage, outside every module
    ]))
    # Volatility 3 `windows.dlllist -r json` shape.
    modules = tmp_path / "dlllist.json"
    modules.write_text(json.dumps([
        {"PID": 1234, "Process": "svchost.exe", "Base": K32_BASE, "Size": 0x100000,
         "Name": "KERNEL32.DLL", "Path": "C:\\Windows\\System32\\KERNEL32.DLL",
         "LoadTime": "N/A", "File output": "Disabled", "__children": []},
        {"PID": 1234, "Process": "svchost.exe", "Base": WS2_BASE, "Size": 0x80000,
         "Name": "WS2_32.dll", "Path": "C:\\Windows\\System32\\WS2_32.dll",
         "LoadTime": "N/A", "File output": "Disabled", "__children": []},
    ]))
    dlls = tmp_path / "dlls"
    dlls.mkdir()
    (dlls / "KERNEL32.DLL").write_bytes(build_pe64_dll("KERNEL32.dll", K32_EXPORTS))
    (dlls / f"pid.1234.WS2_32.dll.0x{WS2_BASE:x}.dmp").write_bytes(build_pe64_dll("WS2_32.dll", WS2_EXPORTS))
    return tmp_path, dump, modules, dlls


def test_resolves_iat_from_dll_dir_and_caches_exports(repo_root, case):
    tmp, dump, modules, dlls = case
    r = run(repo_root, str(dump), "--modules", str(modules), "--dll-dir", str(dlls),
            "--save-exports", str(tmp / "exports.json"), "--json", str(tmp / "res.json"),
            "--r2-script", str(tmp / "iat.r2"))
    assert r.returncode == 0, r.stderr

    exports = json.loads((tmp / "exports.json").read_text())
    assert exports == {"kernel32.dll": K32_EXPORTS, "ws2_32.dll": WS2_EXPORTS}

    resolved = json.loads((tmp / "res.json").read_text())["resolved"]
    by_addr = {h["addr"]: h for h in resolved}
    assert by_addr[0x140002000]["name"] == "CreateFileW" and by_addr[0x140002000]["module"] == "KERNEL32.DLL"
    assert by_addr[0x140002008]["name"] == "connect"
    assert by_addr[0x140002010] == {"addr": 0x140002010, "value": K32_BASE + 0x9999,
                                    "module": "KERNEL32.DLL", "name": None, "rva": 0x9999}
    assert 0x140002018 not in by_addr            # garbage pointer ignored

    script = (tmp / "iat.r2").read_text().splitlines()
    assert "f sym.imp.KERNEL32.DLL_CreateFileW @ 0x140002000" in script
    assert "f sym.imp.WS2_32.dll_connect @ 0x140002008" in script
    assert "f sym.imp.KERNEL32.DLL_unk_0x9999 @ 0x140002010" in script


def test_exports_cache_feeds_pipeline_call_tracer(repo_root, case):
    tmp, dump, modules, _ = case
    (tmp / "exports.json").write_text(json.dumps({"KERNEL32.DLL": K32_EXPORTS, "WS2_32.dll": WS2_EXPORTS}))
    out = tmp / "rep"
    r = run(repo_root, str(dump), "--modules", str(modules), "--exports", str(tmp / "exports.json"),
            "-o", str(out), "--no-graph-all", "--no-call-graph")
    assert r.returncode == 0, r.stderr

    calls = json.loads((out / "calls.json").read_text())
    entry = next(f for f in calls["functions"] if f["name"] == "entry0")
    assert [c["target"] for c in entry["api_calls"]] == [
        "sym.imp.KERNEL32.DLL_CreateFileW", "sym.imp.WS2_32.dll_connect",
        "sym.imp.KERNEL32.DLL_unk_0x9999"]
    # The garbage slot has no flag: it must stay an address, not inherit the
    # nearest import's name.
    assert [c["target"] for c in entry["internal_calls"]] == ["0x140002018"]
    # ...and the behaviour matrix sees FILES + NETWORK for the entry function.
    findings = json.loads((out / "behaviour.json").read_text())["findings"]
    buckets = next(f for f in findings if f["function"] == "entry0")["buckets"]
    assert buckets["FILES"] == 1 and buckets["NETWORK"] == 1
    assert (out / "iat_resolved.json").exists()
    assert "Resolved IAT" in (out / "index.html").read_text()


def test_module_map_without_exports_still_names_module(repo_root, case):
    tmp, dump, modules, _ = case
    r = run(repo_root, str(dump), "--modules", str(modules), "--json", str(tmp / "res.json"))
    assert r.returncode == 0, r.stderr
    assert "Neither --dll-dir nor --exports" in r.stderr
    resolved = json.loads((tmp / "res.json").read_text())["resolved"]
    assert {h["module"] for h in resolved} == {"KERNEL32.DLL", "WS2_32.dll"}
    assert all(h["name"] is None for h in resolved)
