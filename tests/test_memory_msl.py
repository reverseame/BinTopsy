"""
bintopsy-memory.py on a Memory Slice (.msl): module map and PE exports come
from the slice itself through radare2's msl plugins, no Volatility JSON or
DLL files needed.

Fixture: tests/fixtures/proc.msl (regenerate with tests/fixtures/make_proc_msl.py).
Needs radare2 with bin.msl / io.msl installed; skips otherwise.
"""

import json
import os
import shutil
import subprocess
import sys

import pytest

FIXTURE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "proc.msl")


def _msl_plugin_available():
    if shutil.which("r2") is None:
        return False
    out = subprocess.run(["r2", "-2", "-q", "-c", "iI~bintype", FIXTURE],
                         capture_output=True, text=True, timeout=30).stdout
    return "msl" in out


pytestmark = pytest.mark.skipif(not _msl_plugin_available(), reason="radare2 msl plugins not installed")


def run(repo_root, *args):
    cmd = [sys.executable, os.path.join(repo_root, "bintopsy-memory.py"), *args]
    return subprocess.run(cmd, capture_output=True, text=True, timeout=120,
                          env={**os.environ, "BINTOPSY_NO_COLOR": "1"})


def test_slice_resolves_iat_without_external_maps(repo_root, tmp_path):
    r = run(repo_root, FIXTURE, "--json", str(tmp_path / "res.json"))
    assert r.returncode == 0, r.stderr
    assert "sample image svchost.exe @ 0x140000000" in r.stderr
    res = json.loads((tmp_path / "res.json").read_text())
    assert {m["name"] for m in res["modules"]} == {"svchost.exe", "KERNEL32.dll", "WS2_32.dll"}
    by_addr = {h["addr"]: h for h in res["resolved"]}
    assert (by_addr[0x140002000]["module"], by_addr[0x140002000]["name"]) == ("KERNEL32.dll", "CreateFileW")
    assert (by_addr[0x140002008]["module"], by_addr[0x140002008]["name"]) == ("WS2_32.dll", "connect")
    assert by_addr[0x140002010]["name"] is None and by_addr[0x140002010]["rva"] == 0x9999
    # The image's own ImageBase field points into itself: not an import.
    assert all(h["module"] != "svchost.exe" for h in res["resolved"])


def test_slice_pipeline_carves_image_and_names_calls(repo_root, tmp_path):
    out = tmp_path / "rep"
    r = run(repo_root, FIXTURE, "-o", str(out), "--no-graph-all", "--no-call-graph")
    assert r.returncode == 0, r.stderr

    calls = json.loads((out / "calls.json").read_text())
    entry = next(f for f in calls["functions"] if f["name"] == "entry0")
    assert [c["target"] for c in entry["api_calls"]] == [
        "sym.imp.KERNEL32.dll_CreateFileW", "sym.imp.WS2_32.dll_connect",
        "sym.imp.KERNEL32.dll_unk_0x9999"]
    buckets = next(f for f in json.loads((out / "behaviour.json").read_text())["findings"]
                   if f["function"] == "entry0")["buckets"]
    assert buckets == {"FILES": 1, "NETWORK": 1, "OTHER": 1}

    # Hashes / strings / entropy ran on the carved image, not the whole slice.
    image = out / "image.bin"
    assert image.stat().st_size == 3 * 4096
    assert image.read_bytes()[:2] == b"MZ"
    iocs = json.loads((out / "iocs.json").read_text())
    assert iocs["size"] == 3 * 4096
    page = (out / "index.html").read_text()
    assert "Image base</td><td class='mono'>0x140000000" in page
    assert "Carved image" in page


def test_modules_flag_is_required_for_non_slice_input(repo_root, tmp_path):
    plain = tmp_path / "x.bin"
    plain.write_bytes(b"\x90" * 64)
    r = run(repo_root, str(plain))
    assert r.returncode == 1
    assert "--modules is required" in r.stderr


def test_slice_pipeline_merges_memslicer_behavior_graph(repo_root, tmp_path):
    """proc.behavior.json is real `memslicer-behavior --stublib` output for proc.msl."""
    out = tmp_path / "rep"
    graph = os.path.join(os.path.dirname(FIXTURE), "proc.behavior.json")
    r = run(repo_root, FIXTURE, "-o", str(out), "--no-graph-all", "--no-call-graph", "--behavior", graph)
    assert r.returncode == 0, r.stderr
    entry = next(f for f in json.loads((out / "behaviour.json").read_text())["findings"]
                 if f["function"] == "entry0")
    # The `invoke` link from block 0x140001000 attributes the emulated call to entry0.
    assert entry["emulated_calls"] == ["CreateFileW"]
    assert "emulated calls: CreateFileW" in (out / "behaviour.txt").read_text()
