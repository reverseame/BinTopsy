"""
bintopsy.mslext: findings appended to a Memory Slice as an extension
segment (spec 4.6) — chain continuity, segment hash, tamper detection,
refusal on unterminated input. Pure Python; BLAKE3 slices need `blake3`.
"""

import json
import os
import shutil
import struct
import subprocess
import sys

import pytest

from bintopsy import mslext

FIXTURE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "proc.msl")
pytest.importorskip("blake3")


@pytest.fixture
def slice_copy(tmp_path):
    dst = tmp_path / "proc.msl"
    shutil.copy(FIXTURE, dst)
    return dst


def test_append_and_read_back_two_segments(slice_copy):
    before = slice_copy.stat().st_size
    off1, uuid1 = mslext.append_findings(str(slice_copy), {"techniques": [{"id": "T1055.002"}]})
    off2, _ = mslext.append_findings(str(slice_copy), {"second": True}, producer="test/0")
    assert off1 == before                      # appended, capture untouched
    assert slice_copy.read_bytes()[:before] == open(FIXTURE, "rb").read()

    segs = mslext.read_findings(str(slice_copy))
    assert [s["verified"] for s in segs] == [True, True]
    assert segs[0]["findings"] == {"techniques": [{"id": "T1055.002"}]}
    assert segs[0]["uuid"] == str(uuid1) and segs[0]["producer"].startswith("bintopsy/")
    assert segs[1]["producer"] == "test/0" and segs[1]["offset"] == off2

    # Spec layout: findings block then End-of-Extension with BlockCount 2.
    algo, head, blocks = mslext.walk_blocks(str(slice_copy))
    types = [t for _, t, _, _ in blocks]
    assert types[-4:] == [mslext.BT_ANALYSIS_FINDINGS, mslext.BT_END_OF_EXTENSION] * 2
    # Payload preamble (spec Table 19h): JsonLen, SchemaLen, Reserved, Schema, Json.
    payload = blocks[-4][3]
    json_len, schema_len, reserved = struct.unpack_from("<IHH", payload, 0)
    assert reserved == 0 and payload[8:8 + schema_len] == b"bintopsy-findings/1\0"
    assert json.loads(payload[8 + 24:8 + 24 + json_len]) == {"techniques": [{"id": "T1055.002"}]}
    assert segs[0]["schema"] == "bintopsy-findings/1"
    eoe_payload = blocks[-1][3]
    assert struct.unpack_from("<I", eoe_payload, 0x28)[0] == 2
    # PrevHash chain: first appended block hashes the End-of-Capture block.
    eoc = next(raw for _, t, raw, _ in blocks if t == mslext.BT_END_OF_CAPTURE)
    assert blocks[-4][2][0x30:0x50] == mslext._digest(algo, eoc)


def test_tampered_payload_is_reported_unverified(slice_copy):
    off, _ = mslext.append_findings(str(slice_copy), {"a": 1})
    data = bytearray(slice_copy.read_bytes())
    data[off + mslext.BLOCK_HEADER_SIZE + 8 + 24 + 2] ^= 0x01   # flip a byte inside the JSON
    slice_copy.write_bytes(bytes(data))
    segs = mslext.read_findings(str(slice_copy))
    assert len(segs) == 1 and segs[0]["verified"] is False


def test_refuses_unterminated_segment_and_encrypted(slice_copy, tmp_path):
    mslext.append_findings(str(slice_copy), {"a": 1})
    data = slice_copy.read_bytes()
    # Drop the End-of-Extension block: the last segment is now unterminated.
    _, _, blocks = mslext.walk_blocks(str(slice_copy))
    cut = tmp_path / "cut.msl"
    cut.write_bytes(data[:blocks[-1][0]])
    with pytest.raises(ValueError, match="unterminated"):
        mslext.append_findings(str(cut), {"b": 2})
    # Encrypted flag set in the file header.
    enc = bytearray(data)
    struct.pack_into("<I", enc, 0x0C, struct.unpack_from("<I", enc, 0x0C)[0] | mslext.FLAG_ENCRYPTED)
    encp = tmp_path / "enc.msl"
    encp.write_bytes(bytes(enc))
    with pytest.raises(ValueError, match="encrypted"):
        mslext.append_findings(str(encp), {"b": 2})


@pytest.mark.skipif(shutil.which("r2") is None, reason="radare2 not installed")
def test_cli_write_and_list_findings(repo_root, slice_copy, tmp_path):
    env = {**os.environ, "BINTOPSY_NO_COLOR": "1"}
    probe = subprocess.run(["r2", "-2", "-q", "-c", "iI~bintype", str(slice_copy)],
                           capture_output=True, text=True).stdout
    if "msl" not in probe:
        pytest.skip("radare2 msl plugins not installed")
    out = tmp_path / "rep"
    r = subprocess.run([sys.executable, os.path.join(repo_root, "bintopsy-memory.py"), str(slice_copy),
                        "-o", str(out), "--no-graph-all", "--no-call-graph", "--write-findings"],
                       capture_output=True, text=True, env=env)
    assert r.returncode == 0, r.stderr
    assert "Findings segment appended" in r.stderr
    segs = mslext.read_findings(str(slice_copy))
    assert len(segs) == 1 and segs[0]["verified"]
    payload = segs[0]["findings"]
    assert payload["image_base"] == 0x140000000
    assert {h["name"] for h in payload["iat"]} == {"CreateFileW", "connect", None}
    assert payload["report"].endswith("index.html")

    r = subprocess.run([sys.executable, os.path.join(repo_root, "bintopsy-memory.py"), str(slice_copy),
                        "--list-findings"], capture_output=True, text=True, env=env)
    assert r.returncode == 0, r.stderr
    assert "[verified]" in r.stdout and "iat=3" in r.stdout
    # The slice still opens in radare2 and the r2-visible content is unchanged.
    after = subprocess.run(["r2", "-2", "-q", "-c", "is~FUNC", str(slice_copy)],
                           capture_output=True, text=True).stdout
    assert "CreateFileW" in after and "connect" in after
