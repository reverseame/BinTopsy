# -*- coding: utf-8 -*-
"""
Append BinTopsy findings to a Memory Slice (.msl) as an extension segment
(Memory Slice Specification 1.1.2, Section 4.6), and read them back.

An extension segment is appended after the capture segment (or after the
last verified extension segment) and never touches the evidence: it is one
Analysis Findings block (0x1B70, spec Section 5.12) followed by an
End-of-Extension block (0x0FFE) that seals it with a segment hash. The
PrevHash chain continues from the last block already in the file.

Analysis Findings payload (Table 19h): JsonLen (4), SchemaLen (2),
Reserved (2), Schema (UTF-8, NUL, pad8), Json (UTF-8 object, pad8).
BinTopsy writes schema `bintopsy-findings/1`; the reader returns any
schema it finds.

Only hashing is needed: BLAKE3 slices need the `blake3` package
(`pip install bintopsy[msl]`); SHA-256 / SHA-512/256 slices use hashlib.
Encrypted slices are refused (extension segments would have to lie inside
the AEAD ciphertext).
"""

import hashlib
import json
import os
import struct
import time
import uuid

FILE_MAGIC = b"MEMSLICE"
BLOCK_MAGIC = b"MSLC"
HEADER_SIZE = 64                 # unencrypted file header
BLOCK_HEADER_SIZE = 80
BLOCK_HEADER_FMT = "<4sHHIHH16s16s32s"
FLAG_ENCRYPTED = 1 << 1          # file header Flags bit 1 (Imported is bit 0)
HASH_ALGO_OFFSET = 0x3D

BT_END_OF_CAPTURE = 0x0FFF
BT_END_OF_EXTENSION = 0x0FFE
BT_ANALYSIS_FINDINGS = 0x1B70    # spec 1.1.2, Section 5.12

SCHEMA = "bintopsy-findings/1"
PRODUCER = "bintopsy/{version}"


def encode_findings_payload(findings, schema=SCHEMA):
    schema_b = schema.encode("utf-8") + b"\0"
    json_b = json.dumps(findings, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return struct.pack("<IHH", len(json_b), len(schema_b), 0) + _pad8(schema_b) + _pad8(json_b)


def decode_findings_payload(payload):
    """(schema, findings_or_None) from an Analysis Findings payload."""
    json_len, schema_len = struct.unpack_from("<IH", payload, 0)
    schema_end = 8 + schema_len
    schema = payload[8:schema_end].rstrip(b"\0").decode("utf-8", "replace")
    json_start = 8 + len(_pad8(payload[8:schema_end]))
    try:
        findings = json.loads(payload[json_start:json_start + json_len].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        findings = None
    return schema, findings


def _hasher(algo):
    if algo == 0x00:
        try:
            import blake3
        except ImportError as e:
            raise RuntimeError("this slice chains with BLAKE3; install `blake3` "
                               "(pip install bintopsy[msl])") from e
        return blake3.blake3()
    if algo == 0x01:
        return hashlib.sha256()
    if algo == 0x02:
        return hashlib.new("sha512_256")
    raise RuntimeError(f"unsupported HashAlgo 0x{algo:02x}")


def _digest(algo, *chunks):
    h = _hasher(algo)
    for c in chunks:
        h.update(c)
    return h.digest()


def _pad8(data):
    return data + b"\0" * (-len(data) % 8)


def _block(block_type, payload, prev_hash, block_uuid=None):
    payload = _pad8(payload)
    hdr = struct.pack(BLOCK_HEADER_FMT, BLOCK_MAGIC, block_type, 0, BLOCK_HEADER_SIZE + len(payload),
                      1, 0, (block_uuid or uuid.uuid4()).bytes, bytes(16), prev_hash)
    return hdr + payload


def _read_header(f):
    f.seek(0)
    head = f.read(HEADER_SIZE)
    if len(head) < HEADER_SIZE or head[:8] != FILE_MAGIC:
        raise ValueError("not a Memory Slice (bad magic)")
    flags = struct.unpack_from("<I", head, 0x0C)[0]
    if flags & FLAG_ENCRYPTED:
        raise ValueError("encrypted slice: extension segments must be sealed inside the "
                         "AEAD container; not supported")
    return head, head[HASH_ALGO_OFFSET]


def walk_blocks(path):
    """
    (hash_algo, header_bytes, blocks) where blocks is a list of
    (offset, block_type, raw_bytes, payload) for every block in file order.
    Raises ValueError on framing errors or trailing garbage.
    """
    with open(path, "rb") as f:
        head, algo = _read_header(f)
        blocks = []
        off = HEADER_SIZE
        f.seek(off)
        while True:
            hdr = f.read(BLOCK_HEADER_SIZE)
            if not hdr:
                break
            if len(hdr) < BLOCK_HEADER_SIZE or hdr[:4] != BLOCK_MAGIC:
                raise ValueError(f"trailing data / bad block magic at offset {off:#x}")
            length = struct.unpack_from("<I", hdr, 0x08)[0]
            if length < BLOCK_HEADER_SIZE:
                raise ValueError(f"bad block length at offset {off:#x}")
            payload = f.read(length - BLOCK_HEADER_SIZE)
            if len(payload) != length - BLOCK_HEADER_SIZE:
                raise ValueError(f"truncated block at offset {off:#x}")
            blocks.append((off, struct.unpack_from("<H", hdr, 4)[0], hdr + payload, payload))
            off += length
    return algo, head, blocks


def append_findings(path, findings, producer=None, schema=SCHEMA):
    """
    Append one extension segment [Analysis Findings block, End-of-Extension]
    carrying `findings` (JSON-serialisable dict) under `schema`.
    Returns (segment_offset, block_uuid).
    """
    from . import __version__
    producer = producer or PRODUCER.format(version=__version__)
    algo, head, blocks = walk_blocks(path)
    if not blocks:
        raise ValueError("slice has no blocks")
    if blocks[-1][1] not in (BT_END_OF_CAPTURE, BT_END_OF_EXTENSION):
        raise ValueError(f"last block is type 0x{blocks[-1][1]:04x}, not End-of-Capture / "
                         "End-of-Extension; refusing to append after an unterminated segment")

    prev_hash = _digest(algo, blocks[-1][2])
    block_uuid = uuid.uuid4()
    findings_block = _block(BT_ANALYSIS_FINDINGS, encode_findings_payload(findings, schema),
                            prev_hash, block_uuid)

    producer_b = producer.encode("utf-8") + b"\0"
    eoe_payload = (_digest(algo, findings_block)                     # SegmentHash
                   + struct.pack("<QII", time.time_ns(), 2, 0)      # WrittenAt, BlockCount, Reserved
                   + struct.pack("<H6s", len(producer_b), bytes(6))  # ProducerLen, Reserved2
                   + _pad8(producer_b))
    eoe_block = _block(BT_END_OF_EXTENSION, eoe_payload, _digest(algo, findings_block))

    with open(path, "ab") as f:
        segment_offset = f.tell()
        f.write(findings_block)
        f.write(eoe_block)
    return segment_offset, block_uuid


def read_findings(path, verify=True):
    """
    [{offset, uuid, producer, written_at, findings, verified}] for every
    BinTopsy Findings block found in extension segments. With `verify`, the
    PrevHash chain and each segment's SegmentHash / BlockCount are checked
    and `verified` reports the result; an unverified segment's findings are
    still returned so the caller can decide.
    """
    algo, head, blocks = walk_blocks(path)
    out = []
    try:
        expected_prev = _digest(algo, head) if verify else None
    except RuntimeError:
        verify, expected_prev = False, None
    chain_ok = True
    in_extensions = False
    segment_blocks = []
    pending = []
    for off, btype, raw, payload in blocks:
        if verify:
            prev = struct.unpack_from("<32s", raw, 0x30)[0]
            if prev != expected_prev:
                chain_ok = False
            expected_prev = _digest(algo, raw)
        if btype == BT_END_OF_CAPTURE:
            in_extensions, segment_blocks, pending = True, [], []
            continue
        if not in_extensions:
            continue
        segment_blocks.append(raw)
        if btype == BT_ANALYSIS_FINDINGS:
            schema, findings = decode_findings_payload(payload)
            pending.append({"offset": off, "uuid": str(uuid.UUID(bytes=raw[0x10:0x20])),
                            "schema": schema, "findings": findings})
        elif btype == BT_END_OF_EXTENSION:
            seg_hash, written_at, count = struct.unpack_from("<32sQI", payload, 0)
            plen = struct.unpack_from("<H", payload, 0x30)[0]
            producer = payload[0x38:0x38 + plen].rstrip(b"\0").decode("utf-8", "replace") if plen else ""
            seg_ok = True
            if verify:
                seg_ok = (seg_hash == _digest(algo, *segment_blocks[:-1])
                          and count == len(segment_blocks) and chain_ok)
            for p in pending:
                p.update({"producer": producer, "written_at": written_at, "verified": seg_ok})
                out.append(p)
            segment_blocks, pending = [], []
    return out
