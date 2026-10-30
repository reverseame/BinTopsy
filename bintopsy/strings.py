#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
------------------------------------------------------------------------------
Script Name:   bintopsy-strings.py
Description:   Extracts printable strings from a binary and classifies the
               ones that are indicators of compromise (IoCs):

                 url, ipv4, domain, email, win_path, unix_path, registry,
                 pipe_mutex, user_agent, command, bitcoin

               Sources, in increasing cost:
                 - ASCII and UTF-16LE runs in the raw file (always).
                 - Single-byte XOR brute force (`--xor`): the file is
                   XORed with every key 1..255 and only IoC matches are
                   kept, so a decoded C2 URL surfaces without the noise of
                   255 copies of every string.
                 - radare2 (`--r2`): stack strings built from x86/x64
                   `mov [mem], imm` sequences, plus for every IoC the
                   function(s) referencing it (one pointer hop followed),
                   which is the evidence an ATT&CK mapping needs.

               Output: human-readable report on stdout, `--json` for the
               full inventory, `--stix` for a STIX 2.1 bundle of Indicator
               objects ready for MISP / OpenCTI.

Author:        Ricardo J. Rodríguez
Created:       2026-10-29
Version:       1.0

Requirements:  Standard Python 3. Optional: r2pipe + radare2 for --r2.
------------------------------------------------------------------------------
"""

import argparse
import datetime
import hashlib
import ipaddress
import json
import os
import re
import sys
import uuid

from .common import log, warn, die, open_r2, r2_addr, BOLD, CYAN, YELLOW, RESET

# --- Raw string scanning -----------------------------------------------------

ASCII_RUN = rb"[\x20-\x7e]{%d,}"
UTF16_RUN = rb"(?:[\x20-\x7e]\x00){%d,}"

# --- IoC classification ------------------------------------------------------

# Conservative TLD list: anything.else looks like a filename (foo.dll) far
# more often than a domain in a binary.
_TLDS = (
    "com|net|org|info|biz|io|ru|cn|de|uk|fr|it|nl|es|br|in|jp|kr|au|ca|ch|se|"
    "no|fi|dk|pl|cz|at|be|ua|tk|top|xyz|site|online|club|pw|cc|tv|me|co|us|eu|"
    "gov|edu|mil|onion|bit|su|ws|ir|kz|by|vn|id|tr|za|mx|ar|cl|pro|link|click"
)

IOC_PATTERNS = {
    # No leading \b: XOR-decoded strings are often glued to key-coloured padding.
    "url": re.compile(r"(?:https?|ftps?|wss?|tcp|smb)://[^\s\"'<>\\]{4,}", re.I),
    "ipv4": re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?(?![\d.])"),
    "email": re.compile(r"\b[a-z0-9._%%+-]+@(?:[a-z0-9-]+\.)+(?:%s)\b" % _TLDS, re.I),
    "domain": re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:%s)\b(?![.\w-])" % _TLDS, re.I),
    "win_path": re.compile(r"(?:[A-Za-z]:|%[A-Za-z_]+%|\\\\[^\\\s]+)\\(?:[^\\/:*?\"<>|\r\n]+\\)*[^\\/:*?\"<>|\r\n]*"),
    "unix_path": re.compile(r"(?<![\w/])/(?:etc|usr|bin|sbin|tmp|var|home|root|opt|proc|dev|"
                            r"Library|Users|private|System|Applications|data)/[^\s\"'`:;|<>]+"),
    "registry": re.compile(r"\b(?:HKEY_[A-Z_]+|HKLM|HKCU|HKCR|HKU|HKCC)\\[^\s\"'<>]+"),
    "pipe_mutex": re.compile(r"(?:\\\\\.\\pipe\\|\\\\\.\\|Global\\|Local\\|Session\\\d+\\)[^\s\"'\\]+"),
    "user_agent": re.compile(r"Mozilla/\d\.\d[^\r\n\"']{5,}"),
    "command": re.compile(
        r"(?:cmd(?:\.exe)?\s+/[ck]\s+[^\r\n\"]+|powershell(?:\.exe)?\s+[^\r\n\"]+|"
        r"(?:vssadmin|wmic|schtasks|bcdedit|wbadmin|netsh|reg|sc|taskkill|rundll32|regsvr32|"
        r"certutil|bitsadmin|mshta|wevtutil|icacls|cipher)(?:\.exe)?\s+[a-z/\-][^\r\n\"]{3,}|"
        r"/bin/(?:ba|z|da)?sh\s+-c\s+[^\r\n\"]+|(?:crontab|launchctl|systemctl|chmod\s+\+x|"
        r"nohup|curl\s+-|wget\s+-|base64\s+-d)\s+[^\r\n\"]+)", re.I),
    "bitcoin": re.compile(r"\b(?:[13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[qp][a-z0-9]{38,58})\b"),
}

# Substrings that make a candidate boring (version strings, schema URLs,
# OS internals) — dropped unless --keep-noise.
NOISE = (
    "schemas.microsoft.com", "w3.org", "openssl.org", "apple.com", "microsoft.com/",
    "gnu.org", "python.org", "github.com/", "example.com", "localhost",
    "C:\\Windows\\System32\\", "/usr/lib/", "/usr/include/", "/System/Library/",
    "/Library/Developer/", "/private/var/db/",
)


def _b58check(addr):
    """Base58Check validation for legacy BTC addresses; False on any garbage."""
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    n = 0
    for ch in addr:
        n = n * 58 + alphabet.index(ch)
    try:
        raw = n.to_bytes(25, "big")
    except OverflowError:
        return False
    return hashlib.sha256(hashlib.sha256(raw[:-4]).digest()).digest()[:4] == raw[-4:]


def _plausible(value):
    """Reject decoder artefacts: one character making up >40% of the value."""
    return max(value.count(c) for c in set(value)) <= 0.4 * len(value)


def classify(text, categories=None):
    """[(category, value, attrs)] for every IoC found inside `text`."""
    found = []
    for cat, rx in IOC_PATTERNS.items():
        if categories and cat not in categories:
            continue
        for m in rx.finditer(text):
            value = m.group(0).rstrip(".,;)")
            if not _plausible(value):
                continue
            attrs = {}
            if cat == "ipv4":
                host = value.split(":")[0]
                try:
                    ip = ipaddress.ip_address(host)
                except ValueError:
                    continue
                if host in ("0.0.0.0", "255.255.255.255") or ip.is_multicast:
                    continue
                attrs["private"] = ip.is_private or ip.is_loopback
            elif cat == "domain":
                # Already covered by a URL / email in the same string.
                if any(value.lower() in v.lower() for c, v, _ in found if c in ("url", "email")):
                    continue
            elif cat == "bitcoin":
                if value.startswith(("1", "3")) and not _b58check(value):
                    continue
            elif cat in ("win_path", "unix_path") and len(value) < 6:
                continue
            found.append((cat, value, attrs))
    return found


def is_noise(value):
    return any(n.lower() in value.lower() for n in NOISE)


# --- Sources ----------------------------------------------------------------

def scan_raw(data, min_len):
    """Yield (offset, text, encoding) for ASCII and UTF-16LE runs."""
    for m in re.finditer(ASCII_RUN % min_len, data):
        yield m.start(), m.group(0).decode("ascii"), "ascii"
    for m in re.finditer(UTF16_RUN % min_len, data):
        yield m.start(), m.group(0).decode("utf-16le"), "utf16"


# Under XOR, path-like patterns (\\X\Y, /tmp/x) match random bytes far too
# often; only structured indicators are worth brute-forcing.
XOR_CATEGORIES = ("url", "ipv4", "email", "domain", "registry", "user_agent", "command")


def scan_xor(data, min_len, max_size):
    """
    Yield (offset, text, 'xor:0xKK') for IoC-bearing strings under every
    single-byte XOR key. Only strings that classify as IoC are returned.
    """
    if max_size and len(data) > max_size:
        warn(f"--xor skipped: file is {len(data)} bytes > --xor-max-size {max_size}")
        return
    for key in range(1, 256):
        table = bytes(i ^ key for i in range(256))
        decoded = data.translate(table)
        # A NUL in the original decodes to chr(key): that is the string
        # terminator, so split on it or padding glues onto every hit.
        sentinel = chr(key) if 0x20 <= key <= 0x7e else None
        for off, text, enc in scan_raw(decoded, min_len):
            pieces = text.split(sentinel) if sentinel else [text]
            pos = off
            for piece in pieces:
                if len(piece) >= min_len and classify(piece, XOR_CATEGORIES):
                    yield pos, piece, f"xor:0x{key:02x}" + ("" if enc == "ascii" else "/utf16")
                pos += (len(piece) + 1) * (1 if enc == "ascii" else 2)


_MOV_IMM = re.compile(r"^mov\s+(byte|word|dword|qword)\s+\[[^\]]+\],\s*(0x[0-9a-f]+|\d+)$", re.I)
_WIDTH = {"byte": 1, "word": 2, "dword": 4, "qword": 8}


def scan_stack_strings(r2, min_len):
    """
    Yield (vaddr, text, 'stack:<fcn>') for runs of consecutive
    `mov [mem], imm` whose immediates spell printable ASCII (x86/x64 only).
    """
    for f in r2.cmdj("aflj") or []:
        ops = (r2.cmdj(f"pdfj @ {r2_addr(f)}") or {}).get("ops") or []
        buf, start = bytearray(), None
        for op in ops:
            # `opcode` is the raw form; `disasm` may have immediates replaced
            # by flag names (0x68 -> mach0_segment64_1).
            m = _MOV_IMM.match(op.get("opcode", ""))
            chunk = None
            if m:
                width = _WIDTH[m.group(1).lower()]
                try:
                    chunk = int(m.group(2), 0).to_bytes(width, "little")
                except OverflowError:
                    chunk = None
            if chunk is not None and all(0x20 <= b <= 0x7e or b == 0 for b in chunk):
                if start is None:
                    start = r2_addr(op)
                buf += chunk
                continue
            if len(buf.rstrip(b"\0")) >= min_len:
                yield start, buf.rstrip(b"\0").decode("ascii", "replace"), f"stack:{f.get('name')}"
            buf, start = bytearray(), None
        if len(buf.rstrip(b"\0")) >= min_len:
            yield start, buf.rstrip(b"\0").decode("ascii", "replace"), f"stack:{f.get('name')}"


def paddr_to_vaddr(r2):
    sections = [s for s in (r2.cmdj("iSj") or []) if s.get("size")]

    def convert(paddr):
        for s in sections:
            if s["paddr"] <= paddr < s["paddr"] + s["size"]:
                return s["vaddr"] + (paddr - s["paddr"])
        return None
    return convert


def referencing_functions(r2, vaddr):
    """Functions that reference `vaddr`, following one data-pointer hop."""
    names = set()
    for x in r2.cmdj(f"axtj @ {vaddr}") or []:
        if x.get("fcn_name"):
            names.add(x["fcn_name"])
        elif x.get("name") and not x["name"].startswith("aav."):
            for y in r2.cmdj(f"axtj @ {x['from']}") or []:
                if y.get("fcn_name"):
                    names.add(y["fcn_name"])
    return sorted(names)


# --- Output -----------------------------------------------------------------

STIX_PATTERNS = {
    "url": "[url:value = '{v}']",
    "ipv4": "[ipv4-addr:value = '{v}']",
    "domain": "[domain-name:value = '{v}']",
    "email": "[email-addr:value = '{v}']",
    "win_path": "[file:name = '{v}']",
    "unix_path": "[file:name = '{v}']",
    "registry": "[windows-registry-key:key = '{v}']",
    "pipe_mutex": "[mutex:name = '{v}']",
    "user_agent": "[network-traffic:extensions.'http-request-ext'.request_header.'User-Agent' = '{v}']",
    "bitcoin": "[x-bintopsy-crypto-wallet:address = '{v}']",
    "command": "[process:command_line = '{v}']",
}


def stix_bundle(sample, sha256, iocs):
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    ns = uuid.UUID("5b9d7a3c-1c1e-4cc1-9b86-0b1a70b50000")   # fixed: stable indicator IDs per sample
    objects = []
    for ioc in iocs:
        v = ioc["value"].replace("\\", "\\\\").replace("'", "\\'")
        pattern = STIX_PATTERNS[ioc["category"]].format(v=v)
        objects.append({
            "type": "indicator",
            "spec_version": "2.1",
            "id": "indicator--" + str(uuid.uuid5(ns, f"{sha256}|{ioc['category']}|{ioc['value']}")),
            "created": now, "modified": now,
            "name": f"{ioc['category']}: {ioc['value'][:80]}",
            "description": f"Extracted from {sample} (sha256 {sha256}) via {', '.join(ioc['sources'])}"
                           + (f"; referenced by {', '.join(ioc['functions'])}" if ioc.get("functions") else ""),
            "indicator_types": ["malicious-activity"],
            "pattern": pattern,
            "pattern_type": "stix",
            "valid_from": now,
            "labels": [ioc["category"]] + [s.split(":")[0] for s in ioc["sources"]],
        })
    return {"type": "bundle", "id": "bundle--" + str(uuid.uuid4()), "objects": objects}


def extract(data, min_len=6, xor=False, xor_max_size=16 * 1024 * 1024, r2=None, keep_noise=False,
            vaddr_of=None):
    """
    (iocs, strings) for a file's bytes. `r2` is an optional analysed session
    on the same file: adds x86 stack strings and the referencing function(s)
    of every IoC. `vaddr_of(offset)` maps an offset in `data` to a virtual
    address (default: through the session's sections); pass it when `data`
    is not the file r2 opened (e.g. an image carved from a memory slice).
    Each IoC: {category, value, attrs, sources, offsets, strings, functions?};
    each string: (offset, text, source).
    """
    strings = list(scan_raw(data, min_len))
    log(f"Raw strings: {len(strings)} (ascii + utf16)")
    if xor:
        before = len(strings)
        strings += list(scan_xor(data, min_len, xor_max_size))
        log(f"XOR brute force: {len(strings) - before} IoC-bearing decoded strings")
    if r2 is not None:
        before = len(strings)
        strings += list(scan_stack_strings(r2, min_len))
        log(f"Stack strings: {len(strings) - before}")

    # Deduplicate IoCs by (category, value); keep every source/offset.
    iocs = {}
    for off, text, source in strings:
        for cat, value, attrs in classify(text, XOR_CATEGORIES if source.startswith("xor") else None):
            if not keep_noise and is_noise(value):
                continue
            entry = iocs.setdefault((cat, value), {
                "category": cat, "value": value, "attrs": attrs,
                "sources": [], "offsets": [], "strings": [],
            })
            src = source.split(":")[0] if source.startswith("stack") else source
            if src not in entry["sources"]:
                entry["sources"].append(src)
            if off not in entry["offsets"]:
                entry["offsets"].append(off)
            if text not in entry["strings"] and len(entry["strings"]) < 3:
                entry["strings"].append(text)
            if source.startswith("stack:"):
                entry.setdefault("functions", []).append(source.split(":", 1)[1])

    if r2 is not None and iocs:
        to_vaddr = vaddr_of or paddr_to_vaddr(r2)
        for entry in iocs.values():
            funcs = set(entry.get("functions", []))
            # Raw-file offsets map through sections; XOR/stack hits don't.
            if "ascii" in entry["sources"] or "utf16" in entry["sources"]:
                for off in entry["offsets"]:
                    vaddr = to_vaddr(off)
                    if vaddr is not None:
                        funcs.update(referencing_functions(r2, vaddr))
            if funcs:
                entry["functions"] = sorted(funcs)

    return sorted(iocs.values(), key=lambda e: (e["category"], e["value"])), strings


def print_report(sample, iocs, strings=None, out=sys.stdout):
    """Human-readable IoC report; `strings` (if given) dumps every string too."""
    print(f"\n{BOLD}=== BinTopsy strings/IoCs: {sample} ==={RESET}", file=out)
    by_cat = {}
    for e in iocs:
        by_cat.setdefault(e["category"], []).append(e)
    if not iocs:
        print("  (no IoCs found)", file=out)
    for cat, entries in by_cat.items():
        print(f"\n{CYAN}--- {cat} ({len(entries)}) ---{RESET}", file=out)
        for e in entries:
            tags = []
            if e["attrs"].get("private"):
                tags.append("private/loopback")
            tags += [s for s in e["sources"] if s not in ("ascii", "utf16")]
            if e.get("functions"):
                tags.append("in " + ", ".join(e["functions"][:3]))
            suffix = f"  {YELLOW}[{'; '.join(tags)}]{RESET}" if tags else ""
            print(f"  {e['value']}{suffix}", file=out)

    if strings is not None:
        print(f"\n{CYAN}--- all strings ({len(strings)}) ---{RESET}", file=out)
        for off, text, source in strings:
            print(f"  {off:#010x} {source:<10} {text}", file=out)


def write_outputs(sample, sha256, iocs, strings, json_out=None, stix_out=None, meta=None):
    if json_out:
        with open(json_out, "w") as f:
            json.dump({
                "sample": sample, "sha256": sha256, **(meta or {}),
                "iocs": iocs,
                "strings": [{"offset": off, "source": src, "text": text} for off, text, src in strings]
                if strings is not None else None,
            }, f, indent=2)
        log(f"JSON written to {json_out}")
    if stix_out:
        with open(stix_out, "w") as f:
            json.dump(stix_bundle(sample, sha256, iocs), f, indent=2)
        log(f"STIX 2.1 bundle ({len(iocs)} indicators) written to {stix_out}")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Strings + IoC extraction for a binary.")
    parser.add_argument("binary")
    parser.add_argument("-n", "--min-len", type=int, default=6, help="Minimum string length (default 6).")
    parser.add_argument("--xor", action="store_true", help="Brute-force single-byte XOR for hidden IoCs.")
    parser.add_argument("--xor-max-size", type=int, default=16 * 1024 * 1024,
                        help="Skip --xor above this many bytes (default 16 MiB; 0 = no limit).")
    parser.add_argument("--r2", action="store_true",
                        help="Use radare2: stack strings (x86) + referencing function per IoC.")
    parser.add_argument("--all-strings", action="store_true",
                        help="Print every string, not just IoCs (stdout gets big).")
    parser.add_argument("--keep-noise", action="store_true",
                        help="Keep schema/vendor URLs and OS paths normally filtered out.")
    parser.add_argument("--json", dest="json_out", metavar="FILE", help="Full inventory as JSON.")
    parser.add_argument("--stix", dest="stix_out", metavar="FILE", help="STIX 2.1 bundle of indicators.")
    args = parser.parse_args(argv)

    try:
        with open(args.binary, "rb") as f:
            data = f.read()
    except OSError as e:
        die(f"Cannot read {args.binary}: {e}")
    sha256 = hashlib.sha256(data).hexdigest()
    sample = os.path.basename(args.binary)
    log(f"{sample}: {len(data)} bytes, sha256 {sha256}")

    r2 = None
    if args.r2:
        try:
            r2 = open_r2(args.binary)
        except Exception as e:  # r2pipe raises plain Exception on a missing binary
            die(f"--r2 requested but radare2 could not be opened: {e}")

    iocs, strings = extract(data, args.min_len, args.xor, args.xor_max_size, r2, args.keep_noise)
    if r2 is not None:
        r2.quit()

    print_report(sample, iocs, strings if args.all_strings else None)
    write_outputs(sample, sha256, iocs, strings if args.all_strings else None,
                  args.json_out, args.stix_out,
                  meta={"size": len(data), "min_len": args.min_len, "xor": args.xor, "r2": args.r2})


if __name__ == "__main__":
    main()
