"""
Minimal PE64 builders for tests that need "a process image carved from
memory" without shipping real Windows binaries.

build_pe64_dump(iat_values)  → EXE with no import directory whose entry
                               function does `call qword [IAT slot]` for
                               each value: what a dumped, import-stripped
                               process looks like.
build_pe64_dll(name, exports) → DLL with only an export directory, so the
                               export parser has something to read.
"""

import struct

IMAGE_BASE = 0x140000000
DLL_BASE = 0x180000000


def _headers(num_sections, size_code, size_data, image_base, characteristics, data_dirs, sections):
    dos = bytearray(64)
    dos[:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)
    coff = struct.pack("<HHIIIHH", 0x8664, num_sections, 0, 0, 0, 0xF0, characteristics)
    opt = struct.pack(
        "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
        0x20B, 14, 0, size_code, size_data, 0, 0x1000, 0x1000, image_base,
        0x1000, 0x200, 6, 0, 0, 0, 6, 0, 0, 0x3000, 0x200, 0, 3, 0,
        0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
    ) + bytes(data_dirs)
    hdr = dos + b"PE\0\0" + coff + opt
    for name, vsize, va, rsize, raw, chars in sections:
        hdr += struct.pack("<8sIIIIIIHHI", name, vsize, va, rsize, raw, 0, 0, 0, 0, chars)
    assert len(hdr) <= 0x200
    return hdr


def build_pe64_dump(iat_values, image_base=IMAGE_BASE):
    """.text at RVA 0x1000 (file 0x200), IAT-like .data at RVA 0x2000 (file 0x400)."""
    code = bytearray(b"\x48\x83\xec\x28")                 # sub rsp, 0x28
    rva = 0x1004
    for i in range(len(iat_values)):
        disp = (0x2000 + 8 * i) - (rva + 6)
        code += b"\xff\x15" + struct.pack("<i", disp)     # call qword [rip+disp]
        rva += 6
    code += b"\x48\x83\xc4\x28\xc3"                        # add rsp, 0x28 ; ret
    data = b"".join(struct.pack("<Q", v) for v in iat_values)
    hdr = _headers(2, len(code), len(data), image_base, 0x22, bytearray(128), [
        (b".text", 0x1000, 0x1000, 0x200, 0x200, 0x60000020),
        (b".data", 0x1000, 0x2000, 0x200, 0x400, 0xC0000040),
    ])
    img = bytearray(0x600)
    img[:len(hdr)] = hdr
    img[0x200:0x200 + len(code)] = code
    img[0x400:0x400 + len(data)] = data
    return bytes(img)


def build_pe64_dll(dll_name, exports, image_base=DLL_BASE):
    """Export directory at RVA 0x2000: {name: rva} in `exports`."""
    names = list(exports)
    n = len(names)
    edir_rva = 0x2000
    funcs_rva = edir_rva + 40
    names_rva = funcs_rva + 4 * n
    ords_rva = names_rva + 4 * n
    str_rva = ords_rva + 2 * n
    blob = bytearray(dll_name.encode() + b"\0")
    name_rvas = []
    for nm in names:
        name_rvas.append(str_rva + len(blob))
        blob += nm.encode() + b"\0"
    edata = struct.pack("<IIHHIIIIIII", 0, 0, 0, 0, str_rva, 1, n, n, funcs_rva, names_rva, ords_rva)
    edata += b"".join(struct.pack("<I", exports[nm]) for nm in names)
    edata += b"".join(struct.pack("<I", r) for r in name_rvas)
    edata += b"".join(struct.pack("<H", i) for i in range(n))
    edata += blob
    code = b"\xc3" * 16
    dirs = bytearray(128)
    struct.pack_into("<II", dirs, 0, edir_rva, len(edata))
    hdr = _headers(2, len(code), len(edata), image_base, 0x2022, dirs, [
        (b".text", 0x1000, 0x1000, 0x200, 0x200, 0x60000020),
        (b".edata", 0x1000, 0x2000, 0x200, 0x400, 0x40000040),
    ])
    img = bytearray(0x600)
    img[:len(hdr)] = hdr
    img[0x200:0x200 + len(code)] = code
    img[0x400:0x400 + len(edata)] = edata
    return bytes(img)
