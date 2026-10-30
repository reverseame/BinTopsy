#!/usr/bin/env python3
"""
Regenerates tests/fixtures/proc.msl: a Memory Slice (.msl) of a fake
Windows x64 process whose image has no import directory, plus two "DLLs"
(export table only) mapped at the bases its IAT points to.

Needs memslicer (https://github.com/MemorySlice/memslicer) to write the
slice; the tests only need radare2 with the msl plugins to read it.

    /path/to/memslicer-venv/bin/python tests/fixtures/make_proc_msl.py
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from pe_builder import build_pe64_dump, build_pe64_dll  # noqa: E402

from memslicer.msl.writer import MSLWriter  # noqa: E402
from memslicer.msl.types import (  # noqa: E402
    FileHeader, ProcessIdentity, MemoryRegion, ModuleEntry, ThreadContext, ThreadRegister,
)
from memslicer.msl.constants import (  # noqa: E402
    ArchType, CapBit, CompAlgo, OSType, PageState, RegionType,
    REG_FLAG_PC, REG_FLAG_SP, THREAD_FLAG_CURRENT, ThreadState,
)

PS = 4096
EXE_BASE, K32_BASE, WS2_BASE = 0x140000000, 0x7FF8A0000000, 0x7FF8B0000000
K32_EXPORTS = {"CreateFileW": 0x1234, "WriteFile": 0x1300}
WS2_EXPORTS = {"connect": 0x5678}
STACK_BASE = 0x7FFFC000


def image_pages(img):
    """File layout (hdr@0, .text@0x200, .data@0x400) → virtual layout (0x1000 / 0x2000)."""
    v = bytearray(3 * PS)
    v[:0x200] = img[:0x200]
    v[0x1000:0x1200] = img[0x200:0x400]
    v[0x2000:0x2200] = img[0x400:0x600]
    return [bytes(v[i:i + PS]) for i in range(0, 3 * PS, PS)]


def main(out_path):
    exe = image_pages(build_pe64_dump([K32_BASE + 0x1234, WS2_BASE + 0x5678, K32_BASE + 0x9999]))
    k32 = image_pages(build_pe64_dll("KERNEL32.dll", K32_EXPORTS, image_base=K32_BASE))
    ws2 = image_pages(build_pe64_dll("WS2_32.dll", WS2_EXPORTS, image_base=WS2_BASE))
    cap = ((1 << CapBit.MemoryRegions) | (1 << CapBit.ProcessIdentity)
           | (1 << CapBit.ThreadContexts) | (1 << CapBit.ModuleList))
    hdr = FileHeader(os_type=OSType.Windows, arch_type=ArchType.x86_64, pid=1234, cap_bitmap=cap)
    with open(out_path, "wb") as f:
        w = MSLWriter(f, hdr, CompAlgo.NONE)
        w.write_process_identity(ProcessIdentity(exe_path="C:\\mal\\svchost.exe"))
        # Module sizes are the real mapping sizes; only the first 3 pages of
        # each are captured (headers + export directory), like a partial dump.
        w.write_module_list([
            ModuleEntry(base_addr=EXE_BASE, module_size=3 * PS, path="C:\\mal\\svchost.exe"),
            ModuleEntry(base_addr=K32_BASE, module_size=0x100000, path="C:\\Windows\\System32\\KERNEL32.dll"),
            ModuleEntry(base_addr=WS2_BASE, module_size=0x80000, path="C:\\Windows\\System32\\WS2_32.dll"),
        ])
        for base, pages, prot in ((EXE_BASE, exe, 0b101), (K32_BASE, k32, 0b101), (WS2_BASE, ws2, 0b101)):
            w.write_memory_region(MemoryRegion(
                base_addr=base, region_size=3 * PS, protection=prot, region_type=RegionType.Image,
                page_size=PS, page_states=[PageState.CAPTURED] * 3, page_data_chunks=pages))
        # A stack so memslicer-behavior can emulate from the captured thread.
        w.write_memory_region(MemoryRegion(
            base_addr=STACK_BASE, region_size=4 * PS, protection=0b011, region_type=RegionType.Stack,
            page_size=PS, page_states=[PageState.CAPTURED] * 4, page_data_chunks=[b"\0" * PS] * 4))
        w.write_thread_context(ThreadContext(
            thread_id=1, flags=THREAD_FLAG_CURRENT, state=ThreadState.Stopped, name="main",
            registers=[ThreadRegister("rip", (EXE_BASE + 0x1000).to_bytes(8, "little"), REG_FLAG_PC),
                       ThreadRegister("rsp", (STACK_BASE + 3 * PS).to_bytes(8, "little"), REG_FLAG_SP)]))
        w.finalize()
    print(f"wrote {out_path} ({os.path.getsize(out_path)} bytes)")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else
         os.path.join(os.path.dirname(os.path.abspath(__file__)), "proc.msl"))
