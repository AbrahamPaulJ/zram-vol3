# This file is Copyright 2026 the zram-vol3 authors and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Kernel facts that are preprocessor macros (so not in DWARF / the ISF), per kernel range.

Everything else (struct layouts, bitfields, ``enum zram_pageflags``) is read from the ISF.

zsmalloc object encoding on x86_64, where ``MAX_POSSIBLE_PHYSMEM_BITS`` is 52
(``arch/x86/include/asm/pgtable_64_types.h``, every tag from v5.15 to master), so
``_PFN_BITS = 52 - PAGE_SHIFT = 40`` (``mm/zsmalloc.c``):

====  ===============  ==========================================================================
name  kernels          ``obj`` layout (``location_to_obj`` / ``obj_to_location``)
====  ===============  ==========================================================================
V1    up to 6.8        ``((pfn << 23) | idx) << 1``: OBJ_TAG_BITS = 1, OBJ_INDEX_BITS = 64-40-1
V2    6.9 to 7.x       ``(pfn << 24) | idx``: no tag shift, OBJ_INDEX_BITS = 64-40 (commit 26e93839d6d9)
V3    2026 master      ``(pfn << 24) | (class << 15) | idx``: ZS_OBJ_CLASS_BITS = CLASS_BITS + 1 = 9,
                       ZS_OBJ_IDX_BITS = 24 - 9 = 15 (mm/zsmalloc.c, master as of 2026-12-11)
====  ===============  ==========================================================================

The encoding is never trusted on its own: every non-huge object starts with
``handle | OBJ_ALLOCATED_TAG`` (``obj_allocated()``), and the reader tries each encoding until
that header matches.
"""

import dataclasses
import re
from typing import List, Optional, Tuple

PAGE_SHIFT = 12
PAGE_SIZE = 1 << PAGE_SHIFT
BITS_PER_LONG = 64
MAX_POSSIBLE_PHYSMEM_BITS = 52
PFN_BITS = MAX_POSSIBLE_PHYSMEM_BITS - PAGE_SHIFT

ZSPAGE_MAGIC = 0x58
ZS_HANDLE_SIZE = 8
OBJ_ALLOCATED_TAG = 1
# x86_64 VMEMMAP_START for 4-level paging without CONFIG_DYNAMIC_MEMORY_LAYOUT; kernels with
# KASLR keep the real value in the ``vmemmap_base`` symbol, which is preferred.
VMEMMAP_BASE_L4 = 0xFFFFEA0000000000


@dataclasses.dataclass(frozen=True)
class ObjEncoding:
    """One zsmalloc ``obj`` layout."""

    name: str
    tag_bits: int
    index_bits: int
    class_bits: int
    kernels: str

    def decode(self, obj: int) -> Tuple[int, int, Optional[int]]:
        """Returns (pfn, object index, size class index or None)."""
        obj >>= self.tag_bits
        index_shift = self.index_bits + self.class_bits
        pfn = obj >> index_shift
        idx = obj & ((1 << self.index_bits) - 1)
        class_idx = None
        if self.class_bits:
            class_idx = (obj >> self.index_bits) & ((1 << self.class_bits) - 1)
        return pfn, idx, class_idx

    def encode(self, pfn: int, idx: int, class_idx: int = 0) -> int:
        """Inverse of :meth:`decode` (``location_to_obj``), used by the tests."""
        obj = pfn << (self.index_bits + self.class_bits)
        if self.class_bits:
            obj |= (class_idx & ((1 << self.class_bits) - 1)) << self.index_bits
        obj |= idx & ((1 << self.index_bits) - 1)
        return obj << self.tag_bits


OBJ_V1 = ObjEncoding("V1", 1, BITS_PER_LONG - PFN_BITS - 1, 0, "up to 6.8")
OBJ_V2 = ObjEncoding("V2", 0, BITS_PER_LONG - PFN_BITS, 0, "6.9 and later")
OBJ_V3 = ObjEncoding("V3", 0, BITS_PER_LONG - PFN_BITS - 9, 9, "2026 class-in-obj change")
ENCODINGS = (OBJ_V1, OBJ_V2, OBJ_V3)

_VERSION_RE = re.compile(rb"Linux version (\d+)\.(\d+)")


def kernel_version(banner) -> Optional[Tuple[int, int]]:
    """(major, minor) from a ``linux_banner`` string, if it parses."""
    if banner is None:
        return None
    if isinstance(banner, str):
        banner = banner.encode("latin-1", errors="replace")
    match = _VERSION_RE.search(banner)
    if not match:
        return None
    return int(match.group(1)), int(match.group(2))


def encoding_order(version: Optional[Tuple[int, int]]) -> List[ObjEncoding]:
    """Encodings to try, most likely first for the given kernel version."""
    if version is None:
        return [OBJ_V2, OBJ_V1, OBJ_V3]
    if version < (6, 9):
        return [OBJ_V1, OBJ_V2, OBJ_V3]
    return [OBJ_V2, OBJ_V3, OBJ_V1]
