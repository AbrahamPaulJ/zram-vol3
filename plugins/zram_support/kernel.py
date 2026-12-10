# This file is Copyright 2026 the zram-vol3 authors and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Kernel facts that are preprocessor macros (so not in DWARF / the ISF), per kernel range.

Everything else (struct layouts, bitfields, ``enum zram_pageflags``) is read from the ISF.

zsmalloc object encoding on x86_64. ``_PFN_BITS = MAX_POSSIBLE_PHYSMEM_BITS - PAGE_SHIFT``
(``mm/zsmalloc.c``), and ``MAX_POSSIBLE_PHYSMEM_BITS`` is 52 only when the kernel is built with
``CONFIG_X86_5LEVEL`` (``arch/x86/include/asm/pgtable_64_types.h``, inside ``#ifdef
CONFIG_X86_5LEVEL`` up to 6.15; the option is always on from 6.16). Without it zsmalloc falls back
to ``MAX_PHYSMEM_BITS`` = 46. The build option is not in DWARF, so both widths are tried:

====  ===============  ==========================================================================
name  kernels          ``obj`` layout with 52 physical bits (PFN 40 bits); "/46" variants: PFN 34
====  ===============  ==========================================================================
V1    up to 6.8        ``((pfn << 23) | idx) << 1``: OBJ_TAG_BITS = 1, OBJ_INDEX_BITS = 64-40-1
V2    6.9 to 7.2       ``(pfn << 24) | idx``: no tag shift, OBJ_INDEX_BITS = 64-40 (commit 26e93839d6d9)
V3    7.3 and later    ``(pfn << 24) | (class << 15) | idx``: ZS_OBJ_CLASS_BITS = CLASS_BITS + 1 = 9,
                       ZS_OBJ_IDX_BITS = 24 - 9 = 15 (commit 9909b088b1f0)
====  ===============  ==========================================================================

The encoding is never trusted on its own: every non-huge object starts with
``handle | OBJ_ALLOCATED_TAG`` (``obj_allocated()``), and the reader tries each encoding until
that header matches.
"""

import dataclasses
import re
from typing import List, Optional, Tuple, Union

from volatility3.framework import exceptions, interfaces

PAGE_SHIFT = 12
PAGE_SIZE = 1 << PAGE_SHIFT
BITS_PER_LONG = 64
# MAX_POSSIBLE_PHYSMEM_BITS with and without CONFIG_X86_5LEVEL.
PHYSMEM_BITS_5LEVEL = 52
PHYSMEM_BITS_4LEVEL = 46
PFN_BITS = PHYSMEM_BITS_5LEVEL - PAGE_SHIFT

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
    physmem_bits: int = PHYSMEM_BITS_5LEVEL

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


def _encodings(physmem_bits: int, suffix: str):
    pfn_bits = physmem_bits - PAGE_SHIFT
    free = BITS_PER_LONG - pfn_bits
    return (
        ObjEncoding("V1" + suffix, 1, free - 1, 0, "up to 6.8", physmem_bits),
        ObjEncoding("V2" + suffix, 0, free, 0, "6.9 to 7.2", physmem_bits),
        ObjEncoding("V3" + suffix, 0, free - 9, 9, "7.3 and later", physmem_bits),
    )


OBJ_V1, OBJ_V2, OBJ_V3 = _encodings(PHYSMEM_BITS_5LEVEL, "")
OBJ_V1_46, OBJ_V2_46, OBJ_V3_46 = _encodings(PHYSMEM_BITS_4LEVEL, "/46")
ENCODINGS = (OBJ_V1, OBJ_V2, OBJ_V3, OBJ_V1_46, OBJ_V2_46, OBJ_V3_46)

_VERSION_RE = re.compile(rb"Linux version (\d+)\.(\d+)")


def kernel_version(banner: Union[str, bytes, None]) -> Optional[Tuple[int, int]]:
    """(major, minor) from a ``linux_banner`` string, if it parses."""
    if banner is None:
        return None
    if isinstance(banner, str):
        banner = banner.encode("latin-1", errors="replace")
    match = _VERSION_RE.search(banner)
    if not match:
        return None
    return int(match.group(1)), int(match.group(2))


def isf_banner(module: interfaces.context.ModuleInterface) -> Optional[bytes]:
    """``linux_banner`` as stored in the ISF itself (dwarf2json keeps it as ``constant_data``)."""
    if not module.has_symbol("linux_banner"):
        return None
    try:
        return module.get_symbol("linux_banner").constant_data
    except exceptions.SymbolError:
        return None


def structural_version(
    module: interfaces.context.ModuleInterface,
) -> Optional[Tuple[int, int]]:
    """A version estimate from the ISF's types alone, used only to order the ``obj`` encodings.

    Only used when the ISF carries no banner. ``struct zpdesc`` means 6.14 or later; otherwise
    the zsmalloc fullness lists separate 6.4 and later (``size_class.fullness_list`` of
    ``NR_FULLNESS_GROUPS``, 12) from 6.3 and earlier (``NR_ZS_FULLNESS``, 4), answered as (6, 4)
    and (6, 3). All of these put V1 first, and the object header check decides in the end.
    """
    if module.has_type("zpdesc"):
        return (6, 14)
    if not module.has_type("size_class"):
        return None
    size_class = module.get_type("size_class")
    if not size_class.has_member("fullness_list"):
        return None
    return (6, 4) if size_class.child_template("fullness_list").count > 4 else (6, 3)


def module_version(
    module: interfaces.context.ModuleInterface, banner: Union[str, bytes, None] = None
) -> Optional[Tuple[int, int]]:
    """(major, minor) of the kernel a symbol table describes, driven by the ISF.

    Order: the ISF's own ``linux_banner`` constant (it describes exactly the kernel whose types
    are used), then ``banner`` (the image's banner from the layer config), then
    :func:`structural_version`.
    """
    for source in (isf_banner(module), banner):
        version = kernel_version(source)
        if version is not None:
            return version
    return structural_version(module)


def encoding_order(
    version: Optional[Tuple[int, int]], five_level: Optional[bool] = None
) -> List[ObjEncoding]:
    """Encodings to try, most likely first.

    Args:
        version: (major, minor) from the banner, if known
        five_level: whether the kernel was built with CONFIG_X86_5LEVEL, if known
            (see :func:`five_level_hint`); from 6.16 it always is
    """
    if version is None:
        generations = ["V2", "V1", "V3"]
    elif version < (6, 9):
        generations = ["V1", "V2", "V3"]
    elif version < (7, 3):
        generations = ["V2", "V3", "V1"]
    else:
        generations = ["V3", "V2", "V1"]
    if five_level is None and version is not None and version >= (6, 16):
        five_level = True
    widths = ["/46", ""] if five_level is False else ["", "/46"]
    by_name = {encoding.name: encoding for encoding in ENCODINGS}
    return [by_name[g + w] for w in widths for g in generations]


def five_level_hint(module: interfaces.context.ModuleInterface) -> Optional[bool]:
    """CONFIG_X86_5LEVEL from the symbol table: ``__pgtable_l5_enabled`` only exists with it."""
    return bool(module.has_symbol("__pgtable_l5_enabled")) or None
