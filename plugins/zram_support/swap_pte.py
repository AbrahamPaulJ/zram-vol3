# This file is Copyright 2026 the zram-vol3 authors and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""x86_64 swap PTE decoding (Linux 4.19 to 7.x; unchanged across that range).

These are preprocessor macros, so they cannot come from DWARF / the ISF. Source:
``arch/x86/include/asm/pgtable_64.h`` (identical at v5.15 lines 212-234 and master lines 193-215)::

    #define SWP_TYPE_BITS        5
    #define SWP_OFFSET_FIRST_BIT (_PAGE_BIT_PROTNONE + 1)        /* = 9 */
    #define SWP_OFFSET_SHIFT     (SWP_OFFSET_FIRST_BIT + SWP_TYPE_BITS)   /* = 14 */
    #define __swp_type(x)   ((x).val >> (64 - SWP_TYPE_BITS))
    #define __swp_offset(x) (~(x).val << SWP_TYPE_BITS >> SWP_OFFSET_SHIFT)
    #define __swp_entry(type, offset) ((swp_entry_t) { \\
        (~(unsigned long)(offset) << SWP_OFFSET_SHIFT >> SWP_TYPE_BITS) \\
        | ((unsigned long)(type) << (64-SWP_TYPE_BITS)) })

The offset is stored inverted (the L1TF mitigation, so a non-present PTE never points at real
memory); the type is not. ``_PAGE_BIT_PROTNONE`` is ``_PAGE_BIT_GLOBAL`` = 8
(``pgtable_types.h`` lines 19 and 49). Bits 1 to 3 carry the swap soft-dirty, uffd-wp and
exclusive flags and are outside both fields.

A PTE is a swap entry when it is not ``pte_none`` and not ``pte_present``
(``arch/x86/include/asm/pgtable.h``: ``pte_none`` ignores ``_PAGE_KNL_ERRATUM_MASK`` =
dirty | accessed on x86_64; ``pte_present`` tests ``_PAGE_PRESENT | _PAGE_PROTNONE``).
"""

from typing import Optional, Tuple

SWP_TYPE_BITS = 5
PAGE_BIT_PRESENT = 0
PAGE_BIT_ACCESSED = 5
PAGE_BIT_DIRTY = 6
PAGE_BIT_PROTNONE = 8
SWP_OFFSET_FIRST_BIT = PAGE_BIT_PROTNONE + 1
SWP_OFFSET_SHIFT = SWP_OFFSET_FIRST_BIT + SWP_TYPE_BITS

_REGISTER_MASK = (1 << 64) - 1
_PRESENT_MASK = (1 << PAGE_BIT_PRESENT) | (1 << PAGE_BIT_PROTNONE)
_KNL_ERRATUM_MASK = (1 << PAGE_BIT_DIRTY) | (1 << PAGE_BIT_ACCESSED)


def pte_none(pte: int) -> bool:
    return not (pte & ~_KNL_ERRATUM_MASK & _REGISTER_MASK)


def pte_present(pte: int) -> bool:
    return bool(pte & _PRESENT_MASK)


def is_swap_pte(pte: int) -> bool:
    """True when the PTE holds a swap entry (swap device, migration, hwpoison, marker...)."""
    return not pte_none(pte) and not pte_present(pte)


def swp_type(pte: int) -> int:
    return (pte & _REGISTER_MASK) >> (64 - SWP_TYPE_BITS)


def swp_offset(pte: int) -> int:
    return ((~pte << SWP_TYPE_BITS) & _REGISTER_MASK) >> SWP_OFFSET_SHIFT


def decode(pte: int) -> Optional[Tuple[int, int]]:
    """Returns (swap type, swap offset in pages) for a swap PTE, else None."""
    if not is_swap_pte(pte):
        return None
    return swp_type(pte), swp_offset(pte)


def encode(swap_type: int, offset: int) -> int:
    """``__swp_entry``: builds the PTE value the kernel writes for (type, offset)."""
    value = ((~offset << SWP_OFFSET_SHIFT) & _REGISTER_MASK) >> SWP_TYPE_BITS
    return value | ((swap_type << (64 - SWP_TYPE_BITS)) & _REGISTER_MASK)
