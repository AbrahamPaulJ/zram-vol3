# This file is Copyright 2026 the zram-vol3 authors and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""x86_64 swap PTE decoding against values derived by hand from the kernel macros.

arch/x86/include/asm/pgtable_64.h (v5.15 lines 212-234, master lines 193-215):
SWP_TYPE_BITS 5, SWP_OFFSET_FIRST_BIT = _PAGE_BIT_PROTNONE + 1 = 9, SWP_OFFSET_SHIFT 14,
__swp_type(x) = x >> 59, __swp_offset(x) = ~x << 5 >> 14 (64-bit unsigned arithmetic).
So a swap PTE holds the type in bits 59..63 and the bitwise NOT of the offset in bits 9..58.
"""

import random

import pytest
from volatility3.plugins.zram_support import swap_pte

MASK50 = (1 << 50) - 1


@pytest.mark.parametrize(
    "pte,swap_type,offset",
    [
        # type 1, offset 0x1234: (1 << 59) | ((~0x1234 & MASK50) << 9)
        (0x0FFFFFFFFFDB9600, 1, 0x1234),
        # type 0, offset 1: only the inverted offset bits, bit 9 clear
        (0x07FFFFFFFFFFFC00, 0, 1),
        # type 23 (largest regular type with the default MAX_SWAPFILES), offset 0x3ffff
        (0xBFFFFFFFF8000000, 23, 0x3FFFF),
        # offset 0 is the swap header slot: all 50 offset bits set
        ((2 << 59) | (MASK50 << 9), 2, 0),
    ],
)
def test_hand_built_entries(pte, swap_type, offset):
    assert pte == (swap_type << 59) | ((~offset & MASK50) << 9)
    assert swap_pte.decode(pte) == (swap_type, offset)
    assert swap_pte.encode(swap_type, offset) == pte


def test_round_trip_random():
    rng = random.Random(7)
    for _ in range(5000):
        swap_type = rng.randrange(32)
        offset = rng.randrange(1 << 50)
        pte = swap_pte.encode(swap_type, offset)
        assert swap_pte.is_swap_pte(pte)
        assert swap_pte.decode(pte) == (swap_type, offset)


@pytest.mark.parametrize("flag_bit", [1, 2, 3])
def test_swap_flag_bits_ignored(flag_bit):
    # Bits 1..3 are _PAGE_SWP_SOFT_DIRTY (RW), _PAGE_SWP_UFFD_WP (USER), _PAGE_SWP_EXCLUSIVE (PWT).
    pte = swap_pte.encode(3, 0xABCDE) | (1 << flag_bit)
    assert swap_pte.decode(pte) == (3, 0xABCDE)


def test_not_swap_entries():
    assert swap_pte.decode(0) is None  # pte_none
    assert swap_pte.decode(1 << 5) is None  # accessed only: pte_none (KNL erratum mask)
    assert swap_pte.decode(1 << 6) is None  # dirty only: pte_none
    assert swap_pte.decode(0x8000000012345067) is None  # present page
    assert (
        swap_pte.decode(0x8000000012345100) is None
    )  # PROT_NONE page (bit 8, inverted PFN)
