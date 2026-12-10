# This file is Copyright 2026 the zram-vol3 authors and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Swap cache lookup: a swapped-out page may still (or again) sit in RAM in the swap cache.

A PTE can hold a swap entry while the page's data is in the swap cache (swap-in readahead, or a
page being written out). The swap cache copy is then the current one, so it is checked before
zram, as ``swap_cache_get_folio()`` does.

Up to 6.17 the swap cache is a set of address spaces, one per 64 MiB of each swap device
(``mm/swap.h`` at v6.8)::

    #define SWAP_ADDRESS_SPACE_SHIFT 14
    #define swap_address_space(entry) \\
        (&swapper_spaces[swp_type(entry)][swp_offset(entry) >> SWAP_ADDRESS_SPACE_SHIFT])

and the page is ``xa_load(&address_space->i_pages, swp_offset(entry))`` (``mm/swap_state.c``).
From 6.18 the swap cache is a swap table in ``swap_cluster_info`` (and from 7.1 that table stores
PFNs); kernels without ``swapper_spaces`` are reported as "swap cache not checked".

The XArray walk follows ``include/linux/xarray.h``: an entry with low bits ``10`` above 4096 is an
internal node pointer (``xa_to_node`` subtracts 2), one below the chunk size is a sibling slot,
and an entry with bit 0 set is a value (for the swap cache: a shadow entry, not a page).
"""

import logging
from typing import Optional

from volatility3.framework import exceptions, interfaces

from . import kernel

vollog = logging.getLogger(__name__)

SWAP_ADDRESS_SPACE_SHIFT = 14
# Generic swp_entry_t: type in the top MAX_SWAPFILES_SHIFT (5) bits of BITS_PER_XA_VALUE (63).
SWP_TYPE_SHIFT = 63 - 5
_INTERNAL_NODE_MIN = 4096
_MAX_FOLIO_PAGES = 512


def _is_internal(entry: int) -> bool:
    return entry & 3 == 2


def _is_node(entry: int) -> bool:
    return _is_internal(entry) and entry > _INTERNAL_NODE_MIN


class SwapCache:
    """Looks up (swap type, offset) in the kernel's swap cache."""

    def __init__(
        self, module: interfaces.context.ModuleInterface, vmemmap_start: int, canonicalize
    ) -> None:
        self._module = module
        self._vmemmap = vmemmap_start
        self._canonicalize = canonicalize
        self.available = (
            module.has_symbol("swapper_spaces")
            and module.has_type("address_space")
            and module.get_type("address_space").has_member("i_pages")
            and module.has_type("xa_node")
        )
        if not self.available:
            vollog.debug("No swapper_spaces / XArray types: swap cache not checked")
            return
        self._spaces = module.get_absolute_symbol_address("swapper_spaces")
        self._space_size = module.get_type("address_space").size
        self._page_size = module.get_type("page").size
        slots = module.get_type("xa_node").child_template("slots").count
        self._chunk_shift = slots.bit_length() - 1
        self._chunk_mask = slots - 1

    def _pointer(self, address: int) -> int:
        return int(self._module.object(object_type="pointer", offset=address, absolute=True))

    def xa_load(self, xarray, index: int) -> Optional[int]:
        """The entry stored at ``index`` (0 when empty), following include/linux/xarray.h."""
        entry = int(xarray.xa_head)
        if not _is_node(entry):
            return entry if index == 0 else 0
        node = self._module.object(object_type="xa_node", offset=entry - 2, absolute=True)
        if (index >> int(node.shift)) > self._chunk_mask:
            return 0
        while True:
            shift = int(node.shift)
            offset = (index >> shift) & self._chunk_mask
            entry = int(node.slots[offset])
            if _is_internal(entry) and not _is_node(entry):
                # Sibling entry: the real entry lives in the slot it names.
                entry = int(node.slots[entry >> 2])
            if shift == 0 or not _is_node(entry):
                return entry
            node = self._module.object(object_type="xa_node", offset=entry - 2, absolute=True)

    def lookup(self, swap_type: int, offset: int) -> Optional[int]:
        """PFN of the swap cache page holding (type, offset), or None."""
        if not self.available:
            return None
        try:
            spaces = self._pointer(self._spaces + swap_type * 8)
            if not spaces:
                return None
            space_address = spaces + (offset >> SWAP_ADDRESS_SPACE_SHIFT) * self._space_size
            space = self._module.object(
                object_type="address_space", offset=space_address, absolute=True
            )
            entry = self.xa_load(space.i_pages, offset)
        except exceptions.InvalidAddressException:
            return None
        if not entry or entry & 1 or _is_internal(entry):
            return None
        folio = self._canonicalize(entry)
        delta = folio - self._vmemmap
        if delta < 0 or delta % self._page_size:
            return None
        pfn = delta // self._page_size
        # A large folio is stored at every index it covers; pick the page for this offset
        # (folio->swap, the first entry, overlays page->private).
        try:
            head = self._module.object(object_type="page", offset=entry, absolute=True)
            first = int(head.private) & ((1 << SWP_TYPE_SHIFT) - 1)
        except exceptions.InvalidAddressException:
            first = offset
        if 0 < offset - first < _MAX_FOLIO_PAGES:
            pfn += offset - first
        return pfn

    @staticmethod
    def page_address(pfn: int) -> int:
        return pfn << kernel.PAGE_SHIFT
