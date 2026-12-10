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
from typing import Dict, Optional, Tuple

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
            and module.has_type("xarray")
            and module.has_type("xa_node")
        )
        if not self.available:
            vollog.debug("No swapper_spaces / XArray types: swap cache not checked")
            return
        self._spaces = module.get_absolute_symbol_address("swapper_spaces")
        space_type = module.get_type("address_space")
        self._space_size = space_type.size
        self._page_size = module.get_type("page").size
        node_type = module.get_type("xa_node")
        slots = node_type.child_template("slots").count
        self._chunk_shift = slots.bit_length() - 1
        self._chunk_mask = slots - 1
        # Member offsets for raw reads (one Volatility object per XArray step was the cost).
        self._layer = module.context.layers[module.layer_name]
        self._xa_head_offset = space_type.relative_child_offset("i_pages") + module.get_type(
            "xarray"
        ).relative_child_offset("xa_head")
        self._nrpages_offset = (
            space_type.relative_child_offset("nrpages")
            if space_type.has_member("nrpages")
            else None
        )
        self._shift_offset = node_type.relative_child_offset("shift")
        self._slots_offset = node_type.relative_child_offset("slots")
        # (swap type, address space index) -> XArray head, or 0 when that space caches nothing.
        self._heads: Dict[Tuple[int, int], int] = {}

    def _pointer(self, address: int) -> int:
        return int.from_bytes(self._layer.read(address, 8), "little") & self._layer.address_mask

    def _byte(self, address: int) -> int:
        return self._layer.read(address, 1)[0]

    def _xa_load_head(self, head: int, index: int) -> int:
        """The entry stored at ``index`` (0 when empty), following include/linux/xarray.h."""
        if not _is_node(head):
            return head if index == 0 else 0
        node = head - 2
        if (index >> self._byte(node + self._shift_offset)) > self._chunk_mask:
            return 0
        while True:
            shift = self._byte(node + self._shift_offset)
            slots = node + self._slots_offset
            entry = self._pointer(slots + ((index >> shift) & self._chunk_mask) * 8)
            if _is_internal(entry) and not _is_node(entry):
                entry = self._pointer(slots + (entry >> 2) * 8)
            if shift == 0 or not _is_node(entry):
                return entry
            node = entry - 2

    def _head(self, swap_type: int, space_index: int) -> int:
        """``xa_head`` of the address space for (type, offset >> 14); 0 when it holds no page."""
        key = (swap_type, space_index)
        if key not in self._heads:
            head = 0
            spaces = self._pointer(self._spaces + swap_type * 8)
            if spaces:
                space = spaces + space_index * self._space_size
                nrpages = (
                    self._pointer(space + self._nrpages_offset)
                    if self._nrpages_offset is not None
                    else 1
                )
                if nrpages:
                    head = self._pointer(space + self._xa_head_offset)
            self._heads[key] = head
        return self._heads[key]

    def lookup(self, swap_type: int, offset: int) -> Optional[int]:
        """PFN of the swap cache page holding (type, offset), or None."""
        if not self.available:
            return None
        try:
            head = self._head(swap_type, offset >> SWAP_ADDRESS_SPACE_SHIFT)
            entry = self._xa_load_head(head, offset) if head else 0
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
