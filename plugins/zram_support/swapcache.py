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
From 6.18 the swap cache is the swap table (``mm/swap_table.h``, ``mm/swap.h`` at v7.0): each
cluster of ``SWAPFILE_CLUSTER`` slots has a flat array of ``unsigned long``::

    ci  = &swap_info[type]->cluster_info[offset / SWAPFILE_CLUSTER]
    tb  = ci->table[offset % SWAPFILE_CLUSTER]      # NULL table: nothing cached in the cluster
    tb == 0: empty; tb & 1: shadow (an XArray value); otherwise a struct folio pointer

``SWAPFILE_CLUSTER`` (``HPAGE_PMD_NR`` = 512 with ``CONFIG_THP_SWAP``, else 256) is a macro, but
``struct swap_table { atomic_long_t entries[SWAPFILE_CLUSTER]; }`` carries it in the ISF; without
that type both sizes are tried. Every swap table hit is checked against the folio's own
``folio->swap`` (type and offset range), so a wrong cluster size or a later table format (7.1
stores PFNs) yields no hit rather than a wrong page. Which scheme a kernel uses is read from the
ISF: ``swapper_spaces`` (symbol) or ``swap_cluster_info.table`` (member).

The XArray walk follows ``include/linux/xarray.h``: an entry with low bits ``10`` above 4096 is an
internal node pointer (``xa_to_node`` subtracts 2), one below the chunk size is a sibling slot,
and an entry with bit 0 set is a value (for the swap cache: a shadow entry, not a page).
"""

import logging
from typing import Dict, List, Optional, Tuple

from volatility3.framework import exceptions, interfaces

from . import kernel

vollog = logging.getLogger(__name__)

SWAP_ADDRESS_SPACE_SHIFT = 14
# Generic swp_entry_t: type in the top MAX_SWAPFILES_SHIFT (5) bits of BITS_PER_XA_VALUE (63).
SWP_TYPE_SHIFT = 63 - 5
_INTERNAL_NODE_MIN = 4096
_MAX_FOLIO_PAGES = 512
# SWAPFILE_CLUSTER: HPAGE_PMD_NR (512 on x86_64) with CONFIG_THP_SWAP, else 256.
SWAPFILE_CLUSTER_SIZES = (512, 256)
SCHEME_SPACES = "swapper_spaces"
SCHEME_TABLE = "swap table"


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
        self._layer = module.context.layers[module.layer_name]
        self._page_size = module.get_type("page").size
        self._private_offset: Optional[int] = None
        self.scheme: Optional[str] = None
        if (
            module.has_symbol("swapper_spaces")
            and module.has_type("address_space")
            and module.get_type("address_space").has_member("i_pages")
            and module.has_type("xarray")
            and module.has_type("xa_node")
        ):
            self.scheme = SCHEME_SPACES
            self._init_spaces()
        elif (
            module.has_symbol("swap_info")
            and module.has_type("swap_cluster_info")
            and module.get_type("swap_cluster_info").has_member("table")
            and module.get_type("swap_info_struct").has_member("cluster_info")
        ):
            self.scheme = SCHEME_TABLE
            self._init_table()
        else:
            vollog.debug("No swapper_spaces and no swap table in the ISF: swap cache not checked")

    @property
    def available(self) -> bool:
        return self.scheme is not None

    def _init_table(self) -> None:
        module = self._module
        cluster_type = module.get_type("swap_cluster_info")
        self._cluster_size = cluster_type.size
        self._cluster_table_offset = cluster_type.relative_child_offset("table")
        info_type = module.get_type("swap_info_struct")
        self._cluster_info_offset = info_type.relative_child_offset("cluster_info")
        self._max_offset = info_type.relative_child_offset("max")
        self._cluster_slots: List[int] = list(SWAPFILE_CLUSTER_SIZES)
        if module.has_type("swap_table"):
            entries = module.get_type("swap_table").child_template("entries")
            self._cluster_slots = [entries.count]
        # swap type -> (cluster_info address, max) or None when unreadable
        self._infos: Dict[int, Optional[Tuple[int, int]]] = {}

    def _init_spaces(self) -> None:
        module = self._module
        self._spaces = module.get_absolute_symbol_address("swapper_spaces")
        space_type = module.get_type("address_space")
        self._space_size = space_type.size
        node_type = module.get_type("xa_node")
        slots = node_type.child_template("slots").count
        self._chunk_shift = slots.bit_length() - 1
        self._chunk_mask = slots - 1
        # Member offsets for raw reads (one Volatility object per XArray step was the cost).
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
        if self.scheme == SCHEME_SPACES:
            return self._lookup_spaces(swap_type, offset)
        if self.scheme == SCHEME_TABLE:
            return self._lookup_table(swap_type, offset)
        return None

    def _lookup_spaces(self, swap_type: int, offset: int) -> Optional[int]:
        try:
            head = self._head(swap_type, offset >> SWAP_ADDRESS_SPACE_SHIFT)
            entry = self._xa_load_head(head, offset) if head else 0
        except exceptions.InvalidAddressException:
            return None
        if not entry or entry & 1 or _is_internal(entry):
            return None
        found = self._folio_page(entry, swap_type, offset, strict=False)
        return None if found is None else found[0]

    def _swap_info(self, swap_type: int) -> Optional[Tuple[int, int]]:
        """(``cluster_info`` address, ``max``) of a swap type, cached."""
        if swap_type not in self._infos:
            from . import discovery

            info = None
            if 0 <= swap_type < discovery.MAX_SWAPFILES:
                try:
                    address = self._pointer(
                        self._module.get_absolute_symbol_address("swap_info") + swap_type * 8
                    )
                    if address:
                        clusters = self._pointer(address + self._cluster_info_offset)
                        maximum = int.from_bytes(
                            self._layer.read(address + self._max_offset, 4), "little"
                        )
                        if clusters:
                            info = (clusters, maximum)
                except exceptions.InvalidAddressException:
                    info = None
            self._infos[swap_type] = info
        return self._infos[swap_type]

    def table_entry(self, swap_type: int, offset: int, cluster_slots: int) -> int:
        """The swap table word for (type, offset) with a given ``SWAPFILE_CLUSTER``; 0 if none."""
        info = self._swap_info(swap_type)
        if info is None or offset >= info[1]:
            return 0
        clusters, _ = info
        cluster = clusters + (offset // cluster_slots) * self._cluster_size
        table = self._pointer(cluster + self._cluster_table_offset)
        if not table:
            return 0
        return int.from_bytes(self._layer.read(table + (offset % cluster_slots) * 8, 8), "little")

    def _lookup_table(self, swap_type: int, offset: int) -> Optional[int]:
        for cluster_slots in list(self._cluster_slots):
            try:
                entry = self.table_entry(swap_type, offset, cluster_slots)
                if not entry or entry & 1:
                    continue
                entry &= self._layer.address_mask
                found = self._folio_page(entry, swap_type, offset, strict=True)
                if found is None:
                    continue
                pfn, first = found
                # A folio never crosses a cluster and sits at every index it covers, so with
                # the right SWAPFILE_CLUSTER its first offset holds the same folio.
                if first // cluster_slots != offset // cluster_slots:
                    continue
                first_entry = self.table_entry(swap_type, first, cluster_slots)
                if first_entry & self._layer.address_mask != entry:
                    continue
            except exceptions.InvalidAddressException:
                continue
            if len(self._cluster_slots) > 1:
                vollog.debug(f"swap table: SWAPFILE_CLUSTER = {cluster_slots}")
                self._cluster_slots = [cluster_slots]
            return pfn
        return None

    def _folio_private(self, folio: int) -> int:
        """``folio->swap`` (the ``private`` word of the folio's first ``struct page``)."""
        if self._private_offset is None:
            head = self._module.object(object_type="page", offset=folio, absolute=True)
            self._private_offset = head.member(attr="private").vol.offset - head.vol.offset
        return int.from_bytes(self._layer.read(folio + self._private_offset, 8), "little")

    def _folio_page(
        self, entry: int, swap_type: int, offset: int, strict: bool
    ) -> Optional[Tuple[int, int]]:
        """(PFN of the page for ``offset`` inside the folio at ``entry``, folio's first offset).

        A large folio is stored at every index it covers; ``folio->swap`` holds the entry of its
        first page, so the page for this offset is ``offset - first`` pages further. With
        ``strict`` the folio must name this swap type and cover this offset (swap table hits);
        otherwise an unreadable or foreign ``folio->swap`` falls back to the head page.
        """
        folio = self._canonicalize(entry)
        delta = folio - self._vmemmap
        if delta < 0 or delta % self._page_size:
            return None
        pfn = delta // self._page_size
        try:
            private = self._folio_private(entry)
        except exceptions.InvalidAddressException:
            return None if strict else (pfn, offset)
        first = private & ((1 << SWP_TYPE_SHIFT) - 1)
        covers = 0 <= offset - first < _MAX_FOLIO_PAGES
        if strict and (private >> SWP_TYPE_SHIFT != swap_type or not covers):
            return None
        if covers:
            pfn += offset - first
        else:
            first = offset
        return pfn, first

    @staticmethod
    def page_address(pfn: int) -> int:
        return pfn << kernel.PAGE_SHIFT
