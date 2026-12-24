# This file is Copyright 2026 the zram-vol3 authors and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""An XArray walker that keeps what the page cache of a shmem inode holds: value entries and
multi-index (large folio) entries, each with its index and order.

Stock Volatility's ``XArray`` reader (2.28.2) keeps only entries whose two tag bits are clear, so
swap entries (XArray values) are dropped, and it treats every slot above the last level as a node,
so a large folio stored in a shift-6 node with sibling slots aborts the whole inode. This walker
follows ``include/linux/xarray.h`` at v6.1, v6.8 and v7.0 (unchanged there):

* an entry with bit 0 set is a value (``xa_mk_value(v)`` = ``v << 1 | 1``);
* an entry with low bits ``10`` is internal: above 4096 a node pointer (``xa_to_node`` subtracts 2),
  below ``XA_CHUNK_SIZE - 1`` a sibling (``xa_mk_sibling(slot)`` = ``slot << 2 | 2``), 256 a retry
  entry (in no valid tree) and 257 a zero entry (reserved, reads as empty);
* any other entry is a pointer (for a page cache: a ``struct folio``);
* a non-node entry in a node of shift ``s`` covers ``2**s`` indices, and its sibling slots extend
  it, so its order is ``s + log2(1 + siblings)``;
* ``xa_head`` itself may be a single entry, which then sits at index 0.

What the walk cannot read or follow (an unreadable or inconsistent node, an entry no valid tree
holds) comes as a :class:`Lost` in place of the entries there. So an index that no :class:`Entry`
and no :class:`Lost` covers was read and is empty. On an image copied from a running system, a
stale pointer can lead to a node that has left the tree meanwhile; its slots are zeros
(``radix_tree_node_rcu_free``) and would read as empty. :meth:`XArrayWalker.entries_at` therefore
also checks which tree each node belongs to: ``xa_node.array``, set wherever ``lib/xarray.c``
makes a node (v5.15 to v7.0) and ``XA_RCU_FREE`` once the node is freed.

Shmem swap entries (``swp_to_radix_entry``) are value entries of a generic ``swp_entry_t``: type in
the top ``MAX_SWAPFILES_SHIFT`` (5) of ``BITS_PER_XA_VALUE`` (63) bits, offset below
(``include/linux/swapops.h``).
"""

import dataclasses
from typing import Callable, Iterator, Optional, Tuple, Union

from volatility3.framework import exceptions, interfaces

INTERNAL_NODE_MIN = 4096
RETRY_ENTRY = (256 << 2) | 2
ZERO_ENTRY = (257 << 2) | 2
SWP_TYPE_SHIFT = 63 - 5
SWP_OFFSET_MASK = (1 << SWP_TYPE_SHIFT) - 1
# Bounds against a corrupt or smeared tree: 64-bit indices need at most 11 levels.
MAX_DEPTH = 12


def is_value(entry: int) -> bool:
    return bool(entry & 1)


def is_internal(entry: int) -> bool:
    return entry & 3 == 2


def is_node(entry: int) -> bool:
    return is_internal(entry) and entry > INTERNAL_NODE_MIN


def is_sibling(entry: int, chunk_size: int = 64) -> bool:
    """``xa_is_sibling``: internal and below ``xa_mk_sibling(XA_CHUNK_SIZE - 1)``."""
    return is_internal(entry) and entry < (((chunk_size - 1) << 2) | 2)


def value_of(entry: int) -> int:
    """``xa_to_value``."""
    return entry >> 1


def swap_entry(entry: int) -> Tuple[int, int]:
    """(swap type, swap offset) of a shmem swap value entry (``radix_to_swp_entry``)."""
    value = value_of(entry)
    return value >> SWP_TYPE_SHIFT, value & SWP_OFFSET_MASK


def make_swap_entry(swap_type: int, offset: int) -> int:
    """``swp_to_radix_entry(swp_entry(type, offset))``; used by the tests."""
    return (((swap_type << SWP_TYPE_SHIFT) | offset) << 1) | 1


@dataclasses.dataclass(frozen=True)
class Entry:
    """One canonical XArray entry: first index, order (covers ``2**order`` indices), raw value."""

    index: int
    order: int
    value: int

    @property
    def is_value(self) -> bool:
        return is_value(self.value)

    @property
    def pages(self) -> int:
        return 1 << self.order


@dataclasses.dataclass(frozen=True)
class Lost:
    """A part of a tree that could not be read or followed: what its ``2**order`` indices from
    ``index`` on hold is unknown, not empty. ``order`` is None when the whole tree is lost (its
    height is recorded in the node that could not be read)."""

    index: int
    order: Optional[int]
    reason: str


class XArrayWalker:
    """Walks XArrays of one kernel with raw reads (member offsets from the ISF)."""

    def __init__(self, module: interfaces.context.ModuleInterface) -> None:
        self._layer = module.context.layers[module.layer_name]
        node = module.get_type("xa_node")
        slots = node.child_template("slots").count
        self.chunk_shift = slots.bit_length() - 1
        self.chunk_size = slots
        self._shift_offset = node.relative_child_offset("shift")
        self._slots_offset = node.relative_child_offset("slots")
        self._array_offset = node.relative_child_offset("array")
        self._head_offset = module.get_type("xarray").relative_child_offset("xa_head")
        self._mask = getattr(self._layer, "address_mask", (1 << 64) - 1)

    def head(self, xarray_address: int) -> int:
        """``xa_head`` of the ``struct xarray`` at this address."""
        return self._word(xarray_address + self._head_offset)

    def _word(self, address: int) -> int:
        return int.from_bytes(self._layer.read(address & self._mask, 8), "little")

    def entries(self, head: int) -> Iterator[Union[Entry, Lost]]:
        """Every canonical entry under ``head`` (an ``xa_head`` value) and every part that could
        not be read, in index order."""
        return walk(head, self._read_node, self.chunk_size)

    def entries_at(self, xarray_address: int) -> Iterator[Union[Entry, Lost]]:
        """As :meth:`entries`, for the ``struct xarray`` at this address: a node that belongs to
        another tree or to none is lost, and an unreadable ``xa_head`` loses everything."""
        try:
            head = self.head(xarray_address)
        except exceptions.InvalidAddressException as excp:
            return iter([Lost(0, None, f"xa_head: {excp}")])

        def read_node(node: int) -> Tuple[int, Tuple[int, ...]]:
            array = self._word(node + self._array_offset)
            if (array ^ xarray_address) & self._mask:
                raise ValueError(
                    f"it belongs to {array:#x}, not to {xarray_address:#x}"
                )
            return self._read_node(node)

        return walk(head, read_node, self.chunk_size)

    def _read_node(self, node: int) -> Tuple[int, Tuple[int, ...]]:
        """(shift, slots) of the node at this kernel address."""
        node &= self._mask
        data = self._layer.read(node + self._slots_offset, 8 * self.chunk_size)
        shift = self._layer.read(node + self._shift_offset, 1)[0]
        slots = tuple(
            int.from_bytes(data[i : i + 8], "little") for i in range(0, len(data), 8)
        )
        return shift, slots


def load(
    head: int,
    index: int,
    read_shift: Callable[[int], int],
    read_slot: Callable[[int, int], int],
    chunk_size: int = 64,
) -> int:
    """``xa_load``: the entry stored at ``index``, or 0; one slot read per level.

    ``read_shift(node)`` gives a node's ``shift``, ``read_slot(node, i)`` its slot ``i`` (node
    addresses without the internal tag). As in ``xas_descend``, a sibling slot is replaced by
    the slot it names. Retry and zero entries, and anything inconsistent (a node pointer at
    shift 0, a child not exactly one level down), read as empty: never as a slot number.
    """
    chunk_shift = chunk_size.bit_length() - 1
    mask = chunk_size - 1
    if not is_node(head):
        return head if index == 0 and not is_internal(head) else 0
    node = head - 2
    shift = read_shift(node)
    if (index >> shift) > mask:
        return 0
    for _ in range(MAX_DEPTH):
        entry = read_slot(node, (index >> shift) & mask)
        if is_sibling(entry, chunk_size):
            entry = read_slot(node, entry >> 2)
        if not is_node(entry):
            return 0 if is_internal(entry) else entry
        if shift == 0:
            return 0
        child = entry - 2
        child_shift = read_shift(child)
        if child_shift != shift - chunk_shift:
            return 0
        node, shift = child, child_shift
    return 0


def walk(
    head: int,
    read_node: Callable[[int], Tuple[int, Tuple[int, ...]]],
    chunk_size: int = 64,
) -> Iterator[Union[Entry, Lost]]:
    """Generic walk over an XArray rooted at ``head``; ``read_node(address)`` gives (shift, slots)
    or raises ``InvalidAddressException`` (unreadable) or ``ValueError`` (not a node of this tree).

    Such a node loses only the indices below it: a :class:`Lost` names them and the walk goes on.
    Zero entries are reserved and read as empty, as in ``xa_load``.
    """
    if is_node(head):
        yield from _walk_node(head - 2, 0, read_node, chunk_size, 0, None)
    elif not is_internal(head):
        if head:
            yield Entry(0, 0, head)
    elif head != ZERO_ENTRY:
        yield Lost(0, None, f"xa_head is {head:#x}")


def _walk_node(
    node: int,
    base: int,
    read_node: Callable[[int], Tuple[int, Tuple[int, ...]]],
    chunk_size: int,
    depth: int,
    parent_shift: Optional[int],
) -> Iterator[Union[Entry, Lost]]:
    # A node fills one slot of its parent, so it covers 2**parent_shift indices.
    if depth > MAX_DEPTH:
        yield Lost(base, parent_shift, f"more than {MAX_DEPTH} levels")
        return
    try:
        shift, slots = read_node(node)
    except (exceptions.InvalidAddressException, ValueError) as excp:
        yield Lost(base, parent_shift, f"node {node:#x}: {excp}")
        return
    chunk_shift = chunk_size.bit_length() - 1
    if parent_shift is not None and shift != parent_shift - chunk_shift:
        # A child sits exactly one level below its parent; anything else is not of this tree.
        yield Lost(
            base,
            parent_shift,
            f"node {node:#x}: shift {shift} under shift {parent_shift}",
        )
        return
    i = 0
    while i < chunk_size:
        entry = slots[i]
        if entry == 0:
            i += 1
            continue
        if is_internal(entry):
            if is_node(entry) and shift > 0:
                yield from _walk_node(
                    entry - 2,
                    base + (i << shift),
                    read_node,
                    chunk_size,
                    depth + 1,
                    shift,
                )
            elif entry != ZERO_ENTRY:
                # A sibling without its entry, a retry entry (its node has left the tree) or a
                # node pointer at shift 0: no valid tree holds these.
                yield Lost(
                    base + (i << shift), shift, f"entry {entry:#x} at shift {shift}"
                )
            i += 1
            continue
        siblings = 0
        sibling = (i << 2) | 2
        while i + 1 + siblings < chunk_size and slots[i + 1 + siblings] == sibling:
            siblings += 1
        # An entry fills a power of two of slots. An image can catch the kernel while it writes
        # them one by one (xas_store, xas_split): the siblings too many are then lost, as above.
        order = (siblings + 1).bit_length() - 1
        yield Entry(base + (i << shift), shift + order, entry)
        i += 1 << order
