# This file is Copyright 2026 the zram-vol3 authors and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Reads one zram device (``struct zram``) and the pages stored in its slots.

A zram slot (``zram->table[index]``, index = swap offset) is decoded as in
``zram_read_page()`` / ``zram_read_from_zspool()`` (drivers/block/zram/zram_drv.c):

* ``ZRAM_SAME``: the page is one ``unsigned long`` repeated over the page, kept in ``element``
  (a union with ``handle``) up to 6.13 and in ``handle`` itself from 6.14, where the union was
  removed (commit b4444a849f18).
* ``ZRAM_WB``: the page was written back to the backing device; it is not in memory.
* ``handle == 0``: nothing stored (never written, or freed).
* stored size ``== PAGE_SIZE``: kept uncompressed; copied as is. As in ``zram_read_from_zspool``
  the size alone decides; ``ZRAM_HUGE`` is reported but does not make a slot huge.
* otherwise: compressed with ``comp_algs[priority]`` (6.2+, priority from the
  ``ZRAM_COMP_PRIORITY_BIT1/2`` flags) or ``compressor`` (older kernels).

The stored size is ``flags & ((1 << ZRAM_FLAG_SHIFT) - 1)``. ``ZRAM_FLAG_SHIFT`` is the value of
the first member of ``enum zram_pageflags`` (24 on 5.15, ``PAGE_SHIFT + 1`` = 13 from 6.1), so it
is read from the ISF together with every flag bit; nothing about the flag layout is hard-coded.
"""

import dataclasses
import logging
from typing import Dict, Iterator, List, Optional, Sequence, Tuple

from volatility3.framework import exceptions, interfaces
from volatility3.framework.objects import utility

from . import codecs, kernel, zsmalloc

vollog = logging.getLogger(__name__)

STATE_COMPRESSED = "compressed"
STATE_SAME = "same-filled"
STATE_HUGE = "huge"
STATE_WRITTEN_BACK = "written back"
STATE_EMPTY = "empty"
READABLE_STATES = (STATE_COMPRESSED, STATE_SAME, STATE_HUGE)

_ALGORITHM_NAME_MAX = 64
# Decoded table entries kept per device. The image does not change, so this only bounds memory.
_SLOT_CACHE_ENTRIES = 1 << 16


class ZramError(Exception):
    """A slot's page could not be produced; ``state`` says why."""

    def __init__(self, message: str, state: str) -> None:
        super().__init__(message)
        self.state = state


@dataclasses.dataclass(frozen=True)
class Slot:
    """Decoded ``zram_table_entry`` (no page data)."""

    index: int
    state: str
    flags: int
    size: int
    handle: int
    element: Optional[int]
    priority: int
    algorithm: Optional[str]


@dataclasses.dataclass(frozen=True)
class SlotPage:
    """A slot's page plus the evidence that produced it."""

    slot: Slot
    data: bytes
    zs_object: Optional[zsmalloc.ZsObject]


class ZramDevice:
    """One ``struct zram`` read with the kernel symbol table (which must hold zram.ko's types).

    Args:
        context: the Volatility context
        module: module over the plain kernel layer and the kernel symbol table
        zram_address: address of the ``struct zram``
        physical_layer: name of the physical memory layer
        vmemmap_start: virtual address of ``struct page`` for PFN 0
        encodings: zsmalloc obj encodings to try, most likely first
    """

    def __init__(
        self,
        context: interfaces.context.ContextInterface,
        module: interfaces.context.ModuleInterface,
        zram_address: int,
        physical_layer: str,
        vmemmap_start: int,
        encodings: Sequence[kernel.ObjEncoding] = kernel.ENCODINGS,
    ) -> None:
        self._context = context
        self._module = module
        self.address = zram_address
        self.zram = module.object(
            object_type="zram", offset=zram_address, absolute=True
        )
        self._physical_layer = physical_layer
        self._vmemmap = vmemmap_start
        self._encodings = encodings
        self._pool: Optional[zsmalloc.ZsPool] = None

        self.flag_bits: Dict[str, int] = dict(
            module.get_enumeration("zram_pageflags").choices
        )
        self.flag_shift = min(self.flag_bits.values())
        self._size_mask = (1 << self.flag_shift) - 1

        entry_type = module.get_type("zram_table_entry")
        self._entry_size = entry_type.size
        self._flags_in_attr = not entry_type.has_member("flags")
        self._element_member = (
            "element" if entry_type.has_member("element") else "handle"
        )
        self.algorithms = self._read_algorithms()
        self._disksize: Optional[int] = None
        self._table: Optional[int] = None
        self._layout = self._entry_layout()
        self._slots: Dict[int, Slot] = {}

    @classmethod
    def required_types(cls) -> Tuple[str, ...]:
        return ("zram", "zram_table_entry", "zs_pool", "zspage", "size_class", "page")

    # Device properties

    @property
    def disksize(self) -> int:
        if self._disksize is None:
            self._disksize = int(self.zram.disksize)
        return self._disksize

    @property
    def table(self) -> int:
        """Address of ``zram->table``."""
        if self._table is None:
            self._table = int(self.zram.table)
        return self._table

    @property
    def num_slots(self) -> int:
        return self.disksize >> kernel.PAGE_SHIFT

    @property
    def pool(self) -> zsmalloc.ZsPool:
        if self._pool is None:
            self._pool = zsmalloc.ZsPool(
                self._context,
                self._module,
                int(self.zram.mem_pool),
                self._physical_layer,
                self._vmemmap,
                self._encodings,
            )
        return self._pool

    def _read_algorithms(self) -> List[Optional[str]]:
        """Primary algorithm first, then recompression algorithms (None where unset)."""
        names: List[Optional[str]] = []
        if self.zram.has_member("comp_algs"):
            for pointer in self.zram.comp_algs:
                if not pointer:
                    names.append(None)
                    continue
                try:
                    names.append(
                        utility.pointer_to_string(pointer, _ALGORITHM_NAME_MAX)
                    )
                except exceptions.InvalidAddressException:
                    names.append(None)
        elif self.zram.has_member("compressor"):
            names.append(utility.array_to_string(self.zram.compressor))
        return names

    def has_flag(self, flags: int, name: str) -> bool:
        bit = self.flag_bits.get(name)
        return bit is not None and bool((flags >> bit) & 1)

    # Slots

    def table_entry(self, index: int):
        """``zram->table[index]`` as a Volatility object."""
        if not 0 <= index < self.num_slots:
            raise ZramError(
                f"slot {index} outside 0..{self.num_slots - 1}", STATE_EMPTY
            )
        address = self.table + index * self._entry_size
        return self._module.object(
            object_type="zram_table_entry", offset=address, absolute=True
        )

    def slot_from_objects(self, index: int) -> Slot:
        """Decodes a slot through the object model (the reference :meth:`slot` is tested against)."""
        entry = self.table_entry(index)
        flags = int(entry.attr.flags) if self._flags_in_attr else int(entry.flags)
        return self._decode(
            index, flags, int(entry.handle), entry.member(attr=self._element_member)
        )

    def slot(self, index: int) -> Slot:
        """Decodes ``zram->table[index]`` from its raw bytes (member offsets from the ISF).

        Building a Volatility object per table entry cost about 2 ms; plugins check the same
        slots many times (``is_valid`` from the page walk, then the read), so decoded entries
        are also kept.
        """
        slot = self._slots.get(index)
        if slot is not None:
            return slot
        if not 0 <= index < self.num_slots:
            raise ZramError(
                f"slot {index} outside 0..{self.num_slots - 1}", STATE_EMPTY
            )
        layer = self._context.layers[self._module.layer_name]
        raw = layer.read(self.table + index * self._entry_size, self._entry_size)
        slot = self._decode_raw(index, raw, 0)
        if len(self._slots) >= _SLOT_CACHE_ENTRIES:
            self._slots.clear()
        self._slots[index] = slot
        return slot

    def _decode_raw(self, index: int, raw: bytes, base: int) -> Slot:
        (h_off, h_size), (e_off, e_size), (f_off, f_size) = self._layout
        handle = int.from_bytes(raw[base + h_off : base + h_off + h_size], "little")
        element = int.from_bytes(raw[base + e_off : base + e_off + e_size], "little")
        flags = int.from_bytes(raw[base + f_off : base + f_off + f_size], "little")
        return self._decode(index, flags, handle, element)

    def _decode(self, index: int, flags: int, handle: int, element_value) -> Slot:
        size = flags & self._size_mask
        priority = 0
        if "ZRAM_COMP_PRIORITY_BIT1" in self.flag_bits:
            priority = (flags >> self.flag_bits["ZRAM_COMP_PRIORITY_BIT1"]) & 0x3
        algorithm = (
            self.algorithms[priority] if priority < len(self.algorithms) else None
        )
        element = None
        if self.has_flag(flags, "ZRAM_SAME"):
            state = STATE_SAME
            element = int(element_value)
        elif self.has_flag(flags, "ZRAM_WB"):
            state = STATE_WRITTEN_BACK
        elif not handle:
            state = STATE_EMPTY
        elif size == kernel.PAGE_SIZE:
            state = STATE_HUGE
        else:
            state = STATE_COMPRESSED
        if state != STATE_COMPRESSED:
            algorithm = None
        return Slot(index, state, flags, size, handle, element, priority, algorithm)

    def _entry_layout(self) -> Tuple[Tuple[int, int], Tuple[int, int], Tuple[int, int]]:
        """(offset, size) of handle, element and flags inside zram_table_entry, from the ISF."""
        entry_type = self._module.get_type("zram_table_entry")

        def place(template, name):
            return template.relative_child_offset(name), template.child_template(
                name
            ).size

        handle = place(entry_type, "handle")
        element = place(entry_type, self._element_member)
        if self._flags_in_attr:
            attr_offset = entry_type.relative_child_offset("attr")
            attr_name = entry_type.child_template("attr").vol.type_name
            attr_type = self._context.symbol_space.get_type(attr_name)
            flags_offset, flags_size = place(attr_type, "flags")
            flags = (attr_offset + flags_offset, flags_size)
        else:
            flags = place(entry_type, "flags")
        return handle, element, flags

    def iter_slots(self, chunk: int = 4096) -> Iterator[Slot]:
        """Every slot, decoded from the table read in bulk (offsets and sizes from the ISF)."""
        layer = self._context.layers[self._module.layer_name]
        size = self._entry_size
        for start in range(0, self.num_slots, chunk):
            count = min(chunk, self.num_slots - start)
            raw = layer.read(self.table + start * size, count * size, pad=True)
            for i in range(count):
                yield self._decode_raw(start + i, raw, i * size)

    def read_slot(self, index: int) -> SlotPage:
        """Produces the 4 KiB page stored in a slot, or raises :class:`ZramError`."""
        slot = self.slot(index)
        if slot.state == STATE_SAME:
            data = (slot.element & ((1 << 64) - 1)).to_bytes(8, "little") * (
                kernel.PAGE_SIZE // 8
            )
            return SlotPage(slot, data, None)
        if slot.state not in READABLE_STATES:
            raise ZramError(f"slot {index} is {slot.state}", slot.state)
        try:
            zs_object = self.pool.read(slot.handle, slot.size)
        except zsmalloc.ZsmallocError as excp:
            raise ZramError(f"slot {index}: {excp}", "zsmalloc error") from excp
        if slot.size == kernel.PAGE_SIZE:
            return SlotPage(slot, zs_object.data, zs_object)
        if slot.algorithm is None:
            raise ZramError(
                f"slot {index}: no algorithm for priority {slot.priority}",
                "no algorithm",
            )
        try:
            data = codecs.decompress(slot.algorithm, zs_object.data, kernel.PAGE_SIZE)
        except codecs.CodecUnavailable as excp:
            raise ZramError(f"slot {index}: {excp}", "codec unavailable") from excp
        except codecs.DecompressionError as excp:
            raise ZramError(f"slot {index}: {excp}", "decompression error") from excp
        return SlotPage(slot, data, zs_object)

    def is_readable(self, index: int) -> bool:
        """Cheap check from the table entry only (no zsmalloc read, no decompression)."""
        try:
            slot = self.slot(index)
        except (ZramError, exceptions.InvalidAddressException):
            return False
        if slot.state not in READABLE_STATES:
            return False
        if slot.state == STATE_COMPRESSED:
            return (
                slot.algorithm is not None
                and codecs.backend(slot.algorithm) is not None
            )
        return True


def vmemmap_start(module: interfaces.context.ModuleInterface) -> int:
    """Virtual address of the ``struct page`` array (x86_64, 4-level paging)."""
    if module.has_symbol("vmemmap_base"):
        return int(module.object_from_symbol("vmemmap_base"))
    return kernel.VMEMMAP_BASE_L4
