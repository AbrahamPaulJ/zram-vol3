# This file is Copyright 2026 the zram-vol3 authors and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Reads zsmalloc objects (the allocator zram stores compressed pages in) from a memory image.

Path from a zram handle to bytes, as in ``zs_obj_read_begin`` / ``zs_map_object``:

1. ``obj = *(unsigned long *)handle``; decode (PFN, index[, class]) with one of the encodings in
   :mod:`kernel` (V1 / V2 / V3).
2. ``struct page`` of that PFN (vmemmap); ``page->private`` is the ``struct zspage *`` (6.14+:
   ``zpdesc->zspage``, the same word); its ``magic`` must be ``ZSPAGE_MAGIC``.
3. ``pool->size_class[zspage->class]->size`` gives the slot size; the object starts at
   ``offset_in_page(size * index)``.
4. Non-huge objects begin with ``handle | OBJ_ALLOCATED_TAG`` followed by the payload; an object
   that crosses the page end continues at offset 0 of the next page of the zspage
   (``page->freelist`` on 5.15, ``page->index`` later, ``zpdesc->next`` from 6.14, all the same
   word of ``struct page``). Huge zspages hold one object at offset 0 with no header; the tag
   lives in ``page->index`` / ``zpdesc->handle`` instead.

Struct layouts and member offsets come from the ISF; on the hot path the values are read as raw
words at those offsets (see :meth:`ZsPool.page_words`). The zsmalloc macros that DWARF does not
carry (``ZSPAGE_MAGIC``, ``OBJ_ALLOCATED_TAG``, ``ZS_HANDLE_SIZE``, the ``obj`` encodings) are in
:mod:`kernel`; the paper's section 2.6 lists every hard-coded macro of the package.
"""

import dataclasses
import logging
from typing import Dict, List, Optional, Sequence, Tuple

from volatility3.framework import exceptions, interfaces, objects

from . import kernel

vollog = logging.getLogger(__name__)


class ZsmallocError(Exception):
    """An object could not be located or failed verification."""


@dataclasses.dataclass(frozen=True)
class ZsObject:
    """A located, verified zsmalloc object and the evidence that locates it."""

    data: bytes
    handle: int
    obj: int
    encoding: str
    pfn: int
    index: int
    class_index: int
    class_size: int
    offset: int
    huge: bool
    next_pfn: Optional[int]


def _first_member(
    structure: interfaces.objects.ObjectInterface, names: Sequence[str]
) -> Optional[str]:
    for name in names:
        if structure.has_member(name):
            return name
    return None


class ZsPool:
    """One ``struct zs_pool`` read through the kernel's symbol table.

    Args:
        context: the Volatility context
        module: a module over the (plain) kernel layer and the kernel symbol table
        pool_address: address of the ``struct zs_pool``
        physical_layer: name of the layer that holds physical memory
        vmemmap_start: virtual address of ``struct page`` for PFN 0
        encodings: obj encodings to try, most likely first
    """

    _NEXT_PAGE_FIELDS = ("index", "__folio_index", "freelist")

    def __init__(
        self,
        context: interfaces.context.ContextInterface,
        module: interfaces.context.ModuleInterface,
        pool_address: int,
        physical_layer: str,
        vmemmap_start: int,
        encodings: Sequence[kernel.ObjEncoding] = kernel.ENCODINGS,
    ) -> None:
        self._context = context
        self._module = module
        self._pool = module.object(
            object_type="zs_pool", offset=pool_address, absolute=True
        )
        self._physical_layer = physical_layer
        self._vmemmap = vmemmap_start
        self._encodings: List[kernel.ObjEncoding] = list(encodings)
        self._page_size = module.get_type("page").size
        page_type = module.get_type("page")
        self._next_field = _first_member(page_type, self._NEXT_PAGE_FIELDS)
        if self._next_field is None:
            raise ZsmallocError(
                "struct page has none of index / __folio_index / freelist"
            )
        self._zspage_has_huge = module.get_type("zspage").has_member("huge")
        self._class_cache = {}
        # The image does not change, so what one object needs from its struct page and zspage
        # serves every other object there (object-model attribute reads were the main cost).
        self._page_cache: Dict[int, Tuple[int, int]] = {}
        self._page_fields: Optional[List[Tuple[int, int, int]]] = None
        self._zspage_fields: Optional[List[Tuple[int, int, int, int]]] = None
        self._zspage_cache: Dict[int, Tuple[int, int, Optional[bool]]] = {}

    @property
    def encodings(self) -> List[kernel.ObjEncoding]:
        return list(self._encodings)

    # Page helpers

    def page_struct(self, pfn: int):
        return self._module.object(
            object_type="page",
            offset=self._vmemmap + pfn * self._page_size,
            absolute=True,
        )

    def page_words(self, pfn: int) -> Tuple[int, int]:
        """(``private``, next-page word) of the ``struct page`` of ``pfn``.

        ``private`` is the ``struct zspage *``; the next-page word is ``index`` /
        ``__folio_index`` / ``freelist`` (the next page of the zspage, or the huge object's tag).
        """
        words = self._page_cache.get(pfn)
        if words is None:
            if self._page_fields is None:
                self._page_fields = self._page_layout(pfn)
            layer = self._context.layers[self._module.layer_name]
            raw = layer.read(self._vmemmap + pfn * self._page_size, self._page_size)
            words = tuple(
                int.from_bytes(raw[offset : offset + size], "little") & mask
                for offset, size, mask in self._page_fields
            )
            self._page_cache[pfn] = words
        return words

    def _page_layout(self, pfn: int) -> List[Tuple[int, int, int]]:
        """(offset, size, mask) of ``private`` and the next-page word inside ``struct page``.

        Taken from the object model once (anonymous unions are flattened there), with the
        same pointer masking it applies, then used for raw reads of every other page.
        """
        page = self.page_struct(pfn)
        layer = self._context.layers[self._module.layer_name]
        fields = []
        for name in ("private", self._next_field):
            member = page.member(attr=name)
            mask = layer.address_mask if isinstance(member, objects.Pointer) else -1
            fields.append((member.vol.offset - page.vol.offset, member.vol.size, mask))
        return fields

    def zspage_info(self, zspage_address: int) -> Tuple[int, int, Optional[bool]]:
        """(magic, class index, huge bit or None when the kernel has no huge bit) of a zspage."""
        info = self._zspage_cache.get(zspage_address)
        if info is None:
            if self._zspage_fields is None:
                self._zspage_fields = self._zspage_layout(zspage_address)
            layer = self._context.layers[self._module.layer_name]
            values = []
            for offset, size, start_bit, end_bit in self._zspage_fields:
                word = int.from_bytes(
                    layer.read(zspage_address + offset, size), "little"
                )
                values.append((word & ((1 << end_bit) - 1)) >> start_bit)
            huge = bool(values[2]) if self._zspage_has_huge else None
            info = (values[0], values[1], huge)
            self._zspage_cache[zspage_address] = info
        return info

    def _zspage_layout(self, zspage_address: int) -> List[Tuple[int, int, int, int]]:
        """(byte offset, word size, start bit, end bit) of ``magic``, ``class`` and ``huge``.

        The bitfield positions come from the object model (the ISF) once; every zspage is then
        decoded from its raw word the way ``BitField`` does.
        """
        zspage = self._module.object(
            object_type="zspage", offset=zspage_address, absolute=True
        )
        names = ["magic", "class"] + (["huge"] if self._zspage_has_huge else [])
        fields = []
        for name in names:
            member = zspage.member(attr=name)
            start = member.vol.get("start_bit", 0)
            end = member.vol.get("end_bit", member.vol.size * 8)
            fields.append(
                (member.vol.offset - zspage.vol.offset, member.vol.size, start, end)
            )
        return fields

    def pfn_of_page(self, page_address: int) -> int:
        delta = page_address - self._vmemmap
        if delta < 0 or delta % self._page_size:
            raise ZsmallocError(f"0x{page_address:x} is not a struct page address")
        return delta // self._page_size

    def _read_physical(self, pfn: int, offset: int, length: int) -> bytes:
        address = (pfn << kernel.PAGE_SHIFT) + offset
        try:
            return self._context.layers.read(self._physical_layer, address, length)
        except exceptions.InvalidAddressException as excp:
            raise ZsmallocError(f"physical page {pfn:#x} not in the image") from excp

    def size_class(self, class_index: int):
        """Returns (size, objs_per_zspage, pages_per_zspage) of a size class."""
        if class_index not in self._class_cache:
            classes = self._pool.size_class
            if class_index >= classes.vol.count:
                raise ZsmallocError(
                    f"class {class_index} beyond {classes.vol.count} classes"
                )
            pointer = classes[class_index]
            if not pointer:
                raise ZsmallocError(f"size class {class_index} is NULL")
            size_class = pointer.dereference()
            self._class_cache[class_index] = (
                int(size_class.size),
                int(size_class.objs_per_zspage),
                int(size_class.pages_per_zspage),
            )
        return self._class_cache[class_index]

    # Object reading

    def handle_value(self, handle: int) -> int:
        layer = self._context.layers[self._module.layer_name]
        try:
            return int.from_bytes(layer.read(handle, 8), "little")
        except exceptions.InvalidAddressException as excp:
            raise ZsmallocError(f"handle 0x{handle:x} not readable") from excp

    def read(self, handle: int, length: int) -> ZsObject:
        """Reads ``length`` payload bytes of the object behind ``handle``.

        Tries each encoding; the first one whose object header (or huge-page tag) equals
        ``handle | OBJ_ALLOCATED_TAG`` wins and moves to the front for the next call.
        """
        obj = self.handle_value(handle)
        failures = []
        for encoding in list(self._encodings):
            try:
                result = self._locate(encoding, handle, obj, length)
            except (ZsmallocError, exceptions.InvalidAddressException) as excp:
                failures.append(f"{encoding.name}: {excp}")
                continue
            if self._encodings[0] is not encoding:
                vollog.debug(
                    "zsmalloc obj encoding %s matched; preferring it", encoding.name
                )
                self._encodings.remove(encoding)
                self._encodings.insert(0, encoding)
            return result
        raise ZsmallocError(
            f"handle 0x{handle:x} obj 0x{obj:x}: " + "; ".join(failures)
        )

    def _locate(
        self, encoding: kernel.ObjEncoding, handle: int, obj: int, length: int
    ) -> ZsObject:
        pfn, index, obj_class = encoding.decode(obj)
        zspage_address, next_word = self.page_words(pfn)
        if not zspage_address:
            raise ZsmallocError(f"page {pfn:#x} has no zspage")
        magic, class_index, huge_bit = self.zspage_info(zspage_address)
        if magic != kernel.ZSPAGE_MAGIC:
            raise ZsmallocError(f"zspage 0x{zspage_address:x} magic {magic:#x}")
        if obj_class is not None and obj_class != class_index:
            raise ZsmallocError(f"obj class {obj_class} != zspage class {class_index}")
        size, objs_per_zspage, pages_per_zspage = self.size_class(class_index)
        if index >= objs_per_zspage:
            raise ZsmallocError(
                f"index {index} >= {objs_per_zspage} objects per zspage"
            )
        if huge_bit is not None:
            huge = huge_bit
        else:
            huge = objs_per_zspage == 1 and pages_per_zspage == 1
        offset = (size * index) % kernel.PAGE_SIZE
        tag = handle | kernel.OBJ_ALLOCATED_TAG

        if huge:
            stored = next_word
            if stored != tag:
                raise ZsmallocError(f"huge page tag 0x{stored:x} != 0x{tag:x}")
            if length > kernel.PAGE_SIZE:
                raise ZsmallocError(f"length {length} larger than a page")
            data = self._read_physical(pfn, 0, length)
            return ZsObject(
                data,
                handle,
                obj,
                encoding.name,
                pfn,
                index,
                class_index,
                size,
                0,
                True,
                None,
            )

        needed = kernel.ZS_HANDLE_SIZE + length
        if needed > size:
            raise ZsmallocError(f"{length} bytes do not fit class size {size}")
        first = min(needed, kernel.PAGE_SIZE - offset)
        raw = self._read_physical(pfn, offset, first)
        next_pfn = None
        if first < needed:
            next_page = next_word
            if not next_page:
                raise ZsmallocError(
                    f"object spans past page {pfn:#x}, which has no next page"
                )
            next_pfn = self.pfn_of_page(next_page)
            raw += self._read_physical(next_pfn, 0, needed - first)
        header = int.from_bytes(raw[: kernel.ZS_HANDLE_SIZE], "little")
        if header != tag:
            raise ZsmallocError(f"object header 0x{header:x} != 0x{tag:x}")
        data = raw[kernel.ZS_HANDLE_SIZE :]
        return ZsObject(
            data,
            handle,
            obj,
            encoding.name,
            pfn,
            index,
            class_index,
            size,
            offset,
            False,
            next_pfn,
        )
