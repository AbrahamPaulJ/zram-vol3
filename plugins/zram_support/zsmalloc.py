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

Struct layouts come from the ISF through the object model; only the macros in :mod:`kernel` are
hard-coded.
"""

import dataclasses
import logging
from typing import List, Optional, Sequence

from volatility3.framework import exceptions, interfaces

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


def _first_member(structure, names: Sequence[str]) -> Optional[str]:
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
        self._pool = module.object(object_type="zs_pool", offset=pool_address, absolute=True)
        self._physical_layer = physical_layer
        self._vmemmap = vmemmap_start
        self._encodings: List[kernel.ObjEncoding] = list(encodings)
        self._page_size = module.get_type("page").size
        page_type = module.get_type("page")
        self._next_field = _first_member(page_type, self._NEXT_PAGE_FIELDS)
        if self._next_field is None:
            raise ZsmallocError("struct page has none of index / __folio_index / freelist")
        self._zspage_has_huge = module.get_type("zspage").has_member("huge")
        self._class_cache = {}

    @property
    def encodings(self) -> List[kernel.ObjEncoding]:
        return list(self._encodings)

    # Page helpers

    def page_struct(self, pfn: int):
        return self._module.object(
            object_type="page", offset=self._vmemmap + pfn * self._page_size, absolute=True
        )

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
                raise ZsmallocError(f"class {class_index} beyond {classes.vol.count} classes")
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
        try:
            return int(
                self._module.object(object_type="long unsigned int", offset=handle, absolute=True)
            )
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
                vollog.debug(f"zsmalloc obj encoding {encoding.name} matched; preferring it")
                self._encodings.remove(encoding)
                self._encodings.insert(0, encoding)
            return result
        raise ZsmallocError(f"handle 0x{handle:x} obj 0x{obj:x}: " + "; ".join(failures))

    def _locate(self, encoding: kernel.ObjEncoding, handle: int, obj: int, length: int) -> ZsObject:
        pfn, index, obj_class = encoding.decode(obj)
        page = self.page_struct(pfn)
        zspage_address = int(page.private)
        if not zspage_address:
            raise ZsmallocError(f"page {pfn:#x} has no zspage")
        zspage = self._module.object(object_type="zspage", offset=zspage_address, absolute=True)
        if int(zspage.magic) != kernel.ZSPAGE_MAGIC:
            raise ZsmallocError(f"zspage 0x{zspage_address:x} magic {int(zspage.magic):#x}")
        class_index = int(zspage.member(attr="class"))
        if obj_class is not None and obj_class != class_index:
            raise ZsmallocError(f"obj class {obj_class} != zspage class {class_index}")
        size, objs_per_zspage, pages_per_zspage = self.size_class(class_index)
        if index >= objs_per_zspage:
            raise ZsmallocError(f"index {index} >= {objs_per_zspage} objects per zspage")
        if self._zspage_has_huge:
            huge = bool(zspage.huge)
        else:
            huge = objs_per_zspage == 1 and pages_per_zspage == 1
        offset = (size * index) % kernel.PAGE_SIZE
        tag = handle | kernel.OBJ_ALLOCATED_TAG

        if huge:
            stored = int(page.member(attr=self._next_field))
            if stored != tag:
                raise ZsmallocError(f"huge page tag 0x{stored:x} != 0x{tag:x}")
            if length > kernel.PAGE_SIZE:
                raise ZsmallocError(f"length {length} larger than a page")
            data = self._read_physical(pfn, 0, length)
            return ZsObject(
                data, handle, obj, encoding.name, pfn, index, class_index, size, 0, True, None
            )

        needed = kernel.ZS_HANDLE_SIZE + length
        if needed > size:
            raise ZsmallocError(f"{length} bytes do not fit class size {size}")
        first = min(needed, kernel.PAGE_SIZE - offset)
        raw = self._read_physical(pfn, offset, first)
        next_pfn = None
        if first < needed:
            next_page = int(page.member(attr=self._next_field))
            if not next_page:
                raise ZsmallocError(f"object spans past page {pfn:#x}, which has no next page")
            next_pfn = self.pfn_of_page(next_page)
            raw += self._read_physical(next_pfn, 0, needed - first)
        header = int.from_bytes(raw[: kernel.ZS_HANDLE_SIZE], "little")
        if header != tag:
            raise ZsmallocError(f"object header 0x{header:x} != 0x{tag:x}")
        data = raw[kernel.ZS_HANDLE_SIZE :]
        return ZsObject(
            data, handle, obj, encoding.name, pfn, index, class_index, size, offset, False, next_pfn
        )
