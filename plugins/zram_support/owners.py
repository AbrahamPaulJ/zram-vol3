# This file is Copyright 2026 the zram-vol3 authors and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Who owns a swap slot: a process page, a shmem file page, and the memory cgroup charged for it.

Built once per run over the whole image (``docs/strategy/u1-u3-verify.md`` section 5):

(a) process owners: every task with an ``mm`` (an ``mm`` shared by several tasks is walked once),
    every VMA, every page whose PTE is a swap entry: slot -> (PID, comm, virtual address);
(b) shmem owners: every value entry in every shmem inode's XArray (:mod:`.shmem`):
    slot -> (inode, path, page index); a 7.0 large entry of order ``k`` owns ``2**k`` slots;
(c) cgroup: ``swap_cgroup_ctrl[type]`` holds the memcg id charged at swap-out for every slot.
    Up to 6.13 ``map`` is a ``struct page *[length]`` of pages holding ``u16`` ids (2,048 per
    page); from 6.14 (commit "mm/swap_cgroup: remove swap_cgroup_cmpxchg" series, measured on 7.0)
    ``map`` is one ``vzalloc`` array of ``struct swap_cgroup { atomic_t ids; }``, two ``u16`` ids per
    word, the even slot in the low half, so the id of slot ``o`` is the ``u16`` at ``map + 2 * o``.
    The id leads to the ``mem_cgroup`` through ``mem_cgroup_idr`` (an IDR, id = index +
    ``idr_base``; 6.1, 6.8), or an XArray with index = id: ``mem_cgroup_ids`` (Fedora 6.19) or
    ``mem_cgroup_private_ids`` (7.0); then to a path through ``css.cgroup->kn``.
    Id 0 means no record.

A slot with neither (a) nor (b) is "unattributed"; when the swap cache holds a folio for it, the
swap cache is named as the holder (a page being swapped in or out), and slot 0 is the swap header.
"""

import dataclasses
import logging
from typing import Dict, Iterable, List, Optional, Tuple

from volatility3.framework import exceptions, interfaces

from . import kernel, shmem, swap_pte, xarray, zram

vollog = logging.getLogger(__name__)

OWNER_PROCESS = "process"
OWNER_SHMEM = "shmem file"
OWNER_SWAP_CACHE = "swap cache only"
# Swap offset 0 holds the swap header (mkswap's signature page); setup_swap_map_and_extents()
# marks it SWAP_MAP_BAD, so no page is ever swapped to it, but zram stores the header page there.
OWNER_HEADER = "swap header"
OWNER_NONE = "unattributed"

# memcg id tables by kernel, tried in this order (the ISF has one of them).
MEMCG_ID_TABLES = ("mem_cgroup_private_ids", "mem_cgroup_ids", "mem_cgroup_idr")


@dataclasses.dataclass(frozen=True)
class Owner:
    kind: str
    pid: Optional[int] = None
    comm: Optional[str] = None
    address: Optional[int] = None
    inode: Optional[int] = None
    path: Optional[str] = None
    page_index: Optional[int] = None


class SwapCgroups:
    """Memory cgroup charged for a swap slot, from ``swap_cgroup_ctrl``."""

    def __init__(self, module: interfaces.context.ModuleInterface) -> None:
        self.module = module
        self.layer = module.context.layers[module.layer_name]
        self._mask = getattr(self.layer, "address_mask", (1 << 64) - 1)
        canonicalize = getattr(self.layer, "canonicalize", lambda x: x)
        # canonicalize() expects a masked address: mask first, so canonical input is a no-op.
        self._canonical = lambda value: canonicalize(value & self._mask)
        self.available = module.has_symbol("swap_cgroup_ctrl") and module.has_type(
            "swap_cgroup_ctrl"
        )
        self.layout = None
        self._memcgs: Optional[Dict[int, int]] = None
        self._paths: Dict[int, Optional[str]] = {}
        self._pages: Dict[Tuple[int, int], Optional[int]] = {}
        if not self.available:
            return
        ctrl = module.get_type("swap_cgroup_ctrl")
        self._ctrl_size = ctrl.size
        self._map_offset = ctrl.relative_child_offset("map")
        self._length_offset = (
            ctrl.relative_child_offset("length") if ctrl.has_member("length") else None
        )
        self.layout = "pages" if self._length_offset is not None else "array"
        self._id_size = module.get_type("swap_cgroup").size if module.has_type("swap_cgroup") else 2
        if self.layout == "array":
            self._id_size = 2  # two u16 ids packed in one atomic_t
        self._ids_per_page = kernel.PAGE_SIZE // self._id_size
        self._base = module.get_absolute_symbol_address("swap_cgroup_ctrl")
        self._physical = self.layer.config["memory_layer"]
        self._vmemmap = zram.vmemmap_start(module)
        self._page_size = module.get_type("page").size

    def _ptr(self, address: int) -> int:
        return int.from_bytes(self.layer.read(address & self._mask, 8), "little")

    def memcg_id(self, swap_type: int, offset: int) -> Optional[int]:
        """The memcg id recorded for (type, offset); None when there is no record or no map."""
        if not self.available:
            return None
        try:
            ctrl = self._base + swap_type * self._ctrl_size
            table = self._ptr(ctrl + self._map_offset)
            if not table:
                return None
            if self.layout == "array":
                raw = self.layer.read((table + offset * 2) & self._mask, 2)
            else:
                page_index = offset // self._ids_per_page
                key = (swap_type, page_index)
                if key not in self._pages:
                    length = self._ptr(ctrl + self._length_offset)
                    pfn = None
                    if page_index < length:
                        page = self._canonical(self._ptr(table + page_index * 8) & self._mask)
                        delta = page - self._vmemmap
                        if delta >= 0 and delta % self._page_size == 0:
                            pfn = delta // self._page_size
                    self._pages[key] = pfn
                pfn = self._pages[key]
                if pfn is None:
                    return None
                raw = self.module.context.layers.read(
                    self._physical,
                    (pfn << kernel.PAGE_SHIFT) + (offset % self._ids_per_page) * self._id_size,
                    2,
                )
        except exceptions.InvalidAddressException:
            return None
        value = int.from_bytes(raw, "little")
        return value or None

    def memcgs(self) -> Dict[int, int]:
        """memcg id -> ``struct mem_cgroup`` address."""
        if self._memcgs is None:
            self._memcgs = {}
            module = self.module
            walker = xarray.XArrayWalker(module)
            try:
                name = next((n for n in MEMCG_ID_TABLES if module.has_symbol(n)), None)
                if name is None:
                    return self._memcgs
                table = module.object_from_symbol(name)
                if table.has_member("idr_rt"):  # struct idr: id = index + idr_base
                    base = int(table.idr_base) if table.has_member("idr_base") else 0
                    head = walker.head(table.idr_rt.vol.offset)
                else:  # struct xarray (XA_FLAGS_ALLOC1): index = id
                    base = 0
                    head = walker.head(table.vol.offset)
                for entry in walker.entries(head):
                    if entry.is_value or xarray.is_internal(entry.value):
                        continue
                    self._memcgs[entry.index + base] = self._canonical(entry.value & self._mask)
            except exceptions.InvalidAddressException as excp:
                vollog.debug("memcg id map unreadable: %s", excp)
        return self._memcgs

    def path(self, memcg_id: Optional[int]) -> Optional[str]:
        """cgroup path of a memcg id (``/system.slice/x.service``), or None."""
        if memcg_id is None:
            return None
        if memcg_id not in self._paths:
            self._paths[memcg_id] = self._path(memcg_id)
        return self._paths[memcg_id]

    def _path(self, memcg_id: int) -> Optional[str]:
        address = self.memcgs().get(memcg_id)
        if address is None:
            return None
        try:
            memcg = self.module.object("mem_cgroup", offset=address & self._mask, absolute=True)
            recorded = memcg.id
            if hasattr(recorded, "has_member") and recorded.has_member("id"):
                recorded = recorded.id
            if int(recorded) != memcg_id:
                vollog.debug("memcg id %d: struct says %d", memcg_id, int(recorded))
                return None
            node = memcg.css.cgroup.dereference().kn
            parts = []
            for _ in range(64):
                if not node:
                    break
                kn = node.dereference()
                parts.append(_string(self.layer, int(kn.name), self._mask))
                node = kn.member("__parent") if kn.has_member("__parent") else kn.parent
            names = [p for p in reversed(parts) if p]
            return "/" + "/".join(names)
        except (exceptions.InvalidAddressException, AttributeError):
            return None

    def cgroup(self, swap_type: int, offset: int) -> Optional[str]:
        return self.path(self.memcg_id(swap_type, offset))


def _string(layer, address: int, mask: int) -> str:
    if not address:
        return ""
    data = layer.read(address & mask, 256, pad=True)
    return data.split(b"\0", 1)[0].decode("utf-8", errors="replace")


class SlotOwnerIndex:
    """(swap type, offset) -> owners, built from page tables and shmem XArrays."""

    def __init__(self) -> None:
        self._owners: Dict[Tuple[int, int], List[Owner]] = {}
        self.stats = {"processes": 0, "process slots": 0, "shmem files": 0, "shmem slots": 0}

    def add(self, swap_type: int, offset: int, owner: Owner) -> None:
        self._owners.setdefault((swap_type, offset), []).append(owner)

    def owners(self, swap_type: int, offset: int) -> List[Owner]:
        return self._owners.get((swap_type, offset), [])

    def __len__(self) -> int:
        return len(self._owners)

    def add_processes(self, context: interfaces.context.ContextInterface, tasks: Iterable) -> None:
        """(a): every swap PTE of every task with an ``mm`` (each ``mm`` once)."""
        from volatility3.framework.objects import utility

        from . import layers

        seen_mm = set()
        for task in tasks:
            try:
                if not task.mm:
                    continue
                mm = int(task.mm)
                if mm in seen_mm:
                    continue
                seen_mm.add(mm)
                pid = int(task.pid)
                comm = (
                    task.comm if isinstance(task.comm, str) else utility.array_to_string(task.comm)
                )
                proc_layer = context.layers[task.add_process_layer()]
            except exceptions.InvalidAddressException:
                continue
            if not isinstance(proc_layer, layers.ZramSwapMixin):
                return
            self.stats["processes"] += 1
            for vma in task.mm.get_vma_iter():
                try:
                    start, end = int(vma.vm_start), int(vma.vm_end)
                except exceptions.InvalidAddressException:
                    continue
                for address in range(start, end, proc_layer.page_size):
                    kind, entry = proc_layer.classify(address)
                    if kind != layers.PAGE_SWAP:
                        continue
                    decoded = swap_pte.decode(entry)
                    if decoded is None:
                        continue
                    self.add(*decoded, Owner(OWNER_PROCESS, pid=pid, comm=comm, address=address))
                    self.stats["process slots"] += 1

    def add_shmem(self, reader: "shmem.ShmemReader", files: Iterable["shmem.ShmemFile"]) -> None:
        """(b): every swapped page of every shmem file."""
        for shmem_file in files:
            if not shmem_file.on_swaplist and not shmem_file.swapped:
                continue
            self.stats["shmem files"] += 1
            try:
                for index, swap_type, offset in reader.swap_entries(shmem_file):
                    self.add(
                        swap_type,
                        offset,
                        Owner(
                            OWNER_SHMEM,
                            inode=shmem_file.inode,
                            path=shmem_file.path,
                            page_index=index,
                        ),
                    )
                    self.stats["shmem slots"] += 1
            except exceptions.InvalidAddressException as excp:
                vollog.debug("inode %#x: XArray unreadable: %s", shmem_file.inode, excp)
