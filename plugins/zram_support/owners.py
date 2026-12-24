# This file is Copyright 2026 the zram-vol3 authors and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Who owns a swap slot: a process page, a shmem file page, and the memory cgroup charged for it.

Built once per run over the whole image (paper section 4.10):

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
from volatility3.framework.objects import utility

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
# A memcg id is an unsigned short (mm/swap_cgroup.c). From 6.14 two of them share one
# ``atomic_t ids`` (``struct swap_cgroup``), so the type's size is not the id's size.
MEMCG_ID_SIZE = 2
# Guards against a looping kernfs parent chain or an unterminated name.
_MAX_CGROUP_DEPTH = 64
_NAME_MAX = 256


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
        # swap type -> (map address, length or None) from swap_cgroup_ctrl[type]
        self._ctrls: Dict[int, Optional[Tuple[int, Optional[int]]]] = {}
        if not self.available:
            return
        ctrl = module.get_type("swap_cgroup_ctrl")
        # Up to 6.13 ``map`` is an array of page pointers with a ``length``; from 6.14 it is one
        # flat array and ``length`` is gone.
        self.layout = "pages" if ctrl.has_member("length") else "array"
        self._ids_per_page = kernel.PAGE_SIZE // MEMCG_ID_SIZE
        self._pointer_size = module.get_type("pointer").size
        self._physical = self.layer.config["memory_layer"]
        self._vmemmap = zram.vmemmap_start(module)
        self._page_size = module.get_type("page").size

    def _ctrl(self, swap_type: int) -> Optional[Tuple[int, Optional[int]]]:
        """(``map``, ``length``) of ``swap_cgroup_ctrl[swap_type]``, through the object model."""
        if swap_type not in self._ctrls:
            found = None
            try:
                ctrl = self.module.object_from_symbol("swap_cgroup_ctrl")[swap_type]
                table = int(ctrl.map) & self._mask
                if table:
                    length = int(ctrl.length) if self.layout == "pages" else None
                    found = (table, length)
            except (exceptions.InvalidAddressException, IndexError):
                found = None
            self._ctrls[swap_type] = found
        return self._ctrls[swap_type]

    def _ptr(self, address: int) -> int:
        return int.from_bytes(
            self.layer.read(address & self._mask, self._pointer_size), "little"
        )

    def memcg_id(self, swap_type: int, offset: int) -> Optional[int]:
        """The memcg id recorded for (type, offset); None when there is no record or no map.

        Called once per slot, so the id itself is a raw read at an offset computed from the
        ``map`` the object model gave (as for zram table entries).
        """
        if not self.available:
            return None
        ctrl = self._ctrl(swap_type)
        if ctrl is None:
            return None
        table, length = ctrl
        try:
            if self.layout == "array":
                raw = self.layer.read(
                    (table + offset * MEMCG_ID_SIZE) & self._mask, MEMCG_ID_SIZE
                )
            else:
                page_index = offset // self._ids_per_page
                key = (swap_type, page_index)
                if key not in self._pages:
                    pfn = None
                    if length is not None and page_index < length:
                        pointer = self._ptr(table + page_index * self._pointer_size)
                        page = self._canonical(pointer & self._mask)
                        delta = page - self._vmemmap
                        if delta >= 0 and delta % self._page_size == 0:
                            pfn = delta // self._page_size
                    self._pages[key] = pfn
                pfn = self._pages[key]
                if pfn is None:
                    return None
                raw = self.module.context.layers.read(
                    self._physical,
                    (pfn << kernel.PAGE_SHIFT)
                    + (offset % self._ids_per_page) * MEMCG_ID_SIZE,
                    MEMCG_ID_SIZE,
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
                    if isinstance(entry, xarray.Lost):
                        vollog.debug("memcg id map: %s", entry)
                        continue
                    if entry.is_value or xarray.is_internal(entry.value):
                        continue
                    self._memcgs[entry.index + base] = self._canonical(
                        entry.value & self._mask
                    )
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
            memcg = self.module.object(
                "mem_cgroup", offset=address & self._mask, absolute=True
            )
            recorded = memcg.id
            if hasattr(recorded, "has_member") and recorded.has_member("id"):
                recorded = recorded.id
            if int(recorded) != memcg_id:
                vollog.debug("memcg id %d: struct says %d", memcg_id, int(recorded))
                return None
            node = memcg.css.cgroup.dereference().kn
            parts = []
            for _ in range(_MAX_CGROUP_DEPTH):
                if not node:
                    break
                kn = node.dereference()
                parts.append(
                    utility.pointer_to_string(kn.name, _NAME_MAX) if kn.name else ""
                )
                node = kn.member("__parent") if kn.has_member("__parent") else kn.parent
            names = [p for p in reversed(parts) if p]
            return "/" + "/".join(names)
        except (exceptions.InvalidAddressException, AttributeError, ValueError):
            return None

    def cgroup(self, swap_type: int, offset: int) -> Optional[str]:
        return self.path(self.memcg_id(swap_type, offset))


class SlotOwnerIndex:
    """(swap type, offset) -> owners, built from page tables and shmem XArrays."""

    def __init__(self) -> None:
        self._owners: Dict[Tuple[int, int], List[Owner]] = {}
        self.stats = {
            "processes": 0,
            "process slots": 0,
            "shmem files": 0,
            "shmem slots": 0,
        }

    def add(self, swap_type: int, offset: int, owner: Owner) -> None:
        self._owners.setdefault((swap_type, offset), []).append(owner)

    def owners(self, swap_type: int, offset: int) -> List[Owner]:
        return self._owners.get((swap_type, offset), [])

    def __len__(self) -> int:
        return len(self._owners)

    def add_processes(
        self, context: interfaces.context.ContextInterface, tasks: Iterable
    ) -> None:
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
                    task.comm
                    if isinstance(task.comm, str)
                    else utility.array_to_string(task.comm)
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
                    self.add(
                        *decoded,
                        Owner(OWNER_PROCESS, pid=pid, comm=comm, address=address),
                    )
                    self.stats["process slots"] += 1

    def add_shmem(
        self, reader: "shmem.ShmemReader", files: Iterable["shmem.ShmemFile"]
    ) -> None:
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
