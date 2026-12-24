# This file is Copyright 2026 the zram-vol3 authors and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""tmpfs, ``/dev/shm``, memfd, SysV shm and shared anonymous memory: every shmem file and its pages,
including the pages that were swapped to zram.

Shmem pages are swapped through the page cache, not through page tables: ``shmem_writepage``
(``shmem_writeout`` on 7.0) replaces the folio in ``inode->i_mapping->i_pages`` with a swap value
entry and the PTEs that mapped it are cleared, not turned into swap PTEs (measured on 7.0: pagemap
reads "none" for every page of a fully swapped, mapped memfd). So only the inode's XArray leads to
these pages. Per kernel (paper section 4.9):

* the value entry is ``xa_mk_value(swp_entry.val)``: type in the top 5 of 63 bits, offset below;
* 5.15 to 6.8 split a large shmem folio before swap-out (order-0 entries only); 7.0 with
  ``CONFIG_THP_SWAP`` swaps it whole: one value entry of the folio's order at the aligned index,
  page ``j`` at swap offset + ``j``;
* resident folios of any order: page ``j`` is ``struct page`` + ``j`` (vmemmap is contiguous). From
  5.17 a large folio is one entry of its order; 5.15 and 5.16 store one order-0 entry per page, all
  pointing at the head page, so ``j`` comes from the head's ``index`` (as in ``find_subpage``);
* inodes that hold swap are on ``shmem_swaplist`` (``shmem_inode_info.swaplist``, inside an
  anonymous union from 6.8); all shmem inodes are on their superblock's ``s_inodes`` list, and the
  shmem superblocks are those with ``s_type == &shmem_fs_type``, including the internal mount
  ``shm_mnt`` that holds memfds, SysV shm and shared anonymous mappings (no mount namespace shows
  it, so a mount-table walk such as stock ``linux.pagecache.Files`` never lists them).

Swapped pages are read through the kernel layer's zram swap layers (``ZramSwapLayer.page``), which
check the swap cache first, as the kernel does.

A page is a hole only if its slot in the XArray was read and is empty. Where a part of the XArray
cannot be read or does not belong to the file, one :class:`ShmemPage` with ``SOURCE_INDEX`` stands
for all the pages it covers, so no caller can take them for holes.
"""

import dataclasses
import logging
import stat
from typing import Dict, Iterable, Iterator, List, Optional, Set, Tuple, Union

from volatility3.framework import constants, exceptions, interfaces
from volatility3.framework.objects import templates, utility

from . import kernel, xarray, zram

vollog = logging.getLogger(__name__)

SOURCE_RESIDENT = "resident"
SOURCE_ZRAM = "zram"
SOURCE_SWAP_CACHE = "swap cache"
SOURCE_DISK = "disk swap"
SOURCE_UNREADABLE = "unreadable"
SOURCE_INDEX = "index unreadable"
SOURCE_NOT_SWAP = "unknown swap type"

KIND_TMPFS = "tmpfs file"
KIND_MEMFD = "memfd"
KIND_SYSV = "SysV shm"
KIND_SHARED_ANON = "shared anonymous"
KIND_INTERNAL = "internal shmem"

_NAME_MAX = 256
# Guards against smeared or looping structures, far above anything a real system holds: dentry
# chains deeper than 64 directories, and lists (superblocks, inodes of one superblock, the shmem
# swaplist) longer than 2**20 entries.
_MAX_DEPTH = 64
_MAX_LIST = 1 << 20
# The fd table size bound LinuxUtilities.files_descriptors_for_process applies (corruption check).
_MAX_FDS = 500000
# First kernel with multi-index page cache entries (commit 6b24ca4a1a8d), and the pages of the only
# large folio shmem makes on x86-64 before it (HPAGE_PMD_NR).
_MULTI_INDEX_SINCE = (5, 17)
_HPAGE_PMD_NR = 512
# include/linux/kdev_t.h: MINORBITS 20, MINORMASK (1 << MINORBITS) - 1.
MINORBITS = 20


def resolve(context: interfaces.context.ContextInterface, template):
    """A template's full definition (child templates of named types are references)."""
    if isinstance(template, templates.ReferenceTemplate):
        return context.symbol_space.get_type(template.vol.type_name)
    return template


def member_offset(
    context: interfaces.context.ContextInterface, template, name: str
) -> Optional[int]:
    """Offset of ``name`` in a struct template, looking inside anonymous members at any depth.

    dwarf2json emits anonymous unions and structs as ``unnamed_field_N``; ``shmem_inode_info.swaplist``
    sits two levels down from 6.8 (``union { dir_offsets; struct { shrinklist; swaplist; }; }``).
    """
    template = resolve(context, template)
    if template.has_member(name):
        return template.relative_child_offset(name)
    for member in template.members:
        if not member.startswith("unnamed_field"):
            continue
        try:
            inner = member_offset(context, template.child_template(member), name)
        except (AttributeError, TypeError, exceptions.SymbolError):
            inner = None
        if inner is not None:
            return template.relative_child_offset(member) + inner
    return None


def kernel_dev(dev: int) -> str:
    """``MAJOR:MINOR`` of a kernel ``dev_t`` (``MAJOR``/``MINOR`` in include/linux/kdev_t.h)."""
    return f"{dev >> MINORBITS}:{dev & ((1 << MINORBITS) - 1)}"


@dataclasses.dataclass
class ShmemFile:
    """One regular shmem inode."""

    inode: int
    ino: int
    size: int
    superblock: int
    device: str
    mount_point: Optional[str]
    name: Optional[str]
    path: Optional[str]
    kind: str
    unlinked: bool
    on_swaplist: bool
    swapped: Optional[int]
    nrpages: Optional[int]

    @property
    def npages(self) -> int:
        return (self.size + kernel.PAGE_SIZE - 1) // kernel.PAGE_SIZE


@dataclasses.dataclass(frozen=True)
class ShmemPage:
    """One page of a shmem file as the XArray describes it, or (``SOURCE_INDEX``) the ``count``
    pages from ``index`` on whose part of the XArray could not be read."""

    index: int
    source: str
    order: int
    swap_type: Optional[int] = None
    swap_offset: Optional[int] = None
    pfn: Optional[int] = None
    data: Optional[bytes] = None
    error: Optional[str] = None
    count: int = 1

    @property
    def swapped(self) -> bool:
        return self.swap_type is not None

    @property
    def readable(self) -> bool:
        return self.data is not None


class ShmemReader:
    """Enumerates shmem files and reads their pages, swapped ones included."""

    def __init__(
        self,
        context: interfaces.context.ContextInterface,
        module: interfaces.context.ModuleInterface,
        mount_points: Optional[Dict[int, str]] = None,
    ) -> None:
        self.context = context
        self.module = module
        self.layer = context.layers[module.layer_name]
        self._mask = getattr(self.layer, "address_mask", (1 << 64) - 1)
        canonicalize = getattr(self.layer, "canonicalize", lambda x: x)
        # canonicalize() expects a masked address: mask first, so canonical input is a no-op.
        self._canonical = lambda value: canonicalize(value & self._mask)
        self.physical = self.layer.config["memory_layer"]
        self.walker = xarray.XArrayWalker(module)
        self.vmemmap = zram.vmemmap_start(module)
        page_type = module.get_type("page")
        self.page_struct_size = page_type.size
        # Offset of page.index, only where the page's place in its folio has to come from it.
        self._head_index = None
        version = kernel.module_version(
            module, self.layer.config.get("kernel_banner", None)
        )
        if version is not None and version < _MULTI_INDEX_SINCE:
            self._head_index = member_offset(context, page_type, "index")
        self.mount_points = mount_points or {}
        self._nr_swapfiles = self.layer.config.get("nr_swapfiles", None)
        inode_type = module.get_type("inode")
        self._i_pages = module.get_type("address_space").relative_child_offset(
            "i_pages"
        )
        self._i_sb_list = inode_type.relative_child_offset("i_sb_list")
        sb_type = module.get_type("super_block")
        self._s_list = sb_type.relative_child_offset("s_list")
        self._s_inodes = sb_type.relative_child_offset("s_inodes")
        self._i_dentry = member_offset(context, inode_type, "i_dentry")
        dentry_type = module.get_type("dentry")
        self._d_alias = None
        if dentry_type.has_member("d_u"):
            self._d_alias = dentry_type.relative_child_offset("d_u") + member_offset(
                context, dentry_type.child_template("d_u"), "d_alias"
            )
        else:
            self._d_alias = member_offset(context, dentry_type, "d_alias")
        sii = module.get_type("shmem_inode_info")
        self._vfs_inode = sii.relative_child_offset("vfs_inode")
        self._swaplist = member_offset(context, sii, "swaplist")
        self._has_swapped = sii.has_member("swapped")
        self._swaplist_inodes: Optional[Set[int]] = None

    # Raw helpers: list walking stays on raw words because ``swaplist`` sits inside anonymous
    # unions (its offset comes from :func:`member_offset`), and one walker serves every list.

    def _ptr(self, address: int) -> int:
        return int.from_bytes(self.layer.read(address & self._mask, 8), "little")

    def _list(self, head: int, limit: int = _MAX_LIST) -> Iterator[int]:
        """Addresses of the ``list_head`` nodes on the list at ``head`` (not the head itself)."""
        head &= self._mask
        seen = set()
        node = self._ptr(head)
        while node & self._mask != head and node and len(seen) < limit:
            if node in seen:
                break
            seen.add(node)
            yield self._canonical(node & self._mask)
            node = self._ptr(node)

    # Enumeration

    def superblocks(self) -> List[int]:
        """Addresses of every superblock whose ``s_type`` is ``&shmem_fs_type``."""
        module = self.module
        if not (
            module.has_symbol("super_blocks") and module.has_symbol("shmem_fs_type")
        ):
            vollog.info(
                "ISF has no super_blocks / shmem_fs_type: shmem files not listed"
            )
            return []
        fs_type = self._canonical(module.get_absolute_symbol_address("shmem_fs_type"))
        found = []
        for node in self._list(module.get_absolute_symbol_address("super_blocks")):
            sb = node - self._s_list
            try:
                superblock = module.object(
                    "super_block", offset=sb & self._mask, absolute=True
                )
                if self._canonical(int(superblock.s_type) & self._mask) == fs_type:
                    found.append(sb)
            except exceptions.InvalidAddressException:
                continue
        return found

    def internal_superblock(self) -> Optional[int]:
        """The superblock of ``shm_mnt`` (memfd, SysV shm, shared anonymous memory)."""
        if not self.module.has_symbol("shm_mnt"):
            return None
        try:
            mnt = self._ptr(self.module.get_absolute_symbol_address("shm_mnt"))
            if not mnt:
                return None
            vfsmount = self.module.object(
                "vfsmount", offset=mnt & self._mask, absolute=True
            )
            return self._canonical(int(vfsmount.mnt_sb) & self._mask)
        except (exceptions.InvalidAddressException, AttributeError):
            return None

    def swaplist_inodes(self) -> Set[int]:
        """Addresses of the inodes on ``shmem_swaplist`` (every shmem inode that holds swap)."""
        if self._swaplist_inodes is None:
            found: Set[int] = set()
            if self.module.has_symbol("shmem_swaplist") and self._swaplist is not None:
                head = self.module.get_absolute_symbol_address("shmem_swaplist")
                try:
                    for node in self._list(head):
                        found.add(
                            self._canonical(
                                (node - self._swaplist + self._vfs_inode) & self._mask
                            )
                        )
                except exceptions.InvalidAddressException as excp:
                    vollog.debug("shmem_swaplist unreadable: %s", excp)
            self._swaplist_inodes = found
        return self._swaplist_inodes

    def files(self) -> Iterator[ShmemFile]:
        """Every regular file on a shmem superblock, plus swaplist inodes missed by that walk."""
        internal = self.internal_superblock()
        swaplist = self.swaplist_inodes()
        seen: Set[int] = set()
        for sb in self.superblocks():
            try:
                nodes = list(self._list(sb + self._s_inodes))
            except exceptions.InvalidAddressException:
                continue
            for node in nodes:
                address = self._canonical((node - self._i_sb_list) & self._mask)
                if address in seen:
                    continue
                seen.add(address)
                found = self.describe(address, internal, swaplist)
                if found is not None:
                    yield found
        for address in sorted(swaplist - seen):
            found = self.describe(address, internal, swaplist)
            if found is not None:
                yield found

    def describe(
        self,
        address: int,
        internal: Optional[int] = None,
        swaplist: Optional[Set[int]] = None,
    ) -> Optional[ShmemFile]:
        """A :class:`ShmemFile` for the inode at ``address``, or None if it is not a regular file."""
        try:
            inode = self.module.object(
                "inode", offset=address & self._mask, absolute=True
            )
            if not stat.S_ISREG(int(inode.i_mode)):
                return None
            sb = self._canonical(int(inode.i_sb) & self._mask)
            superblock = self.module.object(
                "super_block", offset=sb & self._mask, absolute=True
            )
            device = kernel_dev(int(superblock.s_dev))
            size = int(inode.i_size)
            ino = int(inode.i_ino)
            mapping = int(inode.i_mapping)
            nrpages = None
            if mapping:
                space = self.module.object(
                    "address_space", offset=mapping & self._mask, absolute=True
                )
                nrpages = int(space.nrpages) if space.has_member("nrpages") else None
        except exceptions.InvalidAddressException:
            return None
        swapped = None
        if self._has_swapped:
            try:
                info = self.module.object(
                    "shmem_inode_info",
                    offset=(address - self._vfs_inode) & self._mask,
                    absolute=True,
                )
                swapped = int(info.swapped)
            except exceptions.InvalidAddressException:
                swapped = None
        name, relative, unlinked = self._dentry_path(address)
        if internal is None:
            internal = self.internal_superblock()
        mount_point = self.mount_points.get(sb)
        if sb == internal:
            mount_point = None
            if name and name.startswith("memfd:"):
                kind = KIND_MEMFD
            elif name and name.startswith("SYSV"):
                kind = KIND_SYSV
            elif name == "dev/zero":
                kind = KIND_SHARED_ANON
            else:
                kind = KIND_INTERNAL
            path = "/" + name if name else None
            unlinked = True
        else:
            kind = KIND_TMPFS
            path = None
            if relative is not None:
                prefix = "" if mount_point in (None, "/") else mount_point
                path = prefix + relative if mount_point is not None else relative
        if swaplist is None:
            swaplist = self.swaplist_inodes()
        return ShmemFile(
            inode=address,
            ino=ino,
            size=size,
            superblock=sb,
            device=device,
            mount_point=mount_point,
            name=name,
            path=path,
            kind=kind,
            unlinked=unlinked,
            on_swaplist=address in swaplist,
            swapped=swapped,
            nrpages=nrpages,
        )

    def _dentry_path(self, inode: int) -> Tuple[Optional[str], Optional[str], bool]:
        """(name, path inside the superblock, unlinked) from the inode's first dentry alias."""
        if self._i_dentry is None or self._d_alias is None:
            return None, None, False
        try:
            # i_dentry and d_alias sit in anonymous unions: their offsets come from member_offset.
            first = self._ptr(inode + self._i_dentry)
            if not first:
                return None, None, True
            current = self._dentry((first - self._d_alias) & self._mask)
            name = self._dentry_name(current)
            # d_unhashed(): an unlinked dentry is off the hash list (d_hash.pprev NULL).
            unlinked = not int(current.d_hash.pprev)
            parts = []
            for _ in range(_MAX_DEPTH):
                parent = int(current.d_parent) & self._mask
                if parent == current.vol.offset & self._mask:
                    break
                parts.append(self._dentry_name(current) or "?")
                current = self._dentry(parent)
            if not parts:
                return name, None, False
            return name, "/" + "/".join(reversed(parts)), unlinked
        except exceptions.InvalidAddressException:
            return None, None, False

    def _dentry(self, address: int) -> interfaces.objects.ObjectInterface:
        return self.module.object("dentry", offset=address, absolute=True)

    def _dentry_name(self, dentry: interfaces.objects.ObjectInterface) -> Optional[str]:
        name = dentry.d_name.name
        if not name:
            return None
        try:
            return utility.pointer_to_string(name, _NAME_MAX)
        except ValueError:  # no terminator within _NAME_MAX
            return None

    # Pages

    def entries(
        self, shmem_file: ShmemFile
    ) -> Iterator[Union[xarray.Entry, xarray.Lost]]:
        """XArray entries of the file's page cache below ``i_size``, in index order, with a
        :class:`.xarray.Lost` for each part that could not be read. One warning per file says
        how many there were."""
        try:
            inode = self.module.object(
                "inode", offset=shmem_file.inode & self._mask, absolute=True
            )
            mapping = int(inode.i_mapping)
        except exceptions.InvalidAddressException as excp:
            found = iter([xarray.Lost(0, None, f"i_mapping: {excp}")])
        else:
            found = self.walker.entries_at(mapping + self._i_pages)
        limit = shmem_file.npages
        lost = 0
        for entry in found:
            if entry.index >= limit:
                break
            if isinstance(entry, xarray.Lost):
                lost += 1
                vollog.debug(
                    "inode %#x: page index lost from %d on: %s",
                    shmem_file.inode,
                    entry.index,
                    entry.reason,
                )
            yield entry
        if lost:
            vollog.warning(
                "Shmem inode %#x (%s): %d part(s) of its page index could not be read; the "
                "pages there are unknown, not holes",
                shmem_file.inode,
                shmem_file.path or "no path",
                lost,
            )

    def swap_entries(self, shmem_file: ShmemFile) -> Iterator[Tuple[int, int, int]]:
        """(page index, swap type, swap offset) for every swapped page, without reading data."""
        limit = shmem_file.npages
        for entry in self.entries(shmem_file):
            if isinstance(entry, xarray.Lost) or not entry.is_value:
                continue
            swap_type, offset = xarray.swap_entry(entry.value)
            for j in range(entry.pages):
                if entry.index + j >= limit:
                    break
                yield entry.index + j, swap_type, offset + j

    def pages(self, shmem_file: ShmemFile, read: bool = True) -> Iterator[ShmemPage]:
        """Every page the XArray holds below ``i_size``, in index order, with its data, and one
        ``SOURCE_INDEX`` record for the pages of each part of the XArray that was lost."""
        limit = shmem_file.npages
        for entry in self.entries(shmem_file):
            if isinstance(entry, xarray.Lost):
                rest = limit - entry.index
                order = entry.order
                if order is None:  # the whole index: the order that covers the file
                    order = (rest - 1).bit_length()
                yield ShmemPage(
                    entry.index,
                    SOURCE_INDEX,
                    order,
                    error=entry.reason,
                    count=min(1 << order, rest),
                )
                continue
            for j in range(entry.pages):
                index = entry.index + j
                if index >= limit:
                    break
                if entry.is_value:
                    swap_type, offset = xarray.swap_entry(entry.value)
                    yield self._swapped_page(
                        index, entry.order, swap_type, offset + j, read
                    )
                else:
                    yield self._resident_page(index, entry.order, entry.value, j, read)

    def _resident_page(
        self, index: int, order: int, folio: int, j: int, read: bool
    ) -> ShmemPage:
        delta = self._canonical(folio & self._mask) - self.vmemmap
        if delta < 0 or delta % self.page_struct_size:
            return ShmemPage(
                index, SOURCE_UNREADABLE, order, error=f"not a struct page: {folio:#x}"
            )
        if self._head_index is not None:
            try:
                j = index - self._ptr(folio + self._head_index)
            except exceptions.InvalidAddressException as excp:
                return ShmemPage(index, SOURCE_UNREADABLE, order, error=str(excp))
            if not 0 <= j < _HPAGE_PMD_NR:
                return ShmemPage(
                    index,
                    SOURCE_UNREADABLE,
                    order,
                    error=f"struct page {folio:#x} is now page {index - j} of a file",
                )
        pfn = delta // self.page_struct_size + j
        data = None
        if read:
            try:
                data = self.context.layers.read(
                    self.physical, pfn << kernel.PAGE_SHIFT, kernel.PAGE_SIZE
                )
            except exceptions.InvalidAddressException as excp:
                return ShmemPage(
                    index, SOURCE_UNREADABLE, order, pfn=pfn, error=str(excp)
                )
        return ShmemPage(index, SOURCE_RESIDENT, order, pfn=pfn, data=data)

    def swap_layer(self, swap_type: int):
        """The zram swap layer installed for this swap type, or None."""
        finder = getattr(self.layer, "swap_layer_for", None)
        name = finder(swap_type) if finder else None
        return self.context.layers[name] if name else None

    def _swapped_page(
        self, index: int, order: int, swap_type: int, offset: int, read: bool
    ) -> ShmemPage:
        swap_layer = self.swap_layer(swap_type)
        if swap_layer is None:
            if self._nr_swapfiles is not None and swap_type >= self._nr_swapfiles:
                source = SOURCE_NOT_SWAP
            else:
                source = SOURCE_DISK
            return ShmemPage(index, source, order, swap_type, offset)
        pfn = swap_layer.swap_cache_pfn(offset)
        source = SOURCE_SWAP_CACHE if pfn is not None else SOURCE_ZRAM
        data = None
        if read:
            try:
                data = swap_layer.page(offset)
            except (zram.ZramError, exceptions.InvalidAddressException) as excp:
                state = getattr(excp, "state", None)
                return ShmemPage(
                    index,
                    SOURCE_UNREADABLE,
                    order,
                    swap_type,
                    offset,
                    pfn,
                    error=f"{state}: {excp}" if state else str(excp),
                )
        elif not swap_layer.device.is_readable(offset) and pfn is None:
            return ShmemPage(index, SOURCE_UNREADABLE, order, swap_type, offset)
        return ShmemPage(index, source, order, swap_type, offset, pfn, data)


def holders(
    context: interfaces.context.ContextInterface,
    module_name: str,
    tasks: Iterable[interfaces.objects.ObjectInterface],
) -> Dict[int, Set[int]]:
    """Inode address -> PIDs that hold the inode open (fd table) or mapped (VMA ``vm_file``).

    Open files come from the ``files_struct`` extension's ``get_fds`` and ``get_max_fds``, with
    the corruption bound ``LinuxUtilities.files_descriptors_for_process`` uses. That helper itself
    is not called: it also builds every descriptor's path, which only the inode is needed of, and
    that tripled the time of the shmem plugins on the probe images.
    """
    module = context.modules[module_name]
    layer = context.layers[module.layer_name]
    canonical = getattr(layer, "canonicalize", lambda x: x)
    mask = getattr(layer, "address_mask", (1 << 64) - 1)
    result: Dict[int, Set[int]] = {}

    def note(filp, pid):
        try:
            inode = int(filp.f_inode) if filp.has_member("f_inode") else 0
            if not inode:
                inode = int(filp.f_path.dentry.dereference().d_inode)
        except (exceptions.InvalidAddressException, AttributeError):
            return
        if inode:
            result.setdefault(canonical(inode & mask), set()).add(pid)

    file_type = module.symbol_table_name + constants.BANG + "file"
    for task in tasks:
        pid = int(task.pid)
        try:
            files = task.files
            table = files.get_fds() if files else 0
            count = int(files.get_max_fds()) if table else 0
            if 0 < count <= _MAX_FDS:
                for filp in utility.array_of_pointers(
                    table, count=count, subtype=file_type, context=context
                ):
                    if filp and filp.is_readable():
                        note(filp.dereference(), pid)
        except exceptions.InvalidAddressException:
            pass
        try:
            if task.mm:
                for vma in task.mm.get_vma_iter():
                    if vma.vm_file and vma.vm_file.is_readable():
                        note(vma.vm_file.dereference(), pid)
        except (exceptions.InvalidAddressException, AttributeError):
            pass
    return result
