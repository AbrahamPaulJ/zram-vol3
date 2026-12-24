# This file is Copyright 2026 the zram-vol3 authors and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""zram plugins: devices, per-process swapped pages, coverage, every stored slot with its owner,
shmem (tmpfs, /dev/shm, memfd) files and pages, and YARA over every slot."""

import hashlib
import logging
from typing import Any, Iterator, List, Optional, Tuple, Type, Union

from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.objects import utility
from volatility3.framework.renderers import format_hints
from volatility3.plugins.linux import mountinfo, pslist
from volatility3.plugins.zram_support import kernel, layers, owners, shmem, swap_pte
from volatility3.plugins.zram_support import zram as zram_support
from volatility3.plugins.zram_support.utilities import NOT_ACTIVE, ZramUtilities

vollog = logging.getLogger(__name__)

try:
    from volatility3.plugins import yarascan
except ImportError:
    # Neither yara-x nor yara-python. Importing yarascan raises then, so YaraScan is defined only
    # when it imports; an unconditional import would make every plugin of this module fail to load.
    yarascan = None

#: Recompression priorities 1 to ZRAM_MAX_COMPS - 1 (ZRAM_MAX_COMPS is 4 with CONFIG_ZRAM_MULTI_COMP).
_RECOMPRESSION_PRIORITIES = (1, 2, 3)


def _utilities_requirement() -> interfaces.configuration.RequirementInterface:
    return requirements.VersionRequirement(
        name="zram_utilities", component=ZramUtilities, version=(1, 0, 0)
    )


def _kernel_requirements() -> List[interfaces.configuration.RequirementInterface]:
    """Kernel module, the zram helpers and pslist (every plugin here lists tasks or devices)."""
    return [
        requirements.ModuleRequirement(
            name="kernel", description="Linux kernel", architectures=["Intel64"]
        ),
        _utilities_requirement(),
        requirements.VersionRequirement(
            name="pslist", component=pslist.PsList, version=(4, 0, 0)
        ),
    ]


def _mountinfo_requirement() -> interfaces.configuration.RequirementInterface:
    return requirements.VersionRequirement(
        name="mountinfo", component=mountinfo.MountInfo, version=(1, 2, 0)
    )


def _write(plugin: interfaces.plugins.PluginInterface, name: str, data: bytes) -> str:
    """Writes ``data`` with the plugin's file handler; returns the name the framework kept."""
    with plugin.open(
        interfaces.plugins.FileHandlerInterface.sanitize_filename(name)
    ) as handle:
        handle.write(data)
    return handle.preferred_filename


def _absent(
    value: Optional[Any],
    absent: Type[interfaces.renderers.BaseAbsentValue] = renderers.NotAvailableValue,
) -> Any:
    return absent() if value is None else value


def _stat(
    device: zram_support.ZramDevice, name: str
) -> Union[int, interfaces.renderers.BaseAbsentValue]:
    """A ``struct zram_stats`` counter (atomic64_t), or an absent value if this kernel lacks it."""
    stats = device.zram.stats
    if not stats.has_member(name):
        return renderers.NotAvailableValue()
    return int(stats.member(attr=name).counter)


class Devices(interfaces.plugins.PluginInterface):
    """Lists zram devices used as swap, with their algorithms and counters."""

    _required_framework_version = (2, 28, 0)
    _version = (2, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.ModuleRequirement(
                name="kernel", description="Linux kernel", architectures=["Intel64"]
            ),
            _utilities_requirement(),
        ]

    def _generator(self):
        for area, device in ZramUtilities.zram_devices(
            self.context, self.config["kernel"]
        ):
            algorithms = device.algorithms
            # One column per priority; N/A where no algorithm is set or comp_algs has one entry.
            recompression = tuple(
                algorithms[priority]
                if priority < len(algorithms) and algorithms[priority]
                else renderers.NotApplicableValue()
                for priority in _RECOMPRESSION_PRIORITIES
            )
            pool_pages = renderers.NotAvailableValue()
            pool = device.zram.mem_pool.dereference()
            if pool.has_member("pages_allocated"):
                pool_pages = int(pool.pages_allocated.counter)
            yield (
                0,
                (
                    area.swap_type,
                    _absent(area.disk_name),
                    format_hints.Hex(device.address),
                    device.disksize,
                    _absent(algorithms[0] if algorithms else None),
                )
                + recompression
                + (
                    device.num_slots,
                    _stat(device, "pages_stored"),
                    _stat(device, "same_pages"),
                    _stat(device, "huge_pages"),
                    _stat(device, "bd_count"),
                    _stat(device, "compr_data_size"),
                    pool_pages,
                ),
            )

    def run(self):
        return renderers.TreeGrid(
            [
                ("Swap type", int),
                ("Device", str),
                ("struct zram", format_hints.Hex),
                ("Disk size", int),
                ("Algorithm", str),
            ]
            + [(f"Recompression algorithm {p}", str) for p in _RECOMPRESSION_PRIORITIES]
            + [
                ("Slots", int),
                ("Pages stored", int),
                ("Same-filled", int),
                ("Huge", int),
                ("Written back", int),
                ("Compressed bytes", int),
                ("Pool pages", int),
            ],
            self._generator(),
        )


def _process_requirements() -> List[interfaces.configuration.RequirementInterface]:
    return _kernel_requirements() + [
        requirements.ListRequirement(
            name="pid",
            description="Process IDs to include",
            element_type=int,
            optional=True,
        ),
    ]


def _tasks(
    context: interfaces.context.ContextInterface,
    kernel_module_name: str,
    pids: Optional[List[int]],
) -> Iterator[interfaces.objects.ObjectInterface]:
    filter_func = pslist.PsList.create_pid_filter(pids)
    return pslist.PsList.list_tasks(
        context, kernel_module_name, filter_func=filter_func
    )


class Pages(interfaces.plugins.PluginInterface):
    """Lists every swapped-out page of the selected processes and where its data is."""

    _required_framework_version = (2, 28, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return _process_requirements() + [
            requirements.BooleanRequirement(
                name="dump",
                description="Write each recovered page to a file",
                default=False,
                optional=True,
            )
        ]

    def _generator(self):
        kernel_name = self.config["kernel"]
        kernel_layer = ZramUtilities.zram_kernel_layer(self.context, kernel_name)
        if kernel_layer is None:
            vollog.warning(NOT_ACTIVE)
            return
        nr_swapfiles = kernel_layer.config.get("nr_swapfiles", None)
        for task in _tasks(self.context, kernel_name, self.config.get("pid", None)):
            pid = int(task.pid)
            comm = utility.array_to_string(task.comm)
            for proc_layer, address, kind, entry in ZramUtilities.process_pages(
                self.context, task
            ):
                if kind != layers.PAGE_SWAP:
                    continue
                swap_type, swap_offset = swap_pte.decode(entry)
                row = self._row(
                    proc_layer, swap_type, swap_offset, nr_swapfiles, pid, address
                )
                yield (
                    0,
                    (pid, comm, format_hints.Hex(address), swap_type, swap_offset)
                    + row,
                )

    def _row(
        self,
        proc_layer: layers.ZramSwapMixin,
        swap_type: int,
        swap_offset: int,
        nr_swapfiles: Optional[int],
        pid: int,
        address: int,
    ) -> Tuple:
        absent = renderers.NotApplicableValue
        swap_name = proc_layer.swap_layer_for(swap_type)
        if swap_name is None:
            if nr_swapfiles is not None and swap_type >= nr_swapfiles:
                state = "not a swap device"
            else:
                state = "disk swap"
            return (
                (state,)
                + tuple(absent() for _ in range(7))
                + (renderers.NotApplicableValue(),)
            )
        swap_layer = self.context.layers[swap_name]
        cached_pfn = swap_layer.swap_cache_pfn(swap_offset)
        if cached_pfn is not None:
            # The swap cache copy is the current one (checked before zram, like the kernel).
            data = swap_layer.page(swap_offset)
            file_output = self._dump(data, pid, address, swap_type, swap_offset)
            return (
                "swap cache",
                absent(),
                absent(),
                absent(),
                format_hints.Hex(cached_pfn),
                absent(),
                absent(),
                hashlib.sha256(data).hexdigest(),
                file_output,
            )
        device = swap_layer.device
        slot = device.slot(swap_offset)
        algorithm = _absent(slot.algorithm, absent)
        size = (
            slot.size
            if slot.state in (zram_support.STATE_COMPRESSED, zram_support.STATE_HUGE)
            else absent()
        )
        handle = (
            format_hints.Hex(slot.handle)
            if slot.state != zram_support.STATE_SAME
            else absent()
        )
        try:
            page = device.read_slot(swap_offset)
        except zram_support.ZramError as excp:
            unreadable = renderers.UnreadableValue
            return (
                (excp.state, algorithm, size, handle)
                + tuple(unreadable() for _ in range(4))
                + (renderers.NotApplicableValue(),)
            )
        evidence = page.zs_object
        pfn = format_hints.Hex(evidence.pfn) if evidence else absent()
        index = evidence.index if evidence else absent()
        encoding = evidence.encoding if evidence else absent()
        digest = hashlib.sha256(page.data).hexdigest()
        file_output = self._dump(page.data, pid, address, swap_type, swap_offset)
        return (
            slot.state,
            algorithm,
            size,
            handle,
            pfn,
            index,
            encoding,
            digest,
            file_output,
        )

    def _dump(
        self, data: bytes, pid: int, address: int, swap_type: int, swap_offset: int
    ) -> Union[str, interfaces.renderers.BaseAbsentValue]:
        if not self.config.get("dump", False):
            return renderers.NotApplicableValue()
        return _write(
            self, f"pid.{pid}.{address:#x}.zram{swap_type}.{swap_offset}.page", data
        )

    def run(self):
        return renderers.TreeGrid(
            [
                ("PID", int),
                ("Comm", str),
                ("Virtual address", format_hints.Hex),
                ("Swap type", int),
                ("Swap offset", int),
                ("State", str),
                ("Algorithm", str),
                ("Compressed size", int),
                ("Handle", format_hints.Hex),
                ("Object PFN", format_hints.Hex),
                ("Object index", int),
                ("Obj encoding", str),
                ("SHA-256", str),
                ("File output", str),
            ],
            self._generator(),
        )


class Coverage(interfaces.plugins.PluginInterface):
    """Per process: how many swapped-out pages the zram layer makes readable (zram or swap cache)."""

    _required_framework_version = (2, 28, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return _process_requirements()

    def _generator(self):
        kernel_name = self.config["kernel"]
        kernel_layer = ZramUtilities.zram_kernel_layer(self.context, kernel_name)
        if kernel_layer is None:
            vollog.warning(NOT_ACTIVE)
            return
        nr_swapfiles = kernel_layer.config.get("nr_swapfiles", None)
        for task in _tasks(self.context, kernel_name, self.config.get("pid", None)):
            if not task.mm:
                continue
            counts = dict.fromkeys(
                (
                    "resident",
                    "swapped",
                    "zram",
                    "same",
                    "huge",
                    "compressed",
                    "unreadable",
                    "swap cache",
                    "disk",
                    "special",
                    "other",
                ),
                0,
            )
            for proc_layer, _, kind, entry in ZramUtilities.process_pages(
                self.context, task
            ):
                if kind == layers.PAGE_RESIDENT:
                    counts["resident"] += 1
                elif kind == layers.PAGE_OTHER:
                    counts["other"] += 1
                elif kind == layers.PAGE_SWAP:
                    swap_type, swap_offset = swap_pte.decode(entry)
                    swap_name = proc_layer.swap_layer_for(swap_type)
                    if swap_name is None:
                        if nr_swapfiles is not None and swap_type >= nr_swapfiles:
                            counts["special"] += 1
                        else:
                            counts["swapped"] += 1
                            counts["disk"] += 1
                        continue
                    counts["swapped"] += 1
                    swap_layer = self.context.layers[swap_name]
                    device = swap_layer.device
                    if swap_layer.swap_cache_pfn(swap_offset) is not None:
                        counts["zram"] += 1
                        counts["swap cache"] += 1
                    elif device.is_readable(swap_offset):
                        counts["zram"] += 1
                        state = device.slot(swap_offset).state
                        key = {
                            zram_support.STATE_SAME: "same",
                            zram_support.STATE_HUGE: "huge",
                        }.get(state, "compressed")
                        counts[key] += 1
                    else:
                        counts["unreadable"] += 1
            percent = (
                round(100.0 * counts["zram"] / counts["swapped"], 2)
                if counts["swapped"]
                else renderers.NotApplicableValue()
            )
            yield (
                0,
                (
                    int(task.pid),
                    utility.array_to_string(task.comm),
                    counts["resident"],
                    counts["swapped"],
                    counts["zram"],
                    counts["compressed"],
                    counts["same"],
                    counts["huge"],
                    counts["swap cache"],
                    counts["unreadable"],
                    counts["disk"],
                    counts["special"],
                    counts["other"],
                    percent,
                ),
            )

    def run(self):
        return renderers.TreeGrid(
            [
                ("PID", int),
                ("Comm", str),
                ("Resident", int),
                ("Swapped", int),
                ("Recovered", int),
                ("Compressed", int),
                ("Same-filled", int),
                ("Huge", int),
                ("In swap cache", int),
                ("zram unreadable", int),
                ("Disk swap", int),
                ("Special swap entries", int),
                ("Other non-present", int),
                ("Recovered % of swapped", float),
            ],
            self._generator(),
        )


def _owner_columns(owner: owners.Owner, cgroup: Optional[str]) -> Tuple:
    """The owner part of a Slots / YaraScan row (absent values where a field does not apply)."""
    absent = renderers.NotApplicableValue
    return (
        owner.kind,
        _absent(owner.pid, absent),
        _absent(owner.comm, absent),
        format_hints.Hex(owner.address) if owner.address is not None else absent(),
        format_hints.Hex(owner.inode) if owner.inode is not None else absent(),
        _absent(owner.path, absent) if owner.kind == owners.OWNER_SHMEM else absent(),
        _absent(owner.page_index, absent),
        _absent(cgroup, renderers.NotAvailableValue),
    )


_OWNER_COLUMNS = [
    ("Owner", str),
    ("PID", int),
    ("Comm", str),
    ("Virtual address", format_hints.Hex),
    ("Inode", format_hints.Hex),
    ("File", str),
    ("File page", int),
    ("Cgroup", str),
]


def _owner_requirements() -> List[interfaces.configuration.RequirementInterface]:
    return _kernel_requirements() + [
        _mountinfo_requirement(),
        requirements.BooleanRequirement(
            name="no_owners",
            description="Skip owner attribution (no process or shmem walk)",
            default=False,
            optional=True,
        ),
    ]


def _owner_index(
    context: interfaces.context.ContextInterface,
    kernel_module_name: str,
    no_owners: bool,
) -> Tuple[Optional[owners.SlotOwnerIndex], owners.SwapCgroups]:
    if no_owners:
        return None, owners.SwapCgroups(context.modules[kernel_module_name])
    return ZramUtilities.build_owner_index(context, kernel_module_name)


class Slots(interfaces.plugins.PluginInterface):
    """Lists every used slot of every zram swap device and who owns it (process page, shmem file
    page, memory cgroup)."""

    _required_framework_version = (2, 28, 0)
    _version = (2, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return _owner_requirements() + [
            requirements.BooleanRequirement(
                name="dump",
                description="Write each readable slot's page to a file",
                default=False,
                optional=True,
            ),
        ]

    def _generator(self):
        kernel_name = self.config["kernel"]
        absent = renderers.NotApplicableValue
        index, cgroups = _owner_index(
            self.context, kernel_name, self.config.get("no_owners", False)
        )
        swap_layers = ZramUtilities.swap_layers(self.context, kernel_name)
        for area, device in ZramUtilities.zram_devices(self.context, kernel_name):
            swap_layer = swap_layers.get(area.swap_type)
            for slot in device.iter_slots():
                if slot.state == zram_support.STATE_EMPTY:
                    continue
                digest = renderers.UnreadableValue()
                state = slot.state
                file_output = absent()
                try:
                    page = device.read_slot(slot.index)
                    digest = hashlib.sha256(page.data).hexdigest()
                    if self.config.get("dump", False):
                        file_output = _write(
                            self,
                            f"zram{area.swap_type}.slot{slot.index}.page",
                            page.data,
                        )
                except zram_support.ZramError as excp:
                    state = (
                        excp.state
                        if slot.state in zram_support.READABLE_STATES
                        else slot.state
                    )
                size = (
                    slot.size
                    if slot.state
                    in (zram_support.STATE_COMPRESSED, zram_support.STATE_HUGE)
                    else absent()
                )
                base = (
                    area.swap_type,
                    _absent(area.disk_name),
                    slot.index,
                    state,
                    _absent(slot.algorithm, absent),
                    size,
                    format_hints.Hex(slot.handle)
                    if slot.state != zram_support.STATE_SAME
                    else absent(),
                    digest,
                    file_output,
                )
                cgroup = cgroups.cgroup(area.swap_type, slot.index)
                if index is None:
                    no_owner = (renderers.NotAvailableValue(),) * 7
                    yield (
                        0,
                        base
                        + no_owner
                        + (_absent(cgroup, renderers.NotAvailableValue),),
                    )
                    continue
                found = ZramUtilities.slot_owners(
                    index, swap_layer, area.swap_type, slot.index
                )
                for depth, owner in enumerate(found):
                    yield min(depth, 1), base + _owner_columns(owner, cgroup)

    def run(self):
        return renderers.TreeGrid(
            [
                ("Swap type", int),
                ("Device", str),
                ("Slot", int),
                ("State", str),
                ("Algorithm", str),
                ("Compressed size", int),
                ("Handle", format_hints.Hex),
                ("SHA-256", str),
                ("File output", str),
            ]
            + _OWNER_COLUMNS,
            self._generator(),
        )


def _shmem_requirements() -> List[interfaces.configuration.RequirementInterface]:
    return _kernel_requirements() + [
        _mountinfo_requirement(),
        # The three selections below are applied before any page of a file is read, so each
        # skips the XArray walk, decompression and (with --dump) the file writes of every other
        # file; --filters would only hide rows after all of that work.
        requirements.ListRequirement(
            name="pid",
            description="Only files that these PIDs hold open or mapped",
            element_type=int,
            optional=True,
        ),
        requirements.StringRequirement(
            name="path",
            description="Only the file with this path (skips reading every other file)",
            optional=True,
        ),
        requirements.BooleanRequirement(
            name="swapped",
            description="Only files with pages in swap (skips reading the others)",
            default=False,
            optional=True,
        ),
    ]


def _shmem_files(
    context: interfaces.context.ContextInterface,
    kernel_module_name: str,
    config: interfaces.configuration.HierarchicalDict,
) -> Iterator[Tuple[shmem.ShmemReader, shmem.ShmemFile, List[int]]]:
    """(reader, file, sorted holder PIDs) for every shmem file that passes the selections.

    ``--pid`` selects by holder (fd table or mapping), ``--path`` by path and ``--swapped`` by
    the inode's swap counters, all known before the file's pages are read.
    """
    if ZramUtilities.zram_kernel_layer(context, kernel_module_name) is None:
        vollog.warning(NOT_ACTIVE + ": swapped shmem pages are listed but not read")
    held = ZramUtilities.shmem_holders(context, kernel_module_name)
    reader = ZramUtilities.shmem_reader(context, kernel_module_name)
    wanted = set(config.get("pid", None) or [])
    wanted_path = config.get("path", None)
    swapped_only = config.get("swapped", False)
    for shmem_file in reader.files():
        pids_holding = held.get(shmem_file.inode, set())
        if wanted and not wanted & pids_holding:
            continue
        if wanted_path is not None and shmem_file.path != wanted_path:
            continue
        if swapped_only and not (shmem_file.on_swaplist or shmem_file.swapped):
            continue
        yield reader, shmem_file, sorted(pids_holding)


# A file with more GiB of holes than this is listed with its counts, but neither hashed nor dumped.
# .NET 7 and later keep a 2 TiB memfd per process ("doublemapper", MaxDoubleMappedSize in the
# runtime's doublemapping.cpp), nearly all of it holes.
_MAX_HOLES_GIB = 64


def _rebuild(digest, handle_out, zeros: int, data: bytes = b"") -> None:
    """Appends ``zeros`` zero bytes (at most 1 MiB at a time) and ``data`` to a rebuilt file."""
    while zeros > 0:
        piece = bytes(min(zeros, 1 << 20))
        digest.update(piece)
        if handle_out is not None:
            handle_out.write(piece)
        zeros -= len(piece)
    digest.update(data)
    if handle_out is not None:
        handle_out.write(data)


class ShmemFiles(interfaces.plugins.PluginInterface):
    """Lists tmpfs, /dev/shm, memfd, SysV shm and shared anonymous files with the pages the zram
    layer recovers from swap; --dump writes each file with its swapped pages filled in. Pages
    whose part of the file's page index is lost count as unreadable, never as holes. A file held
    by several processes gets one child row per further holder PID."""

    _required_framework_version = (2, 28, 0)
    _version = (2, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return _shmem_requirements() + [
            requirements.BooleanRequirement(
                name="dump",
                description="Write each file (holes and unreadable pages as zeros)",
                default=False,
                optional=True,
            ),
        ]

    def _generator(self):
        dump = self.config.get("dump", False)
        absent = renderers.NotApplicableValue
        for reader, shmem_file, pids in _shmem_files(
            self.context, self.config["kernel"], self.config
        ):
            counts = dict.fromkeys(
                (
                    "resident",
                    "swapped",
                    "recovered",
                    "swap cache",
                    "unreadable",
                    "pages",
                ),
                0,
            )
            digest = hashlib.sha256()
            handle_out = None
            file_output = absent()
            # From the inode's counters: known before the first page is read.
            held = (shmem_file.nrpages or 0) + (shmem_file.swapped or 0)
            sparse = (
                shmem_file.npages - held
            ) * kernel.PAGE_SIZE > _MAX_HOLES_GIB << 30
            if sparse:
                vollog.warning(
                    "Shmem inode %#x (%s): more than %d GiB of holes; the file is listed, but "
                    "neither hashed nor dumped",
                    shmem_file.inode,
                    shmem_file.path or "no path",
                    _MAX_HOLES_GIB,
                )
            if dump and not sparse:
                name = f"shmem.{shmem_file.inode:#x}.{shmem_file.name or 'noname'}.dmp"
                handle_out = self.open(
                    interfaces.plugins.FileHandlerInterface.sanitize_filename(name)
                )
            try:
                position = 0
                size = shmem_file.size
                for page in reader.pages(shmem_file):
                    counts["pages"] += page.count
                    if page.swapped:
                        counts["swapped"] += 1
                        if page.readable:
                            counts["recovered"] += 1
                        if page.source == shmem.SOURCE_SWAP_CACHE:
                            counts["swap cache"] += 1
                    elif page.source == shmem.SOURCE_RESIDENT:
                        counts["resident"] += 1
                    if not page.readable:
                        counts["unreadable"] += page.count
                    if sparse or page.source == shmem.SOURCE_INDEX:
                        continue  # a lost part: its zeros come with the next gap or the tail
                    start = page.index * kernel.PAGE_SIZE
                    data = page.data if page.readable else bytes(kernel.PAGE_SIZE)
                    data = data[: max(0, size - start)]
                    _rebuild(digest, handle_out, start - position, data)
                    position = start + len(data)
                if not sparse:
                    _rebuild(digest, handle_out, size - position)
            finally:
                if handle_out is not None:
                    handle_out.close()
                    file_output = handle_out.preferred_filename
            holes = shmem_file.npages - counts["pages"]
            if sparse:
                sha = absent()
            elif counts["unreadable"]:
                sha = renderers.UnreadableValue()
            else:
                sha = digest.hexdigest()
            identity = (
                format_hints.Hex(shmem_file.superblock),
                shmem_file.device,
                _absent(shmem_file.mount_point, absent),
                format_hints.Hex(shmem_file.inode),
                shmem_file.ino,
                shmem_file.kind,
                _absent(shmem_file.path),
            )
            yield (
                0,
                identity
                + (
                    shmem_file.unlinked,
                    shmem_file.size,
                    shmem_file.npages,
                    counts["resident"],
                    counts["swapped"],
                    counts["recovered"],
                    counts["swap cache"],
                    counts["unreadable"],
                    holes,
                    shmem_file.on_swaplist,
                    pids[0] if pids else renderers.NotAvailableValue(),
                    sha,
                    file_output,
                ),
            )
            # Further holders: the file's identity again, the counts only on the file's own row.
            for pid in pids[1:]:
                yield (
                    1,
                    identity
                    + tuple(absent() for _ in range(10))
                    + (pid, absent(), absent()),
                )

    def run(self):
        return renderers.TreeGrid(
            [
                ("Superblock", format_hints.Hex),
                ("Device", str),
                ("Mount point", str),
                ("Inode", format_hints.Hex),
                ("Inode number", int),
                ("Kind", str),
                ("Path", str),
                ("Unlinked", bool),
                ("Size", int),
                ("Pages", int),
                ("Resident", int),
                ("Swapped", int),
                ("Recovered", int),
                ("In swap cache", int),
                ("Unreadable", int),
                ("Holes", int),
                ("On shmem_swaplist", bool),
                ("Holder PID", int),
                ("SHA-256", str),
                ("File output", str),
            ],
            self._generator(),
        )


class ShmemPages(interfaces.plugins.PluginInterface):
    """Lists every page of tmpfs, /dev/shm, memfd and other shmem files: resident or in swap, and
    where its data was read from. Where a part of a file's page index is lost, one row with the
    source "index unreadable" stands for the 2**(entry order) pages from its page index on."""

    _required_framework_version = (2, 28, 0)
    _version = (2, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return _shmem_requirements()

    def _generator(self):
        absent = renderers.NotApplicableValue
        for reader, shmem_file, _ in _shmem_files(
            self.context, self.config["kernel"], self.config
        ):
            for page in reader.pages(shmem_file):
                yield (
                    0,
                    (
                        format_hints.Hex(shmem_file.inode),
                        _absent(shmem_file.path),
                        page.index,
                        page.source,
                        page.order,
                        _absent(page.swap_type, absent),
                        _absent(page.swap_offset, absent),
                        format_hints.Hex(page.pfn)
                        if page.pfn is not None
                        else absent(),
                        hashlib.sha256(page.data).hexdigest()
                        if page.readable
                        else renderers.UnreadableValue(),
                    ),
                )

    def run(self):
        return renderers.TreeGrid(
            [
                ("Inode", format_hints.Hex),
                ("Path", str),
                ("Page index", int),
                ("Source", str),
                ("Entry order", int),
                ("Swap type", int),
                ("Swap offset", int),
                ("PFN", format_hints.Hex),
                ("SHA-256", str),
            ],
            self._generator(),
        )


if yarascan is not None:

    class YaraScan(interfaces.plugins.PluginInterface):
        """Scans every used zram slot with YARA rules and names each hit's owner (process page,
        shmem file page, memory cgroup)."""

        _required_framework_version = (2, 28, 0)
        _version = (1, 0, 0)

        @classmethod
        def get_requirements(
            cls,
        ) -> List[interfaces.configuration.RequirementInterface]:
            return (
                _owner_requirements()
                + yarascan.YaraScan.get_yarascan_option_requirements()
                + [
                    requirements.VersionRequirement(
                        name="yarascanner",
                        component=yarascan.YaraScanner,
                        version=(2, 1, 1),
                    ),
                    requirements.VersionRequirement(
                        name="yarascan", component=yarascan.YaraScan, version=(2, 0, 0)
                    ),
                ]
            )

        def _generator(self):
            rules = yarascan.YaraScan.process_yara_options(dict(self.config))
            if rules is None:
                return
            scanner = yarascan.YaraScanner(rules=rules)
            kernel_name = self.config["kernel"]
            index, cgroups = _owner_index(
                self.context, kernel_name, self.config.get("no_owners", False)
            )
            swap_layers = ZramUtilities.swap_layers(self.context, kernel_name)
            for area, device in ZramUtilities.zram_devices(self.context, kernel_name):
                swap_layer = swap_layers.get(area.swap_type)
                for slot in device.iter_slots():
                    if slot.state not in zram_support.READABLE_STATES:
                        continue
                    try:
                        data = device.read_slot(slot.index).data
                    except zram_support.ZramError:
                        continue
                    for offset, rule, component, value in scanner(data, 0):
                        cgroup = cgroups.cgroup(area.swap_type, slot.index)
                        found = ZramUtilities.slot_owners(
                            index, swap_layer, area.swap_type, slot.index
                        )
                        for depth, owner in enumerate(found):
                            columns = _owner_columns(owner, cgroup)
                            if owner.address is not None:
                                columns = (
                                    columns[:3]
                                    + (format_hints.Hex(owner.address + offset),)
                                    + columns[4:]
                                )
                            hit = format_hints.HexBytes(value)
                            yield (
                                min(depth, 1),
                                (
                                    area.swap_type,
                                    slot.index,
                                    offset,
                                    rule,
                                    component,
                                    hit,
                                )
                                + columns,
                            )

        def run(self):
            return renderers.TreeGrid(
                [
                    ("Swap type", int),
                    ("Slot", int),
                    ("Offset in page", int),
                    ("Rule", str),
                    ("Component", str),
                    ("Value", format_hints.HexBytes),
                ]
                + _OWNER_COLUMNS,
                self._generator(),
            )
