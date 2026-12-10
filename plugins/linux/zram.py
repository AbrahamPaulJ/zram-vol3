# This file is Copyright 2026 the zram-vol3 authors and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""zram plugins: devices, per-process swapped pages, coverage, and every stored slot."""

import hashlib
import logging
from typing import List, Optional

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.objects import utility
from volatility3.framework.renderers import format_hints
from volatility3.plugins.linux import pslist
from volatility3.plugins.zram_support import discovery, layers, swap_pte
from volatility3.plugins.zram_support import zram as zram_support

vollog = logging.getLogger(__name__)

_NOT_ACTIVE = (
    "The zram layer is not active on the kernel layer: there is no zram swap area, the ISF lacks "
    "zram.ko types, or --zram-disable was given"
)


def _absent(value, absent=renderers.NotAvailableValue):
    return absent() if value is None else value


def _stat(device: zram_support.ZramDevice, name: str):
    """A ``struct zram_stats`` counter (atomic64_t), or an absent value if this kernel lacks it."""
    stats = device.zram.stats
    if not stats.has_member(name):
        return renderers.NotAvailableValue()
    return int(stats.member(attr=name).counter)


class Devices(interfaces.plugins.PluginInterface):
    """Lists zram devices used as swap, with their algorithms and counters."""

    _required_framework_version = (2, 28, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.ModuleRequirement(
                name="kernel", description="Linux kernel", architectures=["Intel64"]
            ),
        ]

    def _generator(self):
        module = self.context.modules[self.config["kernel"]]
        for area, device in discovery.zram_devices(self.context, module):
            algorithms = device.algorithms
            recompression = ", ".join(a for a in algorithms[1:] if a)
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
                    recompression or renderers.NotApplicableValue(),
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
                ("Recompression algorithms", str),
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


class _ProcessPagesMixin:
    """Shared by Pages and Coverage (a mixin, so it is not listed as a plugin)."""

    @classmethod
    def _process_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.ModuleRequirement(
                name="kernel", description="Linux kernel", architectures=["Intel64"]
            ),
            requirements.VersionRequirement(
                name="pslist", component=pslist.PsList, version=(4, 0, 0)
            ),
            requirements.ListRequirement(
                name="pid", description="Process IDs to include", element_type=int, optional=True
            ),
        ]

    def _kernel_layer(self) -> Optional[layers.LinuxZramIntel32e]:
        module = self.context.modules[self.config["kernel"]]
        layer = self.context.layers[module.layer_name]
        if not isinstance(layer, layers.LinuxZramIntel32e):
            vollog.warning(_NOT_ACTIVE)
            return None
        return layer

    def _tasks(self):
        filter_func = pslist.PsList.create_pid_filter(self.config.get("pid", None))
        return pslist.PsList.list_tasks(
            self.context, self.config["kernel"], filter_func=filter_func
        )

    def _pages(self, task):
        """Yields (process layer, virtual address, kind, leaf entry) for every page of every VMA."""
        if not task.mm:
            return
        try:
            proc_layer = self.context.layers[task.add_process_layer()]
        except exceptions.InvalidAddressException:
            vollog.debug(f"PID {task.pid}: no process layer")
            return
        for vma in task.mm.get_vma_iter():
            start, end = int(vma.vm_start), int(vma.vm_end)
            for address in range(start, end, proc_layer.page_size):
                kind, entry = proc_layer.classify(address)
                yield proc_layer, address, kind, entry


class Pages(_ProcessPagesMixin, interfaces.plugins.PluginInterface):
    """Lists every swapped-out page of the selected processes and where its data is."""

    _required_framework_version = (2, 28, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return cls._process_requirements() + [
            requirements.BooleanRequirement(
                name="dump",
                description="Write each recovered page to a file",
                default=False,
                optional=True,
            )
        ]

    def _generator(self):
        kernel_layer = self._kernel_layer()
        if kernel_layer is None:
            return
        nr_swapfiles = kernel_layer.config.get("nr_swapfiles", None)
        for task in self._tasks():
            pid = int(task.pid)
            comm = utility.array_to_string(task.comm)
            for proc_layer, address, kind, entry in self._pages(task):
                if kind != layers.PAGE_SWAP:
                    continue
                swap_type, swap_offset = swap_pte.decode(entry)
                row = self._row(proc_layer, swap_type, swap_offset, nr_swapfiles, pid, address)
                yield (0, (pid, comm, format_hints.Hex(address), swap_type, swap_offset) + row)

    def _row(self, proc_layer, swap_type, swap_offset, nr_swapfiles, pid, address):
        absent = renderers.NotApplicableValue
        swap_name = proc_layer.swap_layer_for(swap_type)
        if swap_name is None:
            if nr_swapfiles is not None and swap_type >= nr_swapfiles:
                state = "not a swap device"
            else:
                state = "disk swap"
            return (state,) + tuple(absent() for _ in range(7)) + (renderers.NotApplicableValue(),)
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
            format_hints.Hex(slot.handle) if slot.state != zram_support.STATE_SAME else absent()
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
        return (slot.state, algorithm, size, handle, pfn, index, encoding, digest, file_output)

    def _dump(self, data: bytes, pid: int, address: int, swap_type: int, swap_offset: int):
        if not self.config.get("dump", False):
            return renderers.NotApplicableValue()
        file_name = f"pid.{pid}.{address:#x}.zram{swap_type}.{swap_offset}.page"
        with self.open(file_name) as handle_out:
            handle_out.write(data)
        return file_name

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


class Coverage(_ProcessPagesMixin, interfaces.plugins.PluginInterface):
    """Per process: how many swapped-out pages the zram layer makes readable (zram or swap cache)."""

    _required_framework_version = (2, 28, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return cls._process_requirements()

    def _generator(self):
        kernel_layer = self._kernel_layer()
        if kernel_layer is None:
            return
        nr_swapfiles = kernel_layer.config.get("nr_swapfiles", None)
        for task in self._tasks():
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
            for proc_layer, _, kind, entry in self._pages(task):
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


class Slots(interfaces.plugins.PluginInterface):
    """Lists every used slot of every zram swap device, independent of processes."""

    _required_framework_version = (2, 28, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.ModuleRequirement(
                name="kernel", description="Linux kernel", architectures=["Intel64"]
            ),
            requirements.BooleanRequirement(
                name="dump",
                description="Write each readable slot's page to a file",
                default=False,
                optional=True,
            ),
        ]

    def _generator(self):
        module = self.context.modules[self.config["kernel"]]
        absent = renderers.NotApplicableValue
        for area, device in discovery.zram_devices(self.context, module):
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
                        file_output = f"zram{area.swap_type}.slot{slot.index}.page"
                        with self.open(file_output) as handle_out:
                            handle_out.write(page.data)
                except zram_support.ZramError as excp:
                    state = excp.state if slot.state in zram_support.READABLE_STATES else slot.state
                size = (
                    slot.size
                    if slot.state in (zram_support.STATE_COMPRESSED, zram_support.STATE_HUGE)
                    else absent()
                )
                yield (
                    0,
                    (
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
                    ),
                )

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
            ],
            self._generator(),
        )
