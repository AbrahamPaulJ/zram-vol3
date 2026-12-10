# This file is Copyright 2026 the zram-vol3 authors and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Versioned entry points of the zram support package, for plugins to require.

Every helper a plugin calls is a classmethod of :class:`ZramUtilities` taking the context and the
kernel module name first (the shape of upstream's ``LinuxUtilities``), so a plugin, ours or a
future upstream one, declares ``VersionRequirement(component=ZramUtilities, ...)`` and a change of
any signature, or of the layer methods plugins reach through it (``classify``,
``swap_layer_for``, ``swap_cache_pfn``, ``page``, ``device``), bumps the major version.

The callers must also require ``linux.pslist.PsList`` (4.0.0) and, for the owner index and shmem
files, ``linux.mountinfo.MountInfo`` (1.2.0), whose classmethods these helpers use.
"""

import logging
from typing import Dict, Iterable, Iterator, List, Optional, Set, Tuple

from volatility3 import framework
from volatility3.framework import exceptions, interfaces
from volatility3.plugins.linux import mountinfo, pslist

from . import discovery, layers, owners, shmem, zram

vollog = logging.getLogger(__name__)

#: Plugin warning when the kernel layer has no zram support installed.
NOT_ACTIVE = (
    "The zram layer is not active on the kernel layer: there is no zram swap area, the ISF lacks "
    "zram.ko types, or --zram-disable was given"
)


class ZramUtilities(interfaces.configuration.VersionableInterface):
    """Helpers shared by the ``linux.zram`` plugins."""

    _version = (1, 0, 0)
    _required_framework_version = (2, 28, 0)

    framework.require_interface_version(*_required_framework_version)

    @classmethod
    def zram_kernel_layer(
        cls, context: interfaces.context.ContextInterface, kernel_module_name: str
    ) -> Optional[layers.ZramSwapMixin]:
        """The kernel layer when the zram automagic installed itself on it, else None."""
        module = context.modules[kernel_module_name]
        layer = context.layers[module.layer_name]
        return layer if isinstance(layer, layers.ZramSwapMixin) else None

    @classmethod
    def swap_areas(
        cls, context: interfaces.context.ContextInterface, kernel_module_name: str
    ) -> Iterator[discovery.SwapArea]:
        """Every swap area in ``swap_info[]``."""
        return discovery.swap_areas(context.modules[kernel_module_name])

    @classmethod
    def zram_devices(
        cls, context: interfaces.context.ContextInterface, kernel_module_name: str
    ) -> Iterator[Tuple[discovery.SwapArea, zram.ZramDevice]]:
        """(swap area, zram device) for every zram-backed swap area."""
        return discovery.zram_devices(context, context.modules[kernel_module_name])

    @classmethod
    def swap_layers(
        cls, context: interfaces.context.ContextInterface, kernel_module_name: str
    ) -> Dict[int, layers.ZramSwapLayer]:
        """Swap type -> the zram swap layer installed for it (empty when the layer is not active)."""
        layer = cls.zram_kernel_layer(context, kernel_module_name)
        if layer is None:
            return {}
        result = {}
        for swap_type in range(discovery.MAX_SWAPFILES_BOUND):
            name = layer.swap_layer_for(swap_type)
            if name:
                result[swap_type] = context.layers[name]
        return result

    @classmethod
    def process_pages(
        cls,
        context: interfaces.context.ContextInterface,
        task: interfaces.objects.ObjectInterface,
    ) -> Iterator[Tuple[layers.ZramSwapMixin, int, str, Optional[int]]]:
        """(process layer, virtual address, kind, leaf entry) for every page of every VMA of a task.

        Kinds are those of :meth:`.layers.ZramSwapMixin.classify`.
        """
        if not task.mm:
            return
        try:
            proc_layer = context.layers[task.add_process_layer()]
        except exceptions.InvalidAddressException:
            vollog.debug("PID %d: no process layer", task.pid)
            return
        for vma in task.mm.get_vma_iter():
            start, end = int(vma.vm_start), int(vma.vm_end)
            for address in range(start, end, proc_layer.page_size):
                kind, entry = proc_layer.classify(address)
                yield proc_layer, address, kind, entry

    @classmethod
    def mount_points(
        cls, context: interfaces.context.ContextInterface, kernel_module_name: str
    ) -> Dict[int, str]:
        """Superblock address (canonical) -> first mount point seen in any mount namespace."""
        module = context.modules[kernel_module_name]
        layer = context.layers[module.layer_name]
        result: Dict[int, str] = {}
        try:
            for superblock, mount_point in mountinfo.MountInfo.get_superblocks(
                context=context, vmlinux_module_name=kernel_module_name
            ):
                result.setdefault(
                    layer.canonicalize(superblock.vol.offset & layer.address_mask),
                    mount_point,
                )
        except exceptions.InvalidAddressException as excp:
            vollog.debug("mount table walk stopped: %s", excp)
        return result

    @classmethod
    def shmem_reader(
        cls, context: interfaces.context.ContextInterface, kernel_module_name: str
    ) -> shmem.ShmemReader:
        """A reader over every shmem file (tmpfs, ``/dev/shm``, memfd, SysV shm)."""
        return shmem.ShmemReader(
            context,
            context.modules[kernel_module_name],
            cls.mount_points(context, kernel_module_name),
        )

    @classmethod
    def shmem_holders(
        cls,
        context: interfaces.context.ContextInterface,
        kernel_module_name: str,
        tasks: Optional[Iterable[interfaces.objects.ObjectInterface]] = None,
    ) -> Dict[int, Set[int]]:
        """Inode address -> PIDs that hold it open or mapped (all tasks when ``tasks`` is None)."""
        if tasks is None:
            tasks = pslist.PsList.list_tasks(context, kernel_module_name)
        return shmem.holders(context, kernel_module_name, tasks)

    @classmethod
    def build_owner_index(
        cls, context: interfaces.context.ContextInterface, kernel_module_name: str
    ) -> Tuple[owners.SlotOwnerIndex, owners.SwapCgroups]:
        """(a) every process swap PTE, (b) every shmem swap entry; plus the swap cgroup reader."""
        module = context.modules[kernel_module_name]
        index = owners.SlotOwnerIndex()
        index.add_processes(
            context, list(pslist.PsList.list_tasks(context, kernel_module_name))
        )
        reader = cls.shmem_reader(context, kernel_module_name)
        index.add_shmem(reader, reader.files())
        vollog.info("slot owner index: %s", index.stats)
        return index, owners.SwapCgroups(module)

    @classmethod
    def slot_owners(
        cls,
        index: Optional[owners.SlotOwnerIndex],
        swap_layer: Optional[layers.ZramSwapLayer],
        swap_type: int,
        slot: int,
    ) -> List[owners.Owner]:
        """Owners of a slot; with none, the swap cache (if it holds the slot), the swap header
        (slot 0) or "unattributed". Without an index (``--no-owners``) nothing is claimed."""
        if index is None:
            return [owners.Owner(owners.OWNER_NONE)]
        found = index.owners(swap_type, slot)
        if found:
            return found
        if swap_layer is not None and swap_layer.swap_cache_pfn(slot) is not None:
            return [owners.Owner(owners.OWNER_SWAP_CACHE)]
        if slot == 0:
            return [owners.Owner(owners.OWNER_HEADER)]
        return [owners.Owner(owners.OWNER_NONE)]
