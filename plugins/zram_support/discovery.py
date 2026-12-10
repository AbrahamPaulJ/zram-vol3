# This file is Copyright 2026 the zram-vol3 authors and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Finds swap areas (``swap_info[]``) and the zram device behind each one.

A swap area is zram when its block device's ``gendisk`` is named ``zram*`` and its
``private_data`` is a ``struct zram`` whose ``disk`` points back to that same ``gendisk``
(the back-pointer check is structural: no name heuristics alone).
"""

import dataclasses
import logging
from typing import Iterator, Optional

from volatility3.framework import exceptions, interfaces
from volatility3.framework.objects import utility

vollog = logging.getLogger(__name__)

_NAME_MAX = 256
# An upper bound on swap types, not the kernel's MAX_SWAPFILES: that is 1 << MAX_SWAPFILES_SHIFT (5)
# minus the special swap types (device, migration, hwpoison, marker), so always below 32.
MAX_SWAPFILES_BOUND = 1 << 5


@dataclasses.dataclass(frozen=True)
class SwapArea:
    swap_type: int
    address: int
    flags: int
    priority: int
    pages: int
    max_pages: int
    inuse_pages: int
    disk_name: Optional[str]
    file_name: Optional[str]
    zram_address: Optional[int]

    @property
    def is_zram(self) -> bool:
        return self.zram_address is not None


def _file_name(file_object) -> Optional[str]:
    try:
        dentry = file_object.f_path.dentry.dereference()
        return utility.pointer_to_string(dentry.d_name.name, _NAME_MAX)
    except (exceptions.InvalidAddressException, AttributeError):
        return None


def _counter(value) -> int:
    """An integer member that may be an ``atomic_long_t`` (``inuse_pages`` is ``atomic64_t`` on 7.0)."""
    if hasattr(value, "has_member") and value.has_member("counter"):
        return int(value.counter)
    return int(value)


def swap_info_pointer(module: interfaces.context.ModuleInterface, swap_type: int):
    """``swap_info[swap_type]`` as a ``struct swap_info_struct *``.

    The array is indexed by hand: dwarf2json takes the symbol's type from the first declaration
    it meets, and on Ubuntu 7.0 and Debian 6.1 that is ``extern struct swap_info_struct
    *swap_info[]`` (count 0), so the ISF array length cannot bound the loop. ``nr_swapfiles``
    (capped at :data:`MAX_SWAPFILES_BOUND`) does.
    """
    pointer_size = module.get_type("pointer").size
    address = module.get_absolute_symbol_address("swap_info") + swap_type * pointer_size
    return module.object(
        object_type="pointer",
        offset=address,
        subtype=module.get_type("swap_info_struct"),
        absolute=True,
    )


def swap_areas(module: interfaces.context.ModuleInterface) -> Iterator[SwapArea]:
    """Yields every used entry of ``swap_info[]`` below ``nr_swapfiles``."""
    if not (module.has_symbol("swap_info") and module.has_symbol("nr_swapfiles")):
        vollog.info(
            "Kernel symbols have no swap_info / nr_swapfiles: swap areas not listed"
        )
        return
    count = min(int(module.object_from_symbol("nr_swapfiles")), MAX_SWAPFILES_BOUND)
    has_zram_types = module.has_type("zram")
    canonical = module.context.layers[module.layer_name].canonicalize
    for swap_type in range(count):
        pointer = swap_info_pointer(module, swap_type)
        if not pointer:
            continue
        try:
            info = pointer.dereference()
            disk_name = None
            zram_address = None
            if info.has_member("bdev") and info.bdev:
                disk = info.bdev.dereference().bd_disk.dereference()
                disk_name = utility.array_to_string(disk.disk_name)
                if (
                    has_zram_types
                    and disk_name.startswith("zram")
                    and disk.private_data
                ):
                    candidate = int(disk.private_data)
                    device = module.object(
                        object_type="zram", offset=candidate, absolute=True
                    )
                    if int(device.disk) == disk.vol.offset:
                        zram_address = canonical(candidate)
            file_name = (
                _file_name(info.swap_file.dereference()) if info.swap_file else None
            )
            yield SwapArea(
                swap_type=swap_type,
                address=canonical(pointer.dereference().vol.offset),
                flags=int(info.flags),
                priority=int(info.prio),
                pages=int(info.pages),
                max_pages=int(info.max),
                inuse_pages=_counter(info.inuse_pages),
                disk_name=disk_name,
                file_name=file_name,
                zram_address=zram_address,
            )
        except exceptions.InvalidAddressException as excp:
            vollog.debug("swap_info[%d] unreadable: %s", swap_type, excp)


def zram_devices(
    context: interfaces.context.ContextInterface,
    module: interfaces.context.ModuleInterface,
):
    """Yields (SwapArea, ZramDevice) for every zram-backed swap area."""
    from . import kernel, zram

    layer = context.layers[module.layer_name]
    physical = layer.config["memory_layer"]
    order = kernel.encoding_order(
        kernel.module_version(module, layer.config.get("kernel_banner", None)),
        kernel.five_level_hint(module),
    )
    vmemmap = zram.vmemmap_start(module)
    for area in swap_areas(module):
        if area.is_zram:
            yield (
                area,
                zram.ZramDevice(
                    context, module, area.zram_address, physical, vmemmap, order
                ),
            )
