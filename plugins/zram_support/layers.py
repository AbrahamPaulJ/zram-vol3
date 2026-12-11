# This file is Copyright 2026 the zram-vol3 authors and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Layers: a zram swap device as a data layer, and a Linux Intel32e layer that maps swap PTEs to it.

``ZramSwapLayer`` exposes one zram swap area as a flat address space in bytes (swap offset * 4096),
serving decompressed pages. ``ZramSwapMixin`` overrides ``_translate``: when the page walk
ends in a swap PTE whose type has a configured ``swap_layers/swap_layers<type>``, the address
translates into that layer, exactly as ``WindowsIntel32e`` does for pagefiles. Process layers
copy their parent's class and configuration (``GenericIntelProcess._add_process_layer``), so every
plugin's process layers inherit the mapping.

Memory: every cache here has a bound. A swap layer keeps up to ``cache_pages`` decompressed pages
(16 MiB by default) and one swap cache lookup per slot up to ``_LOOKUP_CACHE_ENTRIES``; the Intel
layers send reads above ``LARGE_READ_BYTES`` to :data:`LARGE_READS`, a least recently used cache
with a byte budget shared by every layer, instead of the framework's 512-entry ``read`` cache,
which has no byte bound: a scan that reads whole VMAs (``linux.vmayarascan``) left hundreds of MB
of VMA copies in it.
"""

import collections
import logging
from typing import Any, Dict, List, Optional, Tuple

from volatility3.framework import exceptions, interfaces
from volatility3.framework.configuration import requirements
from volatility3.framework.layers import intel

from . import kernel, swap_pte, swapcache, zram

vollog = logging.getLogger(__name__)


PAGE_RESIDENT = "resident"
PAGE_SWAP = "swap"
PAGE_NONE = "none"
PAGE_OTHER = "other"
PAGE_UNMAPPED = "unmapped"

#: Swap cache lookups kept per swap layer (the image does not change, so this only bounds memory).
_LOOKUP_CACHE_ENTRIES = 1 << 16
#: Reads longer than this skip the framework's entry-counted ``read`` cache.
LARGE_READ_BYTES = 1 << 16


class ByteLimitedCache:
    """Least recently used cache of ``bytes`` values whose total length stays within ``max_bytes``.

    A value longer than the whole budget is not kept. Keys hold their layer, as the framework's
    ``functools.lru_cache`` on ``read`` does.
    """

    def __init__(self, max_bytes: int) -> None:
        self.max_bytes = max_bytes
        self.bytes = 0
        self._entries: collections.OrderedDict[Any, bytes] = collections.OrderedDict()

    def __len__(self) -> int:
        return len(self._entries)

    def get(self, key: Any) -> Optional[bytes]:
        data = self._entries.get(key)
        if data is not None:
            self._entries.move_to_end(key)
        return data

    def put(self, key: Any, data: bytes) -> None:
        if len(data) > self.max_bytes:
            return
        old = self._entries.pop(key, None)
        if old is not None:
            self.bytes -= len(old)
        self._entries[key] = data
        self.bytes += len(data)
        while self.bytes > self.max_bytes:
            _, evicted = self._entries.popitem(last=False)
            self.bytes -= len(evicted)

    def clear(self) -> None:
        self._entries.clear()
        self.bytes = 0


#: Large reads of every zram-aware Intel layer (kernel and process layers), 64 MiB in all.
LARGE_READS = ByteLimitedCache(64 << 20)


def construct_if_missing(
    context: interfaces.context.ContextInterface,
    config_path: str,
    requirement: interfaces.configuration.RequirementInterface,
) -> None:
    """Builds a layer or symbol table requirement from its saved configuration, if not built yet.

    Volatility reloads a ``--save-config`` file with ``ConstructionMagic``, which builds a layer's
    swap layer list as a plain list: it neither builds each zram swap layer before the kernel
    layer that depends on it, nor the layers and symbols nested inside a zram swap layer. Both
    layer classes here call this for those requirements, so ``-c`` restores them.
    """
    if not isinstance(
        requirement, interfaces.configuration.ConstructableRequirementInterface
    ):
        return
    if not requirement.unsatisfied(context, config_path):
        return
    from volatility3.framework.automagic import construct_layers

    magic = construct_layers.ConstructionMagic(
        context, interfaces.configuration.path_join("automagic", "ConstructionMagic")
    )
    magic(context, config_path, requirement)


class ZramSwapLayer(interfaces.layers.DataLayerInterface):
    """One zram swap area: offset ``slot * 4096 + n`` is byte ``n`` of the page in ``slot``."""

    _version = (1, 0, 0)
    _required_framework_version = (2, 28, 0)
    _direct_metadata = collections.ChainMap(
        {"os": "Linux", "mapped": False},
        interfaces.layers.DataLayerInterface._direct_metadata,
    )

    def __init__(
        self,
        context: interfaces.context.ContextInterface,
        config_path: str,
        name: str,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> None:
        super().__init__(
            context=context, config_path=config_path, name=name, metadata=metadata
        )
        for requirement in self.get_requirements():
            construct_if_missing(context, config_path, requirement)
        self._kernel_layer = self.config["kernel_layer"]
        kernel_layer = context.layers[self._kernel_layer]
        self._module = context.module(
            self.config["kernel_symbols"],
            self._kernel_layer,
            offset=self.config.get("kernel_virtual_offset", 0) or 0,
        )
        version = kernel.module_version(
            self._module, kernel_layer.config.get("kernel_banner", None)
        )
        self.device = zram.ZramDevice(
            context,
            self._module,
            self.config["zram_address"],
            kernel_layer.config["memory_layer"],
            zram.vmemmap_start(self._module),
            kernel.encoding_order(version, kernel.five_level_hint(self._module)),
        )
        self._cache: collections.OrderedDict[int, bytes] = collections.OrderedDict()
        self._cache_pages = self.config.get("cache_pages", 4096) or 0
        self._physical_layer = kernel_layer.config["memory_layer"]
        self.swap_cache = swapcache.SwapCache(
            self._module, zram.vmemmap_start(self._module), kernel_layer.canonicalize
        )
        self._swap_cache_pfns: Dict[int, Optional[int]] = {}

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.TranslationLayerRequirement(
                name="kernel_layer",
                description="Kernel virtual layer used to read zram and zsmalloc structures",
                optional=False,
            ),
            requirements.SymbolTableRequirement(
                name="kernel_symbols",
                description="Kernel symbol table that includes zram.ko's types",
                optional=False,
            ),
            requirements.IntRequirement(
                name="kernel_virtual_offset", optional=True, default=0
            ),
            requirements.IntRequirement(
                name="zram_address",
                description="Address of the struct zram",
                optional=False,
            ),
            requirements.IntRequirement(
                name="swap_type",
                description="Swap type (index in swap_info)",
                optional=False,
            ),
            requirements.IntRequirement(
                name="cache_pages",
                description="Decompressed pages kept in memory",
                optional=True,
                default=4096,
            ),
        ]

    @property
    def dependencies(self) -> List[str]:
        return [self._kernel_layer]

    @property
    def minimum_address(self) -> int:
        return 0

    @property
    def maximum_address(self) -> int:
        return self.device.num_slots * kernel.PAGE_SIZE - 1

    @property
    def swap_type(self) -> int:
        return self.config["swap_type"]

    def page(self, slot: int) -> bytes:
        """Decompressed page of a slot; raises :class:`zram.ZramError` when it has none."""
        data = self._cache.get(slot)
        if data is not None:
            self._cache.move_to_end(slot)
            return data
        pfn = self.swap_cache_pfn(slot)
        if pfn is not None:
            data = self.context.layers.read(
                self._physical_layer, pfn << kernel.PAGE_SHIFT, kernel.PAGE_SIZE
            )
        else:
            data = self.device.read_slot(slot).data
        if self._cache_pages:
            self._cache[slot] = data
            if len(self._cache) > self._cache_pages:
                self._cache.popitem(last=False)
        return data

    def is_valid(self, offset: int, length: int = 1) -> bool:
        if offset < 0 or length <= 0 or offset + length - 1 > self.maximum_address:
            return False
        first = offset >> kernel.PAGE_SHIFT
        last = (offset + length - 1) >> kernel.PAGE_SHIFT
        return all(
            self.swap_cache_pfn(slot) is not None or self.device.is_readable(slot)
            for slot in range(first, last + 1)
        )

    def swap_cache_pfn(self, slot: int) -> Optional[int]:
        """PFN of the swap cache page for this slot, which takes precedence over zram."""
        if slot in self._swap_cache_pfns:
            return self._swap_cache_pfns[slot]
        pfn = self.swap_cache.lookup(self.swap_type, slot)
        if len(self._swap_cache_pfns) >= _LOOKUP_CACHE_ENTRIES:
            self._swap_cache_pfns.clear()
        self._swap_cache_pfns[slot] = pfn
        return pfn

    def read(self, offset: int, length: int, pad: bool = False) -> bytes:
        output = bytearray()
        position = offset
        end = offset + length
        while position < end:
            slot = position >> kernel.PAGE_SHIFT
            in_page = position & (kernel.PAGE_SIZE - 1)
            chunk = min(kernel.PAGE_SIZE - in_page, end - position)
            try:
                if position < 0 or position > self.maximum_address:
                    raise zram.ZramError(
                        f"offset {position:#x} outside the device", "outside"
                    )
                data = self.page(slot)
            except (zram.ZramError, exceptions.InvalidAddressException) as excp:
                if not pad:
                    raise exceptions.InvalidAddressException(
                        self.name, position, f"zram slot {slot}: {excp}"
                    ) from excp
                data = bytes(kernel.PAGE_SIZE)
            output += data[in_page : in_page + chunk]
            position += chunk
        return bytes(output)

    def write(self, offset: int, data: bytes) -> None:
        raise exceptions.LayerException(self.name, "zram swap layers are read-only")


class ZramSwapMixin:
    """Resolves swap PTEs through ``swap_layers/swap_layers<type>``; mixed into an Intel32e class.

    The automagic keeps the class the framework chose for the kernel layer and adds only this
    behaviour: ``LinuxIntel32e`` (banner stacker) becomes :class:`LinuxZramIntel32e`, plain
    ``Intel32e`` (VMCOREINFO stacker, e.g. QEMU ``dump-guest-memory``) becomes
    :class:`ZramIntel32e`. PROT_NONE handling and the physical address mask therefore stay exactly
    as in stock Volatility; only pages behind a zram swap entry change.
    """

    _version = (1, 0, 0)
    _required_framework_version = (2, 28, 0)

    def __init__(
        self,
        context: interfaces.context.ContextInterface,
        config_path: str,
        name: str,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> None:
        super().__init__(
            context=context, config_path=config_path, name=name, metadata=metadata
        )
        self._swap_by_type: Dict[int, str] = {}
        join = interfaces.configuration.path_join
        count = self.config.get(join("swap_layers", "number_of_elements"), 0) or 0
        swap_path = join(config_path, "swap_layers")
        for swap_type in range(count):
            if (
                self.config.get(join("swap_layers", f"swap_layers{swap_type}"), None)
                is not None
            ):
                construct_if_missing(
                    context,
                    swap_path,
                    requirements.TranslationLayerRequirement(
                        name=f"swap_layers{swap_type}"
                    ),
                )
        for swap_type in range(count):
            layer_name = self.config.get(
                join("swap_layers", f"swap_layers{swap_type}"), None
            )
            if isinstance(layer_name, str):
                self._swap_by_type[swap_type] = layer_name
        self._swap_layers = list(self._swap_by_type.values())
        self._nr_swapfiles = self.config.get("nr_swapfiles", None)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return super().get_requirements() + [
            requirements.IntRequirement(
                name="nr_swapfiles",
                description="Number of swap types in use (types at or above it are not swap devices)",
                optional=True,
            )
        ]

    def read(self, offset: int, length: int, pad: bool = False) -> bytes:
        """The framework's read; above ``LARGE_READ_BYTES`` cached in :data:`LARGE_READS`.

        ``LinearlyMappedLayer.read`` keeps its last 512 results whatever their size, shared by all
        layers; whole-VMA reads (up to 1 GB each in ``linux.vmayarascan``) piled up there. The
        bytes returned are the same either way.
        """
        if length <= LARGE_READ_BYTES:
            return super().read(offset, length, pad)
        key = (self, offset, length, pad)
        data = LARGE_READS.get(key)
        if data is None:
            uncached = getattr(super().read, "__wrapped__", None)
            if uncached is None:
                data = super().read(offset, length, pad)
            else:
                data = uncached(self, offset, length, pad)
            LARGE_READS.put(key, data)
        return data

    def swap_layer_for(self, swap_type: int) -> Optional[str]:
        return self._swap_by_type.get(swap_type)

    def swap_entry(self, offset: int) -> Optional[Tuple[int, int]]:
        """(swap type, swap offset) when the page at ``offset`` is mapped by a swap PTE."""
        try:
            entry, position = self._translate_entry(offset & self.page_mask)
        except exceptions.PagedInvalidAddressException:
            return None
        if position + 1 != self._page_size_in_bits or self._page_is_valid(entry):
            return None
        return swap_pte.decode(entry)

    def classify(self, offset: int) -> Tuple[str, Optional[int]]:
        """Kind of mapping for the page at ``offset`` and its leaf entry.

        Kinds: ``resident``, ``swap`` (a swap PTE), ``none`` (empty PTE), ``other``
        (non-present, not swap) and ``unmapped`` (no page table reaches it).
        """
        try:
            entry, position = self._translate_entry(offset & self.page_mask)
        except exceptions.PagedInvalidAddressException:
            return PAGE_UNMAPPED, None
        if self._page_is_valid(entry):
            return PAGE_RESIDENT, entry
        if position + 1 != self._page_size_in_bits:
            return PAGE_UNMAPPED, entry
        if swap_pte.pte_none(entry):
            return PAGE_NONE, entry
        if swap_pte.is_swap_pte(entry):
            return PAGE_SWAP, entry
        return PAGE_OTHER, entry

    def _translate(self, offset: int) -> Tuple[int, int, str]:
        try:
            return super()._translate(offset)
        except exceptions.PagedInvalidAddressException as excp:
            if excp.invalid_bits != self._page_size_in_bits:
                raise
            decoded = swap_pte.decode(excp.entry)
            if decoded is None:
                raise
            swap_type, swap_offset = decoded
            layer_name = self._swap_by_type.get(swap_type)
            if layer_name is not None:
                mapped = (swap_offset << self._page_size_in_bits) | (
                    offset & (self.page_size - 1)
                )
                return mapped, self.page_size, layer_name
            if self._nr_swapfiles is not None and swap_type < self._nr_swapfiles:
                raise exceptions.SwappedInvalidAddressException(
                    layer_name=excp.layer_name,
                    invalid_address=excp.invalid_address,
                    invalid_bits=excp.invalid_bits,
                    entry=excp.entry,
                    swap_offset=swap_offset << self._page_size_in_bits,
                ) from excp
            raise


class LinuxZramIntel32e(ZramSwapMixin, intel.LinuxIntel32e):
    """``LinuxIntel32e`` that reads pages swapped to zram."""

    _version = (1, 0, 0)
    _required_framework_version = (2, 28, 0)


class ZramIntel32e(ZramSwapMixin, intel.Intel32e):
    """``Intel32e`` (as built for dumps with a VMCOREINFO note) that reads pages swapped to zram."""

    _version = (1, 0, 0)
    _required_framework_version = (2, 28, 0)


#: Kernel layer class -> the class that replaces it.
REPLACEMENTS = {intel.LinuxIntel32e: LinuxZramIntel32e, intel.Intel32e: ZramIntel32e}
