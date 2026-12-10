# This file is Copyright 2026 the zram-vol3 authors and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""``LinuxZramSwap`` automagic: makes every Linux plugin read zram-swapped pages.

Runs after the Linux symbol finder (priority 40) has given the kernel layer its symbol table. For a
64-bit Intel kernel layer it:

1. finds swap areas backed by zram (:mod:`discovery`);
2. adds a plain copy of the kernel layer (``<name>_zram_kernel``) for the zram layers to read
   kernel structures through, so the layer graph has no cycle;
3. adds one ``ZramSwapLayer`` per zram area and records it as ``swap_layers/swap_layers<type>``
   in the kernel layer's configuration (the same plumbing the Windows pagefile support uses);
4. replaces the kernel layer by a zram-aware subclass of the same class (``LinuxZramIntel32e`` or
   ``ZramIntel32e``) with the same name and configuration path, so plugins, process layers and
   ``--save-config`` all see it.

The kernel layer is ``LinuxIntel32e`` when ``LinuxIntelStacker`` built it, but plain ``Intel32e``
when ``LinuxIntelVMCOREINFOStacker`` did (Volatility 3 2.28.2 and develop, any dump carrying a
VMCOREINFO note, such as QEMU ``dump-guest-memory``). The class is kept, so PROT_NONE pages and the
physical address mask behave exactly as without this automagic.

``--zram-disable`` leaves the stock layer in place (the "before" view).
"""

import logging
from typing import List, Optional

from volatility3.framework import constants, interfaces
from volatility3.framework.configuration import requirements

from . import discovery, layers

vollog = logging.getLogger(__name__)

_SWAP_CLASS = layers.ZramSwapLayer.__module__ + "." + layers.ZramSwapLayer.__name__


def install(
    context: interfaces.context.ContextInterface,
    layer_name: str,
    symbol_table: str,
    kernel_virtual_offset: int = 0,
) -> Optional[List[int]]:
    """Swaps ``layer_name`` for a zram-aware copy of its class, backed by every zram swap area.

    Returns the swap types that got a zram layer, or None when nothing was changed.
    """
    join = interfaces.configuration.path_join
    layer = context.layers[layer_name]
    replacement = layers.REPLACEMENTS.get(type(layer))
    if replacement is None:
        return None
    module = context.module(symbol_table, layer_name, offset=kernel_virtual_offset)
    if not module.has_symbol("swap_info"):
        return None
    if not module.has_type("zram"):
        if any(True for _ in discovery.swap_areas(module)):
            vollog.warning(
                "Swap areas found but the ISF has no zram types: build it with "
                "dwarf2json linux --elf vmlinux --elf-types zram.ko --system-map System.map"
            )
        return None
    areas = [area for area in discovery.swap_areas(module) if area.is_zram]
    if not areas:
        return None

    # A plain kernel layer for the zram layers to read through (no cycle with the new layer).
    plain_name = context.layers.free_layer_name(layer_name + "_zram_kernel")
    plain_path = join("zram", plain_name)
    plain_config = layer.build_configuration()
    # Constructed requirements are left out of build_configuration (as in _add_process_layer).
    plain_config["memory_layer"] = layer.config["memory_layer"]
    context.config.splice(plain_path, plain_config)
    context.add_layer(
        type(layer)(context, plain_path, plain_name, metadata={"os": "Linux"})
    )

    config_path = layer.config_path
    swap_path = join(config_path, "swap_layers")
    count = 0
    installed = []
    for area in areas:
        swap_name = context.layers.free_layer_name(f"zram_swap{area.swap_type}")
        swap_config = join(swap_path, f"swap_layers{area.swap_type}")
        context.config[join(swap_config, "class")] = _SWAP_CLASS
        context.config[join(swap_config, "kernel_layer")] = plain_name
        context.config[join(swap_config, "kernel_symbols")] = symbol_table
        context.config[join(swap_config, "kernel_virtual_offset")] = (
            kernel_virtual_offset
        )
        context.config[join(swap_config, "zram_address")] = area.zram_address
        context.config[join(swap_config, "swap_type")] = area.swap_type
        context.add_layer(layers.ZramSwapLayer(context, swap_config, swap_name))
        context.config[swap_config] = swap_name
        count = max(count, area.swap_type + 1)
        installed.append(area.swap_type)
    context.config[join(swap_path, "number_of_elements")] = count
    context.config[swap_path] = True
    context.config[join(config_path, "nr_swapfiles")] = int(
        module.object_from_symbol("nr_swapfiles")
    )
    context.config[join(config_path, "class")] = (
        replacement.__module__ + "." + replacement.__name__
    )

    metadata = dict(layer._metadata)
    context.layers.del_layer(layer_name)
    context.add_layer(replacement(context, config_path, layer_name, metadata=metadata))
    vollog.info(
        "zram: swap type(s) %s of %s now read from zram (use --zram-disable for the stock view)",
        installed,
        layer_name,
    )
    return installed


class LinuxZramSwap(interfaces.automagic.AutomagicInterface):
    """Adds zram swap layers under Linux Intel 64-bit kernel layers."""

    priority = 45
    exclusion_list = ["windows", "mac"]
    _version = (1, 0, 0)
    _required_framework_version = (2, 28, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.BooleanRequirement(
                name="zram_disable",
                description="Do not read zram-swapped pages (stock Volatility behaviour)",
                optional=True,
                default=False,
            )
        ]

    def __call__(
        self,
        context: interfaces.context.ContextInterface,
        config_path: str,
        requirement: interfaces.configuration.RequirementInterface,
        progress_callback: constants.ProgressCallback = None,
    ) -> None:
        if self.config.get("zram_disable", False):
            return None
        join = interfaces.configuration.path_join
        found = self.find_requirements(
            context,
            config_path,
            requirement,
            (
                requirements.TranslationLayerRequirement,
                requirements.SymbolTableRequirement,
            ),
            shortcut=False,
        )
        done = set()
        for sub_path, symbol_req in found:
            if not isinstance(symbol_req, requirements.SymbolTableRequirement):
                continue
            parent = interfaces.configuration.parent_path(sub_path)
            table = context.config.get(sub_path, None)
            for layer_path, layer_req in found:
                if not isinstance(layer_req, requirements.TranslationLayerRequirement):
                    continue
                if interfaces.configuration.parent_path(layer_path) != parent:
                    continue
                layer_name = context.config.get(layer_path, None)
                if not (table and layer_name) or layer_name in done:
                    continue
                if layer_name not in context.layers:
                    continue
                offset = context.config.get(join(parent, "offset"), None)
                if offset is None:
                    offset = context.layers[layer_name].config.get(
                        "kernel_virtual_offset", 0
                    )
                done.add(layer_name)
                try:
                    install(context, layer_name, table, offset or 0)
                except (
                    Exception
                ) as excp:  # never break the plugin run: report and keep stock
                    vollog.warning(
                        "zram layer not installed on %s: %s", layer_name, excp
                    )
                    vollog.debug("zram install failure", exc_info=True)
        if done:
            reset_type_cache(context)
        return None


def reset_type_cache(context: interfaces.context.ContextInterface) -> None:
    """Forgets every type the symbol space has resolved, as if this automagic had not run.

    Reading ``swap_info[]`` and ``struct zram`` resolves those types and everything they reach
    (files, block devices, namespaces, ``net_device``...), and the symbol space keeps resolved
    templates for good. Plugins that set their own object classes later, such as ``linux.ip``
    with ``NetSymbols.apply``, would then get plain structures (``net_device`` without
    ``get_mac_address``). ``SymbolSpace.remove`` clears the cache; the tables are put back in
    their original order.
    """
    space = context.symbol_space
    tables = [space[name] for name in space]
    for table in tables:
        space.remove(table.name)
    for table in tables:
        space.append(table)
