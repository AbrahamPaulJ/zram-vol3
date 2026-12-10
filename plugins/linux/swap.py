# This file is Copyright 2026 the zram-vol3 authors and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""linux.swap.Areas: the kernel's swap areas (``swap_info[]``), like ``/proc/swaps``."""

import logging
from typing import List

from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints
from volatility3.plugins.zram_support import discovery

vollog = logging.getLogger(__name__)


def _value(value):
    return renderers.NotAvailableValue() if value is None else value


class Areas(interfaces.plugins.PluginInterface):
    """Lists swap areas (swap_info[]) and whether each one is a zram device."""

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
        for area in discovery.swap_areas(module):
            yield (
                0,
                (
                    area.swap_type,
                    format_hints.Hex(area.address),
                    _value(area.disk_name),
                    _value(area.file_name),
                    area.is_zram,
                    format_hints.Hex(area.zram_address)
                    if area.zram_address is not None
                    else renderers.NotApplicableValue(),
                    area.priority,
                    area.pages,
                    area.inuse_pages,
                    format_hints.Hex(area.flags),
                ),
            )

    def run(self):
        return renderers.TreeGrid(
            [
                ("Type", int),
                ("swap_info_struct", format_hints.Hex),
                ("Device", str),
                ("File", str),
                ("Is zram", bool),
                ("struct zram", format_hints.Hex),
                ("Priority", int),
                ("Pages", int),
                ("Used pages", int),
                ("Flags", format_hints.Hex),
            ],
            self._generator(),
        )
