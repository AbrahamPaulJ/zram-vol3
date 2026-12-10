# This file is Copyright 2026 the zram-vol3 authors and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Makes the plugin directory importable exactly as ``vol -p plugins`` does.

``vol -p DIR`` puts DIR first on ``volatility3.plugins.__path__`` (and the Linux subpackage
extends its own path from that list), so modules load as ``volatility3.plugins.zram_support...``.
"""

import os

import volatility3.plugins
from volatility3.framework import constants

PLUGIN_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "plugins"))

if PLUGIN_DIR not in constants.PLUGINS_PATH:
    constants.PLUGINS_PATH.insert(0, PLUGIN_DIR)
volatility3.plugins.__path__ = constants.PLUGINS_PATH

import volatility3.plugins.linux  # noqa: E402

_linux_dir = os.path.join(PLUGIN_DIR, "linux")
if _linux_dir not in volatility3.plugins.linux.__path__:
    volatility3.plugins.linux.__path__.insert(0, _linux_dir)
