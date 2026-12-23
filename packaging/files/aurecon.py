#!@PYTHON@
# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
import os
import sys

if sys.version_info < (3, 10):
    sys.exit("AuRecon needs Python 3.10 or newer, this is %d.%d" % sys.version_info[:2])
lib = "@LIB@"
if lib:  # a system folder: compiled files go to the user's cache
    cache = os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache")
    sys.pycache_prefix = os.path.join(cache, "aurecon", "python")
else:
    lib = os.path.join(os.path.dirname(os.path.dirname(os.path.realpath(__file__))), "lib")
sys.path.insert(0, lib)

from aurecon.cli import main  # noqa: E402

main()
