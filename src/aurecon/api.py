# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""The stable surface for plugins and for scripts that use AuRecon as a library.

    import asyncio
    from aurecon.api import PROFILES, Scan

    result = asyncio.run(Scan("example.com", profile=PROFILES["passive"]).run())
    print([a.value for a in result.of("subdomain")])
"""

from aurecon.core.config import Config
from aurecon.core.findings import CATALOGUE, Entry
from aurecon.core.i18n import T, tr
from aurecon.core.models import Asset, Contact, Finding, ScanResult, Severity
from aurecon.core.profiles import PROFILES, Profile
from aurecon.core.registry import module
from aurecon.core.scan import Context, Scan

__all__ = [
    "CATALOGUE",
    "PROFILES",
    "Asset",
    "Config",
    "Contact",
    "Context",
    "Entry",
    "Finding",
    "Profile",
    "Scan",
    "ScanResult",
    "Severity",
    "T",
    "module",
    "tr",
]
