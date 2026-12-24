# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Writes the entry for application menus, with every language in it."""

from __future__ import annotations

import sys

from aurecon.core.i18n import LANGUAGES, T, translate

TEXTS = {"GenericName": T("Reconnaissance"), "Comment": T("Map a web site, network, number or name down to its roots")}
FIXED = """Exec=aurecon tui
Icon=aurecon
Terminal=true
Categories=Network;Security;System;ConsoleOnly;
Keywords=recon;osint;pentest;security;network;wifi;
"""

lines = ["[Desktop Entry]", "Type=Application", "Name=AuRecon"]
for key, text in TEXTS.items():
    lines += [f"{key}{'' if code == 'en' else f'[{code}]'}={translate(code, text.en)}" for code in LANGUAGES]
sys.stdout.buffer.write(("\n".join(lines) + "\n" + FIXED).encode())
