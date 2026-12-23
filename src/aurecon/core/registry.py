# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Modules announce themselves here. Third parties can add their own.

A plugin is a Python file in the `plugins` folder of the data directory:

    from aurecon.api import Contact, T, module

    @module("hello", T("Hello", "Halo"), kinds=("web",), contact=Contact.LIGHT, after=("probe",))
    async def hello(ctx):
        for site in ctx.result.of("site"):
            ctx.log("info", f"hello {site.value}")
"""

from __future__ import annotations

import functools
import importlib
import importlib.util
import pkgutil
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING

from aurecon.core import paths
from aurecon.core.i18n import T
from aurecon.core.models import Contact

if TYPE_CHECKING:
    from aurecon.core.scan import Context

Work = Callable[["Context"], Awaitable[None]]


@dataclass(frozen=True, slots=True)
class Module:
    name: str
    title: T
    about: T
    kinds: tuple[str, ...]
    contact: Contact
    level: int  # lowest depth that includes it: 0 = 10K ... 3 = 24K
    after: tuple[str, ...]  # wait for these, if they are part of the scan
    needs: tuple[str, ...]  # brought along when only this module is asked for
    run: Work


MODULES: dict[str, Module] = {}
PROBLEMS: list[str] = []


def module(
    name: str,
    title: T,
    about: T | None = None,
    *,
    kinds: tuple[str, ...] = ("web",),
    contact: Contact = Contact.LIGHT,
    level: int | None = None,
    after: tuple[str, ...] = (),
    needs: tuple[str, ...] = (),
) -> Callable[[Work], Work]:
    def register(work: Work) -> Work:
        depth = int(contact) if level is None else level
        MODULES[name] = Module(name, title, about or title, kinds, contact, depth, after, needs, work)
        return work

    return register


@functools.lru_cache(maxsize=1)
def load() -> dict[str, Module]:
    """Imports the built-in modules and the user's plugins once."""
    import aurecon.modules as package

    for info in pkgutil.iter_modules(package.__path__):
        if not info.name.startswith("_"):
            importlib.import_module(f"aurecon.modules.{info.name}")
    folder = paths.data_dir() / "plugins"
    for path in sorted(folder.glob("*.py")) if folder.is_dir() else ():
        try:
            spec = importlib.util.spec_from_file_location(f"aurecon_plugin_{path.stem}", path)
            assert spec and spec.loader
            spec.loader.exec_module(importlib.util.module_from_spec(spec))
        except Exception as e:
            PROBLEMS.append(f"{path}: {type(e).__name__}: {e}")
    return MODULES


def select(kind: str, level: int, contact: Contact, only: list[str], extra: list[str], skip: list[str]) -> dict[str, Module]:
    """Modules for a scan. `only` brings the modules it needs."""
    pool = {n: m for n, m in load().items() if kind in m.kinds}
    for name in (*only, *extra, *skip):
        if name not in MODULES:
            raise KeyError(name)
    if only:
        chosen: dict[str, Module] = {}

        def bring(name: str) -> None:
            if name in pool and name not in chosen:
                for dep in pool[name].needs:
                    bring(dep)
                chosen[name] = pool[name]

        for name in only:
            bring(name)
    else:
        chosen = {n: m for n, m in pool.items() if (m.level <= level or n in extra)}
    return {n: m for n, m in chosen.items() if n not in skip and m.contact <= contact}
