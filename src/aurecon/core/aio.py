# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Small asyncio helpers."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable, Coroutine, Iterable
from typing import Any, TypeVar

A = TypeVar("A")
B = TypeVar("B")
# Two different classes before Python 3.11.
TIMEOUTS = (TimeoutError, asyncio.TimeoutError)


async def pool(work: Callable[[A], Awaitable[B]], items: Iterable[A], limit: int) -> AsyncIterator[B]:
    """Runs `work` over `items`, at most `limit` at a time, results as they come.

    Items are taken lazily, so a generator of millions of names is fine. The
    first exception stops the pool and is raised to the caller.
    """
    source = iter(items)
    running: set[asyncio.Future[B]] = set()
    try:
        while True:
            while len(running) < limit:
                try:
                    running.add(asyncio.ensure_future(work(next(source))))
                except StopIteration:
                    break
            if not running:
                return
            done, running = await asyncio.wait(running, return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                yield task.result()
    finally:
        for task in running:
            task.cancel()
        await asyncio.gather(*running, return_exceptions=True)


class Crew:
    """Tasks that live and die together, like asyncio.TaskGroup but for Python 3.10 too.

    Leaving the block waits for all of them. If one fails, or the block itself is
    cancelled, the others are stopped before the exception goes on.
    """

    def __init__(self) -> None:
        self.tasks: list[asyncio.Task[Any]] = []

    def __len__(self) -> int:
        return len(self.tasks)

    def start(self, work: Coroutine[Any, Any, Any]) -> None:
        self.tasks.append(asyncio.create_task(work))

    async def __aenter__(self) -> Crew:
        return self

    async def __aexit__(self, kind: object, *_: object) -> None:
        try:
            if kind is None:
                await asyncio.gather(*self.tasks)
        finally:
            for task in self.tasks:
                task.cancel()
            await asyncio.gather(*self.tasks, return_exceptions=True)


class Pace:
    """Keeps to a number of events per second. A rate of 0 means no limit."""

    def __init__(self, rate: float) -> None:
        self.gap = 1 / rate if rate > 0 else 0.0
        self.next = 0.0

    async def wait(self) -> None:
        if not self.gap:
            return
        loop = asyncio.get_running_loop()
        at = max(self.next, loop.time())
        self.next = at + self.gap
        await asyncio.sleep(at - loop.time())
