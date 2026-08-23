"""Bounded, observable background task scheduling for non-critical integrations.

Background work in the WAF must never decide whether a request is allowed or
blocked. This module only owns best-effort reporting and notification tasks.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable
from typing import Any

logger = logging.getLogger(__name__)

MAX_BACKGROUND_TASKS = 256
_TASKS: set[asyncio.Task[Any]] = set()


def _forget(task: asyncio.Task[Any]) -> None:
    _TASKS.discard(task)
    if task.cancelled():
        return
    try:
        error = task.exception()
    except asyncio.CancelledError:
        return
    if error is not None:
        logger.error(
            "background task failed",
            exc_info=(type(error), error, error.__traceback__),
        )


def schedule_background_task(
    operation: Callable[..., Awaitable[Any]],
    *args: Any,
    task_name: str = "waf-background-task",
    **kwargs: Any,
) -> bool:
    """Schedule best-effort work without blocking the request path.

    Returns ``False`` when no running event loop exists or the bounded pool is
    full. Callers should treat both cases as a non-fatal delivery miss.
    """
    if len(_TASKS) >= MAX_BACKGROUND_TASKS:
        logger.warning("background task pool is full; dropping %s", task_name)
        return False
    try:
        task = asyncio.create_task(
            operation(*args, **kwargs),
            name=task_name,
        )
    except RuntimeError:
        logger.warning("no running event loop; dropping %s", task_name)
        return False
    _TASKS.add(task)
    task.add_done_callback(_forget)
    return True


async def drain_background_tasks(timeout_seconds: float = 2.0) -> None:
    """Give already-started reports a short shutdown window, then cancel them."""
    tasks = tuple(_TASKS)
    if not tasks:
        return
    _done, pending = await asyncio.wait(tasks, timeout=max(0.0, timeout_seconds))
    for task in pending:
        task.cancel()
    if pending:
        await asyncio.gather(*pending, return_exceptions=True)
    _TASKS.clear()


def active_background_task_count() -> int:
    """Return the number of tracked, not-yet-completed background tasks."""
    return sum(not task.done() for task in _TASKS)
