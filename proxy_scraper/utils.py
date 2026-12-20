from __future__ import annotations

import asyncio
import contextlib
import sys
import traceback
from collections.abc import Callable, Iterable
from typing import TypeVar

from .parser import Proxy
from .protocols import Protocol

T = TypeVar("T")


class CallbackError(RuntimeError):
    """A caller-supplied callback (writer, progress hook) raised.

    Unlike a dead source or a dead proxy this is not something to skip: if
    results cannot be written the output cannot be trusted, so the pool stops
    and lets this propagate.
    """


def call_callback(callback: Callable[..., T], *args, **kwargs) -> T:
    """Run ``callback`` and attach the callable's name to anything it raises."""
    try:
        return callback(*args, **kwargs)
    except Exception as exc:
        name = getattr(callback, "__name__", repr(callback))
        raise CallbackError(f"{name}() raised {type(exc).__name__}: {exc}") from exc


async def gather_settled(tasks: Iterable[asyncio.Future]) -> list:
    """Wait for every task and return each outcome (result or exception).

    ``asyncio.gather()`` without ``return_exceptions`` re-raises the first
    failure at once and leaves the sibling tasks running unattended, so a
    session closed by the caller's ``finally`` would be pulled away from under
    them. Here every task finishes first, or on cancellation (Ctrl-C, a
    callback failure) all of them are cancelled and awaited before the
    cancellation is passed on.
    """
    tasks = list(tasks)
    try:
        return await asyncio.gather(*tasks, return_exceptions=True)
    except asyncio.CancelledError:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        raise


def raise_first(outcomes: list) -> None:
    """Re-raise the first failed task outcome, if any."""
    for outcome in outcomes:
        if isinstance(outcome, BaseException):
            raise outcome


def where_raised(exc: BaseException) -> str:
    """``" (at file.py:123)"`` for the frame that raised ``exc``, or ``""``.

    When ``exc`` wraps another exception (see ``CallbackError``), the frame of
    the original failure is reported, which is the one worth looking at.
    """
    root = exc.__cause__ or exc
    frame = traceback.extract_tb(root.__traceback__)[-1] if root.__traceback__ else None
    return f" (at {frame.filename}:{frame.lineno})" if frame else ""


def fd_budget() -> int:
    """How many workers may hold sockets open at the same time.

    Each worker of the port prefilter or the checker keeps one or two sockets
    open. Opening more than the process file-descriptor limit allows raises
    ``OSError: [Errno 24] Too many open files`` for a socket we never asked to
    be special, which used to abort the whole run. The default limit is often
    1024, far below the prefilter's 3000 workers, so stay well under it.
    """
    try:
        import resource
    except ImportError:  # Windows: no rlimit; raise_fd_limit_windows() asks the CRT for 2048
        return 960
    try:
        soft, _hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    except (OSError, ValueError):
        return 960
    if soft == resource.RLIM_INFINITY:
        return 2048
    return max(32, (soft - 128) // 2)


def raise_fd_limit_windows() -> None:
    if sys.platform != "win32":
        return
    with contextlib.suppress(OSError, ImportError, AttributeError):
        import ctypes

        ucrtbase = ctypes.CDLL("ucrtbase")
        ucrtbase._setmaxstdio(2048)


def proxy_url(proxy: Proxy, protocol: Protocol) -> str:
    return proxy.to_url(protocol)

def install_noise_filter(loop: asyncio.AbstractEventLoop) -> None:
    previous = loop.get_exception_handler()

    def handler(active_loop, context):
        exc = context.get("exception")
        if isinstance(exc, (ConnectionResetError, BrokenPipeError)):
            return
        if previous is not None:
            previous(active_loop, context)
        else:
            active_loop.default_exception_handler(context)

    loop.set_exception_handler(handler)

def run_async(coro):
    async def runner():
        install_noise_filter(asyncio.get_running_loop())
        return await coro

    return asyncio.run(runner())
