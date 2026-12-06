"""Pytest configuration and Windows sandbox-safe asyncio event loop setup."""

import asyncio
import socket
import sys

if sys.platform == "win32":
    import _overlapped

    class _IocpProactorEventLoop(asyncio.ProactorEventLoop):
        """ProactorEventLoop using IOCP PostQueuedCompletionStatus for self-wakeup.

        Python's default ProactorEventLoop._make_self_pipe() calls
        socket.socketpair(), which opens a 127.0.0.1 TCP socket and blocks
        indefinitely in lsock.accept() when loopback networking is restricted.
        """

        def _make_self_pipe(self) -> None:
            self._ssock = None
            # BaseProactorEventLoop.__init__ passes self._csock.fileno() to
            # signal.set_wakeup_fd(); an unbound UDP socket provides a valid fd
            # without performing a loopback TCP connect/accept.
            self._csock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self._csock.setblocking(False)
            self._wakeup_ov = _overlapped.Overlapped(0)

        def _close_self_pipe(self) -> None:
            self._self_reading_future = None
            if self._csock is not None:
                self._csock.close()
                self._csock = None

        def _loop_self_reading(self, f=None) -> None:
            return

        def _write_to_self(self) -> None:
            proactor = getattr(self, "_proactor", None)
            iocp = getattr(proactor, "_iocp", None)
            if iocp is not None:
                try:
                    _overlapped.PostQueuedCompletionStatus(
                        iocp, 0, 0, self._wakeup_ov.address
                    )
                except OSError:
                    pass

    class _IocpEventLoopPolicy(asyncio.DefaultEventLoopPolicy):
        """Event loop policy returning _IocpProactorEventLoop on Windows."""

        def new_event_loop(self) -> asyncio.AbstractEventLoop:
            return _IocpProactorEventLoop()

    asyncio.set_event_loop_policy(_IocpEventLoopPolicy())
