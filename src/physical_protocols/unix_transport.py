"""Local MPCC sessions over Unix domain sockets, authenticated by kernel peer credentials.

A Unix domain socket never leaves the host, so there is no TLS. Identity comes
from the kernel (``SO_PEERCRED``) at accept time, never from a payload: the
connecting process's effective UID must be in an explicit allowlist, and the
policy identity is ``unix-uid:<uid>``. That namespace cannot collide with the
64-hex-digit certificate fingerprints used by the mTLS and QUIC transports, so
one :class:`~physical_protocols.authorization.CapabilityPolicy` or ledger can
hold both kinds of grant without one standing in for the other.

The socket file is created with mode ``0600`` inside a directory that must be
owned by this user (or root) and not writable by group or others, so another
local user can neither connect nor swap the socket path. Linux only: on
platforms without ``SO_PEERCRED`` every connection is refused.

Simulation only. Never connect this endpoint to actuators.
"""
import asyncio
import os
import socket
import stat
import struct
from dataclasses import dataclass
from typing import Iterable

from .tls_transport import TransportAuthenticationError

UNIX_IDENTITY_PREFIX = "unix-uid:"
# sockaddr_un.sun_path is 108 bytes on Linux, including the terminating NUL.
MAX_SOCKET_PATH_BYTES = 107
_UCRED = struct.Struct("3i")  # pid_t, uid_t, gid_t


@dataclass(frozen=True)
class PeerCredentials:
    pid: int
    uid: int
    gid: int

    @property
    def identity(self) -> str:
        return unix_identity(self.uid)


def unix_identity(uid: int) -> str:
    """Policy identity for a local UID (the subject to use in grants)."""
    if type(uid) is not int or not 0 <= uid < 2**32:
        raise ValueError("invalid uid")
    return f"{UNIX_IDENTITY_PREFIX}{uid}"


def peer_credentials(writer) -> PeerCredentials:
    """Kernel-reported credentials of the process that connected (fail closed)."""
    sock = writer.get_extra_info("socket")
    if sock is None or sock.family != socket.AF_UNIX:
        raise TransportAuthenticationError("unix domain socket required")
    if not hasattr(socket, "SO_PEERCRED"):
        raise TransportAuthenticationError("peer credentials unavailable on this platform")
    try:
        raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _UCRED.size)
    except OSError as exc:
        raise TransportAuthenticationError("peer credentials unavailable") from exc
    pid, uid, gid = _UCRED.unpack(raw)
    # An unset ucred reports pid 0 and uid/gid -1 (overflow id); never trust it.
    if pid <= 0 or uid < 0 or gid < 0:
        raise TransportAuthenticationError("peer credentials unavailable")
    return PeerCredentials(pid, uid, gid)


class UnixPeerPolicy:
    """Explicit allowlist of local UIDs that may connect at all."""

    def __init__(self, allowed_uids: Iterable[int]):
        uids = frozenset(allowed_uids)
        if not uids:
            raise ValueError("at least one allowed uid required")
        for uid in uids:
            unix_identity(uid)  # validates
        self.allowed_uids = uids

    def identify(self, writer) -> str:
        creds = peer_credentials(writer)
        if creds.uid not in self.allowed_uids:
            raise TransportAuthenticationError("peer uid not allowed")
        return creds.identity


def _check_socket_directory(directory: str) -> None:
    info = os.stat(directory)
    if not stat.S_ISDIR(info.st_mode):
        raise ValueError("socket parent must be a directory")
    if info.st_uid not in (os.geteuid(), 0):
        raise ValueError("socket directory must be owned by this user or root")
    if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise ValueError("socket directory must not be group or world writable")


def bind_unix_socket(path: str) -> socket.socket:
    """Create a listening ``AF_UNIX`` socket at ``path`` with mode 0600.

    A stale socket at ``path`` is replaced; any other existing file (including a
    symlink) is refused rather than removed.
    """
    path = os.fspath(path)
    if not path or "\0" in path:
        raise ValueError("filesystem socket path required (no abstract namespace)")
    if len(os.fsencode(path)) > MAX_SOCKET_PATH_BYTES:
        raise ValueError("socket path too long")
    _check_socket_directory(os.path.dirname(os.path.abspath(path)))
    try:
        existing = os.lstat(path)
    except FileNotFoundError:
        pass
    else:
        if not stat.S_ISSOCK(existing.st_mode):
            raise FileExistsError("refusing to replace a non-socket file")
        os.unlink(path)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        # umask closes the window between bind() and chmod(); chmod is explicit
        # because some platforms ignore umask for socket files.
        old = os.umask(0o177)
        try:
            sock.bind(path)
        finally:
            os.umask(old)
        os.chmod(path, 0o600)
        sock.listen(64)
        sock.setblocking(False)
    except BaseException:
        sock.close()
        raise
    return sock


class UnixSocketServer:
    """An asyncio server bound to a Unix socket path; ``close`` removes the path."""

    def __init__(self, server: asyncio.AbstractServer, path: str, inode: int):
        self.server = server
        self.path = path
        self._inode = inode

    @property
    def sockets(self):
        return self.server.sockets

    def close(self) -> None:
        self.server.close()
        try:
            # Only remove the socket we created, never a file someone put there since.
            if os.lstat(self.path).st_ino == self._inode:
                os.unlink(self.path)
        except FileNotFoundError:
            pass

    async def wait_closed(self) -> None:
        await self.server.wait_closed()

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        self.close()
        await self.wait_closed()


async def start_unix_server(handler, path: str) -> UnixSocketServer:
    sock = bind_unix_socket(path)
    inode = os.lstat(path).st_ino
    try:
        server = await asyncio.start_unix_server(handler, sock=sock, limit=64 * 1024)
    except BaseException:
        sock.close()
        os.unlink(path)
        raise
    return UnixSocketServer(server, path, inode)
