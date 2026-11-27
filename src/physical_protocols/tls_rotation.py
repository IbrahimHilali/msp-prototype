"""Zero-downtime TLS credential rotation for the loopback mTLS servers.

``ReloadableServerContext.context`` is passed to ``asyncio.start_server`` once.
Every new handshake is created from the *current* inner context, so
:meth:`ReloadableServerContext.reload` swaps the server certificate, the
trusted client CAs and the CRL for new connections while sessions that are
already established keep running on the context they were created with.

A reload that fails (missing file, key that does not match the certificate,
unparseable CRL) raises and leaves the previous credentials in service.
"""
import ssl
import threading

from .tls_transport import server_context


class _RotatingContext(ssl.SSLContext):
    """SSLContext whose ``wrap_bio`` delegates to the owner's current context."""

    def __new__(cls, owner):
        self = super().__new__(cls, ssl.PROTOCOL_TLS_SERVER)
        self._owner = owner
        return self

    def __init__(self, owner):  # pylint: disable=super-init-not-called
        pass

    def wrap_bio(self, *args, **kwargs):
        return self._owner.current.wrap_bio(*args, **kwargs)

    def wrap_socket(self, *args, **kwargs):
        return self._owner.current.wrap_socket(*args, **kwargs)


class ReloadableServerContext:
    def __init__(self, certfile, keyfile, cafile, crlfile=None):
        self._lock = threading.Lock()
        self._paths = None
        self.current = None
        self.generation = 0
        self.reload(certfile, keyfile, cafile, crlfile)
        self.context = _RotatingContext(self)

    def reload(self, certfile=None, keyfile=None, cafile=None, crlfile=...):
        """Build a new context from the given (or previous) paths and swap it in.

        Pass only what changed; ``crlfile=None`` disables CRL checking. Paths
        are re-read even when unchanged, so rewriting a CRL file in place and
        calling ``reload()`` picks up the new revocations.
        """
        with self._lock:
            old = self._paths or (None, None, None, None)
            paths = (certfile or old[0], keyfile or old[1], cafile or old[2],
                     old[3] if crlfile is ... else crlfile)
            if None in paths[:3]:
                raise ValueError("certfile, keyfile and cafile are required")
            fresh = server_context(*(str(p) if p is not None else None for p in paths))
            self.current, self._paths = fresh, paths
            self.generation += 1
            return self.generation
