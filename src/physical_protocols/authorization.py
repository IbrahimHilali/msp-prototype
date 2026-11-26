"""Experimental capability policy for MRP actions. NOT a transport identity system."""
from dataclasses import dataclass
from .credential_store import CredentialRejected, CredentialStore, CredentialStoreCorrupted
from .profiles import Action

class AuthorizationError(PermissionError):
    pass

@dataclass(frozen=True)
class Capability:
    subject: str
    action: str
    target: str

class CapabilityPolicy:
    """Exact grants plus a revocation list checked on every request.

    Grants name a *principal*: the fingerprint of the certificate a peer first
    enrolled with. ``credentials`` maps rotated certificates back to that
    principal and records revocations. Pass a file-backed
    :class:`CredentialStore` to make revocation and rotation survive restarts;
    the default is a private in-memory store.
    """

    def __init__(self, grants, credentials: CredentialStore | None = None):
        self._grants = frozenset(grants)
        self.credentials = credentials if credentials is not None else CredentialStore()

    def revoke(self, subject: str) -> None:
        self.credentials.revoke(subject)

    def principal(self, subject: str) -> str:
        """Principal of an accepted certificate; fails closed when revoked or retired."""
        try:
            return self.credentials.resolve(subject)
        except (CredentialRejected, CredentialStoreCorrupted) as exc:
            # Fail closed: an unreadable revocation list denies everyone.
            raise AuthorizationError('capability denied') from exc

    def check_not_revoked(self, subject: str) -> None:
        self.principal(subject)

    def authorize(self, subject: str, action: Action) -> None:
        principal = self.principal(subject)
        # Validate syntax and allowlist before evaluating capability.
        action.serialize()
        if not subject or Capability(principal, action.name, action.target) not in self._grants:
            raise AuthorizationError('capability denied')
