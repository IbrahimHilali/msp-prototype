"""Experimental capability policy for MRP actions. NOT a transport identity system."""
from dataclasses import dataclass
from .profiles import Action

class AuthorizationError(PermissionError):
    pass

@dataclass(frozen=True)
class Capability:
    subject: str
    action: str
    target: str

class CapabilityPolicy:
    """Exact grants plus a live revocation set (checked on every request)."""

    def __init__(self, grants):
        self._grants = frozenset(grants)
        self._revoked = set()

    def revoke(self, subject: str) -> None:
        self._revoked.add(subject)

    def check_not_revoked(self, subject: str) -> None:
        if subject in self._revoked:
            raise AuthorizationError('capability denied')

    def authorize(self, subject: str, action: Action) -> None:
        self.check_not_revoked(subject)
        # Validate syntax and allowlist before evaluating capability.
        action.serialize()
        if not subject or Capability(subject, action.name, action.target) not in self._grants:
            raise AuthorizationError('capability denied')
