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
    def __init__(self, grants):
        self._grants = frozenset(grants)

    def authorize(self, subject: str, action: Action) -> None:
        # Validate syntax and allowlist before evaluating capability.
        action.serialize()
        if not subject or Capability(subject, action.name, action.target) not in self._grants:
            raise AuthorizationError('capability denied')
