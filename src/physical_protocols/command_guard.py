"""Simulated MRP command guard. No hardware access or authenticated transport."""
from dataclasses import dataclass
import time
from .authorization import CapabilityPolicy
from .profiles import Action

class CommandRejected(ValueError):
    pass

@dataclass(frozen=True)
class Command:
    command_id: str
    subject: str
    action: Action
    deadline_ms: int

class CommandGuard:
    """Bounded command deduplication, deadline validation and exact capability checks.

    This guard is a reference state machine, not a distributed exactly-once system.
    """
    def __init__(self, policy: CapabilityPolicy, max_ids: int = 1024):
        if max_ids < 1:
            raise ValueError("max_ids must be positive")
        self.policy = policy
        self.max_ids = max_ids
        self._seen = set()

    def validate(self, command: Command, now_ms=None):
        if now_ms is None:
            now_ms = int(time.time() * 1000)
        if not command.command_id or len(command.command_id) > 128:
            raise CommandRejected("invalid command id")
        if command.deadline_ms <= now_ms:
            raise CommandRejected("command expired")
        if command.command_id in self._seen:
            raise CommandRejected("duplicate command")
        if len(self._seen) >= self.max_ids:
            raise CommandRejected("deduplication capacity exhausted")
        self.policy.authorize(command.subject, command.action)
        self._seen.add(command.command_id)
        return f"accepted-for-simulation:{command.command_id}"
