"""Simulation-only MRP command lifecycle with explicit terminal transitions."""
from dataclasses import dataclass
from enum import Enum


class CommandState(str, Enum):
    PENDING = "pending"
    ACCEPTED = "accepted"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"
    EXPIRED = "expired"


_ALLOWED = {
    CommandState.PENDING: frozenset((CommandState.ACCEPTED, CommandState.CANCELLED, CommandState.EXPIRED)),
    CommandState.ACCEPTED: frozenset((CommandState.RUNNING, CommandState.CANCELLED, CommandState.EXPIRED)),
    CommandState.RUNNING: frozenset((CommandState.SUCCEEDED, CommandState.FAILED, CommandState.CANCELLED, CommandState.EXPIRED)),
}


@dataclass
class SimulatedCommand:
    command_id: str
    deadline_ms: int
    state: CommandState = CommandState.PENDING

    def __post_init__(self):
        if not self.command_id or len(self.command_id) > 128 or type(self.deadline_ms) is not int or self.deadline_ms < 0:
            raise ValueError("invalid command metadata")

    def transition(self, next_state: CommandState, *, now_ms: int) -> CommandState:
        if type(now_ms) is not int or now_ms < 0:
            raise ValueError("invalid clock")
        if not isinstance(next_state, CommandState):
            raise ValueError("unknown state")
        if self.state not in _ALLOWED:
            raise ValueError("terminal command state cannot transition")
        if now_ms >= self.deadline_ms and next_state is not CommandState.EXPIRED:
            raise ValueError("expired command cannot advance")
        if next_state not in _ALLOWED[self.state]:
            raise ValueError("invalid command state transition")
        self.state = next_state
        return self.state
