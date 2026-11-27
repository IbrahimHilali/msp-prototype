"""MRP lifecycle server whose ``stop`` action reaches the safety supervisor first.

An authorized ``stop`` submission calls
:meth:`~physical_protocols.safety.SafetySupervisor.emergency_stop` *before*
the command ledger is touched. The stop therefore takes effect even when the
ledger would reject the envelope afterwards (duplicate command ID, full
ledger, clock rollback, expired deadline) and never waits behind queued
commands. The ledger still records the command for audit when it can.

Authorization is unchanged: the verified peer certificate must hold an exact
``stop`` grant for the target, and revoked peers are refused. A ``stop`` whose
target is not a registered device stops *every* registered device, because an
unknown target must fail safe.

Simulation only, like :mod:`physical_protocols.lifecycle_server`.
"""
from typing import Mapping

from .authorization import CapabilityPolicy
from .lifecycle_server import LifecycleServer, _now_ms
from .lifecycle_store import CommandLedger, CommandRecord
from .safety import SafetySupervisor


class SupervisedLifecycleServer(LifecycleServer):
    def __init__(self, policy: CapabilityPolicy, ledger: CommandLedger,
                 supervisors: Mapping[str, SafetySupervisor], clock=_now_ms):
        super().__init__(policy, ledger, clock)
        if not supervisors:
            raise ValueError("at least one supervised device is required")
        self.supervisors = dict(supervisors)

    def dispatch(self, peer: str, envelope: dict) -> CommandRecord:
        if envelope["op"] == "submit" and envelope["action"].name == "stop":
            action = envelope["action"]
            self.policy.authorize(peer, action)  # raises before any stop if not granted
            targets = ([self.supervisors[action.target]] if action.target in self.supervisors
                       else list(self.supervisors.values()))
            for supervisor in targets:
                supervisor.emergency_stop(f"mrp:{peer[:16]}", action.target[:64])
        return super().dispatch(peer, envelope)
