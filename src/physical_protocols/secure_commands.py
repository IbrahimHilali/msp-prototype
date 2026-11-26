"""Certificate-bound simulated command admission; never actuates hardware."""
import json
import time
from .authorization import CapabilityPolicy
from .profiles import Action
from .replay_store import ReplayLedger
from .tls_transport import verified_peer_fingerprint

class CommandEnvelopeError(ValueError):
    pass

def admit_simulated_command(writer, payload: bytes, policy: CapabilityPolicy,
                           replay: ReplayLedger, now_ms=None) -> str:
    if len(payload) > 8192:
        raise CommandEnvelopeError("command envelope too large")
    try:
        obj = json.loads(payload)
        if not isinstance(obj, dict) or set(obj) != {"command_id", "deadline_ms", "action"}:
            raise CommandEnvelopeError("invalid command envelope fields")
        action_data = obj["action"]
        if not isinstance(action_data, dict) or set(action_data) != {"name", "target"}:
            raise CommandEnvelopeError("invalid action fields")
        action = Action(**action_data)
        action.serialize()
        ident = obj["command_id"]
        deadline = obj["deadline_ms"]
        if not isinstance(ident, str) or isinstance(deadline, bool) or not isinstance(deadline, int):
            raise CommandEnvelopeError("invalid command metadata")
    except (UnicodeDecodeError, json.JSONDecodeError, TypeError, KeyError) as exc:
        raise CommandEnvelopeError("malformed command envelope") from exc
    # Identity is always derived from the authenticated TLS session.
    peer = verified_peer_fingerprint(writer)
    policy.authorize(peer, action)
    if now_ms is None:
        now_ms = int(time.time() * 1000)
    replay.claim(peer, ident, deadline, now_ms)
    return f"accepted-for-simulation:{ident}"
