# ROS 2 bridge (experimental, simulation only) — 2026-11-26, real ROS 2 verified 2026-11-27

`physical_protocols.ros2_bridge` connects MSP observations and MRP commands to a ROS 2 graph. It is optional: nothing else in the package imports `rclpy`.

**Verification status.** Tested against real ROS 2 **Jazzy** and **Humble** (official `ros:<distro>-ros-base` images: rclpy, `std_msgs`, FastDDS) by `tests/test_ros2_real.py`, which runs the bridge both in-process (separate ROS contexts talking over DDS) and as its own `python -m physical_protocols.ros2_bridge` process, including SIGINT/SIGTERM shutdown. Run it with `bash scripts/ros2-integration.sh` (Docker) or, in a sourced ROS 2 shell, `PYTHONPATH=src:tests:$PYTHONPATH python3 -m unittest tests/test_ros2_real.py -v`; the file is skipped where rclpy is missing. `tests/test_ros2_bridge.py` keeps the logic tests against an in-memory graph and a mocked rclpy so they run everywhere. Not verified: SROS2, other RMWs (Cyclone DDS), hardware.

## Data flow

```
sensor --mTLS--> ObservationReceiver --(listener, after grant+sequence+persist)--> MspToRos --> /msp/<topic>
ROS node --> /mrp/command --> RosToMrp (allowlist, deadline, bounds) --mTLS, bridge cert--> LifecycleServer
                              RosToMrp <-- reply / status polling --                         |
ROS node <-- /mrp/status <----'
```

### MSP → ROS 2 (`MspToRos`)
- Registered as the `listener` of `ObservationReceiver`. It is called only after an observation passed the certificate grant, stream sequence and timestamp checks, and (with a store) was durably persisted. Rejected frames never reach ROS.
- Each sensor has exactly one configured topic. Sensors without a topic are dropped and counted. No name is derived from untrusted input.
- A listener exception never un-accepts an observation; it is counted in `ObservationReceiver.listener_errors`.

Message on the sensor topic (`std_msgs/msg/String`, JSON):
```json
{"sensor":"temperature","value":21.5,"unit":"Cel","timestamp_ms":1764190000000,
 "stream_id":7,"sequence":42,"source_sha256":"<publisher certificate SHA-256>"}
```

### ROS 2 → MRP (`RosToMrp`)
- Subscribes to `mrp/command`. The message is the same JSON envelope the MRP lifecycle server accepts (`submit`, `status`, `cancel`, see [mrp-lifecycle-v0.1](spec/mrp-lifecycle-v0.1.md)) and is parsed with the same strict parser (strict UTF-8, no duplicate keys, exact fields).
- Bridge-local checks before anything is sent: `(action, target)` must be in the bridge allowlist; the deadline must be in the future and within the server's five-minute bound; the pending queue and the set of tracked commands are bounded.
- `status` and `cancel` are forwarded only for command IDs submitted through this bridge and still queued or tracked (`reason: unknown` otherwise), so ROS nodes cannot probe or cancel commands the bridge certificate submitted through any other channel. A second `submit` of an ID the bridge still holds is refused locally (`reason: duplicate`).
- `cancel` is forwarded only for actions in `cancellable` (config key `"cancellable"`). The default is every allowed action except `stop`: on an unauthenticated graph, any node could otherwise withdraw a stop another node issued.
- The envelope is **re-serialized** from the parsed form, so the server never sees the ROS-side bytes.
- Forwarding uses `MtlsLifecycleClient` with the bridge's own client certificate (loopback only, at most 32 requests per TLS session, then a fresh session).
- Non-terminal commands are polled (`poll_interval_s`); only state changes are published.

Message on `mrp/status`:
```json
{"command_id":"c1","op":"submit","state":"accepted","reason":null}
{"command_id":"c2","op":"submit","state":"rejected","reason":"not_allowed"}
```
`reason` is one of `malformed`, `not_allowed`, `deadline`, `busy`, `duplicate`, `unknown` (bridge-local decisions), `server` (the server closed the session; it never says why) or `unavailable` (connection failure).

## Security model
- A ROS 2 graph without SROS2 is **unauthenticated**. Any node that can publish on `mrp/command` acts with the bridge certificate's grants, and can query any command the bridge submitted and cancel those whose action is `cancellable`. Grant the bridge certificate only what every such node may do, keep the bridge allowlist minimal, and enable SROS2 access control for the command topic before any shared deployment.
- The MRP server remains the authority: bridge-allowed actions the server does not grant are rejected (`reason: server`).
- Observations carry the verified publisher fingerprint (`source_sha256`), not a self-reported identity.
- The bridge never actuates hardware. Execution remains simulated by the lifecycle ledger.

## Configuration and running
```json
{
  "msp": {"host": "127.0.0.1", "port": 9443, "cert": "server.pem", "key": "server.key", "ca": "ca.pem",
          "store": "msp.sqlite",
          "grants": [{"peer_sha256": "<sensor cert sha256>", "stream_id": 7,
                      "sensor": "temperature", "topic": "msp/temperature"}]},
  "mrp": {"host": "127.0.0.1", "port": 9444, "cert": "bridge.pem", "key": "bridge.key", "ca": "ca.pem",
          "allowed": [["inspect", "sim-room"]], "cancellable": ["inspect"], "poll_interval_s": 1.0}
}
```
Either section may be omitted. With a sourced ROS 2 environment:
```bash
python3 -m physical_protocols.ros2_bridge bridge.json --node-name msp_bridge
```
Without `rclpy` the command exits with status 2 and a message.

The process stops cleanly (exit 0) on SIGINT and SIGTERM, so it can run under `ros2 launch`, systemd or `docker stop`. rclpy is initialised without its own signal handlers: they used to shut the ROS context down while the asyncio side kept running. The bridge also stops if the ROS context goes away.

### Discovery and first messages
Topics use the default QoS (reliable, volatile, keep-last 10). DDS matches each writer/reader pair from both sides and not at the same moment, so a subscriber can already see the bridge's publisher while samples sent to it are still lost. Treat the first observations and statuses after a node starts as best-effort, and poll `status` for commands whose result matters. `RclpyGraph.matched_subscribers(topic)` and `matched_publishers(topic)` report the bridge-side match (on Humble `matched_publishers` falls back to the graph count, which can run ahead of the match).

## Proposed typed interfaces (not built yet)
JSON-in-`String` avoids building an interface package. A typed `msp_interfaces` package would replace it:
```
# MspObservation.msg
builtin_interfaces/Time stamp
string sensor
float64 value
string unit
uint32 stream_id
uint64 sequence
string source_sha256

# MrpCommand.msg
string op            # submit | status | cancel
string command_id
int64 deadline_ms
string action
string target

# MrpCommandStatus.msg
string command_id
string op
string state
string reason
```
A ROS 2 action server (`rclpy.action`) mapping goal/feedback/result onto submit/status/terminal state is a natural follow-up once typed interfaces exist.

## Measured overhead
See [benchmarks](benchmarks/README.md): `ros2_bridge_msp_publish` and `ros2_bridge_command_to_status_rtt`.
