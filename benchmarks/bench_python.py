"""Python reference benchmarks: codec, parsers, ledger, loopback mTLS and the ROS 2 bridge.

Usage: ``python3 benchmarks/bench_python.py [--quick]``. Prints one JSON object
per line (suite ``python``). Needs the ``openssl`` CLI for disposable
certificates. Loopback only; simulation only; no figure here is a capacity or
real-time claim. Micro-benchmarks report the median of several batches;
network latencies are percentiles over sequential requests.
"""
import argparse
import asyncio
import hashlib
import json
import pathlib
import ssl
import statistics
import subprocess
import sys
import tempfile
import time

from physical_protocols.authorization import Capability, CapabilityPolicy
from physical_protocols.core import ACTION_REQUEST, OBSERVATION, Frame, decode, encode, read_frame
from physical_protocols.lifecycle_client import MtlsLifecycleClient
from physical_protocols.lifecycle_server import LifecycleServer, parse_envelope
from physical_protocols.lifecycle_store import CommandLedger
from physical_protocols.observation_store import ObservationStateStore
from physical_protocols.profiles import Observation
from physical_protocols.ros2_bridge import InMemoryGraph, MspToRos, RosToMrp
from physical_protocols.secure_observations import ObservationReceiver
from physical_protocols.sensor_stream import SensorStream
from physical_protocols.stream import StreamDecoder
from physical_protocols.tls_transport import client_context

HEADER = 22


def emit(name, **fields):
    print(json.dumps({"suite": "python", "name": name, **fields}), flush=True)


def per_op_ns(fn, iterations, repeats):
    fn()  # warm-up
    samples = []
    for _ in range(repeats):
        start = time.perf_counter_ns()
        for _ in range(iterations):
            fn()
        samples.append((time.perf_counter_ns() - start) / iterations)
    return statistics.median(samples)


def latency(name, micros):
    micros = sorted(micros)
    pick = lambda p: micros[round((len(micros) - 1) * p)]  # noqa: E731
    emit(name, samples=len(micros), p50_us=round(pick(0.5), 1), p95_us=round(pick(0.95), 1),
         p99_us=round(pick(0.99), 1))


def now_ms():
    return int(time.time() * 1000)


def bench_codec(quick):
    repeats = 3 if quick else 7
    for size in (0, 64, 1024, 65536):
        iterations = max(20, (20_000 if quick else 400_000) // (1 + size // 256))
        frame = Frame(OBSERVATION, 7, 42, b"\xa5" * size)
        wire = encode(frame)
        for name, fn in (("encode", lambda: encode(frame)), ("decode", lambda: decode(wire))):
            ns = per_op_ns(fn, iterations, repeats)
            emit(f"codec_{name}", payload_bytes=size, ns_per_op=round(ns, 1),
                 mib_per_s=round((HEADER + size) / ns * 1e9 / 2**20, 1))
    count = 2000 if quick else 50_000
    blob = b"".join(encode(Frame(OBSERVATION, 7, i, b"x" * 64)) for i in range(count))
    start = time.perf_counter()
    decoder, decoded = StreamDecoder(), 0
    for offset in range(0, len(blob), 4096):
        decoded += len(decoder.feed(blob[offset:offset + 4096]))
    assert decoded == count
    emit("stream_decoder_64b_frames", frames=count, frames_per_s=round(count / (time.perf_counter() - start)))


def bench_parsers(quick):
    iterations, repeats = (5_000, 3) if quick else (100_000, 7)
    obs = Observation("temperature", 21.5, "Cel", 1_700_000_000_000)
    payload = obs.serialize()
    emit("observation_serialize", ns_per_op=round(per_op_ns(obs.serialize, iterations, repeats), 1))
    emit("observation_parse", ns_per_op=round(per_op_ns(lambda: Observation.parse(payload), iterations, repeats), 1))
    env = json.dumps({"op": "submit", "command_id": "cmd-1", "deadline_ms": 1_700_000_000_000,
                      "action": {"name": "inspect", "target": "sim-room"}}).encode()
    emit("parse_envelope_submit", ns_per_op=round(per_op_ns(lambda: parse_envelope(env), iterations, repeats), 1))
    counter = iter(range(1, 2**62))

    def accept():
        seq = next(counter)
        stream.accept(Frame(OBSERVATION, 7, seq, payload), expected_sensor="temperature")
    stream = SensorStream(7)
    emit("sensor_stream_accept", ns_per_op=round(per_op_ns(accept, iterations, repeats), 1))


def bench_ledger(root, quick):
    n = 200 if quick else 2000
    now = now_ms()
    ledger = CommandLedger(str(root / "bench-ledger.sqlite"), capacity=1_000_000, now_ms=now)
    try:
        start = time.perf_counter_ns()
        for i in range(n):
            ledger.submit("peer", f"c{i}", "inspect", "sim-room", now + 60_000, now_ms=now)
        emit(f"ledger_submit_durable_n{n}", ns_per_op=round((time.perf_counter_ns() - start) / n, 1))
        # Same clock: the clock high-water row is rewritten with an unchanged value.
        start = time.perf_counter_ns()
        for i in range(n):
            ledger.status("peer", f"c{i}", now_ms=now)
        emit("ledger_status_same_clock", ns_per_op=round((time.perf_counter_ns() - start) / n, 1))
        # Advancing clock, as in production: every status read persists a new high-water mark.
        start = time.perf_counter_ns()
        for i in range(n):
            ledger.status("peer", f"c{i}", now_ms=now + 1 + i)
        emit("ledger_status_advancing_clock", ns_per_op=round((time.perf_counter_ns() - start) / n, 1))
    finally:
        ledger.close()


def openssl(*args, cwd):
    subprocess.run(("openssl",) + args, cwd=cwd, check=True, capture_output=True)


def make_certs(root):
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=ca",
            "-keyout", "ca.key", "-out", "ca.pem", cwd=root)
    for name, san in (("server", "DNS:localhost"), ("client", None), ("sensor", None)):
        openssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={name}",
                "-keyout", f"{name}.key", "-out", f"{name}.csr", cwd=root)
        args = ["x509", "-req", "-in", f"{name}.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                "-CAcreateserial", "-days", "1", "-out", f"{name}.pem"]
        if san:
            (root / f"{name}.ext").write_text(f"subjectAltName={san}\n")
            args += ["-extfile", f"{name}.ext"]
        openssl(*args, cwd=root)


def fingerprint(path):
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(path.read_text())).hexdigest()


async def bench_plain_tcp(quick):
    """Unauthenticated loopback MPCC echo: the transport floor, not a secure path."""
    async def echo(reader, writer):
        try:
            while True:
                writer.write(encode(await read_frame(reader)))
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            writer.close()
    server = await asyncio.start_server(echo, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    micros = []
    for i in range(200 if quick else 5000):
        start = time.perf_counter()
        writer.write(encode(Frame(ACTION_REQUEST, 1, i, b"x" * 64)))
        await writer.drain()
        await read_frame(reader)
        micros.append((time.perf_counter() - start) * 1e6)
    writer.close()
    server.close()
    await server.wait_closed()
    latency("tcp_plain_echo_rtt", micros)


async def bench_mtls(root, quick):
    peer = fingerprint(root / "client.pem")
    ledger = CommandLedger(str(root / "mtls-ledger.sqlite"), capacity=1_000_000, now_ms=now_ms())
    policy = CapabilityPolicy([Capability(peer, "inspect", "sim-room")])
    server = await LifecycleServer(policy, ledger).serve(
        "127.0.0.1", 0, root / "server.pem", root / "server.key", root / "ca.pem")
    port = server.sockets[0].getsockname()[1]
    try:
        context = client_context(root / "client.pem", root / "client.key", root / "ca.pem")
        handshakes = []
        for _ in range(10 if quick else 100):
            start = time.perf_counter()
            _, writer = await asyncio.open_connection("127.0.0.1", port, ssl=context,
                                                      server_hostname="localhost")
            handshakes.append((time.perf_counter() - start) * 1e6)
            writer.close()
            await writer.wait_closed()
        latency("mtls_handshake", handshakes)

        client = MtlsLifecycleClient("127.0.0.1", port, root / "client.pem", root / "client.key",
                                     root / "ca.pem")
        deadline = now_ms() + 250_000
        submits, statuses = [], []
        for i in range(60 if quick else 1000):
            start = time.perf_counter()
            await client.request({"op": "submit", "command_id": f"m{i}", "deadline_ms": deadline,
                                  "action": {"name": "inspect", "target": "sim-room"}})
            submits.append((time.perf_counter() - start) * 1e6)
            start = time.perf_counter()
            await client.request({"op": "status", "command_id": f"m{i}"})
            statuses.append((time.perf_counter() - start) * 1e6)
        latency("mtls_lifecycle_submit_rtt", submits)
        latency("mtls_lifecycle_status_rtt", statuses)

        # ROS 2 -> MRP: in-memory graph publish until the status message appears.
        graph = InMemoryGraph()
        bridge = RosToMrp(graph, client, allowed=[("inspect", "sim-room")])
        command = graph.publisher("mrp/command")
        micros = []
        for i in range(60 if quick else 1000):
            data = json.dumps({"op": "status", "command_id": f"m{i}"})
            start = time.perf_counter()
            command(data)
            await bridge.pump()
            micros.append((time.perf_counter() - start) * 1e6)
        latency("ros2_bridge_command_to_status_rtt", micros)
        await client.close()
    finally:
        server.close()
        await server.wait_closed()
        ledger.close()


async def bench_observations(root, quick, durable):
    peer = fingerprint(root / "sensor.pem")
    graph = InMemoryGraph()
    store = ObservationStateStore(str(root / f"msp-{int(durable)}.sqlite")) if durable else None
    receiver = ObservationReceiver({(peer, 7): "temperature"}, store,
                                   listener=MspToRos(graph, {"temperature": "msp/temperature"}))
    server = await receiver.serve("127.0.0.1", 0, root / "server.pem", root / "server.key", root / "ca.pem")
    port = server.sockets[0].getsockname()[1]
    context = client_context(root / "sensor.pem", root / "sensor.key", root / "ca.pem")
    total = 30 if quick else 500
    try:
        start = time.perf_counter()
        for seq in range(1, total + 1):
            reader, writer = await asyncio.open_connection("127.0.0.1", port, ssl=context,
                                                          server_hostname="localhost")
            writer.write(encode(Frame(OBSERVATION, 7, seq, Observation("temperature", seq, "Cel", seq).serialize())))
            await writer.drain()
            await reader.read(1)  # the receiver closes after one frame
            writer.close()
            await writer.wait_closed()
        elapsed = time.perf_counter() - start
        assert receiver.status(peer, 7).last_sequence == total
        assert len(graph.history("msp/temperature")) == min(total, 64)
        name = "mtls_observations_to_ros2_durable" if durable else "mtls_observations_to_ros2_memory"
        emit(name, observations=total, per_s=round(total / elapsed))
    finally:
        server.close()
        await server.wait_closed()
        if store is not None:
            store.close()

    # Bridge overhead alone: listener call -> JSON -> in-memory publish.
    bridge = MspToRos(InMemoryGraph(), {"temperature": "msp/temperature"})
    sample = Observation("temperature", 21.5, "Cel", 1)
    if not durable:
        emit("ros2_bridge_msp_publish", ns_per_op=round(per_op_ns(
            lambda: bridge(peer, 7, 1, sample), 2000 if quick else 50_000, 3 if quick else 7), 1))


async def bench_network(quick):
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        make_certs(root)
        bench_ledger(root, quick)
        await bench_plain_tcp(quick)
        await bench_mtls(root, quick)
        await bench_observations(root, quick, durable=False)
        await bench_observations(root, quick, durable=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--quick", action="store_true", help="small sample sizes (smoke test)")
    args = parser.parse_args(argv)
    emit("environment", python=sys.version.split()[0], openssl=ssl.OPENSSL_VERSION)
    bench_codec(args.quick)
    bench_parsers(args.quick)
    asyncio.run(bench_network(args.quick))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
