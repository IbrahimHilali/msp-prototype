# Physical Protocols — MPCC / MSP / MRP

Experimental native physical-world communication reference implementation.

Stage 1: Python reference binary codec, simulated MSP sensor observations, MRP action validation, seven unit tests, and architecture documentation. **Not production ready.**

## Run

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
PYTHONPATH=src python -m physical_protocols.demo
```

## Architecture

- **MPCC**: minimal shared binary communication core
- **MSP**: typed sensor observations
- **MRP**: typed, validated robot actions
- ROS 2 integration optional; no MCP dependency

See `docs/adr/0001-architecture.md` and `docs/roadmap.md`.
