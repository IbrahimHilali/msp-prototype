# MPCC wire format v0.1 (experimental)

This document records the current reference codec. It is **not** a finalized interoperable standard.

| Offset | Size | Field | Encoding |
| --- | --- | --- | --- |
| 0 | 4 | Magic | ASCII `MPCC` |
| 4 | 1 | Version | `0x01` |
| 5 | 1 | Message kind | 1 observation, 2 action request, 3 result, 4 error |
| 6 | 4 | Stream ID | Unsigned big-endian |
| 10 | 8 | Sequence | Unsigned big-endian |
| 18 | 4 | Payload size | Unsigned big-endian |
| 22 | N | Payload | Opaque bytes; maximum 1 MiB |

An encoder MUST reject unsupported message kinds and payloads larger than 1 MiB. A full-frame decoder MUST reject invalid magic/version, unsupported kinds, truncated frames, oversized lengths, and trailing bytes.

The format does not define encryption, identity, authorization, ordering guarantees, or retransmission. Implementations MUST NOT expose the prototype loopback server as a secure network service. JSON is used in the Python example profile payloads; the core itself treats payloads as opaque.

Golden vector for kind=1, stream=2, sequence=3, payload=`A`:

`4d50434301010000000200000000000000030000000141`

## Open design questions

Version negotiation, extension handling, authenticated transport, schema identifiers, stream lifecycle, replay handling, and error semantics require research and separate ADRs before wire-format freeze.
