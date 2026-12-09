#!/usr/bin/env python3
"""M2 collector fixture — NOT IMPLEMENTED IN M1.

This file exists so the M1 harness ships a truthful placeholder instead of a
silently missing dependency. Every invocation exits 2 with an explicit
"M2 not enabled" message; it never opens a socket, never parses a stream and
never claims a collector gate.

The M2 slice (approved collector) is a separate, dependent change and is **NOT
RUN** for the M1 archive gate. Its required gates are listed below so the M2
task starts from the recorded contract instead of re-inventing it:

  mirror_collector_handshake          HYMCOL1\\0 + v1 + collector id accepted
  mirror_collector_records            framed records parse; no response written
  mirror_collector_unix_peer_uid      SO_PEERCRED uid matches the allowlist
  mirror_collector_never_responds     the fixture writes no bytes to Guard
  mirror_collector_not_service_answer a collector record is never a service reply
  mirror_collector_unavailable_service_ok  an absent collector cannot fail traffic
  mirror_collector_slow_service_ok    a slow collector cannot delay traffic
  mirror_opposing_rejected            collector == service endpoint is refused
  mirror_lab_mode_required_for_unauth unauthenticated TCP needs explicit lab_mode

Not provable in M1 (and deliberately absent from every M1 report):
  * collector transport (Unix/TCP), handshake, peer uid
  * remote HMAC/TLS collectors (rejected as unsupported)
  * distinct-UID socket path (TB-05)
  * saturation/drop/queue counters (Core HTTP exposes none; blocked)
"""

from __future__ import annotations

import sys

M2_NOT_ENABLED = "M2 not enabled: the collector slice is not implemented in the M1 archive gate"


def main(argv: list[str]) -> int:
    del argv
    print(M2_NOT_ENABLED, file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
