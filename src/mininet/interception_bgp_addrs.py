"""Mininet + P4 addressing aligned with bgpattack.pcap (11.0.1.1 <-> 13.0.1.1:80).

Hosts share one L2 domain through the PSA switch. We use /32 addresses plus explicit
on-link /32 routes so 11.0.1.x and 13.0.1.1 can reach each other without a router.
"""

from __future__ import annotations

# Client / server (match victim ↔ prefix in BGP hijack demo capture)
H1 = "11.0.1.1"
H2 = "11.0.1.2"  # second iperf client (dual-flow patterns)
H3 = "13.0.1.1"
CAP = "11.0.1.4"  # report collector (switch port 4); same "client" /24 as h1/h2

HOST_IP = {"h1": H1, "h2": H2, "h3": H3, "cap": CAP}

# On-link /32 routes each host needs for direct L2 reachability.
PEER_ROUTES = {
    "h1": [H2, H3, CAP],
    "h2": [H1, H3, CAP],
    "h3": [H1, H2, CAP],
    "cap": [H1, H2, H3],
}
