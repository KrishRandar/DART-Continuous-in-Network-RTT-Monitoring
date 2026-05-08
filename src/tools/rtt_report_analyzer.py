#!/usr/bin/env python3
"""Parse BMv2 P4RTT report packets and summarize per client IP."""

from __future__ import annotations

import argparse
import json
import statistics
from collections import defaultdict

from scapy.all import IP, UDP, PcapReader  # type: ignore


def parse_report_pcap(path: str):
    per_client = defaultdict(list)
    records = []
    for pkt in PcapReader(path):
        if IP not in pkt or UDP not in pkt:
            continue
        payload = bytes(pkt[UDP].payload)
        # On-wire UDP payload carries only the 3 x 32-bit report values:
        #   0:4 ack_no, 4:8 pt_tstamp, 8:12 rtt
        # UDP src/dst/len/checksum are in the UDP header (Scapy pkt[UDP]).
        if len(payload) < 12:
            continue

        ack_no = int.from_bytes(payload[0:4], byteorder="big")
        pt_tstamp = int.from_bytes(payload[4:8], byteorder="big")
        rtt_raw = int.from_bytes(payload[8:12], byteorder="big")

        # In the BMv2 P4RTT report rewrite, report packets are emitted with:
        #   report_src_ip = original TCP destination (the client host)
        #   report_dst_ip = original TCP source (typically server h3)
        # Group by report source IP to keep h1/h2 separated.
        client_ip = pkt[IP].src
        report = {
            "client_ip": client_ip,
            "report_src_ip": pkt[IP].src,
            "report_dst_ip": pkt[IP].dst,
            "report_sport": int(pkt[UDP].sport),
            "report_dport": int(pkt[UDP].dport),
            "ack_no": ack_no,
            "pt_tstamp": pt_tstamp,
            "rtt_raw": rtt_raw,
        }
        records.append(report)
        per_client[client_ip].append(rtt_raw)
    return records, per_client


def summarize(per_client: dict, rtt_scale: float):
    out = {}
    for client, values in per_client.items():
        scaled = [v * rtt_scale for v in values]
        out[client] = {
            "samples": len(values),
            "min": min(scaled),
            "median": statistics.median(scaled),
            "p90": statistics.quantiles(scaled, n=10)[8] if len(scaled) >= 10 else max(scaled),
            "max": max(scaled),
        }
    return out


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("pcap", help="pcap with RTT reports")
    parser.add_argument(
        "--scale",
        type=float,
        default=0.001,
        help="RTT raw to display unit multiplier (default 0.001)",
    )
    parser.add_argument("--json-out", help="Optional output json path")
    args = parser.parse_args()

    records, per_client = parse_report_pcap(args.pcap)
    summary = summarize(per_client, args.scale)

    output = {
        "pcap": args.pcap,
        "total_reports": len(records),
        "scale_multiplier": args.scale,
        "per_client": summary,
    }
    print(json.dumps(output, indent=2, sort_keys=True))

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fp:
            json.dump(output, fp, indent=2, sort_keys=True)


if __name__ == "__main__":
    main()
