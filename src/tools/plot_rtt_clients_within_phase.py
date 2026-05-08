#!/usr/bin/env python3
from __future__ import annotations

import argparse
import os
from collections import defaultdict
from typing import Dict, List, Sequence, Tuple

import matplotlib

matplotlib.use("Agg")  # headless
import matplotlib.pyplot as plt
import numpy as np
from scapy.all import IP, UDP, PcapReader  # type: ignore


def empirical_cdf(values: Sequence[float]) -> Tuple[List[float], List[float]]:
    n = len(values)
    if n == 0:
        return [], []
    xs = sorted(float(v) for v in values)
    ys = [(i + 1) / n for i in range(n)]
    return xs, ys


def parse_rtt_samples_from_pcap(
    pcap_path: str, *, scale_multiplier: float
) -> Tuple[Dict[str, List[float]], int]:
    per_client: Dict[str, List[float]] = defaultdict(list)
    total_reports = 0

    for pkt in PcapReader(pcap_path):
        if IP not in pkt or UDP not in pkt:
            continue
        payload = bytes(pkt[UDP].payload)
        if len(payload) < 12:
            continue
        rtt_raw = int.from_bytes(payload[8:12], byteorder="big")
        rtt = rtt_raw * scale_multiplier
        client_ip = pkt[IP].src
        per_client[client_ip].append(rtt)
        total_reports += 1

    return per_client, total_reports


def plot_cdf_overlay_clients(
    *,
    phase: str,
    per_client: Dict[str, Sequence[float]],
    clients: Sequence[str],
    out_path: str,
) -> None:
    fig, ax = plt.subplots(figsize=(7.2, 4.8), dpi=150)
    for client_ip in clients:
        vals = list(per_client.get(client_ip, []))
        if not vals:
            continue
        xs, ys = empirical_cdf(vals)
        ax.step(xs, ys, where="post", linewidth=1.8, label=f"{client_ip} (n={len(vals)})")

    ax.set_title(f"RTT CDF overlay for phase {phase}")
    ax.set_xlabel("RTT (scaled units)")
    ax.set_ylabel("Empirical CDF")
    ax.grid(True, alpha=0.25)
    ax.legend(frameon=False)
    fig.tight_layout()
    fig.savefig(out_path)
    plt.close(fig)


def plot_boxplot_clients(
    *,
    phase: str,
    per_client: Dict[str, Sequence[float]],
    clients: Sequence[str],
    out_path: str,
) -> None:
    data = []
    labels = []
    for client_ip in clients:
        vals = list(per_client.get(client_ip, []))
        if not vals:
            continue
        data.append(vals)
        labels.append(client_ip)

    fig, ax = plt.subplots(figsize=(7.2, 4.8), dpi=150)
    ax.boxplot(data, tick_labels=labels, showfliers=False)
    ax.set_title(f"RTT boxplot per client for phase {phase}")
    ax.set_xlabel("Client IP")
    ax.set_ylabel("RTT (scaled units)")
    ax.grid(True, axis="y", alpha=0.25)
    fig.tight_layout()
    fig.savefig(out_path)
    plt.close(fig)


def _ensure_dir(path: str) -> None:
    os.makedirs(path, exist_ok=True)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate raw-sample CDF/boxplots comparing client RTT within each phase."
    )
    parser.add_argument(
        "--artifacts-dir",
        default="results",
        help="Directory containing phase_{a,b,c}_reports.pcap",
    )
    parser.add_argument("--phases", default="a,b,c", help="Comma-separated phases to plot.")
    parser.add_argument("--scale", type=float, default=0.001, help="RTT raw to unit multiplier.")
    parser.add_argument(
        "--clients",
        default="11.0.1.1,11.0.1.2",
        help="Comma-separated client IPs (interception BGP lab defaults).",
    )
    parser.add_argument("--out-dir", default="results/plots", help="Output directory for PNGs.")
    args = parser.parse_args()

    phases = [p.strip() for p in args.phases.split(",") if p.strip()]
    clients = [c.strip() for c in args.clients.split(",") if c.strip()]
    _ensure_dir(args.out_dir)

    for phase in phases:
        pcap_path = os.path.join(args.artifacts_dir, f"phase_{phase}_reports.pcap")
        if not os.path.exists(pcap_path):
            raise FileNotFoundError(f"Missing pcap: {pcap_path}")

        per_client, _total_reports = parse_rtt_samples_from_pcap(
            pcap_path, scale_multiplier=args.scale
        )

        out_cdf = os.path.join(args.out_dir, f"cdf_phase_{phase}_clients.png")
        plot_cdf_overlay_clients(
            phase=phase,
            per_client=per_client,
            clients=clients,
            out_path=out_cdf,
        )

        out_box = os.path.join(args.out_dir, f"boxplot_phase_{phase}_clients.png")
        plot_boxplot_clients(
            phase=phase,
            per_client=per_client,
            clients=clients,
            out_path=out_box,
        )

    print({"phases": phases, "clients": clients, "out_dir": args.out_dir})


if __name__ == "__main__":
    main()

