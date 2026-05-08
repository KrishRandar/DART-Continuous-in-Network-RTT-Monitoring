#!/usr/bin/env python3
from __future__ import annotations

import argparse
import os
from collections import defaultdict
from typing import Dict, Iterable, List, Sequence, Tuple

import numpy as np
from scapy.all import IP, UDP, PcapReader  # type: ignore

import matplotlib

matplotlib.use("Agg")  # headless
import matplotlib.pyplot as plt


def empirical_cdf(values: Sequence[float]) -> Tuple[List[float], List[float]]:
    """Return ECDF x/y pairs for plotting.

    - x are the sorted sample values
    - y are cumulative probabilities at each sample: (i+1)/n
    """

    n = len(values)
    if n == 0:
        return [], []
    xs = sorted(float(v) for v in values)
    ys = [(i + 1) / n for i in range(n)]
    return xs, ys


def parse_rtt_samples_from_pcap(
    pcap_path: str, *, scale_multiplier: float
) -> Tuple[Dict[str, List[float]], int]:
    """Parse RTT report packets and return scaled RTT samples per client IP."""

    per_client: Dict[str, List[float]] = defaultdict(list)
    total_reports = 0

    for pkt in PcapReader(pcap_path):
        if IP not in pkt or UDP not in pkt:
            continue

        payload = bytes(pkt[UDP].payload)
        # On-wire UDP payload carries only the 3 x 32-bit report values:
        #   0:4 ack_no, 4:8 pt_tstamp, 8:12 rtt
        if len(payload) < 12:
            continue

        rtt_raw = int.from_bytes(payload[8:12], byteorder="big")
        rtt = rtt_raw * scale_multiplier

        # In BMv2 P4RTT report rewrite, report packets are emitted with:
        #   report_src_ip = original TCP destination (the client host)
        client_ip = pkt[IP].src
        per_client[client_ip].append(rtt)
        total_reports += 1

    return per_client, total_reports


def _ensure_dir(path: str) -> None:
    os.makedirs(path, exist_ok=True)


def plot_cdf_overlay(
    *,
    per_phase: Dict[str, Sequence[float]],
    client_ip: str,
    phases: Sequence[str],
    out_path: str,
) -> None:
    fig, ax = plt.subplots(figsize=(7.2, 4.8), dpi=150)

    for phase in phases:
        vals = list(per_phase.get(phase, []))
        if not vals:
            continue
        xs, ys = empirical_cdf(vals)
        ax.step(xs, ys, where="post", linewidth=1.6, label=f"phase {phase} (n={len(vals)})")

    ax.set_title(f"RTT CDF overlay for client {client_ip}")
    ax.set_xlabel("RTT (scaled units)")
    ax.set_ylabel("Empirical CDF")
    ax.grid(True, alpha=0.25)
    ax.legend(frameon=False)
    fig.tight_layout()
    fig.savefig(out_path)
    plt.close(fig)


def plot_boxplot_over_phases(
    *,
    per_phase: Dict[str, Sequence[float]],
    client_ip: str,
    phases: Sequence[str],
    out_path: str,
) -> None:
    data = []
    labels = []
    for phase in phases:
        vals = list(per_phase.get(phase, []))
        if not vals:
            continue
        data.append(vals)
        labels.append(phase)

    fig, ax = plt.subplots(figsize=(7.2, 4.8), dpi=150)
    ax.boxplot(data, tick_labels=labels, showfliers=False)
    ax.set_title(f"RTT boxplot per phase for client {client_ip}")
    ax.set_xlabel("Phase")
    ax.set_ylabel("RTT (scaled units)")
    ax.grid(True, axis="y", alpha=0.25)
    fig.tight_layout()
    fig.savefig(out_path)
    plt.close(fig)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Extract RTT samples from Experiment A PCAPs and plot ECDF/CDF and boxplots."
    )
    parser.add_argument(
        "--artifacts-dir",
        default="results",
        help="Directory containing phase_a_reports.pcap / phase_b_reports.pcap / phase_c_reports.pcap",
    )
    parser.add_argument(
        "--phases",
        default="a,b,c",
        help="Comma-separated phases to plot (e.g., a,b,c or b,c).",
    )
    parser.add_argument("--scale", type=float, default=0.001, help="RTT raw to unit multiplier.")
    parser.add_argument("--out-dir", default="results/plots", help="Output directory for PNGs.")
    args = parser.parse_args()

    phases = [p.strip() for p in args.phases.split(",") if p.strip()]
    _ensure_dir(args.out_dir)

    # Parse raw RTT samples per phase/client.
    all_per_client: Dict[str, List[float]] = defaultdict(list)  # union
    per_phase_per_client: Dict[str, Dict[str, List[float]]] = {}
    total_reports_by_phase: Dict[str, int] = {}

    for phase in phases:
        pcap_path = os.path.join(args.artifacts_dir, f"phase_{phase}_reports.pcap")
        if not os.path.exists(pcap_path):
            raise FileNotFoundError(f"Missing pcap: {pcap_path}")

        per_client, total_reports = parse_rtt_samples_from_pcap(
            pcap_path, scale_multiplier=args.scale
        )
        per_phase_per_client[phase] = per_client
        total_reports_by_phase[phase] = total_reports

        for client_ip, vals in per_client.items():
            all_per_client[client_ip].extend(vals)

    clients = sorted(all_per_client.keys())

    # CDF overlays + boxplots (raw-sample based).
    for client_ip in clients:
        per_phase = {ph: per_phase_per_client[ph].get(client_ip, []) for ph in phases}

        # Overlay CDF over all selected phases.
        out_cdf = os.path.join(args.out_dir, f"cdf_client_{client_ip}_{'_'.join(phases)}.png")
        plot_cdf_overlay(
            per_phase=per_phase,
            client_ip=client_ip,
            phases=phases,
            out_path=out_cdf,
        )

        # Boxplot across all selected phases.
        out_box = os.path.join(
            args.out_dir, f"boxplot_client_{client_ip}_{'_'.join(phases)}.png"
        )
        plot_boxplot_over_phases(
            per_phase=per_phase,
            client_ip=client_ip,
            phases=phases,
            out_path=out_box,
        )

    # Print a small machine-readable status line for scripting.
    # (We keep this simple so it's easy to drop into a runbook.)
    summary = {
        "phases": phases,
        "clients": clients,
        "total_reports_by_phase": total_reports_by_phase,
        "out_dir": args.out_dir,
    }
    print(summary)


if __name__ == "__main__":
    main()

