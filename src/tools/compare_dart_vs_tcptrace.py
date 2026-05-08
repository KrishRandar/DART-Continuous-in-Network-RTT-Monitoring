#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Sequence, Tuple

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

try:
    from src.tools.rtt_report_analyzer import parse_report_pcap
except ModuleNotFoundError:
    # Allow running as a plain script: `python3 src/tools/compare_dart_vs_tcptrace.py`
    repo_root = Path(__file__).resolve().parents[2]
    if str(repo_root) not in sys.path:
        sys.path.insert(0, str(repo_root))
    from src.tools.rtt_report_analyzer import parse_report_pcap


def empirical_cdf(values: Sequence[float]) -> Tuple[List[float], List[float]]:
    n = len(values)
    if n == 0:
        return [], []
    xs = sorted(float(v) for v in values)
    ys = [(i + 1) / n for i in range(n)]
    return xs, ys


def parse_tcptrace_direction_map(stdout: str) -> Dict[str, Dict[str, str]]:
    """Parse tcptrace connection summary lines to map direction labels to endpoint IPs."""
    out: Dict[str, Dict[str, str]] = {}
    # Example:
    # "  1: 10.0.0.1:12345 - 10.0.0.3:5201 (a2b)    3>    2<"
    pat = re.compile(
        r"^\s*\d+:\s+([0-9.]+):(\d+)\s+-\s+([0-9.]+):(\d+)\s+\(([a-z])2([a-z])\)"
    )
    for line in stdout.splitlines():
        m = pat.search(line.strip())
        if not m:
            continue
        ip1, p1, ip2, p2, a, b = m.groups()
        ab = f"{a}2{b}"
        ba = f"{b}2{a}"
        out[ab] = {"src_ip": ip1, "dst_ip": ip2, "src_port": p1, "dst_port": p2}
        out[ba] = {"src_ip": ip2, "dst_ip": ip1, "src_port": p2, "dst_port": p1}
    return out


def read_rttraw_file(path: str) -> List[float]:
    vals: List[float] = []
    with open(path, "r", encoding="utf-8") as fp:
        for line in fp:
            line = line.strip()
            if not line:
                continue
            parts = line.split()
            if len(parts) < 2:
                continue
            vals.append(float(parts[1]))
    return vals


def run_tcptrace_and_collect(
    tcp_pcap: str, output_dir: str, clients: Sequence[str]
) -> Dict[str, List[float]]:
    if shutil.which("tcptrace") is None:
        raise RuntimeError("tcptrace not found in PATH")

    os.makedirs(output_dir, exist_ok=True)
    # tcptrace does not always remove stale *_rttraw.dat from prior runs; leftover files
    # with direction labels that still appear in a new parse can corrupt the CDF.
    for name in list(os.listdir(output_dir)):
        if name.endswith("_rttraw.dat"):
            try:
                os.remove(os.path.join(output_dir, name))
            except OSError:
                pass
    cmd = ["tcptrace", "-n", "-r", "-Z", f"--output_dir={output_dir}", tcp_pcap]
    proc = subprocess.run(cmd, text=True, capture_output=True, check=True)
    direction_map = parse_tcptrace_direction_map((proc.stdout or "") + "\n" + (proc.stderr or ""))

    per_client: Dict[str, List[float]] = defaultdict(list)
    for name in os.listdir(output_dir):
        if not name.endswith("_rttraw.dat"):
            continue
        direction = name.replace("_rttraw.dat", "")
        if direction not in direction_map:
            continue
        src_ip = direction_map[direction]["src_ip"]
        if src_ip not in clients:
            continue
        vals = read_rttraw_file(os.path.join(output_dir, name))
        per_client[src_ip].extend(vals)
    return per_client


def extract_dart_rtts(report_pcap: str, scale: float) -> Dict[str, List[float]]:
    _records, per_client_raw = parse_report_pcap(report_pcap)
    out: Dict[str, List[float]] = {}
    for client, raw_vals in per_client_raw.items():
        out[client] = [v * scale for v in raw_vals]
    return out


def plot_overlay(
    client: str,
    dart_vals: Sequence[float],
    tcptrace_vals: Sequence[float],
    out_png: str,
    label: str,
) -> None:
    fig, ax = plt.subplots(figsize=(7.2, 4.8), dpi=150)
    x1, y1 = empirical_cdf(dart_vals)
    x3, y3 = empirical_cdf(tcptrace_vals)
    if x1:
        ax.step(x1, y1, where="post", linewidth=1.8, label=f"DART (n={len(x1)})")
    if x3:
        ax.step(x3, y3, where="post", linewidth=1.8, label=f"tcptrace (n={len(x3)})")
    ax.set_title(f"RTT CDF: {label} ({client})")
    ax.set_xlabel("RTT (ms)")
    ax.set_ylabel("Empirical CDF")
    ax.grid(True, alpha=0.25)
    _handles, _labels = ax.get_legend_handles_labels()
    if _handles:
        ax.legend(frameon=False)
    fig.tight_layout()
    fig.savefig(out_png)
    plt.close(fig)


def plot_ccdf_overlay(
    client: str,
    dart_vals: Sequence[float],
    tcptrace_vals: Sequence[float],
    out_png: str,
    label: str,
) -> None:
    fig, ax = plt.subplots(figsize=(7.2, 4.8), dpi=150)
    x1, y1 = empirical_cdf(dart_vals)
    x3, y3 = empirical_cdf(tcptrace_vals)
    if x1:
        ax.step(x1, [1.0 - y for y in y1], where="post", linewidth=1.8, label=f"DART (n={len(x1)})")
    if x3:
        ax.step(x3, [1.0 - y for y in y3], where="post", linewidth=1.8, label=f"tcptrace (n={len(x3)})")
    ax.set_title(f"RTT CCDF: {label} ({client})")
    ax.set_xlabel("RTT (ms)")
    ax.set_ylabel("P(RTT > x)")
    ax.set_yscale("log")
    ax.grid(True, alpha=0.25)
    _handles, _labels = ax.get_legend_handles_labels()
    if _handles:
        ax.legend(frameon=False)
    fig.tight_layout()
    fig.savefig(out_png)
    plt.close(fig)


def main() -> None:
    parser = argparse.ArgumentParser(description="Compare DART RTT report samples against tcptrace RTT samples (CDF/CCDF overlays).")
    parser.add_argument("--report-pcap", required=True, help="DART UDP report pcap.")
    parser.add_argument("--tcp-pcap", required=True, help="Full TCP pcap for tcptrace.")
    parser.add_argument(
        "--clients",
        default="11.0.1.1,11.0.1.2",
        help="Comma-separated client IPs (interception BGP lab defaults).",
    )
    parser.add_argument("--dart-scale", type=float, default=0.001, help="Scale multiplier for DART raw RTT.")
    parser.add_argument("--tcptrace-scale", type=float, default=1.0, help="Scale multiplier for tcptrace RTT values.")
    parser.add_argument("--out-dir", default="results/plots", help="Output directory for plots and summary.")
    parser.add_argument("--pattern-label", default="pattern", help="Label for output file names.")
    parser.add_argument(
        "--tcptrace-output-dir",
        default=None,
        help="Directory for tcptrace *_rttraw.dat (default: results/tcptrace_tmp/<run-folder-name>).",
    )
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parents[2]
    if args.tcptrace_output_dir is None:
        run_parent = Path(args.tcp_pcap).resolve().parent.name
        args.tcptrace_output_dir = str(repo_root / "results" / "tcptrace_tmp" / run_parent)

    os.makedirs(args.out_dir, exist_ok=True)
    os.makedirs(args.tcptrace_output_dir, exist_ok=True)
    clients = [c.strip() for c in args.clients.split(",") if c.strip()]

    dart = extract_dart_rtts(args.report_pcap, args.dart_scale)
    tcp = run_tcptrace_and_collect(args.tcp_pcap, args.tcptrace_output_dir, clients)

    # Optional scaling in case tcptrace outputs use different unit.
    tcp = {k: [v * args.tcptrace_scale for v in vals] for k, vals in tcp.items()}

    summary = {"pattern": args.pattern_label, "per_client": {}}
    for client in clients:
        dart_vals = dart.get(client, [])
        tcp_vals = tcp.get(client, [])
        out_cdf_png = os.path.join(args.out_dir, f"cdf_{args.pattern_label}_dart_tcptrace_{client}.png")
        out_ccdf_png = os.path.join(args.out_dir, f"ccdf_{args.pattern_label}_dart_tcptrace_{client}.png")
        plot_overlay(client, dart_vals, tcp_vals, out_cdf_png, args.pattern_label)
        plot_ccdf_overlay(client, dart_vals, tcp_vals, out_ccdf_png, args.pattern_label)
        summary["per_client"][client] = {
            "dart_samples": len(dart_vals),
            "tcptrace_samples": len(tcp_vals),
            "out_cdf_plot": out_cdf_png,
            "out_ccdf_plot": out_ccdf_png,
        }

    out_json = os.path.join(args.out_dir, f"summary_{args.pattern_label}_dart_vs_tcptrace.json")
    with open(out_json, "w", encoding="utf-8") as fp:
        json.dump(summary, fp, indent=2, sort_keys=True)
    print(json.dumps(summary, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()

