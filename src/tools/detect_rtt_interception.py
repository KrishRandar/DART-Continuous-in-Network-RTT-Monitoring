#!/usr/bin/env python3
"""Detect RTT anomalies from DART UDP reports and plot rolling window minima."""

from __future__ import annotations

import argparse
import json
import os
from dataclasses import dataclass

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from scapy.all import IP, UDP, PcapReader  # type: ignore


@dataclass
class Sample:
    report_index: int
    time_s: float
    client_ip: str
    ack_no: int
    pt_tstamp_us: int
    rtt_raw: int
    rtt_ms: float


def parse_samples(pcap_path: str, client_ip: str | None, scale: float) -> list[Sample]:
    out: list[Sample] = []
    first_ts: float | None = None
    for pkt in PcapReader(pcap_path):
        if IP not in pkt or UDP not in pkt:
            continue
        payload = bytes(pkt[UDP].payload)
        if len(payload) < 12:
            continue
        src_ip = str(pkt[IP].src)
        if client_ip and src_ip != client_ip:
            continue
        pkt_ts = float(pkt.time)
        if first_ts is None:
            first_ts = pkt_ts
        ack_no = int.from_bytes(payload[0:4], byteorder="big")
        ts_us = int.from_bytes(payload[4:8], byteorder="big")
        rtt_raw = int.from_bytes(payload[8:12], byteorder="big")
        out.append(
            Sample(
                report_index=len(out) + 1,
                time_s=pkt_ts - first_ts,
                client_ip=src_ip,
                ack_no=ack_no,
                pt_tstamp_us=ts_us,
                rtt_raw=rtt_raw,
                rtt_ms=rtt_raw * scale,
            )
        )
    return out


def window_minima(samples: list[Sample], window_size: int) -> list[dict]:
    windows: list[dict] = []
    if window_size <= 0 or len(samples) < window_size:
        return windows
    for i in range(0, len(samples) - window_size + 1):
        chunk = samples[i : i + window_size]
        min_s = min(chunk, key=lambda s: s.rtt_ms)
        windows.append(
            {
                "window_index": len(windows),
                "start_report_index": chunk[0].report_index,
                "end_report_index": chunk[-1].report_index,
                "start_time_s": chunk[0].time_s,
                "end_time_s": chunk[-1].time_s,
                "min_rtt_ms": min_s.rtt_ms,
                "min_report_index": min_s.report_index,
                "min_time_s": min_s.time_s,
                "min_pt_tstamp_us": min_s.pt_tstamp_us,
            }
        )
    return windows


def detect_suspect_confirm(
    mins: list[dict], window_size: int, spike_threshold_ms: float
) -> tuple[int | None, int | None, float]:
    if not mins:
        return None, None, 0.0
    baseline_window = mins[:window_size] if len(mins) >= window_size else mins
    baseline_min = min(float(m["min_rtt_ms"]) for m in baseline_window)
    cutoff = baseline_min + spike_threshold_ms
    for suspect_idx, m in enumerate(mins):
        if float(m["min_rtt_ms"]) < cutoff:
            continue
        sustain_end = suspect_idx + window_size
        if sustain_end > len(mins):
            return suspect_idx, None, baseline_min
        sustained = all(float(w["min_rtt_ms"]) >= cutoff for w in mins[suspect_idx:sustain_end])
        if sustained:
            return suspect_idx, sustain_end - 1, baseline_min
    return None, None, baseline_min


def plot_results(
    samples: list[Sample],
    mins: list[dict],
    out_pdf: str,
    suspect_window: int | None,
    confirm_window: int | None,
    window_size: int,
    confirm_metrics_text: str | None,
) -> None:
    if not samples:
        fig, ax = plt.subplots(figsize=(11, 6), dpi=160)
        ax.text(
            0.5,
            0.5,
            "No DART report samples matched this run/filter.\nCheck capture and client filter.",
            ha="center",
            va="center",
            fontsize=12,
            transform=ax.transAxes,
        )
        ax.set_xlabel("Time (s)")
        ax.set_ylabel("RTT (ms)")
        ax.set_title("P4RTT samples and rolling minimum RTT")
        ax.grid(True, alpha=0.25)
        fig.tight_layout()
        fig.savefig(out_pdf, format="pdf")
        plt.close(fig)
        return

    xs = [s.time_s for s in samples]
    ys = [s.rtt_ms for s in samples]
    wx = [m["min_time_s"] for m in mins]
    wy = [m["min_rtt_ms"] for m in mins]

    fig, ax = plt.subplots(figsize=(11, 6), dpi=160)
    ax.plot(xs, ys, marker="o", linewidth=0.9, markersize=2.6, alpha=0.8, label="P4RTT samples")
    ax.plot(wx, wy, marker="x", linewidth=1.6, linestyle="--", markersize=6, label=f"Min RTT (window={window_size})")
    if suspect_window is not None and 0 <= suspect_window < len(mins):
        sx, sy = wx[suspect_window], wy[suspect_window]
        ax.scatter(sx, sy, s=220, marker="*", color="darkorange", label="Attack suspected", zorder=6)
        ax.annotate(
            f"Suspected @ t={sx:.2f}s",
            xy=(sx, sy),
            xytext=(8, 14),
            textcoords="offset points",
            fontsize=9,
            color="darkorange",
        )
    if confirm_window is not None and 0 <= confirm_window < len(mins):
        cx, cy = wx[confirm_window], wy[confirm_window]
        ax.scatter(cx, cy, s=220, marker="*", color="red", label="Attack confirmed", zorder=7)
        ax.annotate(
            f"Confirmed @ t={cx:.2f}s",
            xy=(cx, cy),
            xytext=(8, -18),
            textcoords="offset points",
            fontsize=9,
            color="red",
        )
    if confirm_metrics_text:
        ax.text(
            0.02,
            0.98,
            confirm_metrics_text,
            transform=ax.transAxes,
            fontsize=9,
            va="top",
            ha="left",
            bbox={"boxstyle": "round", "facecolor": "white", "alpha": 0.8, "edgecolor": "gray"},
        )

    ax.set_xlabel("Time (s)")
    ax.set_ylabel("RTT (ms)")
    ax.set_title("P4RTT samples and rolling minimum RTT")
    ax.grid(True, alpha=0.3)
    ax.legend()
    fig.tight_layout()
    fig.savefig(out_pdf, format="pdf")
    plt.close(fig)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--report-pcap", required=True, help="Merged DART report pcap (UDP report stream)")
    ap.add_argument("--client-ip", default=None, help="Optional source client IP filter for report packets")
    ap.add_argument("--window-size", type=int, default=8, help="Window size for rolling min RTT computation")
    ap.add_argument("--scale", type=float, default=0.001, help="Scale for raw RTT to ms")
    ap.add_argument(
        "--spike-threshold-ms",
        type=float,
        default=40.0,
        help="Suspect when min RTT exceeds baseline min by this threshold (ms).",
    )
    # Backward-compatible knobs (not used by this detector variant).
    ap.add_argument("--rise-abs-ms", type=float, default=50.0, help=argparse.SUPPRESS)
    ap.add_argument("--rise-factor", type=float, default=1.5, help=argparse.SUPPRESS)
    ap.add_argument("--confirm-ratio", type=float, default=0.9, help=argparse.SUPPRESS)
    ap.add_argument("--plot-out", required=True, help="Output PDF path for RTT + rolling minima plot")
    ap.add_argument("--json-out", required=True, help="Output JSON path for detection result")
    args = ap.parse_args()

    samples = parse_samples(args.report_pcap, args.client_ip, args.scale)
    mins = window_minima(samples, args.window_size)
    suspect_w, confirm_w, baseline_min = detect_suspect_confirm(
        mins, window_size=args.window_size, spike_threshold_ms=args.spike_threshold_ms
    )
    confirm_metrics_text = None
    reports_to_confirm_effective = None
    time_to_confirm_ms = None
    marker_time_delta_ms = None
    suspect_range = None
    confirm_range = None
    if suspect_w is not None and 0 <= suspect_w < len(mins):
        suspect_range = {
            "start_report_index": mins[suspect_w]["start_report_index"],
            "end_report_index": mins[suspect_w]["end_report_index"],
            "start_time_s": mins[suspect_w]["start_time_s"],
            "end_time_s": mins[suspect_w]["end_time_s"],
        }
    if confirm_w is not None and 0 <= confirm_w < len(mins):
        confirm_range = {
            "start_report_index": mins[confirm_w]["start_report_index"],
            "end_report_index": mins[confirm_w]["end_report_index"],
            "start_time_s": mins[confirm_w]["start_time_s"],
            "end_time_s": mins[confirm_w]["end_time_s"],
        }
    if suspect_range and confirm_range:
        # Effective confirmation evidence:
        # from suspect window start to confirm window end (inclusive).
        reports_to_confirm_effective = (
            int(confirm_range["end_report_index"]) - int(suspect_range["start_report_index"]) + 1
        )
        time_to_confirm_ms = (
            float(confirm_range["end_time_s"]) - float(suspect_range["start_time_s"])
        ) * 1000.0
        marker_time_delta_ms = (
            float(confirm_range["start_time_s"]) - float(suspect_range["start_time_s"])
        ) * 1000.0
        confirm_metrics_text = (
            f"Confirm evidence: {reports_to_confirm_effective} reports\n"
            f"Marker delta (suspect->confirm): {marker_time_delta_ms:.2f} ms"
        )

    plot_results(
        samples,
        mins,
        args.plot_out,
        suspect_w,
        confirm_w,
        args.window_size,
        confirm_metrics_text,
    )

    suspect_report = mins[suspect_w]["start_report_index"] if suspect_w is not None and mins else None
    confirm_report = mins[confirm_w]["start_report_index"] if confirm_w is not None and mins else None
    suspect_time_s = mins[suspect_w]["start_time_s"] if suspect_w is not None and mins else None
    confirm_time_s = mins[confirm_w]["start_time_s"] if confirm_w is not None and mins else None
    result = {
        "report_pcap": args.report_pcap,
        "client_ip_filter": args.client_ip,
        "samples": len(samples),
        "window_size": args.window_size,
        "window_count": len(mins),
        "baseline_min_rtt_ms": baseline_min,
        "spike_threshold_ms": args.spike_threshold_ms,
        "suspect_window_index": suspect_w,
        "confirm_window_index": confirm_w,
        "suspect_report_index_approx": suspect_report,
        "confirm_report_index_approx": confirm_report,
        "suspect_time_s_approx": suspect_time_s,
        "confirm_time_s_approx": confirm_time_s,
        "suspect_window_range": suspect_range,
        "confirm_window_range": confirm_range,
        "reports_to_confirm_effective": reports_to_confirm_effective,
        "marker_time_delta_ms": marker_time_delta_ms,
        "time_to_confirm_ms": time_to_confirm_ms,
        "windows": mins,
        "detected": confirm_w is not None,
        "plot_out": args.plot_out,
    }
    os.makedirs(os.path.dirname(args.json_out), exist_ok=True)
    with open(args.json_out, "w", encoding="utf-8") as fp:
        json.dump(result, fp, indent=2, sort_keys=True)
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
