from __future__ import annotations


def phase_capture_paths(udp_merged_pcap: str) -> dict:
    """Return per-host pcap paths for UDP reports and full TCP capture."""
    base = udp_merged_pcap.replace(".pcap", "")
    tcp_base = base.replace("_reports", "_tcp_full")
    return {
        "udp": {
            "h1": f"{base}_h1.pcap",
            "h2": f"{base}_h2.pcap",
            "cap": f"{base}_cap.pcap",
        },
        "tcp": {
            "h1": f"{tcp_base}_h1.pcap",
            "h2": f"{tcp_base}_h2.pcap",
            "cap": f"{tcp_base}_cap.pcap",
        },
        "tcp_merged": f"{tcp_base}.pcap",
    }


def pattern_capture_paths(run_dir: str) -> dict:
    """Return canonical per-run capture paths under a pattern run directory."""
    return {
        "udp": {
            "h1": f"{run_dir}/dart_reports_h1.pcap",
            "h2": f"{run_dir}/dart_reports_h2.pcap",
            "cap": f"{run_dir}/dart_reports_cap.pcap",
        },
        "udp_merged": f"{run_dir}/dart_reports.pcap",
        "tcp_probe": {
            "h1_raw": f"{run_dir}/tcp_probe_h1_raw.txt",
            "h1_rtt": f"{run_dir}/tcp_probe_rtt.txt",
        },
        "tcp": {
            "h1": f"{run_dir}/tcp_full_h1.pcap",
            "h2": f"{run_dir}/tcp_full_h2.pcap",
            "cap": f"{run_dir}/tcp_full_cap.pcap",
        },
        "tcp_merged": f"{run_dir}/tcp_full.pcap",
    }

