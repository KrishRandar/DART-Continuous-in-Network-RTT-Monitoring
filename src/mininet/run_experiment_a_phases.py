#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import subprocess
import time

from capture_plan import pattern_capture_paths, phase_capture_paths
from interception_bgp_addrs import H1, H2, H3
from mininet_topology_psa import build_net, load_runtime_commands


PATTERN_MATRIX = {
    "steady_low": {"dual_flow": False, "h2_delay": "0ms", "h2_loss": 0.0},
    "steady_medium": {"dual_flow": True, "h2_delay": "0ms", "h2_loss": 0.0},
    "steady_high": {"dual_flow": True, "h2_delay": "20ms", "h2_loss": 0.0},
    "bursty_onoff": {"dual_flow": True, "h2_delay": "40ms", "h2_loss": 0.0},
    "mixed_multiflow": {"dual_flow": True, "h2_delay": "20ms", "h2_loss": 1.0},
}


TCP_PROBE_RTT_RE = re.compile(r"rtt=([0-9]+(?:\.[0-9]+)?)")

# This file: src/mininet/run_experiment_a_phases.py → repo root is two levels up.
_REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))


def resolve_replay_pcap(explicit: str | None) -> str | None:
    """Return pcap path for replay: explicit arg, or common defaults next to this repo."""
    if explicit:
        return os.path.abspath(explicit)
    sibling = os.path.abspath(
        os.path.join(_REPO_ROOT, "..", "project_submission_bundle_with_tcptrace", "bgpattack.pcap")
    )
    if os.path.isfile(sibling):
        return sibling
    local = os.path.join(_REPO_ROOT, "bgpattack.pcap")
    if os.path.isfile(local):
        return os.path.abspath(local)
    return None


def compile_p4(p4_path: str, json_out: str):
    print("[stage] compile_p4: start", flush=True)
    subprocess.run(["p4c-bm2-psa", p4_path, "-o", json_out], check=True)
    print("[stage] compile_p4: done", flush=True)


def configure_static_arp(h1, h2, h3):
    """Avoid ARP traffic (parser reject) by pinning client/server ARP entries."""
    h1_ip, h2_ip, h3_ip = H1, H2, H3
    h1_mac = h1.MAC()
    h2_mac = h2.MAC()
    h3_mac = h3.MAC()

    # Clients need server ARP
    h1.cmd(f"arp -s {h3_ip} {h3_mac}")
    h2.cmd(f"arp -s {h3_ip} {h3_mac}")

    # Server needs both clients for ACK direction
    h3.cmd(f"arp -s {h1_ip} {h1_mac}")
    h3.cmd(f"arp -s {h2_ip} {h2_mac}")


def require_connectivity(h1, h2, h3):
    """Preflight with short TCP probes (diagnostic-only)."""
    # ICMP ping is not a valid preflight for this TCP-focused P4 path.
    # Use a short iperf3 TCP handshake/data exchange instead.
    preflight_port = 5399
    h3.cmd(f"pkill -f 'iperf3 -s -p {preflight_port}' || true")
    h3.cmd(f"iperf3 -s -D -p {preflight_port}")
    time.sleep(1.0)
    listen = h3.cmd(f"timeout 2s ss -lnt '( sport = :{preflight_port} )' || true")
    if str(preflight_port) not in listen:
        h3.cmd(f"pkill -f 'iperf3 -s -p {preflight_port}' || true")
        return {"h3_listen": False, "h1->h3_tcp": False, "h2->h3_tcp": False}, [
            "h3_listen",
            "h1->h3_tcp",
            "h2->h3_tcp",
        ], {"h3_listen": "preflight server not listening"}

    checks = [
        ("h1->h3_tcp", h1, H3),
        ("h2->h3_tcp", h2, H3),
    ]
    results = {}
    details = {}
    for name, host, dst in checks:
        ok = False
        last_out = ""
        for _ in range(3):
            out = host.cmd(
                f"timeout 4s iperf3 -c {dst} -p {preflight_port} -t 1 2>&1; echo __RC:$?"
            )
            last_out = out
            rc = "1"
            for line in out.splitlines():
                if line.startswith("__RC:"):
                    rc = line.split(":", 1)[1].strip()
                    break
            if rc == "0":
                ok = True
                break
            time.sleep(0.3)
        results[name] = ok
        details[name] = (last_out or "").strip()[:300]

    h3.cmd(f"pkill -f 'iperf3 -s -p {preflight_port}' || true")

    failed = [k for k, ok in results.items() if not ok]
    return results, failed, details


def diagnose_tcp_path(h1, h3):
    """Run short tcpdump probes to locate where SYN traffic is lost."""
    diag_port = 5399
    # Capture one SYN each at client egress and server ingress for the same probe port.
    h1.cmd(f"timeout 4 tcpdump -nn -i h1-eth0 -c 3 'tcp port {diag_port}' >/tmp/diag_h1.txt 2>&1 &")
    h3.cmd(f"timeout 4 tcpdump -nn -i h3-eth0 -c 3 'tcp port {diag_port}' >/tmp/diag_h3.txt 2>&1 &")
    time.sleep(0.4)
    h1.cmd(f"timeout 2 iperf3 -c {H3} -p {diag_port} -t 1 >/tmp/diag_iperf.txt 2>&1 || true")
    time.sleep(1.0)

    h1_diag = h1.cmd("cat /tmp/diag_h1.txt 2>/dev/null || true")
    h3_diag = h3.cmd("cat /tmp/diag_h3.txt 2>/dev/null || true")
    iperf_diag = h1.cmd("cat /tmp/diag_iperf.txt 2>/dev/null || true")

    h1_seen = "IP " in h1_diag
    h3_seen = "IP " in h3_diag
    unable = "unable to connect to server" in iperf_diag.lower()

    if h1_seen and not h3_seen:
        verdict = "drop_inside_switch_or_forwarding"
    elif not h1_seen:
        verdict = "drop_before_switch_or_client_stack"
    elif h1_seen and h3_seen and unable:
        verdict = "return_path_or_server_response_issue"
    else:
        verdict = "path_appears_alive_or_inconclusive"

    return {
        "verdict": verdict,
        "h1_seen": h1_seen,
        "h3_seen": h3_seen,
        "iperf_error": unable,
    }


def _require_tcpreplay(host):
    chk = host.cmd("command -v tcpreplay >/dev/null 2>&1; echo __RC:$?")
    if "__RC:0" not in chk:
        raise RuntimeError(
            "tcpreplay not found in namespace (needed for replay mode); install pkg `tcpreplay`."
        )


def run_once(
    json_path: str,
    runtime_commands: str,
    captures: dict,
    dual_flow: bool,
    h2_delay: str,
    h2_loss: float,
    duration: int,
    *,
    traffic_mode: str = "replay",
    replay_pcap: str | None = None,
    replay_node: str = "h1",
    replay_loops: int = 1,
    dynamic_delay_enable: bool = False,
    dynamic_delay_target: str = "h3",
    dynamic_delay_start_s: int = 15,
    dynamic_delay_ms: int = 100,
    iperf_fq_rate: str = "",
    netem_reorder_enable: bool = False,
    netem_delay_ms: int = 10,
    netem_reorder_pct: int = 10,
    netem_gap: int = 5,
    netem_limit: int = 0,
    netem_loss_pct: float = 0.0,
):
    pcap_path = captures["udp_merged"] if "udp_merged" in captures else "unknown"
    print(
        f"[stage] run_once: start mode={traffic_mode} (reports={pcap_path}, dual_flow={dual_flow}, delay={h2_delay}, loss={h2_loss})",
        flush=True,
    )
    if traffic_mode == "replay" and dual_flow:
        print(
            "[run] replay mode: dual_flow ignored (single tcpreplay source; use secondary pcap if needed)",
            flush=True,
        )
    net = build_net(json_path, h2_delay=h2_delay, h2_loss=h2_loss)
    try:
        try:
            load_runtime_commands(9090, runtime_commands)
        except Exception as exc:
            log_path = "/tmp/s1_psa_switch.log"
            if os.path.exists(log_path):
                with open(log_path, "r", encoding="utf-8", errors="ignore") as fp:
                    tail = fp.readlines()[-80:]
                raise RuntimeError(
                    f"Failed loading runtime commands: {exc}\n"
                    f"Last switch log lines from {log_path}:\n{''.join(tail)}"
                ) from exc
            raise
        h1, h2, h3, cap = net.get("h1", "h2", "h3", "cap")
        configure_static_arp(h1, h2, h3)

        if traffic_mode == "replay":
            if not replay_pcap:
                raise ValueError("traffic_mode=replay requires replay_pcap")
            if not os.path.isfile(replay_pcap):
                raise FileNotFoundError(f"replay pcap not found: {replay_pcap}")
            if replay_loops < 1:
                raise ValueError(f"replay_loops must be >=1, got {replay_loops}")
            replay_host = {"h1": h1, "h2": h2}.get(replay_node)
            if replay_host is None:
                raise ValueError(f"replay_node must be h1 or h2, got {replay_node!r}")
            _require_tcpreplay(replay_host)
            print(
                f"[preflight] replay mode: skipping iperf preflight; file={os.path.abspath(replay_pcap)} node={replay_node}",
                flush=True,
            )
        else:
            preflight, failed, preflight_details = require_connectivity(h1, h2, h3)
            if failed:
                print(f"[preflight] WARNING: TCP probe failed: {failed}", flush=True)
                print(f"[preflight] raw results: {preflight}", flush=True)
                print(f"[preflight] probe details: {preflight_details}", flush=True)
                diag = diagnose_tcp_path(h1, h3)
                print(f"[preflight] tcp path diagnosis: {diag}", flush=True)
                print("[preflight] continuing run for diagnostics", flush=True)
            else:
                print(f"[preflight] connectivity OK: {preflight}", flush=True)

        h3.cmd("pkill -f 'iperf3 -s' || true")
        h1.cmd("pkill -f tcpdump || true")
        h2.cmd("pkill -f tcpdump || true")
        cap.cmd("pkill -f tcpdump || true")
        h1.cmd("tc qdisc del dev h1-eth0 root || true")
        h2.cmd("tc qdisc del dev h2-eth0 root || true")
        h3.cmd("tc qdisc del dev h3-eth0 root || true")
        delay_log = "/tmp/dynamic_delay_injection.log"
        h1.cmd(f"rm -f {delay_log}")
        h2.cmd(f"rm -f {delay_log}")
        h3.cmd(f"rm -f {delay_log}")

        if traffic_mode == "iperf" and (netem_reorder_enable or netem_loss_pct > 0.0):
            if dynamic_delay_enable and dynamic_delay_target == "h1":
                print(
                    "[run] WARNING: dynamic delay target h1 will replace h1 netem reorder qdisc at inject time",
                    flush=True,
                )
            delay_ms = max(0, int(netem_delay_ms))
            r_pct = max(1, min(100, int(netem_reorder_pct)))
            gap = max(1, int(netem_gap))
            lim = int(netem_limit)
            loss_pct = max(0.0, min(100.0, float(netem_loss_pct)))
            tc_parts = [
                "tc qdisc replace dev h1-eth0 root netem",
                f"delay {delay_ms}ms",
            ]
            if netem_reorder_enable:
                tc_parts.extend(
                    [
                        f"reorder {r_pct}%",
                        f"gap {gap}",
                    ]
                )
            if loss_pct > 0.0:
                tc_parts.append(f"loss {loss_pct}%")
            if lim > 0:
                tc_parts.append(f"limit {lim}")
            tc_line = " ".join(tc_parts)
            print(f"[run] h1-eth0 netem impairment (whole run): {tc_line}", flush=True)
            h1.cmd(tc_line)

        if traffic_mode == "iperf":
            h3.cmd("iperf3 -s -D -p 5201")
            if dual_flow:
                h3.cmd("iperf3 -s -D -p 5202")
            listen_main = h3.cmd("ss -lnt '( sport = :5201 or sport = :5202 )' || true")
            if "5201" not in listen_main:
                print("[run] WARNING: h3 iperf server does not appear to be listening on 5201", flush=True)
            if dual_flow and "5202" not in listen_main:
                print("[run] WARNING: h3 iperf server does not appear to be listening on 5202", flush=True)
        # RTT reports in this P4 are addressed back to the TCP client IP.
        pcap_h1 = captures["udp"]["h1"]
        pcap_h2 = captures["udp"]["h2"]
        pcap_cap = captures["udp"]["cap"]
        pcap_tcp_h1 = captures["tcp"]["h1"]
        pcap_tcp_h2 = captures["tcp"]["h2"]
        pcap_tcp_cap = captures["tcp"]["cap"]
        pcap_tcp_merged = captures["tcp_merged"]
        h1.cmd(
            f"timeout {duration + 6} tcpdump -i h1-eth0 -w {pcap_h1} -nn udp >/tmp/tcpdump_h1_expA.log 2>&1 &"
        )
        h2.cmd(
            f"timeout {duration + 6} tcpdump -i h2-eth0 -w {pcap_h2} -nn udp >/tmp/tcpdump_h2_expA.log 2>&1 &"
        )
        # Dedicated collector port capture (paper-style deployment model).
        cap.cmd(
            f"timeout {duration + 6} tcpdump -i cap-eth0 -w {pcap_cap} -nn udp >/tmp/tcpdump_cap_expA.log 2>&1 &"
        )
        # Additional TCP capture for tcptrace validation against DART RTT reports.
        h1.cmd(
            f"timeout {duration + 6} tcpdump -i h1-eth0 -w {pcap_tcp_h1} -nn tcp >/tmp/tcpdump_h1_tcp_expA.log 2>&1 &"
        )
        h2.cmd(
            f"timeout {duration + 6} tcpdump -i h2-eth0 -w {pcap_tcp_h2} -nn tcp >/tmp/tcpdump_h2_tcp_expA.log 2>&1 &"
        )
        cap.cmd(
            f"timeout {duration + 6} tcpdump -i cap-eth0 -w {pcap_tcp_cap} -nn tcp >/tmp/tcpdump_cap_tcp_expA.log 2>&1 &"
        )
        time.sleep(0.5)
        probe_raw = captures["tcp_probe"]["h1_raw"]
        probe_count_target = max(10, int(duration / 0.2))
        client_timeout = duration + 6
        probe_proc = None
        probe_raw_fp = None

        if traffic_mode == "iperf":
            probe_check = h1.cmd("command -v hping3 >/dev/null 2>&1; echo __RC:$?")
            if "__RC:0" not in probe_check:
                raise RuntimeError(
                    "hping3 not found on host namespace path; install hping3 for TCP probe RTT baseline."
                )
            probe_raw_fp = open(probe_raw, "w", encoding="utf-8")
            probe_proc = h1.popen(
                [
                    "hping3",
                    "-S",
                    "-p",
                    "5201",
                    "-i",
                    "u200000",
                    "-c",
                    str(probe_count_target),
                    H3,
                ],
                stdout=probe_raw_fp,
                stderr=subprocess.STDOUT,
            )
            time.sleep(1)

        h2_out = ""
        h1_out = ""
        if traffic_mode == "replay":
            pcap_abs = os.path.abspath(replay_pcap)
            iface = f"{replay_node}-eth0"
            safe_pcap = shlex.quote(pcap_abs)
            replay_cmd = (
                f"timeout {client_timeout}s tcpreplay -q -i {iface} -l {replay_loops} {safe_pcap} "
                f">/tmp/tcpreplay_{replay_node}.log 2>&1; echo __RC:$?"
            )
            print(f"[run] tcpreplay: {replay_cmd}", flush=True)
            h1_out = replay_host.cmd(replay_cmd)
            print(f"[run] tcpreplay finished: {h1_out.strip()[-200:]}", flush=True)
            with open(probe_raw, "w", encoding="utf-8") as fp:
                fp.write("# skipped in replay mode (no hping3 baseline)\n")
        else:
            if dynamic_delay_enable:
                target_host = {"h1": h1, "h2": h2, "h3": h3}.get(dynamic_delay_target)
                if target_host is None:
                    raise ValueError(
                        f"dynamic_delay_target must be h1, h2, or h3, got {dynamic_delay_target!r}"
                    )
                target_iface = f"{dynamic_delay_target}-eth0"
                inject_at = max(0, int(dynamic_delay_start_s))
                inject_delay = max(0, int(dynamic_delay_ms))
                print(
                    f"[run] dynamic delay injection: target={dynamic_delay_target} iface={target_iface} "
                    f"at={inject_at}s delay={inject_delay}ms",
                    flush=True,
                )
                # Schedule delay injection in host namespace before iperf starts.
                # This avoids issuing cmd() on a node while its shell is busy with sendCmd().
                target_host.cmd(
                    f"(sleep {inject_at}; "
                    f"tc qdisc replace dev {target_iface} root netem delay {inject_delay}ms; "
                    f"echo injected_at=$(date +%s) iface={target_iface} delay_ms={inject_delay}) "
                    f">>{delay_log} 2>&1 &"
                )

            fq_rate_opt = f" --fq-rate {iperf_fq_rate}" if str(iperf_fq_rate).strip() else ""
            if dual_flow:
                h2.sendCmd(f"timeout {client_timeout}s iperf3 -c {H3} -p 5202 -t {duration}{fq_rate_opt}")
            h1.sendCmd(f"timeout {client_timeout}s iperf3 -c {H3} -p 5201 -t {duration}{fq_rate_opt}")

            h1_out = h1.waitOutput()
            if dual_flow:
                h2_out = h2.waitOutput()
            if probe_proc is not None:
                try:
                    probe_proc.wait(timeout=duration + 4)
                except Exception:
                    probe_proc.kill()
                finally:
                    if probe_raw_fp is not None:
                        probe_raw_fp.close()
            if "unable to connect to server" in h1_out.lower():
                print(f"[run] WARNING: h1 iperf connect failed: {h1_out.strip()[:200]}", flush=True)
            if dual_flow and "unable to connect to server" in h2_out.lower():
                print(f"[run] WARNING: h2 iperf connect failed: {h2_out.strip()[:200]}", flush=True)

        time.sleep(2)
        h3.cmd("pkill -f 'iperf3 -s -p 5201' || true")
        h3.cmd("pkill -f 'iperf3 -s -p 5202' || true")
        h3.cmd("pkill -f 'iperf3 -s' || true")
        h1.cmd("pkill -f tcpdump || true")
        h2.cmd("pkill -f tcpdump || true")
        cap.cmd("pkill -f tcpdump || true")
        h1.cmd("tc qdisc del dev h1-eth0 root || true")
        h2.cmd("tc qdisc del dev h2-eth0 root || true")
        h3.cmd("tc qdisc del dev h3-eth0 root || true")
        # Merge collector + client captures into one pcap for analysis.
        subprocess.run(
            ["mergecap", "-w", captures["udp_merged"], pcap_h1, pcap_h2, pcap_cap],
            check=False,
        )
        subprocess.run(
            ["mergecap", "-w", pcap_tcp_merged, pcap_tcp_h1, pcap_tcp_h2, pcap_tcp_cap],
            check=False,
        )
        probe_rtt = captures["tcp_probe"]["h1_rtt"]
        probe_count = 0
        if os.path.exists(probe_raw):
            with open(probe_raw, "r", encoding="utf-8", errors="ignore") as fp:
                lines = fp.readlines()
            with open(probe_rtt, "w", encoding="utf-8") as out_fp:
                for line in lines:
                    m = TCP_PROBE_RTT_RE.search(line)
                    if not m:
                        continue
                    out_fp.write(f"{m.group(1)}\n")
                    probe_count += 1
        print(f"[stage] run_once: merged pcaps into {captures['udp_merged']}", flush=True)
        print(f"[stage] run_once: merged tcp pcaps into {pcap_tcp_merged}", flush=True)
        if traffic_mode == "replay":
            print("[stage] run_once: tcp_probe baseline skipped (replay mode)", flush=True)
        else:
            print(
                f"[stage] run_once: extracted tcp_probe RTT samples={probe_count} into {probe_rtt} "
                f"(target_sent={probe_count_target})",
                flush=True,
            )
    finally:
        net.stop()
        print("[stage] run_once: net.stop done", flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--traffic-mode",
        choices=["replay", "iperf"],
        default="replay",
        help="replay: tcpreplay pcap into Mininet (--replay-pcap); iperf: original synthetic loaders.",
    )
    parser.add_argument(
        "--replay-pcap",
        default=None,
        help="Workload pcap for replay mode (default: sibling .../tcptrace/bgpattack.pcap or ./bgpattack.pcap).",
    )
    parser.add_argument(
        "--replay-node",
        choices=("h1", "h2"),
        default="h1",
        help="Mininet host whose first interface feeds tcpreplay toward the PSA switch.",
    )
    parser.add_argument(
        "--replay-loops",
        type=int,
        default=1,
        help="Number of times to replay the pcap in replay mode (default: 1).",
    )
    parser.add_argument("--p4", required=True, help="Path to p4rtt_bmv2_psa.p4")
    parser.add_argument("--json-out", required=True)
    parser.add_argument("--runtime-commands", required=True)
    parser.add_argument("--phase", choices=["a", "b", "c", "all"], default="all")
    parser.add_argument(
        "--pattern",
        default="all",
        help=f"Traffic pattern to run ({','.join(sorted(PATTERN_MATRIX.keys()))}) or all.",
    )
    parser.add_argument(
        "--run-id",
        default="run_01",
        help="Run identifier for pattern mode (e.g. run_01).",
    )
    parser.add_argument("--duration", type=int, default=12)
    parser.add_argument("--h2-delay", default="20ms")
    parser.add_argument("--h2-loss", type=float, default=0.0)
    parser.add_argument("--artifacts-dir", required=True)
    parser.add_argument("--analyzer", required=True)
    parser.add_argument(
        "--detector",
        default=os.path.join(_REPO_ROOT, "src", "tools", "detect_rtt_interception.py"),
        help="RTT anomaly detector script (window-min + plot) run on merged report pcap.",
    )
    parser.add_argument("--window-size", type=int, default=8)
    parser.add_argument("--spike-threshold-ms", type=float, default=40.0)
    parser.add_argument("--rise-abs-ms", type=float, default=50.0)
    parser.add_argument("--rise-factor", type=float, default=1.5)
    parser.add_argument("--confirm-ratio", type=float, default=0.9)
    parser.add_argument("--scale", type=float, default=0.001)
    parser.add_argument("--dynamic-delay-enable", action="store_true")
    parser.add_argument("--dynamic-delay-target", choices=("h1", "h2", "h3"), default="h3")
    parser.add_argument("--dynamic-delay-start-s", type=int, default=15)
    parser.add_argument("--dynamic-delay-ms", type=int, default=100)
    parser.add_argument(
        "--iperf-fq-rate",
        default="",
        help="Optional TCP pacing rate for iperf clients (e.g., 2M, 5M) to reduce queue buildup.",
    )
    parser.add_argument(
        "--netem-reorder-enable",
        action="store_true",
        help="iperf + steady_low only: apply tc netem delay+reorder+gap on h1-eth0 for the whole run (packet disorder).",
    )
    parser.add_argument(
        "--netem-delay-ms",
        type=int,
        default=10,
        help="Base netem delay on h1-eth0 when --netem-reorder-enable (ms).",
    )
    parser.add_argument(
        "--netem-reorder-pct",
        type=int,
        default=10,
        help="Netem reorder probability on h1-eth0 (1-100%%).",
    )
    parser.add_argument(
        "--netem-gap",
        type=int,
        default=5,
        help="Netem gap parameter on h1-eth0 (>=1).",
    )
    parser.add_argument(
        "--netem-limit",
        type=int,
        default=0,
        help="Optional netem queue limit (packets); 0 omits limit.",
    )
    parser.add_argument(
        "--netem-loss-pct",
        type=float,
        default=0.0,
        help="Optional netem random loss percentage on h1-eth0 when netem impairment is active.",
    )
    parser.add_argument(
        "--skip-interception-detector",
        action="store_true",
        help="Do not run detect_rtt_interception.py (no windowed BGP-style plot/json). "
        "Use for DART vs tcptrace comparison-only runs.",
    )
    args = parser.parse_args()

    replay_resolved = None
    if args.traffic_mode == "replay":
        if args.replay_loops != 1:
            print(
                f"[setup] forcing replay_loops=1 for faithful single-shot replay (requested={args.replay_loops})",
                flush=True,
            )
            args.replay_loops = 1
        replay_resolved = resolve_replay_pcap(args.replay_pcap)
        if not replay_resolved:
            parser.error(
                "replay mode: set --replay-pcap to a file, or place bgpattack.pcap in the repo root "
                "or in project_submission_bundle_with_tcptrace/"
            )
        print(f"[setup] replay pcap: {replay_resolved}", flush=True)

    os.makedirs(args.artifacts_dir, exist_ok=True)
    compile_p4(args.p4, args.json_out)

    # Preferred mode: named traffic patterns with run folders.
    if args.pattern != "legacy":
        if args.pattern == "all":
            pattern_names = sorted(PATTERN_MATRIX.keys())
        else:
            if args.pattern not in PATTERN_MATRIX:
                raise ValueError(
                    f"Unknown pattern '{args.pattern}'. Choose from: {', '.join(sorted(PATTERN_MATRIX.keys()))}, all, legacy."
                )
            pattern_names = [args.pattern]

        matrix_summary = {
            "duration_s": args.duration,
            "run_id": args.run_id,
            "traffic_mode": args.traffic_mode,
            "replay_pcap": replay_resolved,
            "replay_node": args.replay_node,
            "dynamic_delay_enable": args.dynamic_delay_enable,
            "dynamic_delay_target": args.dynamic_delay_target,
            "dynamic_delay_start_s": args.dynamic_delay_start_s,
            "dynamic_delay_ms": args.dynamic_delay_ms,
            "netem_reorder_requested": args.netem_reorder_enable,
            "netem_reorder_steady_low_only": True,
            "netem_delay_ms": args.netem_delay_ms,
            "netem_reorder_pct": args.netem_reorder_pct,
            "netem_gap": args.netem_gap,
            "netem_limit": args.netem_limit,
            "netem_loss_pct": args.netem_loss_pct,
            "skip_interception_detector": args.skip_interception_detector,
            "patterns": {},
        }
        summary_root = os.path.join(args.artifacts_dir, "summary")
        os.makedirs(summary_root, exist_ok=True)
        run_root = os.path.join(args.artifacts_dir, "runs")

        for pattern in pattern_names:
            cfg = PATTERN_MATRIX[pattern]
            run_dir = os.path.join(run_root, pattern, args.run_id)
            os.makedirs(run_dir, exist_ok=True)
            captures = pattern_capture_paths(run_dir)
            netem_active = bool(
                args.netem_reorder_enable
                and args.traffic_mode == "iperf"
                and pattern == "steady_low"
            )
            if args.netem_reorder_enable:
                if args.traffic_mode != "iperf":
                    print(
                        "[setup] --netem-reorder-enable ignored (requires --traffic-mode iperf)",
                        flush=True,
                    )
                elif pattern != "steady_low":
                    print(
                        f"[setup] netem reorder skipped for pattern={pattern} (steady_low only)",
                        flush=True,
                    )
            run_once(
                json_path=args.json_out,
                runtime_commands=args.runtime_commands,
                captures=captures,
                dual_flow=bool(cfg["dual_flow"]),
                h2_delay=str(cfg["h2_delay"]),
                h2_loss=float(cfg["h2_loss"]),
                duration=args.duration,
                traffic_mode=args.traffic_mode,
                replay_pcap=replay_resolved,
                replay_node=args.replay_node,
                replay_loops=args.replay_loops,
                dynamic_delay_enable=args.dynamic_delay_enable,
                dynamic_delay_target=args.dynamic_delay_target,
                dynamic_delay_start_s=args.dynamic_delay_start_s,
                dynamic_delay_ms=args.dynamic_delay_ms,
                iperf_fq_rate=args.iperf_fq_rate,
                netem_reorder_enable=netem_active,
                netem_delay_ms=args.netem_delay_ms,
                netem_reorder_pct=args.netem_reorder_pct,
                netem_gap=args.netem_gap,
                netem_limit=args.netem_limit,
                netem_loss_pct=args.netem_loss_pct,
            )
            summary_json = os.path.join(run_dir, "dart_summary.json")
            detection_json = os.path.join(run_dir, "interception_detection.json")
            detection_plot = os.path.join(run_dir, "interception_detection.pdf")
            if os.path.exists(captures["udp_merged"]):
                subprocess.run(
                    [
                        "python3",
                        args.analyzer,
                        captures["udp_merged"],
                        "--scale",
                        str(args.scale),
                        "--json-out",
                        summary_json,
                    ],
                    check=False,
                )
                if args.skip_interception_detector:
                    print(
                        f"[pattern {pattern}] skipped interception detector (compare-only run)",
                        flush=True,
                    )
                else:
                    subprocess.run(
                        [
                            "python3",
                            args.detector,
                            "--report-pcap",
                            captures["udp_merged"],
                            "--window-size",
                            str(args.window_size),
                            "--spike-threshold-ms",
                            str(args.spike_threshold_ms),
                            "--rise-abs-ms",
                            str(args.rise_abs_ms),
                            "--rise-factor",
                            str(args.rise_factor),
                            "--confirm-ratio",
                            str(args.confirm_ratio),
                            "--scale",
                            str(args.scale),
                            "--client-ip",
                            H1,
                            "--plot-out",
                            detection_plot,
                            "--json-out",
                            detection_json,
                        ],
                        check=False,
                    )
                    if os.path.exists(detection_json):
                        try:
                            with open(detection_json, "r", encoding="utf-8") as fp:
                                det = json.load(fp)
                            if int(det.get("samples", 0)) == 0:
                                print(
                                    f"[detect {pattern}] no report samples; plot is informational only. "
                                    "Try REPLAY_LOOPS>1 or longer DURATION.",
                                    flush=True,
                                )
                            s_idx = det.get("suspect_report_index_approx")
                            c_idx = det.get("confirm_report_index_approx")
                            detected = bool(det.get("detected", False))
                            to_confirm = c_idx if isinstance(c_idx, int) else None
                            print(
                                f"[detect {pattern}] detected={detected} suspect_report={s_idx} "
                                f"confirm_report={c_idx} packets_to_confirm={to_confirm}",
                                flush=True,
                            )
                        except Exception as exc:
                            print(f"[detect {pattern}] unable to summarize detection json: {exc}", flush=True)
            metadata = {
                "pattern_name": pattern,
                "run_id": args.run_id,
                "duration_s": args.duration,
                "dual_flow": bool(cfg["dual_flow"]),
                "h2_delay": str(cfg["h2_delay"]),
                "h2_loss": float(cfg["h2_loss"]),
                "traffic_mode": args.traffic_mode,
                "replay_pcap": replay_resolved,
                "replay_node": args.replay_node,
                "replay_loops": args.replay_loops,
                "dynamic_delay_enable": args.dynamic_delay_enable,
                "dynamic_delay_target": args.dynamic_delay_target,
                "dynamic_delay_start_s": args.dynamic_delay_start_s,
                "dynamic_delay_ms": args.dynamic_delay_ms,
                "iperf_fq_rate": args.iperf_fq_rate,
                "netem_reorder_enable": netem_active,
                "netem_delay_ms": args.netem_delay_ms,
                "netem_reorder_pct": args.netem_reorder_pct,
                "netem_gap": args.netem_gap,
                "netem_limit": args.netem_limit,
                "netem_loss_pct": args.netem_loss_pct,
                "skip_interception_detector": args.skip_interception_detector,
                "captures": captures,
                "dart_summary": summary_json,
                "detection_json": detection_json if not args.skip_interception_detector else None,
                "detection_plot": detection_plot if not args.skip_interception_detector else None,
            }
            if not args.skip_interception_detector:
                metadata["window_size"] = args.window_size
                metadata["spike_threshold_ms"] = args.spike_threshold_ms
                metadata["rise_abs_ms"] = args.rise_abs_ms
                metadata["rise_factor"] = args.rise_factor
                metadata["confirm_ratio"] = args.confirm_ratio
            with open(os.path.join(run_dir, "metadata.json"), "w", encoding="utf-8") as fp:
                json.dump(metadata, fp, indent=2, sort_keys=True)
            matrix_summary["patterns"][pattern] = metadata
            print(f"[pattern {pattern}] wrote run artifacts under {run_dir}", flush=True)

        with open(os.path.join(summary_root, "experiment_matrix.json"), "w", encoding="utf-8") as fp:
            json.dump(matrix_summary, fp, indent=2, sort_keys=True)
        with open(os.path.join(summary_root, "all_patterns_overview.json"), "w", encoding="utf-8") as fp:
            json.dump({"patterns": pattern_names, "run_id": args.run_id}, fp, indent=2, sort_keys=True)
        print("[done] pattern run summary:")
        print(json.dumps({"patterns": pattern_names, "run_id": args.run_id}, indent=2, sort_keys=True))
        return

    # Legacy mode: old phase outputs.
    phase_plan = []
    if args.phase in ("a", "all"):
        phase_plan.append(("a", False, "0ms", 0.0))
    if args.phase in ("b", "all"):
        phase_plan.append(("b", True, "0ms", 0.0))
    if args.phase in ("c", "all"):
        phase_plan.append(("c", True, args.h2_delay, args.h2_loss))

    for phase, dual_flow, delay, loss in phase_plan:
        pcap = os.path.join(args.artifacts_dir, f"phase_{phase}_reports.pcap")
        summary = os.path.join(args.artifacts_dir, f"phase_{phase}_summary.json")
        detection_json = os.path.join(args.artifacts_dir, f"phase_{phase}_detection.json")
        detection_plot = os.path.join(args.artifacts_dir, f"phase_{phase}_detection.pdf")
        run_once(
            json_path=args.json_out,
            runtime_commands=args.runtime_commands,
            captures={
                **phase_capture_paths(pcap),
                "udp_merged": pcap,
            },
            dual_flow=dual_flow,
            h2_delay=delay,
            h2_loss=loss,
            duration=args.duration,
            traffic_mode=args.traffic_mode,
            replay_pcap=replay_resolved,
            replay_node=args.replay_node,
            replay_loops=args.replay_loops,
            dynamic_delay_enable=args.dynamic_delay_enable,
            dynamic_delay_target=args.dynamic_delay_target,
            dynamic_delay_start_s=args.dynamic_delay_start_s,
            dynamic_delay_ms=args.dynamic_delay_ms,
            iperf_fq_rate=args.iperf_fq_rate,
            netem_reorder_enable=False,
        )
        if os.path.exists(pcap):
            subprocess.run(
                ["python3", args.analyzer, pcap, "--scale", str(args.scale), "--json-out", summary],
                check=False,
            )
            if args.skip_interception_detector:
                print(f"[phase {phase}] skipped interception detector (compare-only run)", flush=True)
            else:
                subprocess.run(
                    [
                        "python3",
                        args.detector,
                        "--report-pcap",
                        pcap,
                        "--window-size",
                        str(args.window_size),
                        "--spike-threshold-ms",
                        str(args.spike_threshold_ms),
                        "--rise-abs-ms",
                        str(args.rise_abs_ms),
                        "--rise-factor",
                        str(args.rise_factor),
                        "--confirm-ratio",
                        str(args.confirm_ratio),
                        "--scale",
                        str(args.scale),
                        "--client-ip",
                        H1,
                        "--plot-out",
                        detection_plot,
                        "--json-out",
                        detection_json,
                    ],
                    check=False,
                )
                if os.path.exists(detection_json):
                    try:
                        with open(detection_json, "r", encoding="utf-8") as fp:
                            det = json.load(fp)
                        if int(det.get("samples", 0)) == 0:
                            print(
                                f"[detect phase_{phase}] no report samples; plot is informational only. "
                                "Try REPLAY_LOOPS>1 or longer DURATION.",
                                flush=True,
                            )
                        s_idx = det.get("suspect_report_index_approx")
                        c_idx = det.get("confirm_report_index_approx")
                        detected = bool(det.get("detected", False))
                        to_confirm = c_idx if isinstance(c_idx, int) else None
                        print(
                            f"[detect phase_{phase}] detected={detected} suspect_report={s_idx} "
                            f"confirm_report={c_idx} packets_to_confirm={to_confirm}",
                            flush=True,
                        )
                    except Exception as exc:
                        print(f"[detect phase_{phase}] unable to summarize detection json: {exc}", flush=True)
            print(f"[phase {phase}] wrote summary: {summary}")

    # simple combined summary for legacy phase-c pass/fail convenience
    summary_c = os.path.join(args.artifacts_dir, "phase_c_summary.json")
    summary_b = os.path.join(args.artifacts_dir, "phase_b_summary.json")
    out = {"phase_b_clients": [], "phase_c_clients": [], "phase_c_gap_ok": None}
    if os.path.exists(summary_b):
        with open(summary_b, "r", encoding="utf-8") as fp:
            out["phase_b_clients"] = sorted(json.load(fp).get("per_client", {}).keys())
    if os.path.exists(summary_c):
        with open(summary_c, "r", encoding="utf-8") as fp:
            data_c = json.load(fp).get("per_client", {})
            out["phase_c_clients"] = sorted(data_c.keys())
            if len(data_c) >= 2:
                medians = {k: v.get("median", 0) for k, v in data_c.items()}
                top2 = sorted(medians.values(), reverse=True)[:2]
                out["phase_c_gap_ok"] = top2[0] > top2[1]

    with open(os.path.join(args.artifacts_dir, "run_summary.json"), "w", encoding="utf-8") as fp:
        json.dump(out, fp, indent=2, sort_keys=True)
    print("[done] run summary (legacy phases):")
    print(json.dumps(out, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
