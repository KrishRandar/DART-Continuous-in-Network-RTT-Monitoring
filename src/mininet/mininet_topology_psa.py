#!/usr/bin/env python3
"""Minimal Mininet topology for BMv2 Experiment A.

Topology:
    h1 ---\
    h2 ---- s1 (PsaSwitch) ---- h3
    cap ---/

`cap` is attached to switch port 4 to match REPORT_RTT_PORT=4 in the PSA P4.
"""

from __future__ import annotations

import argparse
import os
import shlex
import signal
import socket
import subprocess
import sys
import tempfile
import time
from typing import Dict

from mininet.cli import CLI
from mininet.link import TCLink
from mininet.log import info, setLogLevel
from mininet.net import Mininet
from mininet.node import Host, OVSSwitch, Switch

from interception_bgp_addrs import CAP, H1, H2, H3, HOST_IP, PEER_ROUTES


def _apply_interception_bgp_onlink32_routes(hosts: list):
    """/32 host addresses + on-link /32 routes for flat L2 (11.x client, 13.x server)."""
    for host in hosts:
        name = host.name
        iface = f"{name}-eth0"
        addr = HOST_IP[name]
        host.cmd(f"ip addr flush dev {iface}")
        host.cmd(f"ip addr add {addr}/32 dev {iface}")
        for peer in PEER_ROUTES[name]:
            host.cmd(f"ip route replace {peer}/32 dev {iface}")


class PsaSwitch(Switch):
    """BMv2 PSA software switch node."""

    def __init__(self, name: str, json_path: str, thrift_port: int = 9090, **kwargs):
        super().__init__(name, **kwargs)
        self.json_path = json_path
        self.thrift_port = thrift_port
        self.switch_pid = None
        self.log_path = f"/tmp/{name}_psa_switch.log"
        self.notifications_ipc = f"/tmp/bmv2-{name}-notifications.ipc"

    def start(self, controllers):
        del controllers
        info("*** PsaSwitch.start: preparing interface map\n")
        intf_map = []
        port_map: Dict[str, int] = {
            f"{self.name}-eth1": 1,
            f"{self.name}-eth2": 2,
            f"{self.name}-eth3": 3,
            f"{self.name}-eth4": 4,
        }
        for intf in self.intfNames():
            if intf == "lo":
                continue
            if intf in port_map:
                intf_map.extend(["-i", f"{port_map[intf]}@{intf}"])

        cmd = [
            "psa_switch",
            "--thrift-port",
            str(self.thrift_port),
            "--notifications-addr",
            f"ipc://{self.notifications_ipc}",
            "--log-console",
            *intf_map,
            self.json_path,
        ]
        # Clean up stale IPC notification socket from prior crashes.
        try:
            if os.path.exists(self.notifications_ipc):
                os.remove(self.notifications_ipc)
        except OSError:
            pass
        info(f"*** Starting psa_switch: {' '.join(shlex.quote(t) for t in cmd)}\n")
        self.switch_pid = self.popen(cmd, stdout=open(self.log_path, "w"), stderr=subprocess.STDOUT)
        time.sleep(0.5)
        if self.switch_pid.poll() is not None:
            tail = ""
            try:
                with open(self.log_path, "r", encoding="utf-8", errors="replace") as fp:
                    tail = fp.read()[-2500:]
            except OSError:
                pass
            hint = ""
            if tail and "libboost" in tail and "cannot open shared object file" in tail:
                hint = (
                    "\n\nLikely fix (Debian/Ubuntu/Kali): install Boost 1.83 runtimes, e.g.\n"
                    "  sudo apt install libboost-program-options1.83.0 libboost-filesystem1.83.0\n"
                    "Then retry. Also ensure `which psa_switch` and `ldd $(which psa_switch)` show no 'not found'."
                )
            raise RuntimeError(
                f"psa_switch exited early; log={self.log_path}\n--- log tail ---\n{tail}{hint}"
            )
        info(f"*** PsaSwitch.start: running pid={self.switch_pid.pid}\n")

    def stop(self, deleteIntfs=True):
        if self.switch_pid is not None:
            try:
                self.switch_pid.send_signal(signal.SIGTERM)
                self.switch_pid.wait(timeout=5)
            except Exception:
                self.switch_pid.kill()
        super().stop(deleteIntfs)


def build_net(json_path: str, h2_delay: str = "0ms", h2_loss: float = 0.0):
    info("*** build_net: creating Mininet object\n")
    net = Mininet(controller=None, switch=OVSSwitch, host=Host, link=TCLink, build=False)

    info("*** build_net: adding hosts (interception BGP IPs: {} <-> {})\n".format(H1, H3))
    # /32 + on-link routes applied after net.build(); initial hints for Mininet bookkeeping.
    h1 = net.addHost("h1", ip=f"{H1}/32")
    h2 = net.addHost("h2", ip=f"{H2}/32")
    h3 = net.addHost("h3", ip=f"{H3}/32")
    cap = net.addHost("cap", ip=f"{CAP}/32")

    info("*** build_net: adding switch\n")
    s1 = net.addSwitch("s1", cls=PsaSwitch, json_path=json_path, thrift_port=9090)

    info("*** build_net: adding links\n")
    net.addLink(h1, s1, port2=1)
    if h2_delay != "0ms" or h2_loss > 0:
        net.addLink(h2, s1, port2=2, delay=h2_delay, loss=h2_loss)
    else:
        net.addLink(h2, s1, port2=2)
    net.addLink(h3, s1, port2=3)
    net.addLink(cap, s1, port2=4)

    info("*** build_net: net.build()\n")
    net.build()
    info("*** build_net: s1.start([])\n")
    s1.start([])
    info("*** build_net: host post-config\n")
    _apply_interception_bgp_onlink32_routes([h1, h2, h3, cap])
    for host in [h1, h2, h3, cap]:
        host.cmd("ip link set dev lo up")
        # Reduce IPv6 background chatter that hits parser reject path.
        host.cmd("sysctl -q -w net.ipv6.conf.all.disable_ipv6=1")
        host.cmd("sysctl -q -w net.ipv6.conf.default.disable_ipv6=1")
        host.cmd("sysctl -q -w net.ipv6.conf.lo.disable_ipv6=1")
        # Disable checksum offloading to avoid silent TCP drops in BMv2/veth setups.
        host.cmd(f"ethtool --offload {host.name}-eth0 rx off tx off >/dev/null 2>&1 || true")
    info("*** build_net: done\n")
    return net


def load_runtime_commands(thrift_port: int, commands_file: str):
    if not os.path.exists(commands_file):
        return
    with open(commands_file, "r", encoding="utf-8") as fp:
        lines = []
        for line in fp:
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            lines.append(line.rstrip("\n"))
        contents = "\n".join(lines).strip()
    if not contents:
        return
    wait_for_thrift(thrift_port)
    _apply_runtime_commands_via_thrift(thrift_port, contents.splitlines())


def _apply_mirroring_add(thrift_port: int, mirror_id: int, egress_port: int):
    helper = """\
import sys
sys.path.insert(0, "/usr/local/lib/python3.13/site-packages")
import runtime_CLI
from pswitch_runtime import PsaSwitch
from pswitch_runtime.ttypes import MirroringSessionConfig

thrift_port = int(sys.argv[1])
mirror_id = int(sys.argv[2])
egress_port = int(sys.argv[3])
services = runtime_CLI.RuntimeAPI.get_thrift_services(runtime_CLI.PreType.SimplePreLAG)
services.extend([("psa_switch", PsaSwitch.Client)])
standard_client, mc_client, pswitch_client = runtime_CLI.thrift_connect(
    "localhost", thrift_port, services
)
del standard_client
del mc_client
pswitch_client.mirroring_session_add(mirror_id, MirroringSessionConfig(port=egress_port))
"""
    with tempfile.NamedTemporaryFile("w", suffix="_psa_mirror.py", delete=False) as fp:
        fp.write(helper)
        helper_path = fp.name
    try:
        python_exe = sys.executable or "python3"
        subprocess.run(
            [python_exe, helper_path, str(thrift_port), str(mirror_id), str(egress_port)],
            text=True,
            check=True,
        )
    finally:
        try:
            os.remove(helper_path)
        except OSError:
            pass


def _apply_runtime_commands_via_thrift(thrift_port: int, lines: list[str]):
    helper = """\
import sys
sys.path.insert(0, "/usr/local/lib/python3.13/site-packages")
import runtime_CLI
from pswitch_runtime import PsaSwitch
from pswitch_runtime.ttypes import MirroringSessionConfig

thrift_port = int(sys.argv[1])
commands = sys.argv[2:]
services = runtime_CLI.RuntimeAPI.get_thrift_services(runtime_CLI.PreType.SimplePreLAG)
services.extend([("psa_switch", PsaSwitch.Client)])
standard_client, mc_client, pswitch_client = runtime_CLI.thrift_connect(
    "localhost", thrift_port, services
)
api = runtime_CLI.RuntimeAPI(runtime_CLI.PreType.SimplePreLAG, standard_client, mc_client)

for cmd in commands:
    cmd = cmd.strip()
    if (not cmd) or cmd.startswith("#"):
        continue
    parts = cmd.split()
    op = parts[0]
    if op == "mirroring_add":
        if len(parts) != 3:
            raise RuntimeError(f"Bad mirroring_add command: {cmd}")
        mirror_id = int(parts[1])
        egress_port = int(parts[2])
        pswitch_client.mirroring_session_add(
            mirror_id, MirroringSessionConfig(port=egress_port)
        )
        continue
    if op == "mc_mgrp_create":
        api.do_mc_mgrp_create(" ".join(parts[1:]))
        continue
    if op == "mc_node_create":
        api.do_mc_node_create(" ".join(parts[1:]))
        continue
    if op == "mc_node_associate":
        api.do_mc_node_associate(" ".join(parts[1:]))
        continue
    raise RuntimeError(f"Unsupported runtime command: {cmd}")
"""
    with tempfile.NamedTemporaryFile("w", suffix="_psa_runtime_cmds.py", delete=False) as fp:
        fp.write(helper)
        helper_path = fp.name
    try:
        python_exe = sys.executable or "python3"
        subprocess.run(
            [python_exe, helper_path, str(thrift_port), *lines],
            text=True,
            check=True,
        )
    finally:
        try:
            os.remove(helper_path)
        except OSError:
            pass


def wait_for_thrift(thrift_port: int, timeout_s: float = 10.0):
    start = time.time()
    while time.time() - start < timeout_s:
        try:
            with socket.create_connection(("127.0.0.1", thrift_port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.2)
    raise RuntimeError(f"Timed out waiting for psa_switch thrift port {thrift_port}")


def main():
    parser = argparse.ArgumentParser(description="Launch BMv2 PSA Mininet topology for Experiment A.")
    parser.add_argument("--json", required=True, help="Compiled BMv2 JSON from p4c-bm2-psa")
    parser.add_argument(
        "--runtime-commands",
        default="experiments/config/bmv2_runtime_commands.txt",
        help="Runtime commands file for psa_switch_CLI",
    )
    parser.add_argument("--h2-delay", default="0ms", help="Delay applied on h2<->s1 link")
    parser.add_argument("--h2-loss", type=float, default=0.0, help="Loss %% applied on h2<->s1 link")
    parser.add_argument("--cli", action="store_true", help="Drop into Mininet CLI")
    args = parser.parse_args()

    setLogLevel("info")
    net = build_net(args.json, h2_delay=args.h2_delay, h2_loss=args.h2_loss)
    try:
        load_runtime_commands(9090, args.runtime_commands)
        info("*** Topology is up\n")
        if args.cli:
            CLI(net)
    finally:
        net.stop()


if __name__ == "__main__":
    main()
