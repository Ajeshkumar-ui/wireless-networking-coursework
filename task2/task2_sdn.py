#!/usr/bin/env python3
"""Seven-switch OpenFlow 1.3 ring, controlled remotely by ONOS Classic.

At the Mininet CLI: validate, experiment, xterm server2 h6, or exit.
The script does not activate applications or alter controller configuration.
"""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import csv
from datetime import datetime, timezone
import getpass
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import time
from urllib.parse import urlparse
from urllib.request import Request, urlopen

PORT = 1199
DURATION = 120
HOSTS = [("h" + str(i), "172.16.0." + str(i), "Lecture Room " + chr(64 + i),
          "02:00:00:00:02:{:02x}".format(i), "s" + str(i)) for i in range(1, 7)]
HOSTS += [("server1", "172.16.0.101", "Server Room", "02:00:00:00:02:07", "s7"),
          ("server2", "172.16.0.102", "Server Room", "02:00:00:00:02:08", "s7")]
RING = [("s" + str(i), "s" + str(i % 7 + 1)) for i in range(1, 8)]
SERVER_COMMAND = ["iperf", "-s", "-p", str(PORT), "-i", "1"]
CLIENT_COMMAND = ["iperf", "-c", "172.16.0.102", "-p", str(PORT), "-t", "120", "-i", "1"]


def capture(node, argv, timeout=10):
    process = node.popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        out, _ = process.communicate(timeout=timeout)
        return out, process.returncode
    except subprocess.TimeoutExpired:
        process.kill()
        out, _ = process.communicate()
        return out + "\nTIMED OUT\n", 124


def stop(process):
    if process is not None and process.poll() is None:
        process.send_signal(signal.SIGINT)
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def throughput(text):
    reports = []
    for match in re.finditer(r"\[\s*\d+\]\s+([\d.]+)\s*-\s*([\d.]+)\s+sec\s+"
                             r"[\d.]+\s+\w*Bytes\s+([\d.]+)\s+([KMG]?)bits/sec", text):
        start, end, rate, unit = match.groups()
        if float(start) <= 0.1 and float(end) - float(start) >= 119:
            reports.append({"interval_seconds": float(end) - float(start),
                            "average_mbps": float(rate) * {"": 1e-6, "K": 1e-3, "M": 1, "G": 1000}[unit]})
    return max(reports, key=lambda r: r["interval_seconds"]) if reports else None


def build_topology(net):
    switches = {"s" + str(i): net.addSwitch("s" + str(i), dpid="{:016x}".format(i),
                protocols="OpenFlow13", failMode="secure") for i in range(1, 8)}
    for name, ip, _, mac, switch in HOSTS:
        host = net.addHost(name, ip=ip + "/16", mac=mac)
        net.addLink(host, switches[switch])
    ring_links = [net.addLink(switches[a], switches[b]) for a, b in RING]
    return ring_links


def write_table(net, folder):
    rows = []
    for name, _, room, _, _ in HOSTS:
        host = net[name]
        raw, code = capture(host, ["ip", "-j", "addr", "show", "dev", str(host.defaultIntf())])
        if code:
            raise RuntimeError("Could not read actual interface for " + name)
        interface = json.loads(raw)[0]
        ip = next(item for item in interface["addr_info"] if item["family"] == "inet")
        rows.append({"Name": name, "IP Address": ip["local"] + "/" + str(ip["prefixlen"]),
                     "Room": room, "MAC": interface["address"]})
    with (folder / "table3.csv").open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def inventory_checks(devices, links, hosts):
    expected = {"of:{:016x}".format(i) for i in range(1, 8)}
    available = {d["id"] for d in devices.get("devices", []) if d.get("available")}
    edges = {(l["src"]["device"], l["dst"]["device"]) for l in links.get("links", [])
             if l.get("state") == "ACTIVE"}
    expected_edges = set()
    for a, b in RING:
        pair = ("of:{:016x}".format(int(a[1:])), "of:{:016x}".format(int(b[1:])))
        expected_edges.update((pair, pair[::-1]))
    learned = {h.get("mac", "").lower(): set(h.get("ipAddresses", [])) for h in hosts.get("hosts", [])}
    return {"seven_available_switches": available == expected,
            "fourteen_directed_ring_links": edges == expected_edges,
            "eight_hosts_with_expected_ips": len(learned) == 8 and all(ip in learned.get(mac, set())
                                                                        for _, ip, _, mac, _ in HOSTS)}


def rest_get(base, resource, username, password):
    auth = base64.b64encode((username + ":" + password).encode()).decode()
    request = Request(base.rstrip("/") + "/" + resource,
                      headers={"Authorization": "Basic " + auth, "Accept": "application/json"})
    with urlopen(request, timeout=10) as response:
        return json.load(response)


def validate(net, ring_links, folder, args):
    password = getpass.getpass("ONOS REST password (hidden): ")
    deadline = time.monotonic() + 60
    while True:
        devices = rest_get(args.onos_url, "devices", args.onos_user, password)
        links = rest_get(args.onos_url, "links", args.onos_user, password)
        preliminary = inventory_checks(devices, links, {})
        if preliminary["seven_available_switches"] and preliminary["fourteen_directed_ring_links"]:
            break
        if time.monotonic() >= deadline:
            raise RuntimeError("ONOS has not discovered all seven switches and seven bidirectional links.")
        time.sleep(2)
    # Warm ARP/host discovery before the measured all-pairs check.
    for name, ip, _, _, _ in HOSTS:
        capture(net[name], ["ping", "-n", "-c", "1", "-W", "1",
                           "172.16.0.1" if name == "server2" else "172.16.0.102"])
    time.sleep(2)
    def ping(pair):
        src, dst, address = pair
        argv = ["ping", "-n", "-c", "2", "-i", "0.2", "-W", "1", address]
        out, code = capture(net[src], argv, timeout=5)
        (folder / (src + "_to_" + dst + ".txt")).write_text("$ " + " ".join(argv) + "\n" + out)
        loss = re.search(r"(\d+(?:\.\d+)?)% packet loss", out)
        return code == 0 and bool(loss) and float(loss[1]) == 0 and "DUP!" not in out
    pairs = [(src[0], dst[0], dst[1]) for src in HOSTS for dst in HOSTS if src != dst]
    with ThreadPoolExecutor(max_workers=8) as pool:
        ping_ok = all(list(pool.map(ping, pairs)))
    hosts = rest_get(args.onos_url, "hosts", args.onos_user, password)
    apps = rest_get(args.onos_url, "applications", args.onos_user, password)
    checks = inventory_checks(devices, links, hosts)
    checks["all_56_directed_ping_pairs_without_loss_or_duplicates"] = ping_ok
    active = {app["name"] for app in apps.get("applications", []) if app.get("state") == "ACTIVE"}
    checks["required_onos_apps_active"] = {"org.onosproject.openflow", "org.onosproject.fwd",
                                           "org.onosproject.proxyarp"} <= active
    for label, data in (("devices", devices), ("links", links), ("hosts", hosts), ("applications", apps)):
        (folder / ("onos_" + label + ".json")).write_text(json.dumps(data, indent=2))
    checks["no_normal_or_flood_flow_rules"] = True
    for switch in net.switches:
        out, code = capture(switch, ["ovs-ofctl", "-O", "OpenFlow13", "dump-flows", switch.name])
        (folder / (switch.name + "_flows.txt")).write_text(out)
        if code or re.search(r"\b(NORMAL|FLOOD|ALL)\b", out):
            checks["no_normal_or_flood_flow_rules"] = False
    interfaces = [intf.name for link in ring_links for intf in (link.intf1, link.intf2)]
    def counts():
        return {name: int(Path("/sys/class/net", name, "statistics/rx_packets").read_text()) for name in interfaces}
    before = counts()
    time.sleep(5)
    after = counts()
    delta = {name: after[name] - before[name] for name in interfaces}
    # A bounded idle test, not a mathematical proof: LLDP adds low-rate background traffic.
    checks["no_persistent_high_rate_traffic_in_5s_idle_sample"] = all(0 <= count < 200 for count in delta.values())
    (folder / "idle_packet_counts.json").write_text(json.dumps({"before": before, "after": after,
                                                               "delta": delta, "threshold_per_port": 200}, indent=2))
    print(json.dumps(checks, indent=2))
    return checks


def experiment(net, folder):
    server = client = None
    server_node, client_node = net["server2"], net["h6"]
    sockets, code = capture(server_node, ["ss", "-H", "-ltn"])
    if code or re.search(r":1199\s", sockets):
        raise RuntimeError("Cannot confirm TCP 1199 is free; stop any manual server first.")
    with (folder / "tcp_1199_server.txt").open("w") as receiver, \
            (folder / "tcp_1199_client.txt").open("w") as sender:
        try:
            print("Server 2: " + " ".join(SERVER_COMMAND), flush=True)
            print("H6: " + " ".join(CLIENT_COMMAND), flush=True)
            server = server_node.popen(SERVER_COMMAND, stdout=receiver, stderr=subprocess.STDOUT)
            deadline = time.monotonic() + 5
            while True:
                sockets, code = capture(server_node, ["ss", "-H", "-ltn"])
                if server.poll() is not None:
                    raise RuntimeError("TCP server exited before listening.")
                if code == 0 and re.search(r":1199\s", sockets):
                    break
                if time.monotonic() >= deadline:
                    raise RuntimeError("TCP server did not listen.")
                time.sleep(0.1)
            client = client_node.popen(CLIENT_COMMAND, stdout=sender, stderr=subprocess.STDOUT)
            started = time.monotonic()
            while client.poll() is None:
                if server.poll() is not None or time.monotonic() - started > 140:
                    raise RuntimeError("TCP test failed or timed out.")
                print("TCP elapsed {:.1f} s".format(time.monotonic() - started), flush=True)
                time.sleep(5)
            if client.returncode:
                raise RuntimeError("TCP client exited with an error; inspect raw output.")
            time.sleep(2)
        finally:
            stop(client)
            stop(server)
    statistics = throughput((folder / "tcp_1199_server.txt").read_text())
    if not statistics:
        raise RuntimeError("Full 120-second receiver report could not be parsed; inspect raw output.")
    (folder / "interpretation.txt").write_text(
        "The receiver measured {average_mbps:.3f} Mbps across {interval_seconds:.1f} seconds. "
        "The complete one-second intervals remain in the raw files. This emulated TCP path "
        "has no configured bandwidth cap; CPU scheduling, virtual switching and TCP "
        "congestion control affect throughput. It is not a campus hardware benchmark.\n".format(**statistics))
    return statistics


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--controller", default="127.0.0.1")
    parser.add_argument("--controller-port", type=int, default=6653)
    parser.add_argument("--onos-url", default="http://127.0.0.1:8181/onos/v1")
    parser.add_argument("--onos-user", default="onos")
    parser.add_argument("--no-gui", action="store_true", help="SSH diagnostics; GUI remains manual")
    parser.add_argument("--results-dir", type=Path, default=Path(__file__).resolve().parent / "results")
    args = parser.parse_args()
    ipaddress.ip_address(args.controller)
    if not 1 <= args.controller_port <= 65535:
        parser.error("Invalid OpenFlow port")
    url = urlparse(args.onos_url)
    if url.scheme not in ("http", "https") or not url.hostname or url.username or url.password:
        parser.error("Provide an HTTP(S) ONOS REST URL without embedded credentials")
    if url.scheme == "http" and url.hostname not in ("localhost", "127.0.0.1", "::1"):
        parser.error("Use HTTPS or an SSH localhost tunnel for remote ONOS credentials")
    if os.name != "posix" or not hasattr(os, "geteuid") or os.geteuid() != 0:
        parser.exit(2, "Run on Ubuntu through scripts/run_task.sh 2\n")
    from mininet.cli import CLI
    from mininet.log import setLogLevel
    from mininet.net import Mininet
    from mininet.node import OVSSwitch, RemoteController
    setLogLevel("info")
    net = Mininet(controller=None, switch=OVSSwitch, ipBase="172.16.0.0/16")
    net.addController("onos", controller=RemoteController, ip=args.controller, port=args.controller_port)
    try:
        ring_links = build_topology(net)
        net.start()
        if not net.waitConnected(timeout=30):
            raise RuntimeError("Not all seven switches connected to ONOS.")
        root = args.results_dir.resolve()
        root.mkdir(parents=True, exist_ok=True)
        print("Ring ready. Use `validate` before `experiment`. ONOS GUI: " + args.onos_url.replace("/v1", "/ui/"))

        class LabCLI(CLI):
            def run_checks(self, measure):
                folder = root / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S_%fZ")
                folder.mkdir()
                summary = {"status": "incomplete", "source_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                           "server_command": SERVER_COMMAND, "client_command": CLIENT_COMMAND}
                try:
                    write_table(net, folder)
                    summary["checks"] = validate(net, ring_links, folder, args)
                    if not all(summary["checks"].values()):
                        raise RuntimeError("Discovery/connectivity/loop checks failed; TCP test not started.")
                    if measure:
                        summary["receiver_statistics"] = experiment(net, folder)
                    summary["status"] = "performance_measured" if measure else "connectivity_checked"
                    summary["gui_evidence"] = "manual capture required"
                except (Exception, KeyboardInterrupt) as exc:
                    summary["status"] = "interrupted" if isinstance(exc, KeyboardInterrupt) else "failed"
                    summary["error"] = str(exc)
                    print("Incomplete: " + str(exc))
                finally:
                    (folder / "summary.json").write_text(json.dumps(summary, indent=2))
                    print("Evidence: " + str(folder))

            def do_validate(self, line):
                "Check discovery, all-pairs pings, flow rules and a bounded idle loop observation."
                self.run_checks(False)

            def do_experiment(self, line):
                "Validate, then execute the full H6-to-Server-2 TCP test."
                self.run_checks(True)

        LabCLI(net)
    finally:
        net.stop()


if __name__ == "__main__":
    try:
        main()
    except (Exception, KeyboardInterrupt) as exc:
        raise SystemExit(str(exc))
