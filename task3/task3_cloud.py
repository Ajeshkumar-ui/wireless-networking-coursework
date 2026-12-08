#!/usr/bin/env python3
"""H1/H2 -> S1 -> S2 -> S3 -> NAT -> internet; configurable Render URL.

Use `validate` at the CLI and `xterm h1` for the required visible website evidence.
Mininet's NAT lifecycle runs once, preserving host DNS and firewall policy.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile
from urllib.parse import urlparse


def capture(node, command, timeout=15):
    process = node.popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        out, _ = process.communicate(timeout=timeout)
        return out, process.returncode
    except subprocess.TimeoutExpired:
        process.kill()
        out, _ = process.communicate()
        return out + "\nTIMED OUT\n", 124


def host_command(argv):
    return subprocess.check_output(argv, text=True, stderr=subprocess.STDOUT, timeout=10)


def rules_for_subnet(raw, subnet):
    return sorted(line for line in raw.splitlines() if line.startswith("-A ") and
                  (subnet in line or "nat0-eth0" in line))


def scoped_nat_class(nat_class, node_class):
    class ScopedNAT(nat_class):
        def setManualConfig(self, intf):
            # Do not modify /etc/network/interfaces or restart NetworkManager.
            # Fail the connectivity check if the guest manages this transient veth.
            return None

        def config(self, **params):
            if getattr(self, "_lab_configured", False):
                return None
            self._lab_configured = True
            return super().config(**params)

        def terminate(self):
            if getattr(self, "_lab_configured", False):
                self._lab_configured = False
                return super().terminate()
            return node_class.terminate(self)
    return ScopedNAT


def validate_addresses(subnet, gateway, h1, h2):
    network = ipaddress.ip_network(subnet, strict=True)
    addresses = [ipaddress.ip_address(value) for value in (gateway, h1, h2)]
    if network.version != 4 or not network.is_private or network.prefixlen > 29:
        raise ValueError("Use a private IPv4 subnet with at least six usable addresses")
    if len(set(addresses)) != 3 or any(a not in network or a in (network.network_address, network.broadcast_address)
                                      for a in addresses):
        raise ValueError("Gateway, H1 and H2 must be unique usable addresses inside the subnet")
    return network


def render_url(value):
    url = urlparse(value)
    if url.scheme != "https" or not url.hostname or url.username or url.password or url.fragment:
        raise argparse.ArgumentTypeError("Use a public HTTPS URL without embedded credentials or fragments")
    if not url.hostname.endswith(".onrender.com"):
        raise argparse.ArgumentTypeError("Use the actual Render-provided *.onrender.com URL for evidence")
    if any(ord(char) < 32 for char in value):
        raise argparse.ArgumentTypeError("Control characters are not allowed in URLs")
    return value


def dns_servers(explicit):
    if explicit:
        candidates = explicit
    else:
        candidates = []
        for path in (Path("/run/systemd/resolve/resolv.conf"), Path("/etc/resolv.conf")):
            if path.exists():
                candidates += re.findall(r"^nameserver\s+(\S+)", path.read_text(), re.MULTILINE)
    result = []
    for candidate in candidates:
        address = ipaddress.ip_address(candidate)
        if address.version == 4 and not address.is_loopback and not address.is_unspecified and candidate not in result:
            result.append(candidate)
    if not result:
        raise RuntimeError("No reachable upstream IPv4 resolver found. Supply --dns <resolver-IP>; host DNS is unchanged.")
    return result[:3]


def configure_host_dns(host, resolver_file):
    # mnexec -n creates separate network AND mount namespaces. Verify that before
    # making a namespace-local bind mount; never overwrite the host resolver file.
    if os.readlink("/proc/self/ns/mnt") == os.readlink("/proc/{}/ns/mnt".format(host.pid)):
        raise RuntimeError("Host does not have a separate mount namespace; DNS setup refused")
    target = os.path.realpath("/etc/resolv.conf")
    for argv in (["mount", "--make-rprivate", "/"], ["mount", "--bind", str(resolver_file), target]):
        output, code = capture(host, argv)
        if code:
            raise RuntimeError("Namespace DNS mount failed: " + output)
    return target


def build_topology(net, nat_class, network, gateway, h1_ip, h2_ip):
    switches = [net.addSwitch("s" + str(i), failMode="standalone") for i in range(1, 4)]
    hosts = [net.addHost("h" + str(i), ip=ip + "/" + str(network.prefixlen),
                        mac="02:00:00:00:03:{:02x}".format(i), defaultRoute="via " + gateway)
             for i, ip in enumerate((h1_ip, h2_ip), 1)]
    for host in hosts:
        net.addLink(host, switches[0])
    net.addLink(switches[0], switches[1])
    net.addLink(switches[1], switches[2])
    # A separate gateway node is additional to the two end hosts. addHost permits
    # the guarded NAT subclass. net.build configures it once; no configDefault call.
    nat = net.addHost("nat0", cls=nat_class, inNamespace=False, subnet=str(network),
                      ip=gateway + "/" + str(network.prefixlen), localIntf="nat0-eth0", flush=False)
    net.addLink(nat, switches[2])
    return hosts, nat


def validate(h1, h2, args, folder):
    checks = {}
    commands = [
        ("address", h1, ["ip", "-4", "addr"], 10),
        ("route", h1, ["ip", "-4", "route"], 10),
        ("gateway_ping", h1, ["ping", "-n", "-c", "4", "-W", "2", args.gateway], 12),
        ("h1_to_h2", h1, ["ping", "-n", "-c", "4", "-W", "2", args.h2], 12),
        ("h2_to_h1", h2, ["ping", "-n", "-c", "4", "-W", "2", args.h1], 12),
        ("internet_icmp", h1, ["ping", "-n", "-c", "4", "-W", "2", "1.1.1.1"], 12),
        ("dns", h1, ["getent", "ahostsv4", urlparse(args.render_url).hostname], 15),
        ("https_headers", h1, ["curl", "--fail", "--show-error", "--silent", "--location",
                               "--connect-timeout", "10", "--max-time", "30", "-I", args.render_url], 35),
        ("website_body", h1, ["curl", "--fail", "--show-error", "--silent", "--location",
                              "--connect-timeout", "10", "--max-time", "30", args.render_url], 35),
    ]
    for label, node, argv, timeout in commands:
        out, code = capture(node, argv, timeout)
        (folder / (label + ".txt")).write_text(node.name + "$ " + shlex.join(argv) + "\n" + out)
        checks[label] = code == 0
        if "ping" in argv:
            loss = re.search(r"(\d+(?:\.\d+)?)% packet loss", out)
            checks[label] = code == 0 and bool(loss) and float(loss[1]) == 0
        if label == "website_body":
            checks[label] = code == 0 and "campus-network-portal-v1" in out
        print(node.name + "$ " + shlex.join(argv))
        print(out)
    # ICMP may be filtered upstream; retain that result separately from HTTPS.
    return checks


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--render-url", required=True, type=render_url)
    parser.add_argument("--subnet", default="10.77.0.0/24")
    parser.add_argument("--gateway", default="10.77.0.1")
    parser.add_argument("--h1", default="10.77.0.10")
    parser.add_argument("--h2", default="10.77.0.20")
    parser.add_argument("--dns", action="append", help="Upstream IPv4 resolver; repeat for more")
    parser.add_argument("--no-gui", action="store_true", help="SSH diagnostics only; no XTerm evidence")
    parser.add_argument("--results-dir", type=Path, default=Path(__file__).resolve().parent / "results")
    args = parser.parse_args()
    network = validate_addresses(args.subnet, args.gateway, args.h1, args.h2)
    if os.uname().sysname != "Linux" or os.geteuid() != 0:
        parser.exit(2, "Run inside Ubuntu using scripts/run_task.sh 3 --render-url <deployed URL>\n")
    resolvers = dns_servers(args.dns)
    routes = json.loads(host_command(["ip", "-j", "-4", "route"]))
    for route in routes:
        dest = route.get("dst", "default")
        if dest != "default" and network.overlaps(ipaddress.ip_network(dest, strict=False)):
            raise RuntimeError("Requested subnet overlaps an existing guest route: " + dest)
    baseline_rules = host_command(["iptables-save"])
    if rules_for_subnet(baseline_rules, str(network)):
        raise RuntimeError("Existing rules mention the lab subnet/nat0. Inspect them before starting; nothing flushed.")
    baseline_forward = host_command(["sysctl", "-n", "net.ipv4.ip_forward"]).strip()
    baseline_dns = Path("/etc/resolv.conf").read_bytes()
    from mininet.cli import CLI
    from mininet.log import setLogLevel
    from mininet.net import Mininet
    from mininet.node import Node, OVSBridge
    from mininet.nodelib import NAT
    setLogLevel("info")
    folder = args.results_dir.resolve() / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S_%fZ")
    folder.mkdir(parents=True)
    (folder / "iptables_before.txt").write_text(baseline_rules)
    summary = {"status": "incomplete", "render_url": args.render_url, "dns_servers": resolvers,
               "source_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
    mounts = []
    net = Mininet(controller=None, switch=OVSBridge, ipBase=str(network))
    try:
        with tempfile.TemporaryDirectory(prefix="task3-dns-") as temporary:
            resolver_file = Path(temporary) / "resolv.conf"
            resolver_file.write_text("".join("nameserver " + value + "\n" for value in resolvers) + "options timeout:2 attempts:2\n")
            h, nat = build_topology(net, scoped_nat_class(NAT, Node), network, args.gateway, args.h1, args.h2)
            net.start()
            for host in h:
                mounts.append((host, configure_host_dns(host, resolver_file)))
            live_rules = host_command(["iptables-save"])
            owned_rules = rules_for_subnet(live_rules, str(network))
            (folder / "iptables_during.txt").write_text(live_rules)
            if len(owned_rules) != 4 or len(set(owned_rules)) != 4:
                raise RuntimeError("Expected exactly four distinct Mininet NAT rules; inspect the saved rules.")
            print("NAT attached to S3. Use `validate`, then `xterm h1`.")
            print("In H1 XTerm: lynx " + shlex.quote(args.render_url))
            print("Or: curl --fail --location " + shlex.quote(args.render_url))

            class CloudCLI(CLI):
                def do_validate(self, line):
                    "Record H1 routes, gateway, DNS and HTTPS from its own namespace."
                    summary["checks"] = validate(h[0], h[1], args, folder)
                    required = {k: v for k, v in summary["checks"].items() if k != "internet_icmp"}
                    summary["status"] = "connectivity_checked" if all(required.values()) else "checks_failed"
                    summary["xterm_screenshot"] = "manual capture required"
                    (folder / "summary.json").write_text(json.dumps(summary, indent=2))
                    print(json.dumps(summary, indent=2))

            CloudCLI(net)
            for host, target in mounts:
                capture(host, ["umount", target])
            mounts.clear()
    except (Exception, KeyboardInterrupt) as exc:
        summary["status"] = "interrupted" if isinstance(exc, KeyboardInterrupt) else "failed"
        summary["error"] = str(exc)
        raise
    finally:
        try:
            for host, target in mounts:
                capture(host, ["umount", target])
            net.stop()
        finally:
            remaining = host_command(["iptables-save"])
            (folder / "iptables_after.txt").write_text(remaining)
            summary["cleanup"] = {
                "no_lab_nat_rules_remaining": not rules_for_subnet(remaining, str(network)),
                "ip_forward_restored": host_command(["sysctl", "-n", "net.ipv4.ip_forward"]).strip() == baseline_forward,
                "host_dns_unchanged": Path("/etc/resolv.conf").read_bytes() == baseline_dns,
                "nat_interface_removed": not Path("/sys/class/net/nat0-eth0").exists(),
            }
            if not all(summary["cleanup"].values()):
                summary["status"] = "cleanup_needs_review"
            (folder / "summary.json").write_text(json.dumps(summary, indent=2))
            print("Evidence and cleanup record: " + str(folder))


if __name__ == "__main__":
    try:
        main()
    except (Exception, KeyboardInterrupt) as exc:
        raise SystemExit(str(exc))
