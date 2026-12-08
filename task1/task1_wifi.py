#!/usr/bin/env python3
"""Task 1: two WPA2 APs, a mobile UDP client, and a stationary UDP server.

Run on the Ubuntu lab VM with sudo. At the CLI, `experiment` records the
120-second test; `move` starts only mobility for manual XTerm measurements.
Imports are deferred so --help and local unit tests also work without Mininet.
"""

import argparse
import csv
from datetime import datetime, timezone
import getpass
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import subprocess
import tempfile
import time


PORT = 5655
DURATION = 120
BANDWIDTH = "10000000"  # Exact decimal 10 Mbps; iPerf 2.2 interprets uppercase M as 2**20.
STA_IP = "192.168.10.10"
UDP_IP = "192.168.10.20"
AP1_MAC = "02:00:00:00:01:01"
AP2_MAC = "02:00:00:00:01:02"
START = "25,45,0"
END = "65,45,0"
SERVER_COMMAND = ["iperf", "-s", "-u", "-p", str(PORT), "-i", "1"]
CLIENT_COMMAND = ["iperf", "-c", UDP_IP, "-u", "-p", str(PORT),
                  "-b", BANDWIDTH, "-t", str(DURATION), "-i", "1"]


def receiver_statistics(text):
    """Select the full iPerf 2 UDP receiver report, never a 1-second interval."""
    pattern = re.compile(
        r"\[\s*\d+\]\s+([\d.]+)\s*-\s*([\d.]+)\s+sec\s+"
        r"[\d.]+\s+\w*Bytes\s+([\d.]+)\s+([KMG]?)bits/sec\s+"
        r"([\d.]+)\s+ms\s+(\d+)\s*/\s*(\d+)\s+\(([\d.]+)%\)")
    reports = []
    for match in pattern.finditer(text):
        start, end, rate, unit, jitter, lost, total, loss = match.groups()
        duration = float(end) - float(start)
        if float(start) <= 0.1 and duration >= DURATION - 1:
            reports.append({"receiver_interval_seconds": duration,
                            "bandwidth_mbps": float(rate) * {"": 1e-6, "K": 1e-3, "M": 1, "G": 1000}[unit],
                            "jitter_ms": float(jitter), "lost_datagrams": int(lost),
                            "total_datagrams": int(total), "loss_percent": float(loss)})
    return max(reports, key=lambda item: item["receiver_interval_seconds"]) if reports else None


def export_runtime_tables(net, folder):
    """Read live radio attributes and kernel IP/MAC values, without secrets."""
    folder.mkdir(parents=True, exist_ok=True)
    rows = []
    for name in ("ap1", "ap2", "sta1", "udp"):
        node = net[name]
        radio = next(iter(node.wintfs.values()))
        raw, code = capture(node, ["ip", "-j", "addr", "show", "dev", radio.name])
        if code:
            raise RuntimeError("Cannot read live radio address for " + name)
        data = json.loads(raw)[0]
        addresses = [item["local"] + "/" + str(item["prefixlen"])
                     for item in data.get("addr_info", []) if item["family"] == "inet"]
        is_ap = name.startswith("ap")
        rows.append({"Name": name.upper(), "MAC": data["address"],
                     "IP Address": "N/A" if is_ap else ", ".join(addresses),
                     "Coordinates": ",".join(str(v) for v in node.position),
                     "SSID": radio.ssid if is_ap else "N/A",
                     "Password": "student ID (interactive; redacted)",
                     "Model": node.params.get("model", "N/A"),
                     "Effective range m": float(radio.range), "Requested range m": 30,
                     "Channel": radio.channel if is_ap else "N/A"})
        (folder / (name + "_iw_info.txt")).write_text(capture(node, ["iw", "dev", radio.name, "info"])[0])
    with (folder / "table1.csv").open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    mobility = {"Name": "STA1", "Start Location": START, "End Location": END,
                "Start Time s": 10, "End Time s": 20, "min_v": 1, "max_v": 5,
                "Prescribed mean speed m/s": 4}
    with (folder / "table2.csv").open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(mobility))
        writer.writeheader()
        writer.writerow(mobility)
    record = {"captured_utc": datetime.now(timezone.utc).isoformat(),
              "source_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              "table1_runtime_observations": rows, "table2_configured_schedule": mobility,
              "functional_validation": "pending; see the separate experiment summary"}
    (folder / "configuration.json").write_text(json.dumps(record, indent=2))
    print("Live configuration recorded in " + str(folder))
    for row in rows:
        print("{}: effective range {} m (requested 30 m), MAC {}".format(
            row["Name"], row["Effective range m"], row["MAC"]))
    return record


def validate_password(value):
    # Upstream writes hostapd/wpa_supplicant configuration through a shell.
    # Student IDs use this restricted alphabet, avoiding config/shell quoting.
    if not re.fullmatch(r"[A-Za-z0-9_-]{8,63}", value):
        raise ValueError("Use the student ID (8–63 letters/digits/_/-). If your "
                         "ID is shorter, obtain the module's WPA2 convention; "
                         "do not silently pad or replace it.")
    return value


def capture(node, command, timeout=10):
    """Use a separate namespace process; never share the CLI's command pipe."""
    process = node.popen(command, stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, universal_newlines=True)
    try:
        output, _ = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        process.kill()
        output, _ = process.communicate()
        return output + "\nCOMMAND TIMED OUT\n", 124
    return output, process.returncode


def link_state(node):
    return capture(node, ["iw", "dev", node.name + "-wlan0", "link"])


def connected_to(output, bssid):
    match = re.search(r"^Connected to ([0-9a-f:]{17})\b", output,
                      flags=re.IGNORECASE | re.MULTILINE)
    return bool(match and match.group(1).lower() == bssid.lower())


def wait_for_associations(sta1, udp, timeout=20):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        sta_text, sta_rc = link_state(sta1)
        udp_text, udp_rc = link_state(udp)
        if (sta_rc == udp_rc == 0 and connected_to(sta_text, AP1_MAC)
                and connected_to(udp_text, AP2_MAC)):
            return
        time.sleep(0.5)
    raise RuntimeError("Initial kernel association failed: STA1 must be on "
                       "AP1 and UDP on AP2. Inspect `iw ... link` and WPA2.")


def prepare_initial_associations(net, sta1, udp, folder):
    """Align WPA2's kernel association with the designed initial geometry.

    hwsim can initially select either AP with the shared SSID. Remove stale
    hostapd station entries on the other AP so Linux does not locally forward
    traffic to an association the station has already left.
    """
    transcript = []
    for station, target in ((sta1, net['ap1']), (udp, net['ap2'])):
        bssid = next(iter(target.wintfs.values())).mac
        deadline = time.monotonic() + 20
        while True:
            output, code = link_state(station)
            if code == 0 and connected_to(output, bssid):
                break
            out, rc = capture(station, ['wpa_cli', '-i', station.name + '-wlan0', 'roam', bssid])
            transcript.append(station.name + ' roam ' + bssid + ': ' + out)
            if time.monotonic() >= deadline:
                raise RuntimeError('WPA2 initial association did not reach ' + target.name)
            time.sleep(0.5)
        for other in net.aps:
            if other is target:
                continue
            radio = next(iter(other.wintfs.values()))
            out, rc = capture(other, ['hostapd_cli', '-i', radio.name, 'deauthenticate', station.MAC()])
            if rc or 'OK' not in out:
                raise RuntimeError('Could not clear stale association on ' + other.name)
            transcript.append(other.name + ' stale-station cleanup: ' + out)
        transcript.append(station.name + ': ' + link_state(station)[0])
    (folder / 'initial_association_setup.txt').write_text('\n'.join(transcript))
    wait_for_associations(sta1, udp)


def refresh_graph(net, sta1):
    if net.draw:
        import matplotlib.pyplot as plt
        sta1.update_graph()
        plt.pause(0.001)


def reconcile_driver_association(net, station):
    """Apply the emulated strongest eligible signal to the real WPA2 driver.

    mac80211_hwsim exposes both equal-SSID APs to wpa_supplicant even when the
    emulation's geometry says an AP is out of range. Merely updating associatedTo
    does not guarantee a kernel roam. Record these explicit control operations.
    """
    radio = next(iter(station.wintfs.values()))
    candidates = []
    for ap in net.aps:
        ap_radio = next(iter(ap.wintfs.values()))
        distance = station.get_distance_to(ap)
        if distance <= float(ap_radio.range):
            candidates.append((radio.get_rssi(ap_radio, distance), ap, ap_radio))
    if not candidates:
        return 'No AP is inside the configured range.\n'
    _, target, target_radio = max(candidates, key=lambda item: item[0])
    output, rc = link_state(station)
    if rc != 0:
        raise RuntimeError('Cannot inspect kernel association during movement')
    if not connected_to(output, target_radio.mac):
        response, code = capture(station, ['wpa_cli', '-i', radio.name, 'roam', target_radio.mac])
        return '{} SSF driver roam to {} ({}): {}\n'.format(station.name, target.name, code, response.strip())
    if getattr(station, '_driver_confirmed_ap', None) != target.name:
        for other in net.aps:
            if other is not target:
                other_radio = next(iter(other.wintfs.values()))
                capture(other, ['hostapd_cli', '-i', other_radio.name, 'deauthenticate', station.MAC()])
        station._driver_confirmed_ap = target.name
        return station.name + ' kernel confirmed ' + target.name + '; stale entries cleared.\n'
    return ''


def ping_pair(sta1, udp, folder, label):
    passed = True
    for src, address in ((sta1, UDP_IP), (udp, STA_IP)):
        command = ["ping", "-n", "-c", "5", "-W", "2", address]
        output, code = capture(src, command, timeout=15)
        (folder / (label + "_" + src.name + "_ping.txt")).write_text(
            "$ " + " ".join(command) + "\n" + output, encoding="utf-8")
        loss = re.search(r"(\d+(?:\.\d+)?)% packet loss", output)
        passed = passed and code == 0 and bool(loss) and float(loss[1]) == 0
        print(output, end="", flush=True)
    return passed


def configure_network(net, password, wired_link, gui):
    """Parameters correspond to Tables 1 and 2 in the supplied plan."""
    station_params = dict(encrypt="wpa2", passwd=password, range=30)
    sta1 = net.addStation("sta1", ip=STA_IP + "/24",
                          mac="02:00:00:00:01:03", position=START,
                          min_v=1, max_v=5, **station_params)
    udp = net.addStation("udp", ip=UDP_IP + "/24",
                         mac="02:00:00:00:01:04", position="75,45,0",
                         **station_params)
    ap_params = dict(ssid="CampusWiFi", mode="g", model="DI524", range=30,
                     encrypt="wpa2", passwd=password, failMode="standalone")
    ap1 = net.addAccessPoint("ap1", mac=AP1_MAC, channel="1",
                             position="20,40,0", **ap_params)
    ap2 = net.addAccessPoint("ap2", mac=AP2_MAC, channel="11",
                             position="70,40,0", **ap_params)
    net.setPropagationModel(model="logDistance", exp=4)
    net.configureNodes()
    net.addLink(ap1, ap2, cls=wired_link)
    if gui:
        net.plotGraph(min_x=0, min_y=0, max_x=110, max_y=85)
    net.build()
    ap1.start([])
    ap2.start([])
    return sta1, udp


def start_movement(net, sta1):
    """Defer the native tracked-mobility clock until the operator is ready.

    check_if_mob is the Mininet-WiFi build hook; it is explicitly checked at
    startup because this deferred-start mechanism depends on its availability.
    min_v/max_v describe allowed bounds; endpoints/times impose 4 m/s here.
    """
    draw = net.draw
    try:
        # The native scheduler must not construct or update Tk from its thread.
        # Foreground experiment/move loops refresh the already-created plot.
        net.draw = False
        net.startMobility(time=0, ac_method="ssf", mob_rep=1, reverse=False,
                          min_v=1, max_v=5)
        net.mobility(sta1, "start", time=10, position=START)
        net.mobility(sta1, "stop", time=20, position=END)
        net.stopMobility(time=21)
        net.check_if_mob()
    finally:
        net.draw = draw
    # Native tracked mobility starts its clock after constructing the plot.
    # Wait for its start signal instead of dating evidence from process launch.
    deadline = time.monotonic() + 15
    while not net.mob_object or not net.mob_object.mobStarted:
        if time.monotonic() > deadline:
            raise RuntimeError("Native mobility clock did not start within 15 seconds.")
        time.sleep(0.01)
    return time.monotonic()


def stop_process(process):
    if process is None or process.poll() is not None:
        return
    process.send_signal(signal.SIGINT)
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)


def run_experiment(net, sta1, udp, folder):
    """Keep raw observations; never invent throughput or equate TX with RX."""
    folder.mkdir(parents=True, exist_ok=False)
    summary = {
        "started_utc": datetime.now(timezone.utc).isoformat(),
        "status": "incomplete", "port": PORT, "duration_seconds": DURATION,
        "offered_bandwidth": BANDWIDTH, "server_command": SERVER_COMMAND,
        "client_command": CLIENT_COMMAND, "checks": {},
        "source_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
    }
    checks = summary["checks"]
    server = client = None
    try:
        export_runtime_tables(net, folder / "configuration")
        wait_for_associations(sta1, udp)
        for node in (sta1, udp):
            output, _ = link_state(node)
            (folder / ("before_" + node.name + "_link.txt")).write_text(output)
        checks["initial_associations"] = True
        checks["before_bidirectional_ping"] = ping_pair(sta1, udp, folder, "before")
        if not checks["before_bidirectional_ping"]:
            raise RuntimeError("Pre-test ping has loss; fix connectivity first.")

        print("\nUDP server: " + " ".join(SERVER_COMMAND), flush=True)
        print("STA1 client: " + " ".join(CLIENT_COMMAND), flush=True)
        sockets, rc = capture(udp, ["ss", "-H", "-lun"])
        if rc != 0 or re.search(r":5655\s", sockets):
            raise RuntimeError("Cannot confirm UDP port 5655 is free. Stop any manual "
                               "server in UDP before using `experiment`.")
        with (folder / "udp_5655_server.txt").open("w") as server_log, \
                (folder / "udp_5655_client.txt").open("w") as client_log, \
                (folder / "association_timeline.txt").open("w") as timeline:
            try:
                server = udp.popen(SERVER_COMMAND, stdout=server_log,
                                   stderr=subprocess.STDOUT)
                deadline = time.monotonic() + 5
                while True:
                    sockets, rc = capture(udp, ["ss", "-H", "-lun"])
                    if server.poll() is not None:
                        raise RuntimeError("iPerf server exited; inspect its log.")
                    if rc == 0 and re.search(r":5655\s", sockets):
                        break
                    if time.monotonic() >= deadline:
                        raise RuntimeError("UDP port 5655 did not become ready.")
                    time.sleep(0.1)
                start = time.monotonic()
                client = sta1.popen(CLIENT_COMMAND, stdout=client_log,
                                    stderr=subprocess.STDOUT)
                experiment_start = start_movement(net, sta1)
                summary["mobility_start_observed_after_client_seconds"] = experiment_start - start
                summary["clock_note"] = "Experiment zero observes the native tracked-mobility start flag; sampling uncertainty applies."
                print("Experiment clock started. Movement: t=10–20 s. Capture the GUI now.", flush=True)
                next_progress = 0
                while client.poll() is None:
                    refresh_graph(net, sta1)
                    driver_event = reconcile_driver_association(net, sta1)
                    if driver_event:
                        timeline.write('experiment_t={:.3f}s '.format(time.monotonic() - experiment_start) + driver_event)
                        print(driver_event, end='', flush=True)
                    elapsed = time.monotonic() - start
                    if elapsed > DURATION + 20:
                        raise RuntimeError("iPerf exceeded its completion deadline.")
                    if server.poll() is not None:
                        raise RuntimeError("UDP server exited during the transfer.")
                    output, rc = link_state(sta1)
                    timeline.write("\nexperiment_t={:.3f}s client_elapsed={:.3f}s position={} iw_exit={}\n{}".format(
                        time.monotonic() - experiment_start, elapsed, sta1.position, rc, output))
                    timeline.flush()
                    if elapsed >= next_progress:
                        print("t={:6.1f}s position={} {}".format(
                            elapsed, sta1.position, output.splitlines()[0]
                            if output else "No iw output"), flush=True)
                        next_progress += 5
                    time.sleep(0.5)
                elapsed = time.monotonic() - start
                checks["client_exit_zero"] = client.returncode == 0
                checks["client_ran_120_seconds"] = elapsed >= DURATION - 1
                summary["observed_client_elapsed_seconds"] = round(elapsed, 3)
                time.sleep(2)  # Allow the receiver's final report to be written.
            finally:
                stop_process(client)
                stop_process(server)

        output, rc = link_state(sta1)
        (folder / "after_sta1_link.txt").write_text(output)
        checks["final_sta1_on_ap2"] = rc == 0 and connected_to(output, AP2_MAC)
        output, rc = link_state(udp)
        (folder / "after_udp_link.txt").write_text(output)
        checks["final_udp_on_ap2"] = rc == 0 and connected_to(output, AP2_MAC)
        checks["final_position"] = len(sta1.position) == 3 and all(
            abs(float(actual) - expected) < 0.2
            for actual, expected in zip(sta1.position, (65, 45, 0)))
        checks["after_bidirectional_ping"] = ping_pair(sta1, udp, folder, "after")
        stats = receiver_statistics((folder / "udp_5655_server.txt").read_text())
        summary["receiver_statistics"] = stats
        checks["full_receiver_report_parsed"] = stats is not None
        if stats:
            (folder / "interpretation.txt").write_text(
                "Receiver measured {bandwidth_mbps:.3f} Mbps against the offered 10 Mbps, "
                "with {jitter_ms:.3f} ms jitter and {lost_datagrams}/{total_datagrams} "
                "lost datagrams ({loss_percent:.3f}%). Compare interval loss with the "
                "association timeline before attributing it to handover. VM scheduling "
                "and the emulated radio model also affect results.\n".format(**stats))
        summary["status"] = ("checks_passed_review_receiver_statistics"
                             if all(checks.values()) else "checks_failed")
        summary["udp_statistics_review"] = (
            "Read the final receiver interval, bandwidth, jitter, lost/total "
            "datagrams and loss percentage from udp_5655_server.txt. "
            "These automated checks do not validate those statistics.")
        print("\n" + json.dumps(summary, indent=2), flush=True)
    except BaseException as exc:
        summary["status"] = "interrupted" if isinstance(exc, KeyboardInterrupt) else "failed"
        summary["error"] = type(exc).__name__ + ": " + str(exc)
        raise
    finally:
        (folder / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
        print("Evidence directory: " + str(folder), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--no-gui", action="store_true", help="Headless troubleshooting only")
    parser.add_argument("--results-dir", type=Path,
                        default=Path(__file__).resolve().parent / "results")
    args = parser.parse_args()
    if platform.system() != "Linux":
        parser.exit(2, "Mininet-WiFi requires the Ubuntu/Linux lab environment. "
                       "This script cannot emulate wireless networks on macOS.\n")
    if os.geteuid() != 0:
        parser.exit(2, "Run with sudo python3 task1_wifi.py\n")
    missing = [name for name in ("iperf", "iw", "ss", "ping", "ovs-vsctl", "hostapd",
                                "wpa_supplicant", "ip", "tc") if not shutil.which(name)]
    if missing:
        parser.exit(2, "Missing commands: " + ", ".join(missing) + "\nRun check_environment.py.\n")
    version = subprocess.run(["iperf", "--version"], stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, universal_newlines=True, timeout=10)
    if not re.search(r"iperf version 2\.", version.stdout, re.IGNORECASE):
        parser.exit(2, "iPerf 2 is required; iperf3 is not a replacement.\n")
    if not args.no_gui and not os.environ.get("DISPLAY"):
        parser.exit(2, "No DISPLAY. Use the Ubuntu desktop terminal, or --no-gui for diagnosis.\n")
    from mininet.link import TCLink
    from mininet.log import setLogLevel
    from mn_wifi.cli import CLI
    from mn_wifi.net import Mininet_wifi
    from mn_wifi.node import OVSKernelAP

    if not hasattr(Mininet_wifi, "check_if_mob"):
        parser.exit(2, "This Mininet-WiFi version lacks check_if_mob, required "
                       "for deferred mobility. Record its version before adapting the script.\n")
    password = validate_password(getpass.getpass("Student ID for WPA2 (hidden): "))
    results = args.results_dir.expanduser().resolve()
    results.mkdir(parents=True, exist_ok=True)
    original_directory = Path.cwd()
    old_umask = os.umask(0o077)
    setLogLevel("info")
    try:
        # Upstream generates WPA configuration in cwd. Keep it out of the project.
        with tempfile.TemporaryDirectory(prefix="task1-wifi-") as runtime:
            os.chdir(runtime)
            net = Mininet_wifi(controller=None, accessPoint=OVSKernelAP, ac_method="ssf")
            try:
                sta1, udp = configure_network(net, password, TCLink, not args.no_gui)
                session = results / datetime.now(timezone.utc).strftime("configuration_%Y%m%dT%H%M%S_%fZ")
                export_runtime_tables(net, session)
                prepare_initial_associations(net, sta1, udp, session)
                print("\nNetwork ready; STA1 is stationary until `experiment` or `move`.\n"
                      "Capture initial GUI/association evidence, then choose one command.\n"
                      "`experiment`: full automatic capture (~135 s including checks).\n"
                      "`move`: mobility only, after starting manual XTerm UDP commands.\n"
                      "`exit`: clean up. Restart the script for a new movement trial.\n")

                class CourseworkCLI(CLI):
                    movement_used = False

                    def do_tables(self, line):
                        "Export live configuration tables without exposing the password."
                        export_runtime_tables(net, session)

                    def do_experiment(self, line):
                        "Run the assigned UDP test and save real measurements."
                        if line.strip() or self.movement_used:
                            print("Use `experiment` without arguments on a fresh topology.")
                            return
                        self.movement_used = True
                        folder = results / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S_%fZ")
                        try:
                            run_experiment(net, sta1, udp, folder)
                        except (RuntimeError, OSError, KeyboardInterrupt) as exc:
                            print("Experiment incomplete: {}. Restart for another trial.".format(exc))

                    def do_move(self, line):
                        "Start the 10–20 s movement timeline for manual UDP testing."
                        if line.strip() or self.movement_used:
                            print("Use `move` without arguments on a fresh topology.")
                            return
                        try:
                            wait_for_associations(sta1, udp)
                        except RuntimeError as exc:
                            print(str(exc))
                            return
                        self.movement_used = True
                        started = start_movement(net, sta1)
                        print("Mobility clock started: movement at 10 s, arrival at 20 s.")
                        while time.monotonic() - started < 21:
                            refresh_graph(net, sta1)
                            event = reconcile_driver_association(net, sta1)
                            if event:
                                print(event, end='', flush=True)
                            time.sleep(0.1)
                        print('Movement timeline complete; inspect actual association with iw.')

                CourseworkCLI(net)
            finally:
                net.stop()
                os.chdir(original_directory)
    finally:
        os.chdir(original_directory)
        os.umask(old_umask)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nStopped by operator.")
    except (RuntimeError, ValueError, ImportError, OSError) as error:
        raise SystemExit(str(error))
