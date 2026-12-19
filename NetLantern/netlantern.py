#!/usr/bin/env python3
"""NetLantern • Passive, local IPv4 neighbor review. Python 3.10+."""
from __future__ import annotations

import argparse
from collections import deque
from datetime import datetime
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import socket
import struct
import subprocess
import sys
import time

MAC = re.compile(r"(?:[0-9a-fA-F]{1,2}[:-]){5}[0-9a-fA-F]{1,2}")
SERVICE = {"_ipp": "Printer", "_ipps": "Printer", "_printer": "Printer",
           "_airplay": "Media receiver", "_raop": "Speaker", "_googlecast": "Cast receiver",
           "_hap": "Smart home", "_matter": "Smart home", "_smb": "File sharing",
           "_scanner": "Scanner", "_daap": "Media library", "_workstation": "Computer"}


def local_ip(value):
    """Accept only RFC 1918 or IPv4 link-local addresses."""
    try:
        ip = ipaddress.IPv4Address(value)
    except ValueError:
        return None
    a, b = ip.packed[:2]
    if a == 10 or (a == 172 and 16 <= b <= 31) or (a, b) in ((192, 168), (169, 254)):
        return str(ip)
    return None


def mac(value):
    if not MAC.fullmatch(value):
        return None
    parts = [int(s, 16) for s in re.split("[:-]", value)]
    if not any(parts) or parts[0] & 1:
        return None
    return ":".join(f"{p:02x}" for p in parts)


def known_devices(filename):
    if not filename:
        return {}
    with open(filename, encoding="utf8") as src:
        data = json.load(src)
    if not isinstance(data, dict):
        raise ValueError("Known devices must be a JSON object.")
    result = {}
    for key, label in data.items():
        addr = mac(key)
        if not addr or not isinstance(label, str) or not re.fullmatch(r"[ -~]{1,36}", label):
            raise ValueError("Expected a unicast MAC and a printable ASCII name of 1 to 36 characters.")
        if addr in result:
            raise ValueError("Duplicate normalized MAC in known devices.")
        result[addr] = label
    return result


def parse_cache(text, platform, interface):
    table = {}
    active = False
    for row in text.splitlines():
        fields = row.split()
        if platform == "linux" and len(fields) == 6 and fields[-1] == interface:
            if not re.fullmatch(r"0x[\da-fA-F]+", fields[2]) or not int(fields[2], 16) & 2:
                continue
            ip, addr = fields[0], fields[3]
        elif platform == "darwin" and len(fields) >= 6 and fields[4:6] == ["on", interface]:
            ip, addr = fields[1].strip("()"), fields[3]
        elif platform == "win32":
            if "---" in row:
                active = interface in fields
                continue
            if not active or len(fields) < 3:
                continue
            ip, addr = fields[:2]
        else:
            continue
        if local_ip(ip) and mac(addr):
            table[ip] = mac(addr)
    return table


def command(*args):
    return subprocess.run(args, check=True, capture_output=True, timeout=4,
                          encoding="utf8", errors="replace").stdout


def neighbors(interface):
    if sys.platform == "linux":
        text = Path("/proc/net/arp").read_text()
    elif sys.platform == "darwin":
        text = command("arp", "-an")
    elif sys.platform == "win32":
        text = command("arp", "-a")
    else:
        raise ValueError("Live mode supports Linux, macOS and Windows.")
    return parse_cache(text, sys.platform, interface)


def linux_web(text, table):
    """Port metadata only. An established socket on port 80 is not proof of HTTP."""
    peers = set()
    for line in text.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 4 or fields[3] != "01":
            continue
        try:
            remote, port = fields[2].split(":")
            peer = socket.inet_ntoa(bytes.fromhex(remote)[::-1])
            if peer in table and "0050" in (port, fields[1].split(":")[1]):
                peers.add(peer)
        except (IndexError, ValueError, OSError):
            continue
    return peers


def os_web(text, table):
    peers = set()
    for row in text.splitlines():
        fields = row.split()
        if not fields or fields[0].lower() not in ("tcp", "tcp4") or "ESTABLISHED" not in fields:
            continue
        endpoints = re.findall(r"(?<![.:\d])(\d+\.\d+\.\d+\.\d+)[:.](\d+)(?=\s|$)", row)
        if len(endpoints) == 2 and endpoints[1][0] in table and "80" in (endpoints[0][1], endpoints[1][1]):
            peers.add(endpoints[1][0])
    return peers


def possible_http(table):
    if sys.platform == "linux":
        return linux_web(Path("/proc/net/tcp").read_text(), table)
    return os_web(command("netstat", "-an", "-p", "tcp"), table)


def http_events(filename, table):
    """Read the last 64 KiB of a local application's scheme-only event stream."""
    if not filename:
        return set()
    seen = set()
    with open(filename, "rb") as f:
        size = f.seek(0, 2)
        f.seek(max(0, size - 65536))
        if size > 65536:
            f.readline(65536)
        for row in f.read(65536).splitlines():
            try:
                entry = json.loads(row)
            except (ValueError, RecursionError):
                continue
            if (isinstance(entry, dict) and entry.get("scheme") == "http"
                    and isinstance(entry.get("peer"), str) and entry["peer"] in table):
                seen.add(entry["peer"])
    return seen


def dns_name(msg, offset):
    """Bound DNS compression jumps, total label length and pointer cycles."""
    labels, seen = [], set()
    resume = None
    length = 0
    for _ in range(128):
        if offset >= len(msg) or offset in seen:
            break
        seen.add(offset)
        n = msg[offset]
        offset += 1
        if n == 0:
            return labels, offset if resume is None else resume
        if n & 192 == 192:
            if offset >= len(msg):
                break
            if resume is None:
                resume = offset + 1
            offset = ((n & 63) << 8) | msg[offset]
            continue
        length += n + 1
        if n > 63 or length > 254 or offset + n > len(msg):
            break
        labels.append(msg[offset:offset+n].lower())
        offset += n
    raise ValueError("Invalid DNS name")


def mdns_hints(msg):
    """Use PTR/SRV owner labels only. Never retain names, TXT data or device IDs."""
    hints = {}
    try:
        _, flags, qd, an, ns, ar = struct.unpack_from("!6H", msg)
        if flags & 0xFA0F != 0x8000 or qd + an + ns + ar > 256:
            return {}
        pos = 12
        for _ in range(qd):
            _, pos = dns_name(msg, pos)
            pos += 4
        for _ in range(an + ns + ar):
            labels, pos = dns_name(msg, pos)
            typ, cls, ttl, size = struct.unpack_from("!HHIH", msg, pos)
            pos += 10 + size
            if pos > len(msg):
                return {}
            if (typ in (12, 33) and cls & 32767 == 1 and len(labels) >= 3
                    and labels[-2] in (b"_tcp", b"_udp") and labels[-1] == b"local"):
                hint = SERVICE.get(labels[-3].decode("ascii", "strict"))
                if hint:
                    hints[hint] = min(ttl, 300)
    except (ValueError, struct.error):
        return {}
    return hints


def listener(address):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if sys.platform == "linux":
            sock.setsockopt(socket.IPPROTO_IP, 49, 0)  # IP_MULTICAST_ALL
        sock.bind(("", 5353))
        group = socket.inet_aton("224.0.0.251") + socket.inet_aton(address)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, group)
        sock.setblocking(False)
        return sock
    except OSError:
        sock.close()
        raise


def update_hints(sock, table, hints, now):
    for key in list(hints):
        if hints[key] <= now or table.get(key[0]) != key[1]:
            del hints[key]
    if sock is None:
        return
    for _ in range(128):
        try:
            data, (peer, port) = sock.recvfrom(9001)
        except BlockingIOError:
            break
        if port == 5353 and peer in table and len(data) <= 9000:
            for label, ttl in mdns_hints(data).items():
                key = (peer, table[peer], label)
                if ttl:
                    hints[key] = now + ttl
                else:
                    hints.pop(key, None)


class Monitor:
    def __init__(self, known):
        self.known = known
        self.previous = set()
        self.recent = deque(maxlen=6)

    def snapshot(self, table, hints, possible, confirmed, source):
        devices, alerts, current = [], [], set()
        stamp = datetime.now().astimezone().isoformat(timespec="seconds")
        for ip in sorted(table, key=ipaddress.IPv4Address):
            addr = table[ip]
            label = self.known.get(addr)
            classes = sorted({c for host, a, c in hints if (host, a) == (ip, addr)})
            web = "HTTP event" if ip in confirmed else "TCP 80?" if ip in possible else "-"
            devices.append(dict(ip=ip, mac=addr, name=label, hints=classes, web=web))
            for reason, active in (("Unlisted MAC", not label), (web, web != "-")):
                if active:
                    key = (addr, reason)
                    if key not in self.previous and key not in current:
                        msg = f"{reason}   {ip}   {addr}"
                        alerts.append(msg)
                        self.recent.appendleft(stamp[11:19] + "   " + msg)
                    current.add(key)
        self.previous = current
        return dict(time=stamp, source=source, devices=devices, new_alerts=alerts)


def demo():
    addresses = {f"192.168.4.{i}": f"02:00:00:12:34:{i:02x}" for i in (1, 7, 13, 26, 31)}
    known = {addresses[f"192.168.4.{i}"]: label for i, label in
             [(1, "Gateway"), (7, "Studio speaker"), (13, "Office printer"), (26, "Living room")]}
    hints = {(ip, addresses[ip], label): 1 for ip, label in
             [("192.168.4.7", "Speaker"), ("192.168.4.13", "Printer"), ("192.168.4.26", "Cast receiver")]}
    monitor = Monitor(known)
    report = monitor.snapshot(addresses, hints, {"192.168.4.1"}, {"192.168.4.13"}, "DEMO / synthetic")
    return monitor, report


def render(report, recent, width, color):
    def tone(code, text):
        return f"\033[{code}m{text}\033[0m" if color else text

    devices = report["devices"]
    unlisted = sum(not item["name"] for item in devices)
    events = sum(item["web"] != "-" for item in devices)
    line = tone("90", "-" * min(98, width))
    rows = [tone("1;36", "NETLANTERN") + "    " + report["source"] + "    " + report["time"][11:19],
            line, f'{len(devices)} neighbors    {unlisted} unlisted    {events} web signals', ""]
    if width >= 84:
        rows.append(tone("90", f"{'DEVICE':20} {'ADDRESS':16} {'MAC':19} {'SERVICE HINT':16} WEB"))
    for item in devices:
        label = item["name"] or "! Unlisted"
        hint = ", ".join(item["hints"]) or "-"
        web = item["web"]
        name = tone("32" if item["name"] else "1;33", f"{label[:19]:20}")
        flag = tone("1;33" if web != "-" else "90", web)
        if width >= 84:
            rows.append(f'{name} {item["ip"]:16} {item["mac"]:19} {hint[:15]:16} {flag}')
        else:
            rows += [f'{name} {item["ip"]}', f'  {item["mac"]}  {hint}  {flag}']
    if not devices:
        rows.append("No eligible cached IPv4 neighbors on this interface.")
    rows.extend(["", line, tone("1;36", "RECENT ALERTS")])
    rows.extend(list(recent) or ["No changes observed."])
    rows += ["", "TCP 80? = possible HTTP. HTTP event = local app log.",
             "An unlisted address needs review. It does not prove intrusion."]
    return "\n".join(rows)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("mode", choices=("demo", "watch"))
    ap.add_argument("--interface", help="Linux/macOS interface name, or Windows adapter IPv4")
    ap.add_argument("--known", type=Path, help="JSON mapping of trusted MAC addresses to names")
    ap.add_argument("--mdns", type=local_ip_arg, metavar="LOCAL_IPV4", help="Listen for service hints on this adapter")
    ap.add_argument("--http-events", type=Path, help="Local scheme-only NDJSON event file")
    ap.add_argument("--once", action="store_true", help="One snapshot")
    ap.add_argument("--json", action="store_true", help="Line-delimited snapshots, without terminal codes")
    ap.add_argument("--interval", type=int, default=3, choices=range(1, 61), metavar="1..60")
    args = ap.parse_args(argv)
    tty = sys.stdout.isatty() and not args.json
    color = tty and "NO_COLOR" not in os.environ and (sys.platform != "win32" or "WT_SESSION" in os.environ)
    sock = None
    try:
        if args.mode == "demo":
            monitor, report = demo()
        else:
            interface = args.interface or ""
            if sys.platform == "win32":
                if not local_ip(interface) or (args.mdns and args.mdns != interface):
                    ap.error("Select one private adapter IPv4 for --interface and --mdns.")
            elif (not re.fullmatch(r"[a-zA-Z0-9._:-]{1,63}", interface)
                  or interface not in dict(socket.if_nameindex()).values()):
                ap.error("Specify an existing adapter with --interface.")
            monitor = Monitor(known_devices(args.known))
            hints = {}
            if args.mdns:
                sock = listener(args.mdns)
                if args.once:
                    time.sleep(args.interval)
        while True:
            if args.mode == "watch":
                table = neighbors(interface)
                update_hints(sock, table, hints, time.monotonic())
                source = interface + (" / mDNS on" if sock else " / cache only")
                report = monitor.snapshot(table, hints, possible_http(table),
                                          http_events(args.http_events, table), source)
            if args.json:
                print(json.dumps(report), flush=True)
            else:
                clear = "\033[2J\033[H" if tty and not args.once and args.mode == "watch" and (sys.platform != "win32" or color) else ""
                print(clear + render(report, monitor.recent, shutil.get_terminal_size().columns, color), flush=True)
            if args.mode == "demo" or args.once:
                return 0
            time.sleep(args.interval)
    except KeyboardInterrupt:
        return 0
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"NetLantern: {exc}", file=sys.stderr)
        return 2
    finally:
        if sock:
            sock.close()


def local_ip_arg(value):
    if not local_ip(value):
        raise argparse.ArgumentTypeError("Expected a private IPv4 address on the selected adapter.")
    return value


if __name__ == "__main__":
    sys.exit(main())
