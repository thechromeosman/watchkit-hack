import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch
from contextlib import redirect_stdout
import io

import netlantern as nl

IP = "192.168.4.13"
MAC = "02:00:00:12:34:0d"
TABLE = {IP: MAC}


def reply(ttl=120):
    head = struct.pack("!6H", 0, 0x8400, 1, 1, 0, 0)
    question = b"\x04_ipp\x04_tcp\x05local\0\0\x0c\0\x01"
    data = b"\x05print\xc0\x0c"
    return head + question + b"\xc0\x0c" + struct.pack("!HHIH", 12, 1, ttl, len(data)) + data


class FakeSocket:
    def __init__(self, packets):
        self.packets = list(packets)

    def recvfrom(self, _):
        if not self.packets:
            raise BlockingIOError()
        return self.packets.pop(0)


class Tests(unittest.TestCase):
    def test_linux(self):
        text = f"{IP} 0x1 0x2 {MAC} * wifi0\n10.1.1.5 0x1 0x0 {MAC} * wifi0\n10.1.1.7 0x1 0x2 {MAC} * wifi1"
        self.assertEqual(nl.parse_cache(text, "linux", "wifi0"), TABLE)

    def test_mac(self):
        self.assertEqual(nl.parse_cache(f"? ({IP}) at 2:0:0:12:34:d on en1 ifscope [ethernet]", "darwin", "en1"), TABLE)

    def test_windows(self):
        rows = f"Interface: 192.168.4.2 --- 0x5\n  {IP}  02-00-00-12-34-0D dynamic\nInterface: 10.0.0.1 --- 0x6\n 10.0.0.3 {MAC} dynamic"
        self.assertEqual(nl.parse_cache(rows, "win32", "192.168.4.2"), TABLE)

    def test_scope(self):
        for ip in ["127.0.0.1", "8.8.8.8", "192.0.2.1", "224.0.0.251", "bad"]:
            self.assertIsNone(nl.local_ip(ip))
        for addr in ["ff:ff:ff:ff:ff:ff", "01:00:5e:01:02:03", "00:00:00:00:00:00", "bad"]:
            self.assertIsNone(nl.mac(addr))

    def test_compression_and_bad_input(self):
        data = reply()
        self.assertEqual(nl.mdns_hints(data), {"Printer": 120})
        self.assertEqual(nl.mdns_hints(data[:2]+b"\0\0"+data[4:]), {})
        self.assertEqual(nl.mdns_hints(data[:12]+b"\xc0\x0c"+data[14:]), {})
        for end in range(len(data)):
            self.assertEqual(nl.mdns_hints(data[:end]), {})

    def test_hints_only_for_cached_peer_and_expire(self):
        hints = {}
        sock = FakeSocket([(reply(), ("10.0.0.2", 5353)), (reply(), (IP, 123)), (reply(), (IP, 5353))])
        nl.update_hints(sock, TABLE, hints, 20)
        self.assertEqual(hints, {(IP, MAC, "Printer"): 140})
        nl.update_hints(sock, TABLE, hints, 140)
        self.assertFalse(hints)
        nl.update_hints(FakeSocket([(reply(), (IP, 5353)), (reply(0), (IP, 5353))]), TABLE, hints, 141)
        self.assertFalse(hints)

    def test_web_metadata(self):
        proc = "head\n 0: 0204A8C0:1111 0D04A8C0:0050 01"
        self.assertEqual(nl.linux_web(proc, TABLE), {IP})
        self.assertFalse(nl.linux_web(proc.replace("0050", "01BB"), TABLE))
        self.assertEqual(nl.os_web(f"TCP 192.168.4.2:12345 {IP}:80 ESTABLISHED", TABLE), {IP})
        self.assertEqual(nl.os_web(f"tcp4 0 0 192.168.4.2.12345 {IP}.80 ESTABLISHED", TABLE), {IP})
        self.assertEqual(nl.http_events(Path(__file__).with_name("http.example.ndjson"), TABLE), {IP})

    def test_known_and_escaping(self):
        self.assertEqual(nl.known_devices(Path(__file__).with_name("known.example.json"))[MAC], "Office printer")
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp, "names.json")
            p.write_text(json.dumps({MAC: "\033[2J"}))
            with self.assertRaises(ValueError):
                nl.known_devices(p)

    def test_dedup(self):
        mon = nl.Monitor({})
        def snap(table):
            return mon.snapshot(table, {}, set(), set(), "fake")["new_alerts"]
        self.assertEqual(len(snap(TABLE)), 1)
        self.assertFalse(snap(TABLE))
        snap({})
        self.assertEqual(len(snap(TABLE)), 1)

    def test_demo(self):
        mon, report = nl.demo()
        for width in [40, 120]:
            text = nl.render(report, mon.recent, width, False)
            self.assertIn("! Unlisted", text)
            self.assertNotIn("\033", text)

    def test_mocked_watch(self):
        out = io.StringIO()
        with patch.object(nl.sys, "platform", "linux"), patch.object(nl.socket, "if_nameindex", return_value=[(1, "test0")]), \
             patch.object(nl, "neighbors", return_value=TABLE), patch.object(nl, "possible_http", return_value=set()), redirect_stdout(out):
            self.assertEqual(nl.main(["watch", "--interface", "test0", "--known", str(Path(__file__).with_name("known.example.json")), "--once", "--json"]), 0)
        r = json.loads(out.getvalue())
        self.assertEqual(r["devices"][0]["name"], "Office printer")
        self.assertEqual(r["new_alerts"], [])


if __name__ == "__main__":
    unittest.main()
