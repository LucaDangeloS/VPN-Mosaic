import json
import struct
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "helpers"))

import chain  # noqa: E402


def query(name="intranet.example.loc", ident=0x1234):
    labels = b"".join(bytes([len(part)]) + part.encode() for part in name.split("."))
    return struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 0) + labels + b"\0" + struct.pack("!HH", 1, 1)


def reply(request, code, address=None):
    flags = 0x8180 | code
    answer = b""
    if address:
        answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + bytes(map(int, address.split(".")))
    return request[:2] + struct.pack("!HHHHH", flags, 1, 1 if address else 0, 0, 0) + request[12:] + answer


class ChainTest(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        root = Path(self.folder.name)
        self.sessions, self.runtime = root / "sessions", root / "run"
        self.sessions.mkdir()
        self.runtime.mkdir()
        (self.sessions / "system-dns.txt").write_text("192.0.2.53\n192.0.2.54\n")
        (self.sessions / "dns-chain.json").write_text(json.dumps({"order": ["vpn1", "vpn2"]}))
        (self.runtime / "relay-vpn1").write_text("10.250.10.1\n")
        (self.runtime / "relay-vpn2").write_text("10.250.10.2\n")
        self.asked = []
        self.answers = {}
        self.lock = threading.Lock()

    def tearDown(self):
        self.folder.cleanup()

    def send(self, server, port, request, tcp, timeout):
        with self.lock:
            self.asked.append(server)
        behaviour = self.answers.get(server)
        if behaviour is None:
            raise OSError("timeout")
        delay, code, address = behaviour
        time.sleep(delay)
        return reply(request, code, address)

    def resolve(self):
        resolver = chain.Chain(self.sessions, self.runtime, "172.20.0.2", send=self.send)
        answer = resolver.query(query())
        return answer[3] & 15, answer[-4:]

    def test_system_answer_never_reaches_a_vpn(self):
        self.answers = {"192.0.2.53": (0, 0, "203.0.113.34")}
        self.assertEqual(self.resolve(), (0, bytes([203, 0, 113, 34])))
        self.assertEqual(self.asked, ["192.0.2.53"])

    def test_second_system_server_only_when_the_first_is_silent(self):
        self.answers = {"192.0.2.54": (0, 0, "203.0.113.34")}
        self.assertEqual(self.resolve()[0], 0)
        self.assertEqual(self.asked, ["192.0.2.53", "192.0.2.54"])

    def test_vpn_order_wins_even_when_a_later_vpn_answers_first(self):
        self.answers = {"192.0.2.53": (0, 3, None), "10.250.10.1": (0.15, 0, "10.42.1.200"),
                        "10.250.10.2": (0, 0, "10.250.0.9")}
        self.assertEqual(self.resolve(), (0, bytes([10, 42, 1, 200])))

    def test_next_vpn_when_the_first_has_no_such_name(self):
        self.answers = {"192.0.2.53": (0, 3, None), "10.250.10.1": (0, 3, None), "10.250.10.2": (0, 0, "10.250.0.9")}
        self.assertEqual(self.resolve(), (0, bytes([10, 250, 0, 9])))

    def test_refused_and_failed_levels_fall_through(self):
        self.answers = {"192.0.2.53": (0, 5, None), "10.250.10.1": (0, 2, None), "10.250.10.2": (0, 0, "10.250.0.9")}
        self.assertEqual(self.resolve()[0], 0)

    def test_no_answer_anywhere_returns_the_system_reply(self):
        self.answers = {"192.0.2.53": (0, 3, None), "10.250.10.1": (0, 3, None)}
        self.assertEqual(self.resolve()[0], 3)

    def test_disabled_or_disconnected_vpns_are_never_asked(self):
        (self.sessions / "dns-chain.json").write_text(json.dumps({"order": ["vpn2"]}))
        (self.runtime / "relay-vpn2").unlink()
        self.answers = {"192.0.2.53": (0, 3, None), "10.250.10.1": (0, 0, "10.42.1.200")}
        self.assertEqual(self.resolve()[0], 3)
        self.assertNotIn("10.250.10.1", self.asked)

    def test_any_slot_number_takes_part_in_the_order(self):
        (self.runtime / "relay-vpn37").write_text("10.250.10.37\n")
        (self.sessions / "dns-chain.json").write_text(json.dumps({"order": ["vpn37", "vpn1"]}))
        self.answers = {"192.0.2.53": (0, 3, None), "10.250.10.37": (0, 0, "10.37.0.9"), "10.250.10.1": (0, 0, "10.42.1.200")}
        self.assertEqual(self.resolve(), (0, bytes([10, 37, 0, 9])))

    def test_unexpected_files_are_ignored(self):
        (self.sessions / "dns-chain.json").write_text(json.dumps({"order": ["../etc", 7, "vpn251", "vpn01", "unrecognized", "vpn1"]}))
        (self.sessions / "system-dns.txt").write_text("127.0.0.1\nnot-an-address\n172.20.0.2\n")
        self.answers = {"10.250.10.1": (0, 0, "10.42.1.200")}
        self.assertEqual(self.resolve()[0], 0)
        self.assertEqual(self.asked, ["10.250.10.1"])

    def test_hosts_file_comes_before_every_server(self):
        (self.sessions / "windows-hosts.txt").write_text(
            "# comment\n10.77.88.20   IntraNet.Example.LOC other.loc  # trailing\n::1 localhost\n")
        self.answers = {"192.0.2.53": (0, 0, "203.0.113.34")}
        self.assertEqual(self.resolve(), (0, bytes([10, 77, 88, 20])))
        self.assertEqual(self.asked, [])

    def test_hosts_name_gets_no_other_record_type(self):
        (self.sessions / "windows-hosts.txt").write_text("10.77.88.20 intranet.example.loc\n")
        aaaa = query()[:-4] + struct.pack("!HH", 28, 1)
        answer = chain.Chain(self.sessions, self.runtime, "172.20.0.2", send=self.send).query(aaaa)
        self.assertEqual((answer[3] & 15, struct.unpack("!H", answer[6:8])[0]), (0, 0))
        self.assertEqual(self.asked, [])

    def test_names_outside_the_hosts_file_use_the_chain(self):
        (self.sessions / "windows-hosts.txt").write_text("10.77.88.20 other.example.loc\n")
        self.answers = {"192.0.2.53": (0, 0, "203.0.113.34")}
        self.assertEqual(self.resolve(), (0, bytes([203, 0, 113, 34])))

    def test_a_name_only_a_vpn_knows_is_recorded_for_that_vpn(self):
        for profile in ("vpn1", "vpn2"):
            (self.sessions / profile).mkdir()
        self.answers = {"192.0.2.53": (0, 3, None), "10.250.10.1": (0.05, 0, "10.42.1.200"),
                        "10.250.10.2": (0, 0, "10.250.0.9")}
        self.resolve()
        self.assertEqual((self.sessions / "vpn1" / "chain-names.txt").read_text(), "intranet.example.loc\n")
        self.assertFalse((self.sessions / "vpn2" / "chain-names.txt").exists())

    def test_names_are_not_recorded_when_the_system_dns_was_only_slow(self):
        (self.sessions / "vpn1").mkdir()
        self.answers = {"10.250.10.1": (0, 0, "10.42.1.200")}
        self.assertEqual(self.resolve()[0], 0)
        self.assertFalse((self.sessions / "vpn1" / "chain-names.txt").exists())

    def test_mismatched_reply_is_not_an_answer(self):
        def forged(server, port, request, tcp, timeout):
            return reply(query(ident=0x9999), 0, "6.6.6.6")
        resolver = chain.Chain(self.sessions, self.runtime, "172.20.0.2", send=forged)
        self.assertEqual(resolver.query(query())[3] & 15, 2)


if __name__ == "__main__":
    unittest.main()
