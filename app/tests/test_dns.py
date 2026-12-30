import importlib.util
import json
import socket
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location("vpnrelay_dns", Path(__file__).parents[1] / "helpers" / "dns.py")
dns = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(dns)


def packet(name):
    labels = b"".join(bytes([len(part)]) + part.encode() for part in name.split("."))
    return dns.HEADER.pack(1234, 0x0100, 1, 0, 0, 0) + labels + b"\0\0\x01\0\x01"


def answer(query, ip, flags=0x8180):
    return (
        dns.HEADER.pack(1234, flags, 1, 1, 0, 0)
        + query[12:]
        + b"\xc0\x0c"
        + dns.RECORD.pack(1, 1, 120, 4)
        + socket.inet_aton(ip)
    )


def request(suffix, servers, alias):
    return {
        "dns": {"suffixes": [suffix], "servers": servers},
        "mappings": [{"original": "192.168.56.0/24", "alias": alias}],
    }


def resolver(suffix, servers, alias, folder=None, routed=lambda address: False):
    # Nothing is learned (or written) unless a test says the tunnel routes the address.
    return dns.Resolver(request(suffix, servers, alias), Path(folder or tempfile.mkdtemp()), routed)
class SplitDnsTest(unittest.TestCase):
    def test_only_the_owning_profile_sends_a_query(self):
        primary = resolver("primary.test", ["192.0.2.10"], None)
        secondary = resolver("secondary.test", ["192.0.2.20"], "10.250.0.0/24")
        query = packet("console.secondary.test")
        with patch.object(dns, "send_upstream", return_value=answer(query, "192.168.56.2")) as upstream:
            self.assertEqual(primary.query(query)[3] & 15, 5)
            upstream.assert_not_called()
            self.assertTrue(secondary.query(query, tcp=True).endswith(socket.inet_aton("10.250.0.2")))
            upstream.assert_called_once_with("192.0.2.20", query, True)

    def test_hosts_file_wins_over_the_vpn_and_is_not_translated(self):
        sessions = Path(tempfile.mkdtemp())
        (sessions / "secondary").mkdir()
        (sessions / dns.HOSTS_NAME).write_text("192.168.56.7 console.secondary.test\n")
        secondary = resolver("secondary.test", ["192.0.2.20"], "10.250.0.0/24", folder=sessions / "secondary")
        query = packet("console.secondary.test")
        with patch.object(dns, "send_upstream") as upstream:
            reply = secondary.query(query)
            upstream.assert_not_called()
        self.assertEqual(reply[3] & 15, 0)
        self.assertTrue(reply.endswith(socket.inet_aton("192.168.56.7")))

    def test_failover_stays_in_the_profile_and_keeps_unmapped_addresses(self):
        query = packet("console.primary.test")
        primary = resolver("primary.test", ["192.0.2.10", "192.0.2.11"], None)
        expected = answer(query, "192.168.56.2")
        with patch.object(dns, "send_upstream", side_effect=[TimeoutError(), expected]) as upstream:
            self.assertEqual(primary.query(query), expected)
            self.assertEqual([call.args[0] for call in upstream.call_args_list], ["192.0.2.10", "192.0.2.11"])

    def test_signed_answers_and_bogus_question_compression_are_handled(self):
        query = packet("console.secondary.test")
        secondary = resolver("secondary.test", ["192.0.2.20"], "10.250.0.0/24")
        with patch.object(dns, "send_upstream", return_value=answer(query, "192.168.56.2", 0x81A0)):
            self.assertEqual(secondary.query(query)[3] & 15, 2)
        cyclic_name = dns.HEADER.pack(1234, 0, 1, 0, 0, 0) + b"\xc0\x0c\0\x01\0\x01"
        self.assertIsNone(secondary.query(cyclic_name))


    def test_split_mode_learns_internal_answers_the_tunnel_routes(self):
        with tempfile.TemporaryDirectory() as folder:
            primary = resolver("primary.test", ["192.0.2.10"], None, folder, lambda address: str(address) != "10.1.1.1")
            for name, ip in (("wiki.primary.test", "10.77.5.5"), ("old.primary.test", "10.1.1.1"), ("www.primary.test", "8.8.8.8")):
                query = packet(name)
                with patch.object(dns, "send_upstream", return_value=answer(query, ip)):
                    primary.query(query)
            learned = json.loads((Path(folder) / "learned-dns.json").read_text())
            self.assertEqual(learned, {"wiki.primary.test": ["10.77.5.5"]})

    def test_names_the_chain_found_here_are_answered_and_learned(self):
        with tempfile.TemporaryDirectory() as folder:
            primary = resolver("primary.test", ["192.0.2.10"], None, folder, lambda address: True)
            query = packet("onlinepre.cass.ad")
            with patch.object(dns, "send_upstream", return_value=answer(query, "192.168.5.179")) as upstream:
                self.assertEqual(primary.query(query)[3] & 15, 5)
                upstream.assert_not_called()
                (Path(folder) / dns.FOUND_NAME).write_text("onlinepre.cass.ad\nbad name\n")
                self.assertTrue(primary.query(query).endswith(socket.inet_aton("192.168.5.179")))
            learned = json.loads((Path(folder) / "learned-dns.json").read_text())
            self.assertEqual(learned, {"onlinepre.cass.ad": ["192.168.5.179"]})

    def test_a_new_plan_changes_translations_without_a_restart(self):
        with tempfile.TemporaryDirectory() as folder:
            plan = Path(folder) / "request.json"
            plan.write_text(json.dumps(request("secondary.test", ["192.0.2.20"], None)))
            secondary = resolver("secondary.test", ["192.0.2.20"], None, folder)
            query = packet("console.secondary.test")
            with patch.object(dns, "send_upstream", return_value=answer(query, "192.168.56.2")):
                self.assertTrue(secondary.query(query).endswith(socket.inet_aton("192.168.56.2")))
                # Another VPN now routes 192.168.56.0/24: the app translates it to an alias.
                plan.write_text(json.dumps(request("secondary.test", ["192.0.2.20"], "10.250.0.0/24")))
                secondary.request_stamp = None
                self.assertTrue(secondary.query(query).endswith(socket.inet_aton("10.250.0.2")))


if __name__ == "__main__":
    unittest.main()
