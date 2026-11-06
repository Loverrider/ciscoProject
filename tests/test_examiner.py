"""Test del motore su scenari sintetici + file reale di esempio.

    python -m unittest discover -s tests -v
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from ptexaminer.analyzer import analyze                      # noqa: E402
from ptexaminer.engine import Engine                         # noqa: E402
from ptexaminer.ios_config import parse_config               # noqa: E402
from ptexaminer.model import Device, HostPort, Link, Network, _group_exercises  # noqa: E402
from ptexaminer.pkt_reader import decrypt_bytes, encrypt_xml, read_pkt  # noqa: E402
from ptexaminer.twofish import EAX, Twofish                  # noqa: E402

SAMPLE = ROOT / "samples" / "eserciziVlan.pkt"


# ------------------------------------------------------------------ builder
def host(name, ip, mask="255.255.255.0", gw="", x=0, y=0):
    d = Device(name, "host", "Pc", "PC-PT", name, x, y)
    d.host_ports["FastEthernet0"] = HostPort("FastEthernet0", "eCopperFastEthernet", "", ip, mask, gw)
    return d


def router(name, cfg, x=0, y=0):
    d = Device(name, "router", "Router", "2911", name, x, y)
    d.config = parse_config(cfg.strip("\n").split("\n"))
    d.startup_lines = 1
    return d


def switch(name, cfg="", vlans=(1,), x=0, y=0):
    d = Device(name, "switch", "Switch", "2960-24TT", name, x, y)
    d.config = parse_config(("hostname " + name + "\n" + cfg).strip("\n").split("\n"))
    d.vlan_db = {v: ("default" if v == 1 else f"V{v}") for v in vlans}
    d.startup_lines = 1
    return d


def build(devs, links):
    net = Network("test", {d.name: d for d in devs},
                  [Link(a, pa, b, pb, "eCopper", c) for a, pa, b, pb, c in links], [], [], [])
    _group_exercises(net)
    return net


ST, CO = "eStraightThrough", "eCrossOver"


def two_routers(r1_extra="", r2_extra="", r1_g1="no shutdown"):
    """PC1 - R1 ==(10.0.12.0/30)== R2 - PC2"""
    r1 = router("R1", f"""
hostname R1
interface GigabitEthernet0/0
 ip address 192.168.1.1 255.255.255.0
 no shutdown
interface GigabitEthernet0/1
 ip address 10.0.12.1 255.255.255.252
 {r1_g1}
{r1_extra}""")
    r2 = router("R2", f"""
hostname R2
interface GigabitEthernet0/0
 ip address 192.168.2.1 255.255.255.0
interface GigabitEthernet0/1
 ip address 10.0.12.2 255.255.255.252
{r2_extra}""")
    pcs = [host("PC1", "192.168.1.10", gw="192.168.1.1"), host("PC2", "192.168.2.10", gw="192.168.2.1")]
    return build([r1, r2] + pcs, [("PC1", "FastEthernet0", "R1", "GigabitEthernet0/0", CO),
                                  ("R1", "GigabitEthernet0/1", "R2", "GigabitEthernet0/1", CO),
                                  ("PC2", "FastEthernet0", "R2", "GigabitEthernet0/0", CO)])


# ------------------------------------------------------------------ tests
class CryptoTests(unittest.TestCase):
    def test_twofish_vectors(self):
        H = bytes.fromhex
        self.assertEqual(Twofish(bytes(16)).encrypt_block(bytes(16)).hex().upper(), "9F589F5CF6122C32B6BFEC2F2AE8C35A")
        self.assertEqual(Twofish(H("0123456789ABCDEFFEDCBA98765432100011223344556677")).encrypt_block(bytes(16)).hex().upper(),
                         "CFD1D2E5A9BE9CDF501F13B892BD2248")
        self.assertEqual(Twofish(H("0123456789ABCDEFFEDCBA987654321000112233445566778899AABBCCDDEEFF")).encrypt_block(bytes(16)).hex().upper(),
                         "37527BE0052334B89F0CFCCAE87CFA20")
        key, pt = bytes(16), bytes(16)
        for _ in range(49):
            ct = Twofish(key).encrypt_block(pt)
            key, pt = pt, ct
        self.assertEqual(ct.hex().upper(), "5D9D4EEFFA9151575524F115815A12E0")

    def test_decrypt_inverse(self):
        t = Twofish(b"k" * 32)
        self.assertEqual(t.decrypt_block(t.encrypt_block(b"0123456789abcdef")), b"0123456789abcdef")

    def test_eax_tamper(self):
        e = EAX(Twofish(b"\x01" * 16))
        ct, tag = e.encrypt(b"n" * 16, b"hello world, packet tracer")
        self.assertEqual(e.decrypt(b"n" * 16, ct, tag), b"hello world, packet tracer")
        with self.assertRaises(ValueError):
            e.decrypt(b"n" * 16, bytes([ct[0] ^ 1]) + ct[1:], tag)

    def test_pkt_roundtrip(self):
        xml = b"<PACKETTRACER5><VERSION>9.0</VERSION></PACKETTRACER5>"
        self.assertEqual(decrypt_bytes(encrypt_xml(xml))[0], xml)


class EngineTests(unittest.TestCase):
    def test_static_missing_route_then_ok(self):
        e = Engine(two_routers())
        t = e.ping("PC1", "192.168.2.10")
        self.assertFalse(t.ok)
        self.assertEqual(t.root_key[0], "noroute")
        self.assertIn("ip route 192.168.2.0 255.255.255.0 10.0.12.2", t.fix[0][1][0])
        e = Engine(two_routers("ip route 192.168.2.0 255.255.255.0 10.0.12.2", "ip route 192.168.1.0 255.255.255.0 10.0.12.1"))
        t = e.ping("PC1", "192.168.2.10")
        self.assertTrue(t.ok, t.reason)
        self.assertEqual([h.device for h in t.request], ["PC1", "R1", "R2", "PC2"])

    def test_return_route_missing(self):
        e = Engine(two_routers("ip route 192.168.2.0 255.255.255.0 10.0.12.2"))
        t = e.ping("PC1", "192.168.2.10")
        self.assertFalse(t.ok)
        self.assertTrue(t.reason.startswith("la richiesta arriva"))
        self.assertEqual(t.failed_at, "R2")

    def test_shutdown(self):
        e = Engine(two_routers("ip route 0.0.0.0 0.0.0.0 10.0.12.2", "ip route 0.0.0.0 0.0.0.0 10.0.12.1", r1_g1="shutdown"))
        t = e.ping("PC1", "192.168.2.10")
        self.assertFalse(t.ok)
        self.assertIn(("R1", ["interface GigabitEthernet0/1", " no shutdown"]), t.fix)

    def test_ospf(self):
        o1 = "router ospf 1\n network 192.168.1.0 0.0.0.255 area 0\n network 10.0.12.0 0.0.0.3 area 0"
        o2 = "router ospf 1\n network 192.168.2.0 0.0.0.255 area 0\n network 10.0.12.0 0.0.0.3 area 0"
        e = Engine(two_routers(o1, o2))
        self.assertTrue(e.ping("PC1", "192.168.2.10").ok)
        self.assertTrue(any(r.proto == "O" for r in e.routes["R1"]))
        o2bad = o2.replace("10.0.12.0 0.0.0.3 area 0", "10.0.12.0 0.0.0.3 area 1")
        e = Engine(two_routers(o1, o2bad))
        self.assertFalse(e.ping("PC1", "192.168.2.10").ok)
        self.assertTrue(any("Area OSPF" in p["msg"] for p in e.proto_issues))

    def test_rip_and_version_mismatch(self):
        r1 = "router rip\n version 2\n no auto-summary\n network 192.168.1.0\n network 10.0.0.0"
        r2 = "router rip\n version 2\n no auto-summary\n network 192.168.2.0\n network 10.0.0.0"
        self.assertTrue(Engine(two_routers(r1, r2)).ping("PC1", "192.168.2.10").ok)
        e = Engine(two_routers(r1, r2.replace(" version 2\n", "")))
        self.assertFalse(e.ping("PC1", "192.168.2.10").ok)

    def test_eigrp_as(self):
        a = "router eigrp 10\n network 192.168.1.0\n network 10.0.12.0 0.0.0.3"
        b = "router eigrp 10\n network 192.168.2.0\n network 10.0.12.0 0.0.0.3"
        self.assertTrue(Engine(two_routers(a, b)).ping("PC1", "192.168.2.10").ok)
        self.assertFalse(Engine(two_routers(a, b.replace("eigrp 10", "eigrp 20"))).ping("PC1", "192.168.2.10").ok)

    def test_acl(self):
        st = ("ip route 192.168.2.0 255.255.255.0 10.0.12.2", "ip route 192.168.1.0 255.255.255.0 10.0.12.1")
        acl = ("access-list 101 deny icmp host 192.168.1.10 192.168.2.0 0.0.0.255\naccess-list 101 permit ip any any\n"
               "interface GigabitEthernet0/0\n ip access-group 101 in")
        e = Engine(two_routers(st[0] + "\n" + acl, st[1]))
        t = e.ping("PC1", "192.168.2.10")
        self.assertFalse(t.ok)
        self.assertEqual(t.category, "acl")
        # ACL standard verso l'esterno senza permit: deny implicito
        e = Engine(two_routers(st[0] + "\naccess-list 5 permit 192.168.9.0 0.0.0.255\ninterface GigabitEthernet0/1\n ip access-group 5 out", st[1]))
        self.assertIn("deny implicito", e.ping("PC1", "192.168.2.10").reason)

    def test_nat_pat(self):
        r1 = ("ip route 0.0.0.0 0.0.0.0 10.0.12.2\naccess-list 1 permit 192.168.1.0 0.0.0.255\n"
              "ip nat inside source list 1 interface GigabitEthernet0/1 overload\n"
              "interface GigabitEthernet0/0\n ip nat inside\ninterface GigabitEthernet0/1\n ip nat outside")
        e = Engine(two_routers(r1, ""))   # R2 non conosce 192.168.1.0: funziona solo grazie al NAT
        t = e.ping("PC1", "192.168.2.10")
        self.assertTrue(t.ok, t.reason)
        self.assertEqual(t.request[-1].src, "10.0.12.1")

    def test_wrong_cable(self):
        s1, s2 = switch("S1"), switch("S2")
        net = build([s1, s2, host("A", "10.0.0.1"), host("B", "10.0.0.2")],
                    [("A", "FastEthernet0", "S1", "FastEthernet0/1", ST), ("S1", "FastEthernet0/24", "S2", "FastEthernet0/24", ST),
                     ("B", "FastEthernet0", "S2", "FastEthernet0/1", ST)])
        t = Engine(net).ping("A", "10.0.0.2")
        self.assertFalse(t.ok)
        self.assertIn("cross-over", t.reason)

    def _roas(self, sw_uplink_cfg, sw2_vlans=(1, 10, 20)):
        r = router("R", """
hostname R
interface GigabitEthernet0/0
 no shutdown
interface GigabitEthernet0/0.10
 encapsulation dot1Q 10
 ip address 192.168.10.1 255.255.255.0
interface GigabitEthernet0/0.20
 encapsulation dot1Q 20
 ip address 192.168.20.1 255.255.255.0""")
        s = switch("S", f"""
interface FastEthernet0/1
 switchport mode access
 switchport access vlan 10
interface FastEthernet0/2
 switchport mode access
 switchport access vlan 20
interface GigabitEthernet0/1
{sw_uplink_cfg}""", vlans=sw2_vlans)
        return build([r, s, host("A", "192.168.10.10", gw="192.168.10.1"), host("B", "192.168.20.10", gw="192.168.20.1")],
                     [("A", "FastEthernet0", "S", "FastEthernet0/1", ST), ("B", "FastEthernet0", "S", "FastEthernet0/2", ST),
                      ("S", "GigabitEthernet0/1", "R", "GigabitEthernet0/0", ST)])

    def test_router_on_a_stick(self):
        self.assertTrue(Engine(self._roas(" switchport mode trunk")).ping("A", "192.168.20.10").ok)
        t = Engine(self._roas(" switchport mode access")).ping("A", "192.168.20.10")
        self.assertFalse(t.ok)
        self.assertEqual(t.fix, [("S", ["interface GigabitEthernet0/1", " switchport mode trunk"])])
        t = Engine(self._roas(" switchport mode trunk\n switchport trunk allowed vlan 10")).ping("A", "192.168.20.10")
        self.assertFalse(t.ok)

    def test_missing_vlan_on_access(self):
        t = Engine(self._roas(" switchport mode trunk", sw2_vlans=(1, 10))).ping("A", "192.168.20.10")
        self.assertFalse(t.ok)

    def test_gateway_wrong(self):
        net = self._roas(" switchport mode trunk")
        net.devices["A"].host_ports["FastEthernet0"].gateway = "192.168.10.254"
        t = Engine(net).ping("A", "192.168.20.10")
        self.assertEqual(t.root_key[0], "gwmissing")

    def test_native_mismatch_flag(self):
        s1 = switch("S1", "interface FastEthernet0/24\n switchport mode trunk\n switchport trunk native vlan 99", vlans=(1, 99))
        s2 = switch("S2", "interface FastEthernet0/24\n switchport mode trunk")
        e = Engine(build([s1, s2], [("S1", "FastEthernet0/24", "S2", "FastEthernet0/24", CO)]))
        self.assertTrue(any("native_mismatch" in li for li in e.link_issues))

    def test_dtp_auto_auto(self):
        s1, s2 = switch("S1", "", vlans=(1, 10)), switch("S2", "", vlans=(1, 10))
        e = Engine(build([s1, s2], [("S1", "FastEthernet0/24", "S2", "FastEthernet0/24", CO)]))
        self.assertEqual(e._oper_mode(s1, "FastEthernet0/24"), "access")
        s3 = switch("S3", "interface FastEthernet0/24\n switchport mode trunk", vlans=(1, 10))
        e = Engine(build([s3, s2], [("S3", "FastEthernet0/24", "S2", "FastEthernet0/24", CO)]))
        self.assertEqual(e._oper_mode(s2, "FastEthernet0/24"), "trunk")


@unittest.skipUnless(SAMPLE.exists(), "file di esempio assente")
class SampleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from ptexaminer.model import parse_network
        cls.pf = read_pkt(SAMPLE)
        cls.a = analyze(parse_network(cls.pf.xml), str(SAMPLE))

    def test_version_and_roundtrip(self):
        self.assertTrue(self.pf.version.startswith("9."))
        self.assertEqual(decrypt_bytes(encrypt_xml(self.pf.xml))[0], self.pf.xml)

    def test_exercises(self):
        self.assertEqual([e.name for e in self.a.exercises], ["ES 1", "ES 2", "ES 3", "ES 4", "ES 5", "ES 6"])

    def test_es5_missing_vlan(self):
        es5 = self.a.exercises[4]
        errs = [f for f in es5.findings if f.severity in ("errore", "critico")]
        self.assertEqual(len(errs), 1)
        self.assertIn("Switch8", errs[0].title)
        self.assertEqual(errs[0].fix[0][1][0], "vlan 3")

    def test_es1_isolation_expected(self):
        es1 = self.a.exercises[0]
        self.assertFalse([t for t in es1.tests if t.verdict in ("fail", "leak")])


if __name__ == "__main__":
    unittest.main()
