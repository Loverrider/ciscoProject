"""Test degli argomenti avanzati (ACL con porte, IPv6, HSRP, STP, EtherChannel,
port-security) e della verifica dei servizi (DHCP, DNS, email, AAA, SSH).

    python -m unittest discover -s tests -v
"""
import sys
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_examiner import CO, ST, build, host, router, switch, two_routers  # noqa: E402

from ptexaminer.analyzer import analyze                       # noqa: E402
from ptexaminer.engine import Engine, Flow                    # noqa: E402
from ptexaminer.ios_config import parse_config                # noqa: E402
from ptexaminer.model import ServerServices, _parse_services  # noqa: E402
from ptexaminer.services import apply_leases, check_services, simulate_leases  # noqa: E402


def server(name, ip, gw, sv):
    d = host(name, ip, gw=gw)
    d.pt_type = "Server"
    d.services = sv
    return d


def dhcp_pc(name):
    p = host(name, "169.254.10.20", mask="255.255.0.0")
    p.host_ports["FastEthernet0"].dhcp = True
    return p


def full_server(**kw):
    sv = ServerServices(
        http=True, https=True, ftp=True, tftp=True, dns=True, smtp=True, pop3=True, ntp=True, syslog=True, aaa=True,
        dns_records=[{"type": "A", "name": "mail.lab.local", "addr": "192.168.2.10", "target": ""}],
        dhcp=[{"port": "FastEthernet0", "enabled": True, "pools": [
            {"name": "serverPool", "network": "192.168.2.0", "mask": "255.255.255.0", "router": "192.168.2.1",
             "dns": "192.168.2.10", "start": "192.168.2.100", "end": "", "max": "50", "domain": "", "tftp": ""},
            {"name": "LAN1", "network": "192.168.1.0", "mask": "255.255.255.0", "router": "192.168.1.1",
             "dns": "192.168.2.10", "start": "192.168.1.100", "end": "", "max": "50", "domain": "", "tftp": ""}]}],
        mail_domain="lab.local", mail_users={"anna": "pw"},
        aaa_clients=[{"ip": "192.168.2.1", "key": "k1", "type": "Radius", "name": "R1"}],
        aaa_users=[{"name": "u", "password": "p"}])
    for k, v in kw.items():
        setattr(sv, k, v)
    return sv


def lab(g0_extra="", extra="", sv=None, email=None, rsa=1024):
    """PC1, PC2 (DHCP) - S1 - R1 - Server0 (192.168.2.10)"""
    r1 = router("R1", f"""
hostname R1
ip domain-name lab.local
username admin secret cisco
interface GigabitEthernet0/0
 ip address 192.168.1.1 255.255.255.0
 {g0_extra}
 no shutdown
interface GigabitEthernet0/1
 ip address 192.168.2.1 255.255.255.0
 no shutdown
line vty 0 4
 login local
 transport input ssh
{extra}""")
    r1.rsa_bits = rsa
    srv = server("Server0", "192.168.2.10", "192.168.2.1", sv or full_server())
    pcs = [dhcp_pc("PC1"), dhcp_pc("PC2")]
    pcs[0].email_client = email or {"name": "Anna", "mail_id": "anna@lab.local", "smtp": "mail.lab.local",
                                    "pop3": "mail.lab.local", "user": "anna", "password": "pw"}
    return build([r1, srv, switch("S1")] + pcs, [
        ("R1", "GigabitEthernet0/0", "S1", "GigabitEthernet0/1", ST),
        ("PC1", "FastEthernet0", "S1", "FastEthernet0/1", ST), ("PC2", "FastEthernet0", "S1", "FastEthernet0/2", ST),
        ("R1", "GigabitEthernet0/1", "Server0", "FastEthernet0", CO)])


def services(net):
    eng = Engine(net)
    if apply_leases(net, simulate_leases(net, eng)):
        eng = Engine(net)
    return check_services(net, eng, net.exercises[0], "t"), eng


def by_service(rep, name):
    return [t for t in rep.tests if t.service == name]


HELPER = "ip helper-address 192.168.2.10"


# ------------------------------------------------------------------ motore
class AdvancedEngineTests(unittest.TestCase):
    def test_acl_tcp_ports(self):
        acl = ("ip access-list extended F\n permit tcp any host 192.168.2.10 eq www\n deny ip any any\n"
               "interface GigabitEthernet0/0\n ip access-group F in")
        net = two_routers("ip route 192.168.2.0 255.255.255.0 10.0.12.2\n" + acl,
                          "ip route 192.168.1.0 255.255.255.0 10.0.12.1")
        net.devices["PC2"].services = ServerServices(http=True, ftp=True)
        e = Engine(net)
        self.assertTrue(e.probe("PC1", "192.168.2.10", Flow("tcp", 80)).ok)
        t = e.probe("PC1", "192.168.2.10", Flow("tcp", 21))
        self.assertFalse(t.ok)
        self.assertEqual(t.category, "acl")
        self.assertFalse(e.ping("PC1", "192.168.2.10").ok)

    def test_service_disabled(self):
        net = two_routers("ip route 192.168.2.0 255.255.255.0 10.0.12.2", "ip route 192.168.1.0 255.255.255.0 10.0.12.1")
        net.devices["PC2"].services = ServerServices(http=False)
        t = Engine(net).probe("PC1", "192.168.2.10", Flow("tcp", 80))
        self.assertFalse(t.ok)
        self.assertEqual(t.category, "service")

    def test_ipv6_ospfv3(self):
        cfg = """
hostname {n}
ipv6 unicast-routing
interface GigabitEthernet0/0
 ipv6 address 2001:db8:{a}::1/64
 {ll}
 ipv6 ospf 1 area 0
interface GigabitEthernet0/1
 ipv6 address 2001:db8:12::{a}/64
 ipv6 ospf 1 area 0
ipv6 router ospf 1
 router-id {a}.{a}.{a}.{a}"""
        r1 = router("R1", cfg.format(n="R1", a=1, ll="ipv6 address fe80::1 link-local"))
        r2 = router("R2", cfg.format(n="R2", a=2, ll=""))
        p1, p2 = host("PC1", ""), host("PC2", "")
        p1.host_ports["FastEthernet0"].ipv6 = [("2001:DB8:1::10", 64)]
        p1.host_ports["FastEthernet0"].ipv6_gw = "FE80::1"
        p2.host_ports["FastEthernet0"].ipv6 = [("2001:DB8:2::10", 64)]
        p2.host_ports["FastEthernet0"].ipv6_gw = "2001:DB8:2::1"
        net = build([r1, r2, p1, p2], [("PC1", "FastEthernet0", "R1", "GigabitEthernet0/0", CO),
                                       ("R1", "GigabitEthernet0/1", "R2", "GigabitEthernet0/1", CO),
                                       ("PC2", "FastEthernet0", "R2", "GigabitEthernet0/0", CO)])
        e = Engine(net)
        t = e.ping("PC1", "2001:db8:2::10")
        self.assertTrue(t.ok, t.reason)
        self.assertIn("O", [r.proto for r in e.routes["R1"] if str(r.prefix) == "2001:db8:2::/64"])
        # senza ipv6 unicast-routing su R1 il traffico non passa
        r1.config.ipv6_routing = False
        t = Engine(net).ping("PC1", "2001:db8:2::10")
        self.assertFalse(t.ok)

    def test_hsrp(self):
        ra = router("RA", "interface GigabitEthernet0/0\n ip address 192.168.1.2 255.255.255.0\n standby 1 ip 192.168.1.254\n"
                          " standby 1 priority 110\n standby 1 preempt")
        rb = router("RB", "interface GigabitEthernet0/0\n ip address 192.168.1.3 255.255.255.0\n standby 1 ip 192.168.1.254")
        pc = host("PC", "192.168.1.10", gw="192.168.1.254")
        net = build([ra, rb, switch("S"), pc], [("RA", "GigabitEthernet0/0", "S", "FastEthernet0/1", ST),
                                                ("RB", "GigabitEthernet0/0", "S", "FastEthernet0/2", ST),
                                                ("PC", "FastEthernet0", "S", "FastEthernet0/3", ST)])
        e = Engine(net)
        self.assertEqual(e.hsrp_groups[0]["active"], "RA")
        t = e.ping("PC", "192.168.1.254")
        self.assertTrue(t.ok)
        self.assertEqual(t.request[-1].device, "RA")

    def test_port_security_and_bpduguard(self):
        s1 = switch("S1", "interface FastEthernet0/1\n switchport mode access\n switchport port-security\n"
                          " switchport port-security mac-address 0000.0000.0001\n"
                          "interface FastEthernet0/24\n spanning-tree portfast\n spanning-tree bpduguard enable")
        a = host("A", "10.0.0.1")
        a.host_ports["FastEthernet0"].mac = "00AA.BBCC.0001"
        net = build([s1, switch("S2"), a, host("B", "10.0.0.2")],
                    [("A", "FastEthernet0", "S1", "FastEthernet0/1", ST), ("S1", "FastEthernet0/24", "S2", "FastEthernet0/24", CO),
                     ("B", "FastEthernet0", "S2", "FastEthernet0/1", ST)])
        e = Engine(net)
        self.assertFalse(e.port_up("S1", "Fa0/1")[0])
        self.assertIn("port-security", e.port_up("S1", "Fa0/1")[1])
        self.assertFalse(e.port_up("S1", "Fa0/24")[0])
        self.assertIn("BPDU guard", e.port_up("S1", "Fa0/24")[1])

    def _ring(self, mode_b="passive"):
        s1 = switch("S1", "interface FastEthernet0/1\n channel-group 1 mode active\ninterface FastEthernet0/2\n"
                          " channel-group 1 mode active\ninterface FastEthernet0/3\n switchport mode trunk")
        s2 = switch("S2", f"interface FastEthernet0/1\n channel-group 1 mode {mode_b}\ninterface FastEthernet0/2\n"
                          f" channel-group 1 mode {mode_b}")
        s3 = switch("S3")
        for i, s in enumerate((s1, s2, s3), 1):
            s.base_mac = f"0000.0000.000{i}"
        return build([s1, s2, s3], [("S1", "FastEthernet0/1", "S2", "FastEthernet0/1", CO),
                                    ("S1", "FastEthernet0/2", "S2", "FastEthernet0/2", CO),
                                    ("S2", "FastEthernet0/3", "S3", "FastEthernet0/3", CO),
                                    ("S1", "FastEthernet0/3", "S3", "FastEthernet0/4", CO)])

    def test_etherchannel_and_stp(self):
        e = Engine(self._ring())
        self.assertTrue(e.bundles[0]["formed"])
        c = e.stp[1][0]
        self.assertEqual(c["root"], "S1")
        self.assertEqual(c["root_ports"]["S2"], "Port-channel1")
        self.assertEqual(c["blocked"], [("S3", "FastEthernet0/3")])

    def test_etherchannel_passive_passive(self):
        net = self._ring("passive")
        net.devices["S1"].config = parse_config(
            "interface FastEthernet0/1\n channel-group 1 mode passive\ninterface FastEthernet0/2\n channel-group 1 mode passive".split("\n"))
        a = analyze(net)
        titles = [f.title for f in a.findings]
        self.assertTrue(any("EtherChannel non formato" in t for t in titles), titles)

    def test_acl_static_analysis(self):
        acl = ("access-list 10 deny 192.168.1.0 0.0.0.255\naccess-list 10 deny host 192.168.1.10\n"
               "interface GigabitEthernet0/1\n ip access-group 10 out")
        net = two_routers(acl)
        titles = [f.title for f in analyze(net).findings]
        self.assertTrue(any("solo righe 'deny'" in t for t in titles), titles)
        self.assertTrue(any("non viene mai usata" in t for t in titles), titles)


# ------------------------------------------------------------------ servizi
class ServiceTests(unittest.TestCase):
    def test_dhcp_without_helper(self):
        rep, _ = services(lab())
        d = by_service(rep, "DHCP")
        self.assertTrue(d and all(not t.trace.ok for t in d))
        self.assertIn("helper-address", d[0].trace.reason)
        self.assertIn(" ip helper-address 192.168.2.10", d[0].trace.fix[0][1])

    def test_dhcp_relay_and_lease(self):
        net = lab(HELPER)
        rep, eng = services(net)
        d = by_service(rep, "DHCP")
        self.assertTrue(all(t.trace.ok for t in d), [t.trace.reason for t in d])
        self.assertEqual(net.devices["PC1"].host_ports["FastEthernet0"].ip, "192.168.1.100")
        self.assertEqual(net.devices["PC1"].host_ports["FastEthernet0"].gateway, "192.168.1.1")
        # con l'indirizzo simulato funzionano DNS, email, NTP...
        for svc in ("DNS", "SMTP", "POP3"):
            self.assertTrue(all(t.trace.ok for t in by_service(rep, svc)), svc)
        self.assertTrue(any("senza indirizzo" in f.title for f in rep.findings))

    def test_dhcp_pool_checks(self):
        pools = full_server().dhcp
        pools[0]["pools"][1].update(router="0.0.0.0", dns="0.0.0.0", start="192.168.1.1")
        rep, _ = services(lab(HELPER, sv=full_server(dhcp=pools)))
        titles = " | ".join(f.title for f in rep.findings)
        self.assertIn("senza default gateway", titles)
        self.assertIn("non distribuisce il server DNS", titles)
        self.assertIn("indirizzi gia' usati", titles)

    def test_dhcp_disabled_on_same_lan(self):
        sv = ServerServices(dhcp=[{"port": "FastEthernet0", "enabled": False, "pools": [
            {"name": "serverPool", "network": "10.0.0.0", "mask": "255.255.255.0", "router": "10.0.0.1", "dns": "",
             "start": "10.0.0.20", "end": "", "max": "50", "domain": "", "tftp": ""}]}])
        net = build([server("SRV", "10.0.0.5", "10.0.0.1", sv), switch("S"), dhcp_pc("PC1")],
                    [("SRV", "FastEthernet0", "S", "FastEthernet0/1", ST), ("PC1", "FastEthernet0", "S", "FastEthernet0/2", ST)])
        rep, _ = services(net)
        self.assertIn("disattivato", by_service(rep, "DHCP")[0].trace.reason)

    def test_ios_pool_and_acl_blocking_mail(self):
        extra = ("ip dhcp pool L1\n network 192.168.1.0 255.255.255.0\n default-router 192.168.1.1\n dns-server 192.168.2.10\n"
                 "ip access-list extended F\n permit udp any any eq domain\n permit udp any any eq bootps\n deny ip any any\n"
                 "interface GigabitEthernet0/0\n ip access-group F in")
        rep, _ = services(lab(extra=extra))
        self.assertTrue(all(t.trace.ok for t in by_service(rep, "DHCP")))
        self.assertTrue(all(t.trace.ok for t in by_service(rep, "DNS")))
        smtp = by_service(rep, "SMTP")[0]
        self.assertFalse(smtp.trace.ok)
        self.assertEqual(smtp.trace.category, "acl")

    def test_email_checks(self):
        rep, _ = services(lab(HELPER, email={"name": "A", "mail_id": "anna@altro.it", "smtp": "mail.lab.local",
                                             "pop3": "mail.lab.local", "user": "anna", "password": "pw"}))
        self.assertIn("dominio", by_service(rep, "SMTP")[0].trace.reason)
        rep, _ = services(lab(HELPER, email={"name": "B", "mail_id": "bob@lab.local", "smtp": "mail.lab.local",
                                             "pop3": "192.168.2.10", "user": "bob", "password": "x"}))
        self.assertIn("non esiste", by_service(rep, "POP3")[0].trace.reason)
        rep, _ = services(lab(HELPER, email={"name": "C", "mail_id": "anna@lab.local", "smtp": "posta.lab.local",
                                             "pop3": "mail.lab.local", "user": "anna", "password": "pw"}))
        self.assertIn("non ha un record", by_service(rep, "SMTP")[0].trace.reason)

    def test_ntp_syslog_aaa(self):
        extra = ("ntp server 192.168.2.10\nlogging host 192.168.2.10\nradius-server host 192.168.2.10 key k1\n"
                 "aaa new-model\naaa authentication login default group radius local")
        rep, _ = services(lab(HELPER, extra))
        for svc in ("NTP", "Syslog", "RADIUS"):
            self.assertTrue(by_service(rep, svc)[0].trace.ok, svc)
        rep, _ = services(lab(HELPER, extra.replace("key k1", "key altra")))
        self.assertIn("chiave", by_service(rep, "RADIUS")[0].trace.reason)
        rep, _ = services(lab(HELPER, extra, sv=full_server(syslog=False, aaa_clients=[])))
        self.assertFalse(by_service(rep, "Syslog")[0].trace.ok)
        self.assertIn("tra i client", by_service(rep, "RADIUS")[0].trace.reason)
        rep, _ = services(lab(HELPER, "ntp server 192.168.2.99"))
        self.assertTrue(any("inesistente" in f.title for f in rep.findings))

    def test_ssh_and_access_class(self):
        rep, _ = services(lab(HELPER, "access-list 5 permit host 192.168.1.100\nline vty 0 4\n access-class 5 in", rsa=0))
        self.assertTrue(any("chiavi RSA" in f.title for f in rep.findings))
        rep, _ = services(lab(HELPER, "access-list 5 permit host 192.168.1.100\nline vty 0 4\n access-class 5 in"))
        ssh = {t.src: t for t in by_service(rep, "SSH")}
        self.assertTrue(ssh["PC1"].expected and ssh["PC1"].trace.ok)
        self.assertEqual(ssh["PC2"].expected, False)
        self.assertEqual(ssh["PC2"].verdict, "isolato")

    def test_matrix_and_analyze(self):
        a = analyze(lab(HELPER))
        er = a.exercises[0]
        self.assertEqual(len(a.leases), 2)
        m = er.services.matrix
        self.assertEqual(len(m["cols"]), 7)
        self.assertTrue(all(x is None or x["ok"] for line in m["cells"] for x in line))
        self.assertIn("DHCP relay", er.topics)
        self.assertTrue(any(t.kind == "host-host" and t.src == "PC1" for t in er.tests))

    def test_parse_services_xml(self):
        e = ET.fromstring("""<ENGINE>
 <HTTP_SERVER><ENABLED>1</ENABLED></HTTP_SERVER><HTTPS_SERVER><HTTPSENABLED>0</HTTPSENABLED></HTTPS_SERVER>
 <DNS_SERVER><ENABLED>1</ENABLED><NAMESERVER-DATABASE><RESOURCE-RECORD><TYPE>A-REC</TYPE><NAME>www.x.it</NAME>
   <IPADDRESS>1.2.3.4</IPADDRESS></RESOURCE-RECORD></NAMESERVER-DATABASE></DNS_SERVER>
 <DHCP_SERVERS><ASSOCIATED_PORTS><ASSOCIATED_PORT><NAME>FastEthernet0</NAME><DHCP_SERVER><ENABLED>1</ENABLED><POOLS>
   <POOL><NAME>serverPool</NAME><NETWORK>10.0.0.0</NETWORK><MASK>255.0.0.0</MASK><DEFAULT_ROUTER>10.0.0.1</DEFAULT_ROUTER>
   <START_IP>10.0.0.10</START_IP><MAX_USERS>100</MAX_USERS></POOL></POOLS></DHCP_SERVER></ASSOCIATED_PORT></ASSOCIATED_PORTS></DHCP_SERVERS>
 <EMAIL_SERVER><SMTP_ENABLED>1</SMTP_ENABLED><POP3_ENABLED>1</POP3_ENABLED><SMTP_DOMAIN>x.it</SMTP_DOMAIN>
   <USER0>anna</USER0><PASSWORD0>pw</PASSWORD0></EMAIL_SERVER>
 <ACS_SERVER><ENABLED>1</ENABLED><ACS_CLIENTS><CLIENT><HOST_IP>10.0.0.1</HOST_IP><KEY>k</KEY><SERVER_TYPE>Radius</SERVER_TYPE></CLIENT></ACS_CLIENTS></ACS_SERVER>
</ENGINE>""")
        sv = _parse_services(e)
        self.assertTrue(sv.http and not sv.https and sv.dns and sv.dhcp_enabled and sv.smtp and sv.aaa)
        self.assertEqual(sv.dns_records[0]["name"], "www.x.it")
        self.assertEqual(sv.dhcp[0]["pools"][0]["router"], "10.0.0.1")
        self.assertEqual(sv.mail_users, {"anna": "pw"})
        self.assertEqual(sv.aaa_clients[0]["key"], "k")


if __name__ == "__main__":
    unittest.main()
