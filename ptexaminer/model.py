"""Modello dati della rete estratta dal file Packet Tracer + parser XML."""
from __future__ import annotations

import ipaddress
import math
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime

from .ios_config import IOSConfig, Interface, normalize_ifname, parse_config

HOST_TYPES = {"pc", "server", "laptop", "printer", "tabletpc", "pda", "smartphone",
              "ip phone", "ipphone", "tv", "home voip", "analog phone", "wireless end device",
              "wired end device", "sniffer", "mcu", "sbc", "thing"}


def classify(pt_type: str, model: str) -> str:
    t = pt_type.lower()
    m = model.lower()
    if t == "router" or "router" in t and "wireless" not in t and "home" not in t:
        return "router"
    if "multilayer" in t or "3560" in m or "3650" in m:
        return "l3switch"
    if t == "switch" or t.endswith("switch"):
        return "switch"
    if t in ("hub", "repeater") or "hub" in t:
        return "hub"
    if t in HOST_TYPES or t.endswith("pc") or "end device" in t:
        return "host"
    if "access" in t and "point" in t or t == "accesspoint" or "wirelessrouter" in t.replace(" ", ""):
        return "wireless"
    if "cloud" in t:
        return "cloud"
    if "power" in t:
        return "power"
    return "other"


PORT_PREFIX = {
    "eCopperFastEthernet": "FastEthernet", "eCopperGigabitEthernet": "GigabitEthernet",
    "eCopperEthernet": "Ethernet", "eFiberFastEthernet": "FastEthernet",
    "eFiberGigabitEthernet": "GigabitEthernet", "eHostWireless": "Wireless",
    "eWirelessCommon": "Wireless", "eBluetooth": "Bluetooth", "eSerial": "Serial",
    "eModem": "Modem", "eCopperTenGigabitEthernet": "TenGigabitEthernet",
}


@dataclass
class HostPort:
    name: str
    ptype: str
    mac: str = ""
    ip: str = ""
    mask: str = ""
    gateway: str = ""
    dns: str = ""
    dhcp: bool = False
    power: bool = True
    ipv6: list = field(default_factory=list)        # [(indirizzo, prefixlen)]
    ipv6_gw: str = ""
    ipv6_ll: str = ""
    ipv6_auto: bool = False
    dhcp_server_ip: str = ""
    lease_from: tuple | None = None   # (ip, mask, gw, dns) originali se l'indirizzo e' un lease DHCP simulato

    @property
    def apipa(self) -> bool:
        return self.ip.startswith("169.254.")

    @property
    def network(self):
        try:
            return ipaddress.IPv4Interface(f"{self.ip}/{self.mask}").network if self.ip and self.mask else None
        except ValueError:
            return None


@dataclass
class ServerServices:
    """Servizi configurati nella scheda Services di un server Packet Tracer."""
    http: bool = False
    https: bool = False
    ftp: bool = False
    ftp_accounts: list = field(default_factory=list)   # [{user, password, perm}]
    tftp: bool = False
    dns: bool = False
    dns_records: list = field(default_factory=list)    # [{type, name, addr, target}]
    dhcp: list = field(default_factory=list)           # [{port, enabled, pools:[...]}]
    smtp: bool = False
    pop3: bool = False
    mail_domain: str = ""
    mail_users: dict = field(default_factory=dict)     # utente -> password
    ntp: bool = False
    syslog: bool = False
    aaa: bool = False
    aaa_clients: list = field(default_factory=list)    # [{ip, key, type, name}]
    aaa_users: list = field(default_factory=list)      # [{name, password}]
    radius_port: int = 1645
    present: set = field(default_factory=set)

    @property
    def dhcp_enabled(self) -> bool:
        return any(p["enabled"] for p in self.dhcp)

    @property
    def any_enabled(self) -> bool:
        return bool(self.http or self.https or self.ftp or self.tftp or self.dns or self.dhcp_enabled or
                     self.smtp or self.pop3 or self.ntp or self.syslog or self.aaa)

    def dhcp_on(self, port: str):
        """configurazione DHCP associata alla porta (o alla prima porta)"""
        for p in self.dhcp:
            if normalize_ifname(p["port"]) == normalize_ifname(port):
                return p
        return self.dhcp[0] if len(self.dhcp) == 1 else None

    def listening(self) -> dict:
        """servizio -> (protocollo, porta)"""
        out = {}
        if self.http:
            out["HTTP"] = ("tcp", 80)
        if self.https:
            out["HTTPS"] = ("tcp", 443)
        if self.ftp:
            out["FTP"] = ("tcp", 21)
        if self.tftp:
            out["TFTP"] = ("udp", 69)
        if self.dns:
            out["DNS"] = ("udp", 53)
        if self.dhcp_enabled:
            out["DHCP"] = ("udp", 67)
        if self.smtp:
            out["SMTP"] = ("tcp", 25)
        if self.pop3:
            out["POP3"] = ("tcp", 110)
        if self.ntp:
            out["NTP"] = ("udp", 123)
        if self.syslog:
            out["Syslog"] = ("udp", 514)
        if self.aaa:
            out["RADIUS"] = ("udp", self.radius_port)
            out["TACACS+"] = ("tcp", 49)
        return out


def _flag(e, path) -> bool:
    v = (e.findtext(path) or "").strip().lower()
    return v in ("1", "true", "on", "yes")


def _parse_services(e) -> ServerServices | None:
    tags = {c.tag for c in e}
    if not tags & {"HTTP_SERVER", "DNS_SERVER", "DHCP_SERVERS", "FTP_SERVER", "EMAIL_SERVER", "ACS_SERVER",
                   "SYSLOG_SERVER", "TFTP_SERVER"}:
        return None
    sv = ServerServices(present=tags)
    sv.http = _flag(e, "HTTP_SERVER/ENABLED")
    sv.https = _flag(e, "HTTPS_SERVER/HTTPSENABLED") or _flag(e, "HTTPS_SERVER/ENABLED")
    sv.tftp = _flag(e, "TFTP_SERVER/ENABLED")
    sv.ntp = _flag(e, "NTP_SERVER/ENABLED") and "HTTP_SERVER" in tags
    sv.syslog = _flag(e, "SYSLOG_SERVER/ENABLED")
    ftp = e.find("FTP_SERVER")
    if ftp is not None:
        sv.ftp = _flag(ftp, "ENABLED")
        for a in ftp.iter("ACCOUNT"):
            sv.ftp_accounts.append({"user": a.findtext("USERNAME") or "", "password": a.findtext("PASSWORD") or "",
                                    "perm": a.findtext("PERMISSIONS") or ""})
    dns = e.find("DNS_SERVER")
    if dns is not None:
        sv.dns = _flag(dns, "ENABLED")
        for r in dns.iter("RESOURCE-RECORD"):
            typ = (r.findtext("TYPE") or "").upper().replace("-REC", "")
            sv.dns_records.append({"type": typ or "A", "name": (r.findtext("NAME") or "").strip().lower(),
                                   "addr": (r.findtext("IPADDRESS") or r.findtext("IPV6ADDRESS") or "").strip(),
                                   "target": (r.findtext("HOSTNAME") or r.findtext("SERVER-NAME") or "").strip().lower()})
    for ap in e.findall("DHCP_SERVERS/ASSOCIATED_PORTS/ASSOCIATED_PORT"):
        ds = ap.find("DHCP_SERVER")
        if ds is None:
            continue
        pools = []
        for pool in ds.iter("POOL"):
            pools.append({k: (pool.findtext(t) or "").strip() for k, t in (
                ("name", "NAME"), ("network", "NETWORK"), ("mask", "MASK"), ("router", "DEFAULT_ROUTER"),
                ("dns", "DNS_SERVER"), ("start", "START_IP"), ("end", "END_IP"), ("max", "MAX_USERS"),
                ("domain", "DOMAIN_NAME"), ("tftp", "TFTP_ADDRESS"))})
        sv.dhcp.append({"port": ap.findtext("NAME") or "", "enabled": _flag(ds, "ENABLED"), "pools": pools})
    em = e.find("EMAIL_SERVER")
    if em is not None:
        sv.smtp = _flag(em, "SMTP_ENABLED")
        sv.pop3 = _flag(em, "POP3_ENABLED")
        sv.mail_domain = (em.findtext("SMTP_DOMAIN") or "").strip().lower()
        for c in em:
            m = re.match(r"^USER(\d+)$", c.tag)
            if m and (c.text or "").strip():
                sv.mail_users[(c.text or "").strip().lower()] = em.findtext(f"PASSWORD{m.group(1)}") or ""
    acs = e.find("ACS_SERVER")
    if acs is not None:
        sv.aaa = _flag(acs, "ENABLED")
        for c in acs.iter("CLIENT"):
            sv.aaa_clients.append({"ip": (c.findtext("HOST_IP") or "").strip(), "key": c.findtext("KEY") or "",
                                   "type": (c.findtext("SERVER_TYPE") or "RADIUS").strip(),
                                   "name": c.findtext("DESCRIPTION") or ""})
        for u in acs.findall("USERS/USER"):
            sv.aaa_users.append({"name": u.findtext("NAME") or "", "password": u.findtext("PASSWORD") or ""})
        try:
            sv.radius_port = int(acs.findtext("RADIUS_SETTINGS/AUTH_PORT") or 1645)
        except ValueError:
            pass
    return sv


VTP_MODES = {"0": "server", "1": "client", "2": "transparent", "3": "off"}


def _v6_list(p) -> list:
    out = []
    for a in p.findall("IPV6_ADDRESSES/IPV6_ADDRESS"):
        addr = (a.findtext("ADDRESS") or "").strip()
        pre = (a.findtext("PREFIX") or "").strip()
        if "/" in addr:
            addr, pre = addr.split("/", 1)
        if not addr:
            continue
        if "/" in pre:
            pre = pre.split("/", 1)[1]
        try:
            out.append((str(ipaddress.IPv6Address(addr)).upper(), int(pre) if pre.isdigit() else 64))
        except ValueError:
            continue
    return out


@dataclass
class Device:
    name: str
    kind: str
    pt_type: str
    model: str
    ref: str
    x: float = 0.0
    y: float = 0.0
    power: bool = True
    config: IOSConfig | None = None
    startup: IOSConfig | None = None
    startup_lines: int = 0
    vlan_db: dict = field(default_factory=dict)     # id -> name (database VLAN reale)
    host_ports: dict = field(default_factory=dict)  # nome -> HostPort (solo host)
    gateway: str = ""
    hw_ports: list = field(default_factory=list)    # [(tipo, mac, power)]
    exercise: str = ""
    dhcp_server: list = field(default_factory=list)  # pool DHCP del server (compatibilita')
    services: "ServerServices | None" = None         # servizi di un Server-PT
    dns_client: str = ""                             # DNS_CLIENT/SERVER_IP
    email_client: dict = field(default_factory=dict)
    vtp: dict = field(default_factory=dict)
    port_info: dict = field(default_factory=dict)    # nome interfaccia -> {mac, ll, v6}
    hw_detail: list = field(default_factory=list)
    base_mac: str = ""                               # BUILD_IN_ADDR (bridge ID per STP)
    rsa_bits: int = 0                                # chiavi RSA generate (SSH)

    @property
    def is_server(self) -> bool:
        return self.services is not None and self.services.any_enabled

    def dns_for(self, port: str = "") -> str:
        hp = self.host_port(port) if port else None
        if hp is not None and hp.dns:
            return hp.dns
        for h in self.host_ports.values():
            if h.dns:
                return h.dns
        return self.dns_client

    @property
    def hostname(self):
        return self.config.hostname if self.config else self.name

    def iface(self, name: str) -> Interface | None:
        return self.config.iface(name) if self.config else None

    def host_port(self, name: str) -> HostPort | None:
        if name in self.host_ports:
            return self.host_ports[name]
        n = normalize_ifname(name)
        return self.host_ports.get(n)


@dataclass
class Link:
    a: str
    pa: str
    b: str
    pb: str
    medium: str          # eCopper, eFiber, eSerial...
    cable: str           # eStraightThrough, eCrossOver, eSerialDCE...
    functional: bool = True

    def other(self, dev: str):
        return (self.b, self.pb) if dev == self.a else (self.a, self.pa)

    def port_of(self, dev: str):
        return self.pa if dev == self.a else self.pb


@dataclass
class Note:
    text: str
    x: float
    y: float


@dataclass
class PduTest:
    source: str
    dest_device: str
    dst_ip: str
    proto: str
    scenario: str


@dataclass
class CommandLog:
    time: str
    device: str
    prompt: str
    command: str
    expanded: str


@dataclass
class Exercise:
    name: str
    devices: list
    links: list
    labels: list = field(default_factory=list)


@dataclass
class Network:
    version: str
    devices: dict
    links: list
    notes: list
    pdus: list
    logs: list
    exercises: list = field(default_factory=list)
    isolated: list = field(default_factory=list)

    def links_of(self, dev: str):
        return [l for l in self.links if l.a == dev or l.b == dev]

    def link_at(self, dev: str, port: str):
        n = normalize_ifname(port)
        for l in self.links:
            if (l.a == dev and normalize_ifname(l.pa) == n) or (l.b == dev and normalize_ifname(l.pb) == n):
                return l
        return None


def _txt(e, path, default=""):
    if e is None:
        return default
    v = e.findtext(path)
    return v if v is not None else default


def _lines(e):
    if e is None:
        return []
    return [(l.text or "") for l in e.findall("LINE")]


def _iter_ports(engine):
    """Porte hardware in ordine (moduli/slot annidati)."""
    for p in engine.find("MODULE").iter("PORT") if engine.find("MODULE") is not None else []:
        if p.find("TYPE") is not None:
            yield p


def _map_ports(dev: Device) -> None:
    """Associa le porte hardware (ordine XML) ai nomi IOS (ordine della running-config)."""
    by_prefix: dict[str, list] = {}
    for hd in dev.hw_detail:
        by_prefix.setdefault(PORT_PREFIX.get(hd["type"], hd["type"].lstrip("e")), []).append(hd)
    names: dict[str, list] = {}
    for n in dev.config.interfaces:
        m = re.match(r"^([A-Za-z-]+)\d", n)
        if not m or "." in n or m.group(1) in ("Vlan", "Loopback", "Port-channel", "Tunnel"):
            continue
        names.setdefault(m.group(1), []).append(n)
    for prefix, ns in names.items():
        hw = by_prefix.get(prefix, [])
        if len(hw) == len(ns):
            for n, hd in zip(ns, hw):
                dev.port_info[n] = hd


def parse_network(xml: bytes) -> Network:
    root = ET.fromstring(xml)
    version = _txt(root, "VERSION")
    devices: dict[str, Device] = {}
    ref2name: dict[str, str] = {}
    net_el = root.find("NETWORK")
    for d in net_el.find("DEVICES"):
        e = d.find("ENGINE")
        t = e.find("TYPE")
        pt_type, model = (t.text or ""), t.get("model", "")
        name = _txt(e, "NAME")
        dev = Device(name=name, kind=classify(pt_type, model), pt_type=pt_type, model=model,
                     ref=_txt(e, "SAVE_REF_ID"))
        dev.power = _txt(e, "POWER", "true") == "true"
        ws = d.find("WORKSPACE/LOGICAL")
        if ws is not None:
            try:
                dev.x, dev.y = float(_txt(ws, "X", "0")), float(_txt(ws, "Y", "0"))
            except ValueError:
                pass
        rc = e.find("RUNNINGCONFIG")
        if rc is not None:
            dev.config = parse_config(_lines(rc))
            st = _lines(e.find("STARTUPCONFIG"))
            dev.startup_lines = len(st)
            dev.startup = parse_config(st) if st else None
        vl = e.find("VLANS")
        if vl is not None:
            dev.vlan_db = {int(v.get("number")): v.get("name", "") for v in vl.findall("VLAN")}
        dev.gateway = _txt(e, "GATEWAY")
        counters: dict[str, int] = {}
        gw6 = _txt(e, "GATEWAYV6")
        for p in _iter_ports(e):
            ptype = _txt(p, "TYPE")
            dev.hw_ports.append((ptype, _txt(p, "MACADDRESS"), _txt(p, "POWER", "true") == "true"))
            dev.hw_detail.append({"type": ptype, "mac": _txt(p, "MACADDRESS"),
                                  "ll": (_txt(p, "IPV6_LINK_LOCAL") or _txt(p, "IPV6_DEFAULT_LINK_LOCAL")).upper(),
                                  "v6": _v6_list(p)})
            if dev.kind in ("host", "wireless", "cloud", "other"):
                prefix = PORT_PREFIX.get(ptype, ptype.lstrip("e"))
                idx = counters.get(prefix, 0)
                counters[prefix] = idx + 1
                pname = f"{prefix}{idx}"
                hp = HostPort(pname, ptype, _txt(p, "MACADDRESS"), _txt(p, "IP"), _txt(p, "SUBNET"),
                              _txt(p, "PORT_GATEWAY") or dev.gateway, _txt(p, "PORT_DNS"),
                              _txt(p, "PORT_DHCP_ENABLE") == "true", _txt(p, "POWER", "true") == "true")
                if _txt(p, "IPV6_ENABLED", "true") != "false":
                    hp.ipv6 = [a for a in _v6_list(p) if not a[0].startswith("FE80")]
                hp.ipv6_gw = (_txt(p, "IPV6_PORT_GATEWAY") or gw6).upper()
                hp.ipv6_ll = (_txt(p, "IPV6_LINK_LOCAL") or _txt(p, "IPV6_DEFAULT_LINK_LOCAL")).upper()
                hp.ipv6_auto = _txt(p, "IPV6_ADDRESS_AUTOCONFIG") == "true"
                hp.dhcp_server_ip = _txt(p, "DHCP_SERVER_IP")
                dev.host_ports[pname] = hp
        if dev.kind in ("host", "other", "wireless"):
            dev.services = _parse_services(e)
            if dev.services:
                for d_ in dev.services.dhcp:
                    dev.dhcp_server.extend(d_["pools"])
            dev.dns_client = _txt(e, "DNS_CLIENT/SERVER_IP")
            ec = e.find("EMAIL_CLIENT")
            if ec is not None and (_txt(ec, "MAIL_ID") or _txt(ec, "SMTP_SERVER") or _txt(ec, "POP3_SERVER")):
                dev.email_client = {k: _txt(ec, t).strip() for k, t in (
                    ("name", "NAME"), ("mail_id", "MAIL_ID"), ("smtp", "SMTP_SERVER"), ("pop3", "POP3_SERVER"),
                    ("user", "USER"), ("password", "PASSWORD"))}
        dev.base_mac = _txt(e, "BUILD_IN_ADDR").strip().lower()
        sec = e.find("SECURITY")
        if sec is not None and (_txt(sec, "RSA_KEY").strip() or _txt(sec, "ENABLED") == "1"):
            try:
                dev.rsa_bits = int(_txt(sec, "MODULUS_BITS") or 0) or 512
            except ValueError:
                dev.rsa_bits = 512
        vtp = e.find("VTP")
        if vtp is not None:
            mode = _txt(vtp, "MODE").strip().lower()
            dev.vtp = {"domain": _txt(vtp, "DOMAIN_NAME").strip(), "mode": VTP_MODES.get(mode, mode or "server"),
                       "version": _txt(vtp, "VERSION"), "password": _txt(vtp, "PASSWORD"),
                       "revision": _txt(vtp, "CONFIG_REVISION")}
        if dev.config is not None:
            _map_ports(dev)
        devices[name] = dev
        ref2name[dev.ref] = name

    links = []
    for l in net_el.find("LINKS"):
        c = l.find("CABLE")
        ports = [p.text or "" for p in c.findall("PORT")]
        a, b = ref2name.get(_txt(c, "FROM")), ref2name.get(_txt(c, "TO"))
        if not a or not b or len(ports) < 2:
            continue
        links.append(Link(a, ports[0], b, ports[1], _txt(l, "TYPE"), _txt(c, "TYPE"),
                          _txt(c, "FUNCTIONAL", "true") == "true"))

    notes = []
    for n in root.iter("NOTE"):
        txt = (n.findtext("TEXT") or "").strip()
        if txt:
            try:
                notes.append(Note(txt, float(n.findtext("X") or 0), float(n.findtext("Y") or 0)))
            except ValueError:
                pass

    pdus = []
    ss = root.find("SCENARIOSET")
    if ss is not None:
        for sc in ss.findall("SCENARIO"):
            scn = sc.findtext("NAME") or ""
            for p in sc.findall("PDU"):
                src = ref2name.get(p.findtext("SOURCE") or "", "?")
                dst_el = p.find("DESTINATION")
                dst = ref2name.get(dst_el.get("device", "") if dst_el is not None else "", "?")
                ip_el = p.find("PDU")
                dst_ip = ip_el.findtext("DSTADDR") if ip_el is not None else ""
                inner = ip_el.find("PDU") if ip_el is not None else None
                proto = "icmp" if inner is not None and inner.findtext("TYPE") == "CIcmpMessage" else (inner.findtext("TYPE") if inner is not None else "?")
                pdus.append(PduTest(src, dst, dst_ip or "", proto, scn))

    logs = []
    cl = root.find("COMMAND_LOGS")
    if cl is not None:
        for le in cl.findall("LOG_ENTRY"):
            try:
                parts = bytes.fromhex(le.text or "").split(b"\0")
            except ValueError:
                continue
            parts = [x.decode("utf-8", "replace") for x in parts] + [""] * 5
            logs.append(CommandLog(*parts[:5]))

    net = Network(version, devices, links, notes, pdus, logs)
    _group_exercises(net)
    return net


def _group_exercises(net: Network) -> None:
    parent = {n: n for n in net.devices}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for l in net.links:
        parent[find(l.a)] = find(l.b)
    comps: dict[str, list] = {}
    for n in net.devices:
        comps.setdefault(find(n), []).append(n)
    groups = []
    for members in comps.values():
        if len(members) == 1 and not net.links_of(members[0]):
            net.isolated.append(members[0])
            continue
        groups.append(members)

    # etichette: assegnazione greedy uno-a-uno (coppia nota/gruppo piu' vicina prima)
    label_re = re.compile(r"^(es|ex|esercizio|exercise|parte|part|task)\s*\.?\s*\d+", re.I)

    def norm(t):
        t = re.sub(r"\s+", " ", t.strip().upper())
        return re.sub(r"^(ES|EX)\s*\.?\s*(\d+)", r"ES \2", t)

    pairs = []
    for note in net.notes:
        if not label_re.match(note.text) or len(note.text) > 40:
            continue
        for i, g in enumerate(groups):
            dist = min(math.hypot(net.devices[dn].x - note.x, net.devices[dn].y - note.y) for dn in g)
            pairs.append((dist, norm(note.text), i))
    pairs.sort()
    names: dict[int, str] = {}
    used = set()
    for dist, text, i in pairs:
        if i in names or text in used:
            continue
        names[i] = text
        used.add(text)

    def sort_key(g):
        ys = [net.devices[n].y for n in g]
        xs = [net.devices[n].x for n in g]
        return (round(min(ys) / 200), min(xs))

    order = sorted(range(len(groups)), key=lambda i: sort_key(groups[i]))
    exercises = []
    for k, i in enumerate(order, 1):
        name = names.get(i, f"Gruppo {k}")
        g = groups[i]
        gset = set(g)
        exercises.append(Exercise(name, sorted(g), [l for l in net.links if l.a in gset],
                                  [name] if i in names else []))
        for dn in g:
            net.devices[dn].exercise = name

    def ex_key(e):
        m = re.search(r"(\d+)", e.name)
        return (0 if e.name.startswith("ES") else 1, int(m.group(1)) if m else 0, e.name)

    net.exercises = sorted(exercises, key=ex_key)


def parse_log_time(s: str):
    try:
        return datetime.strptime(s, "%a %b %d %H:%M:%S %Y")
    except ValueError:
        return None
