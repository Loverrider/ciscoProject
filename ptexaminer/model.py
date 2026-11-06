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

    @property
    def network(self):
        try:
            return ipaddress.IPv4Interface(f"{self.ip}/{self.mask}").network if self.ip and self.mask else None
        except ValueError:
            return None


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
    dhcp_server: list = field(default_factory=list)  # pool di server (host-server)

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
        for p in _iter_ports(e):
            ptype = _txt(p, "TYPE")
            dev.hw_ports.append((ptype, _txt(p, "MACADDRESS"), _txt(p, "POWER", "true") == "true"))
            if dev.kind in ("host", "wireless", "cloud", "other"):
                prefix = PORT_PREFIX.get(ptype, ptype.lstrip("e"))
                idx = counters.get(prefix, 0)
                counters[prefix] = idx + 1
                pname = f"{prefix}{idx}"
                hp = HostPort(pname, ptype, _txt(p, "MACADDRESS"), _txt(p, "IP"), _txt(p, "SUBNET"),
                              _txt(p, "PORT_GATEWAY") or dev.gateway, _txt(p, "PORT_DNS"),
                              _txt(p, "PORT_DHCP_ENABLE") == "true", _txt(p, "POWER", "true") == "true")
                dev.host_ports[pname] = hp
        if dev.kind == "host":
            for pool in e.iter("DHCP_POOL"):
                dev.dhcp_server.append({k.tag: (k.text or "") for k in pool})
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
