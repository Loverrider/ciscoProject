"""Motore di simulazione: domini L2, routing L3, ACL, NAT e tracciamento dei pacchetti.

Non e' Packet Tracer: e' un modello del comportamento IOS/PT sufficientemente
fedele per la didattica (VLAN, trunk/DTP, router-on-a-stick, SVI, EtherChannel,
STP, port-security, HSRP, statiche, RIP/OSPF/EIGRP anche IPv6, ACL standard/
estese/IPv6 con porte TCP/UDP, NAT statico/PAT/port forwarding). Ogni decisione
viene registrata per spiegare *perche'* un pacchetto passa o viene scartato.
"""
from __future__ import annotations

import ipaddress
import re
from collections import deque
from dataclasses import dataclass, field, replace

from .ios_config import Interface, normalize_ifname, wildcard_to_mask
from .model import Device, Link, Network

IP = ipaddress.IPv4Address
NET = ipaddress.IPv4Network

DCE_LIKE = {"switch", "l3switch", "hub", "wireless"}   # lato "switch" per i cavi
DTE_LIKE = {"router", "host", "cloud", "other"}

# porte note (nomi accettati da IOS nelle ACL)
PORT_NAMES = {"www": 80, "http": 80, "ftp": 21, "ftp-data": 20, "telnet": 23, "smtp": 25, "domain": 53,
              "tftp": 69, "pop3": 110, "ntp": 123, "snmp": 161, "snmptrap": 162, "syslog": 514, "bootps": 67,
              "bootpc": 68, "tacacs": 49, "https": 443, "ssh": 22, "isakmp": 500, "irc": 194, "nntp": 119}
SERVICE_OF = {("tcp", 80): "HTTP", ("tcp", 443): "HTTPS", ("tcp", 21): "FTP", ("udp", 69): "TFTP",
              ("udp", 53): "DNS", ("udp", 67): "DHCP", ("tcp", 25): "SMTP", ("tcp", 110): "POP3",
              ("udp", 123): "NTP", ("udp", 514): "Syslog", ("udp", 1645): "RADIUS", ("udp", 1812): "RADIUS",
              ("tcp", 49): "TACACS+", ("tcp", 22): "SSH", ("tcp", 23): "Telnet", ("udp", 161): "SNMP"}


def nip(s: str) -> str:
    """forma canonica di un indirizzo (IPv6 compresso maiuscolo)"""
    try:
        a = ipaddress.ip_address(s.strip())
    except (ValueError, AttributeError):
        return s
    return str(a) if a.version == 4 else str(a).upper()


def ver_of(s: str) -> int:
    return 6 if s and ":" in s else 4


def ip_in(ip: str, net) -> bool:
    try:
        return net is not None and ipaddress.ip_address(ip) in net
    except ValueError:
        return False


def is_ll(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_link_local and ":" in ip
    except ValueError:
        return False


def classful(ip: str) -> NET:
    first = int(ip.split(".")[0])
    plen = 8 if first < 128 else 16 if first < 192 else 24
    return NET(f"{ip}/{plen}", strict=False)


def eui64(prefix: str, mac: str) -> str | None:
    try:
        net = ipaddress.IPv6Network(prefix, strict=False)
        m = bytes.fromhex(mac.replace(".", "").replace(":", "").replace("-", ""))
        if len(m) != 6:
            return None
        iid = bytes([m[0] ^ 0x02]) + m[1:3] + b"\xff\xfe" + m[3:]
        return nip(str(ipaddress.IPv6Address(int(net.network_address) | int.from_bytes(iid, "big"))))
    except ValueError:
        return None


@dataclass
class Flow:
    """Il traffico simulato: protocollo, porte, direzione."""
    proto: str = "icmp"           # icmp | tcp | udp
    dport: int | None = None
    sport: int | None = None
    reply: bool = False
    icmp: str = "echo"            # echo | echo-reply

    @property
    def label(self) -> str:
        if self.proto == "icmp":
            return "ping (ICMP)"
        svc = SERVICE_OF.get((self.proto, self.dport if not self.reply else self.sport))
        return f"{svc + ' ' if svc else ''}{self.proto.upper()} {self.dport}"

    def reverse(self) -> "Flow":
        if self.proto == "icmp":
            return Flow("icmp", reply=True, icmp="echo-reply")
        return Flow(self.proto, self.sport, self.dport, True)


# ===================================================================== L3 interfaces
@dataclass
class L3If:
    dev: str
    name: str
    ip: str
    mask: str                 # maschera IPv4 o lunghezza del prefisso IPv6
    port: str | None          # porta fisica (None per SVI/loopback)
    tag: int | None = None    # VLAN dot1Q per subinterfacce
    svi_vlan: int | None = None
    up: bool = True
    down_reason: str = ""
    kind: str = "routed"      # routed | host | svi | loopback | sub | vip
    ll: bool = False          # indirizzo link-local IPv6
    members: list = field(default_factory=list)   # porte membro di un Port-channel L3
    parent: str | None = None  # per gli indirizzi virtuali HSRP: id dell'interfaccia reale
    primary: bool = True

    @property
    def ver(self) -> int:
        return ver_of(self.ip)

    @property
    def id(self):
        return f"{self.dev}|{self.name}" if self.primary else f"{self.dev}|{self.name}|{self.ip}"

    @property
    def node(self):
        return ("l3", f"{self.dev}|{self.name}")

    @property
    def network(self):
        try:
            return ipaddress.ip_interface(f"{self.ip}/{self.mask}").network
        except ValueError:
            return None

    @property
    def iface(self):
        return ipaddress.ip_interface(f"{self.ip}/{self.mask}")


@dataclass
class Route:
    prefix: object
    proto: str        # C L S S* R O D
    ad: int
    metric: int
    next_hop: str | None
    out_if: str | None
    note: str = ""
    valid: bool = True


@dataclass
class Hop:
    device: str
    action: str                   # forward | deliver | drop
    detail: str
    in_if: str | None = None
    out_if: str | None = None
    next_hop: str | None = None
    route: str | None = None
    l2: list = field(default_factory=list)  # [{dev, in, out, vlan}]
    src: str = ""
    dst: str = ""


@dataclass
class Trace:
    src_dev: str
    dst_ip: str
    ok: bool
    request: list
    reply: list
    reason: str = ""
    failed_at: str = ""
    category: str = ""            # l1 | l2 | l3 | acl | nat | host | service | ok
    root_key: tuple | None = None
    fix: list = field(default_factory=list)
    src_ip: str = ""
    proto: str = "ping (ICMP)"
    responder: str = ""


@dataclass
class _Fwd:
    ok: bool
    hops: list
    reason: str = ""
    failed: str = ""
    cat: str = "ok"
    key: tuple | None = None
    fix: list = field(default_factory=list)
    src: str = ""
    dst: str = ""
    flow: Flow | None = None


def port_cost(name: str) -> int:
    n = normalize_ifname(name)
    if n.startswith("TenGigabit"):
        return 2
    if n.startswith("Gigabit"):
        return 4
    if n.startswith("FastEthernet"):
        return 19
    return 100


def _port_ok(spec: str | None, port: int | None) -> bool:
    if spec is None:
        return True
    if port is None:
        return False
    parts = spec.split()
    vals = []
    for v in parts[1:]:
        if v.isdigit():
            vals.append(int(v))
        elif v in PORT_NAMES:
            vals.append(PORT_NAMES[v])
        else:
            return False
    if not vals:
        return False
    op = parts[0]
    if op == "eq":
        return port == vals[0]
    if op == "neq":
        return port != vals[0]
    if op == "gt":
        return port > vals[0]
    if op == "lt":
        return port < vals[0]
    if op == "range" and len(vals) > 1:
        return vals[0] <= port <= vals[1]
    return False


LACP, PAGP = {"active", "passive"}, {"desirable", "auto"}


def channel_compatible(a: str | None, b: str | None) -> tuple[bool, str]:
    if a is None or b is None:
        return False, "solo un lato e' configurato con channel-group"
    if a == "on" and b == "on":
        return True, ""
    if a in LACP and b in LACP:
        return ("active" in (a, b)), "LACP: entrambi i lati sono 'passive', nessuno avvia la negoziazione"
    if a in PAGP and b in PAGP:
        return ("desirable" in (a, b)), "PAgP: entrambi i lati sono 'auto', nessuno avvia la negoziazione"
    if "on" in (a, b):
        return False, f"modo '{a}' da un lato e '{b}' dall'altro: 'on' non negozia, serve 'on' su entrambi i lati"
    return False, f"protocolli diversi: '{a}' e '{b}' (LACP usa active/passive, PAgP desirable/auto)"


# ===================================================================== engine
class Engine:
    def __init__(self, net: Network):
        self.net = net
        self.dev = net.devices
        self.link_issues: list[dict] = []
        self.port_state: dict[tuple, tuple] = {}     # (dev, port) -> (up, reason)
        self.errdisabled: dict[tuple, dict] = {}     # (dev, port) -> {cause, detail}
        self.l3: dict[str, L3If] = {}
        self.uf: dict = {}
        self.adj: dict = {}
        self.port_map: dict[tuple, dict] = {}        # (dev, port) -> {tag: node}
        self.oper_mode: dict[tuple, str] = {}
        self.routes: dict[str, list[Route]] = {}
        self.statics: dict[str, list[Route]] = {}
        self.adjacencies: list[dict] = []
        self.proto_issues: list[dict] = []
        self.bundles: list[dict] = []
        self.member_of: dict[tuple, dict] = {}
        self.hsrp_groups: list[dict] = []
        self.stp: dict[int, dict] = {}
        self.stp_blocked: set = set()
        self.processes: dict[str, list] = {}
        self._nat_table: list = []
        self._build()

    # ------------------------------------------------------------- helpers
    def _find(self, x):
        self.uf.setdefault(x, x)
        while self.uf[x] != x:
            self.uf[x] = self.uf[self.uf[x]]
            x = self.uf[x]
        return x

    def _union(self, a, b, info):
        self.uf[self._find(a)] = self._find(b)
        self.adj.setdefault(a, []).append((b, info))
        self.adj.setdefault(b, []).append((a, info))

    def domain(self, node):
        return self._find(node)

    def is_routing(self, d: Device, ver: int = 4) -> bool:
        if ver == 6:
            return d.kind in ("router", "l3switch") and bool(d.config and d.config.ipv6_routing)
        if d.kind == "router":
            return not (d.config and d.config.no_ip_routing)
        if d.kind == "l3switch":
            return bool(d.config and d.config.ip_routing)
        return False

    def l3if(self, dev: str, name: str | None, ver: int = 4) -> L3If | None:
        if not name:
            return None
        n = normalize_ifname(name)
        best = None
        for x in self.l3.values():
            if x.dev == dev and x.name == n and x.ver == ver and x.kind != "vip":
                if not x.ll:
                    return x
                best = best or x
        return best

    # ------------------------------------------------------------- build
    def _build(self):
        self._etherchannel()
        self._port_states()
        self._l3_interfaces()
        self._l2_maps()
        self._l2_union()
        self._svi_state()
        self._hsrp()
        self._stp()
        self._routing()

    def _admin_up(self, d: Device, port: str) -> tuple[bool, str]:
        if not d.power:
            return False, f"{d.name} e' spento"
        if d.kind in ("host", "wireless", "cloud", "other"):
            hp = d.host_port(port)
            if hp is not None and not hp.power:
                return False, f"porta {port} di {d.name} disattivata"
            return True, ""
        if d.config is None:
            return True, ""
        ifc = d.iface(port)
        if ifc is None:
            if d.kind == "router":
                return False, f"{port} non presente nella configurazione di {d.name}"
            return True, ""
        if ifc.shutdown:
            return False, f"{d.name} {port} e' in shutdown"
        return True, ""

    def cable_ok(self, l: Link) -> tuple[bool, str]:
        if l.medium != "eCopper" or l.cable not in ("eStraightThrough", "eCrossOver"):
            return True, ""
        ka, kb = self.dev[l.a].kind, self.dev[l.b].kind
        ga = "dce" if ka in DCE_LIKE else "dte"
        gb = "dce" if kb in DCE_LIKE else "dte"
        need = "eCrossOver" if ga == gb else "eStraightThrough"
        if l.cable != need:
            nome = {"eCrossOver": "cross-over", "eStraightThrough": "dritto (straight-through)"}
            return False, (f"cavo {nome[l.cable]} tra {l.a} ({ka}) e {l.b} ({kb}): serve un cavo "
                           f"{nome[need]}")
        return True, ""

    # ------------------------------------------------- etherchannel
    def _etherchannel(self):
        groups: dict[tuple, list] = {}
        for l in self.net.links:
            ia = self.dev[l.a].iface(l.pa) if self.dev[l.a].config else None
            ib = self.dev[l.b].iface(l.pb) if self.dev[l.b].config else None
            ga = ia.channel_group if ia else None
            gb = ib.channel_group if ib else None
            if ga is None and gb is None:
                continue
            if ga is not None:
                groups.setdefault((l.a, ga), []).append((l, l.pa, ia, l.b, l.pb, ib))
            if gb is not None:
                groups.setdefault((l.b, gb), []).append((l, l.pb, ib, l.a, l.pa, ia))
        seen = set()
        for (dn, g), members in groups.items():
            if (dn, g) in seen:
                continue
            seen.add((dn, g))
            peers = {m[3] for m in members}
            peer = sorted(peers)[0]
            pmembers = [m for m in members if m[3] == peer]
            pg = {m[5].channel_group if m[5] else None for m in pmembers}
            pgroup = next(iter(pg)) if len(pg) == 1 else None
            if pgroup is not None:
                seen.add((peer, pgroup))
            mode_a = pmembers[0][2].channel_mode
            mode_b = pmembers[0][5].channel_mode if pmembers[0][5] else None
            ok, why = channel_compatible(mode_a, mode_b)
            issues = []
            if not ok:
                issues.append(why)
            if len(peers) > 1:
                issues.append(f"le porte del channel-group {g} di {dn} vanno a dispositivi diversi ({', '.join(sorted(peers))})")
            if None in pg:
                issues.append(f"su {peer} alcune porte collegate non sono nel channel-group")
            # coerenza delle porte membro
            def sig(ifc):
                if ifc is None:
                    return None
                return (ifc.switchport, ifc.mode, ifc.access_vlan if ifc.mode != "trunk" else None,
                        ifc.native_vlan, frozenset(ifc.trunk_allowed), ifc.ip)
            for side, idx in ((dn, 2), (peer, 5)):
                sigs = {sig(m[idx]) for m in pmembers if m[idx] is not None}
                if len(sigs) > 1:
                    issues.append(f"le porte membro su {side} hanno configurazioni diverse (modo/VLAN): IOS le sospende")
            b = {"a": dn, "b": peer, "group_a": g, "group_b": pgroup, "mode_a": mode_a, "mode_b": mode_b,
                 "links": [m[0] for m in pmembers], "ports_a": [normalize_ifname(m[1]) for m in pmembers],
                 "ports_b": [normalize_ifname(m[4]) for m in pmembers], "formed": ok and len(peers) == 1 and None not in pg,
                 "issues": issues, "po_a": f"Port-channel{g}", "po_b": f"Port-channel{pgroup}" if pgroup is not None else ""}
            self.bundles.append(b)
            for m in pmembers:
                self.member_of[(dn, normalize_ifname(m[1]))] = b
                self.member_of[(peer, normalize_ifname(m[4]))] = b

    # ------------------------------------------------- stato porte / err-disabled
    def _macs_behind(self, dev: str, port: str):
        l = self.net.link_at(dev, port)
        if l is None:
            return []
        on, op = l.other(dev)
        od = self.dev[on]
        if od.kind == "host" or (od.kind in ("other", "wireless", "cloud") and od.host_ports):
            hp = od.host_port(op)
            return [hp.mac.lower()] if hp and hp.mac else []
        if od.kind == "router":
            pi = od.port_info.get(normalize_ifname(op))
            return [pi["mac"].lower()] if pi and pi.get("mac") else []
        if od.kind == "hub":
            out = []
            for l2 in self.net.links_of(on):
                if l2 is l:
                    continue
                n2, p2 = l2.other(on)
                d2 = self.dev[n2]
                hp = d2.host_port(p2) if d2.host_ports else None
                if hp and hp.mac:
                    out.append(hp.mac.lower())
            return out
        return None   # switch: indirizzi non determinabili

    def _effective_portfast(self, d: Device, ifc: Interface) -> bool:
        if ifc.portfast is not None:
            return ifc.portfast
        return bool(d.config.portfast_default and ifc.mode == "access")

    def _errdisable(self, d: Device, port: str, l: Link) -> tuple[bool, str] | None:
        if d.kind not in ("switch", "l3switch") or d.config is None:
            return None
        ifc = d.iface(port)
        if ifc is None:
            return None
        on, op = l.other(d.name)
        od = self.dev[on]
        # BPDU guard
        bg = ifc.bpduguard if ifc.bpduguard is not None else (d.config.bpduguard_default and self._effective_portfast(d, ifc))
        if bg and od.kind in ("switch", "l3switch") and (od.iface(op) is None or od.iface(op).switchport is not False):
            self.errdisabled[(d.name, normalize_ifname(port))] = {"cause": "bpduguard", "detail": f"ricevuti BPDU da {on}"}
            return False, f"{d.name} {port} in err-disabled: BPDU guard attivo e dall'altra parte c'e' lo switch {on}"
        # port security
        if ifc.port_security and ifc.mode == "access":
            macs = self._macs_behind(d.name, port)
            if macs:
                allowed = [m.lower() for m in ifc.ps_macs]
                bad = []
                if allowed:
                    room = max(0, ifc.ps_max - len(allowed)) if ifc.ps_sticky else 0
                    unknown = [m for m in macs if m not in allowed]
                    bad = unknown[room:]
                elif len(macs) > ifc.ps_max:
                    bad = macs[ifc.ps_max:]
                if bad:
                    mode = ifc.ps_violation
                    self.errdisabled[(d.name, normalize_ifname(port))] = {"cause": "port-security", "detail": ", ".join(bad),
                                                                          "violation": mode}
                    if mode == "shutdown":
                        return False, (f"{d.name} {port} in err-disabled per violazione di port-security "
                                       f"(MAC non autorizzato {', '.join(bad)})")
                    return False, (f"{d.name} {port}: port-security in modo '{mode}' scarta il traffico del MAC "
                                   f"non autorizzato {', '.join(bad)}")
        return None

    def _port_states(self):
        for l in self.net.links:
            ok, why = True, ""
            if not l.functional:
                ok, why = False, "cavo non funzionante"
            c_ok, c_why = self.cable_ok(l)
            if not c_ok:
                ok, why = False, c_why
            ua, ra = self._admin_up(self.dev[l.a], l.pa)
            ub, rb = self._admin_up(self.dev[l.b], l.pb)
            if not ua:
                ok, why = False, ra
            elif not ub:
                ok, why = False, rb
            if ok:
                for dn, p in ((l.a, l.pa), (l.b, l.pb)):
                    e = self._errdisable(self.dev[dn], p, l)
                    if e:
                        ok, why = e
                        break
            self.port_state[(l.a, normalize_ifname(l.pa))] = (ok, why)
            self.port_state[(l.b, normalize_ifname(l.pb))] = (ok, why)

    def port_up(self, dev: str, port: str) -> tuple[bool, str]:
        return self.port_state.get((dev, normalize_ifname(port)), (False, f"nessun cavo collegato a {dev} {port}"))

    # ------------------------------------------------- interfacce L3
    def _l3_interfaces(self):
        for d in self.dev.values():
            if d.kind == "host" or (d.kind in ("wireless", "cloud", "other") and d.host_ports):
                for hp in d.host_ports.values():
                    up, why = self.port_up(d.name, hp.name)
                    has4 = bool(hp.ip and hp.mask and hp.ip != "0.0.0.0" and not (hp.dhcp and hp.apipa))
                    if has4:
                        self._add_l3(L3If(d.name, hp.name, hp.ip, hp.mask, hp.name, up=up, down_reason=why, kind="host"))
                    first = not has4
                    for a, plen in hp.ipv6:
                        self._add_l3(L3If(d.name, hp.name, nip(a), str(plen), hp.name, up=up, down_reason=why,
                                          kind="host", primary=first))
                        first = False
                    if hp.ipv6_ll and (hp.ipv6 or hp.ipv6_gw):
                        self._add_l3(L3If(d.name, hp.name, nip(hp.ipv6_ll), "64", hp.name, up=up, down_reason=why,
                                          kind="host", ll=True, primary=False))
                continue
            if d.config is None:
                continue
            for ifc in d.config.interfaces.values():
                if not (ifc.ip and ifc.mask) and not ifc.has_ipv6:
                    continue
                n = ifc.name
                base = None
                if n.startswith("Vlan"):
                    try:
                        v = int(n[4:])
                    except ValueError:
                        continue
                    base = dict(port=None, svi_vlan=v, kind="svi", up=not ifc.shutdown,
                                down_reason=f"{d.name} {n} in shutdown" if ifc.shutdown else "")
                elif n.startswith("Loopback"):
                    base = dict(port=None, kind="loopback", up=not ifc.shutdown)
                elif n.startswith("Port-channel"):
                    if d.kind in ("switch", "l3switch") and ifc.switchport is not False:
                        continue
                    g = int(re.sub(r"\D", "", n) or 0)
                    members = [p for (dn, p), b in self.member_of.items()
                               if dn == d.name and ((b["a"] == dn and b["group_a"] == g) or (b["b"] == dn and b["group_b"] == g))]
                    ups = [p for p in members if self.port_up(d.name, p)[0]]
                    b = self.member_of.get((d.name, members[0])) if members else None
                    up, why = True, ""
                    if ifc.shutdown:
                        up, why = False, f"{d.name} {n} in shutdown"
                    elif not members:
                        up, why = False, f"{d.name} {n}: nessuna porta collegata con 'channel-group {g}'"
                    elif b and not b["formed"]:
                        up, why = False, f"{d.name} {n}: EtherChannel non formato ({'; '.join(b['issues'])})"
                    elif not ups:
                        up, why = False, f"{d.name} {n}: tutte le porte membro sono down"
                    base = dict(port=(ups or members or [None])[0], kind="routed", up=up, down_reason=why, members=members)
                elif ifc.is_sub:
                    par = d.iface(ifc.parent)
                    up, why = self.port_up(d.name, ifc.parent)
                    if ifc.shutdown:
                        up, why = False, f"{d.name} {n} in shutdown"
                    if par is not None and par.shutdown:
                        up, why = False, f"interfaccia fisica {d.name} {ifc.parent} in shutdown"
                    if ifc.encapsulation_vlan is None:
                        up, why = False, f"{d.name} {n}: manca 'encapsulation dot1Q'"
                    base = dict(port=ifc.parent, tag=None if ifc.encapsulation_native else ifc.encapsulation_vlan,
                                up=up, down_reason=why, kind="sub")
                else:
                    if d.kind in ("switch", "l3switch") and ifc.switchport is not False:
                        continue  # IP su porta di switch L2: ignorato da IOS
                    if ifc.channel_group is not None:
                        continue  # membro di un Port-channel L3: l'IP sta sul Port-channel
                    up, why = self.port_up(d.name, n)
                    base = dict(port=n, up=up, down_reason=why)
                first = True
                if ifc.ip and ifc.mask:
                    self._add_l3(L3If(d.name, n, ifc.ip, ifc.mask, **base))
                    first = False
                pi = d.port_info.get(n, {})
                v6 = [(nip(a), str(p)) for a, p in ifc.ipv6]
                for pre in ifc.ipv6_eui64:
                    a = eui64(pre, pi.get("mac", "")) if pi.get("mac") else None
                    if a:
                        v6.append((a, pre.split("/")[1] if "/" in pre else "64"))
                for a, p in v6:
                    self._add_l3(L3If(d.name, n, a, p, primary=first, **base))
                    first = False
                ll = ifc.ipv6_ll or (pi.get("ll") if ifc.has_ipv6 else None)
                if not ll and ifc.has_ipv6 and pi.get("mac"):
                    ll = eui64("FE80::/64", pi["mac"])
                if ll:
                    self._add_l3(L3If(d.name, n, nip(ll), "64", ll=True, primary=False, **base))

    def _add_l3(self, x: L3If):
        self.l3[x.id] = x

    def l3_of(self, dev: str) -> list[L3If]:
        return [x for x in self.l3.values() if x.dev == dev]

    # ----------------------------------------------------------- L2 port maps
    def _switch_mode(self, d: Device, port: str) -> str:
        ifc = d.iface(port)
        if ifc is None:
            return "dynamic auto"
        if ifc.mode:
            return ifc.mode
        return "dynamic auto"

    def _oper_mode(self, d: Device, port: str) -> str:
        key = (d.name, normalize_ifname(port))
        if key in self.oper_mode:
            return self.oper_mode[key]
        mode = self._switch_mode(d, port)
        res = mode
        if mode.startswith("dynamic"):
            l = self.net.link_at(d.name, port)
            res = "access"
            if l is not None:
                on, op = l.other(d.name)
                od = self.dev[on]
                if od.kind in ("switch", "l3switch") and self._is_switchport(od, op):
                    om = self._switch_mode(od, op)
                    oifc = od.iface(op)
                    nonego = bool(oifc and oifc.nonegotiate)
                    if not nonego and (om == "trunk" or om == "dynamic desirable" or
                                       (mode == "dynamic desirable" and om.startswith("dynamic"))):
                        res = "trunk"
        self.oper_mode[key] = res
        return res

    def _is_switchport(self, d: Device, port: str) -> bool:
        ifc = d.iface(port)
        return not (ifc is not None and ifc.switchport is False)

    def _vlan_active(self, d: Device, v: int) -> bool:
        return v in d.vlan_db if d.vlan_db else v == 1

    def _l2_maps(self):
        for l in self.net.links:
            for dn, port in ((l.a, l.pa), (l.b, l.pb)):
                d = self.dev[dn]
                key = (dn, normalize_ifname(port))
                up, _ = self.port_state[key]
                m: dict = {}
                if not up:
                    self.port_map[key] = m
                    continue
                if d.kind in ("switch", "l3switch") and self._is_switchport(d, port):
                    ifc = d.iface(port) or Interface(normalize_ifname(port))
                    mode = self._oper_mode(d, port)
                    if mode == "trunk":
                        for v in ifc.trunk_allowed:
                            if self._vlan_active(d, v):
                                m[None if v == ifc.native_vlan else v] = ("vlan", dn, v)
                    else:
                        v = ifc.access_vlan
                        if self._vlan_active(d, v):
                            m[None] = ("vlan", dn, v)
                        if ifc.voice_vlan and self._vlan_active(d, ifc.voice_vlan):
                            m[ifc.voice_vlan] = ("vlan", dn, ifc.voice_vlan)
                elif d.kind in ("hub",) or (d.kind in ("wireless", "cloud", "other") and not d.host_ports):
                    m["*"] = ("hub", dn)
                else:
                    pn = normalize_ifname(port)
                    for x in self.l3_of(dn):
                        if x.kind == "vip":
                            continue
                        on_port = x.port is not None and (normalize_ifname(x.port) == pn or pn in x.members)
                        if not on_port:
                            continue
                        if x.kind in ("host", "routed"):
                            m[None] = x.node
                        elif x.kind == "sub" and x.up:
                            m[x.tag] = x.node
                    if d.kind == "host" and None not in m:
                        m[None] = ("noip", dn, pn)
                self.port_map[key] = m

    def _l2_union(self):
        for l in self.net.links:
            ka, kb = (l.a, normalize_ifname(l.pa)), (l.b, normalize_ifname(l.pb))
            ma, mb = self.port_map.get(ka, {}), self.port_map.get(kb, {})
            if not self.port_state[ka][0]:
                continue
            info = {"a": l.a, "pa": l.pa, "b": l.b, "pb": l.pb}
            if "*" in ma or "*" in mb:
                hub, other = (ma, mb) if "*" in ma else (mb, ma)
                hub_node = hub["*"]
                for tag, node in other.items():
                    if tag == "*":
                        self._union(hub_node, node, dict(info, tag=None))
                    else:
                        self._union((hub_node, tag), node, dict(info, tag=tag))
                continue
            for tag in set(ma) | set(mb):
                if tag in ma and tag in mb:
                    self._union(ma[tag], mb[tag], dict(info, tag=tag))
            ka_, kb_ = self.dev[l.a].kind, self.dev[l.b].kind

            def relevant(t, here, there, kthere):
                if isinstance(t, int) and t >= 1002:
                    return False
                if kthere in ("router", "host") or (kthere == "l3switch" and not self._is_switchport(self.dev[there[0]], there[1])):
                    return False   # il router/host semplicemente non usa quella VLAN
                return True
            only_a = sorted((t for t in ma if t not in mb and relevant(t, l.a, (l.b, l.pb), kb_)), key=lambda t: -1 if t is None else t)
            only_b = sorted((t for t in mb if t not in ma and relevant(t, l.b, (l.a, l.pa), ka_)), key=lambda t: -1 if t is None else t)
            if only_a or only_b:
                self.link_issues.append({"link": l, "only_a": only_a, "only_b": only_b, "ma": ma, "mb": mb})
            if None in ma and None in mb:
                na, nb = ma[None], mb[None]
                if na[0] == "vlan" and nb[0] == "vlan" and na[2] != nb[2]:
                    self.link_issues.append({"link": l, "native_mismatch": (na[2], nb[2]), "ma": ma, "mb": mb})

    def _svi_state(self):
        done = {}
        for x in self.l3.values():
            if x.kind != "svi":
                continue
            d = self.dev[x.dev]
            node = ("vlan", x.dev, x.svi_vlan)
            if x.name in done.get(x.dev, {}):
                x.up, x.down_reason = done[x.dev][x.name]
            else:
                if not self._vlan_active(d, x.svi_vlan):
                    x.up, x.down_reason = False, f"la VLAN {x.svi_vlan} non esiste su {x.dev}"
                else:
                    has_port = any(node in m.values() for (dn, _), m in self.port_map.items() if dn == x.dev)
                    if not has_port and x.up:
                        x.up, x.down_reason = False, f"nessuna porta attiva nella VLAN {x.svi_vlan} su {x.dev}"
                done.setdefault(x.dev, {})[x.name] = (x.up, x.down_reason)
            if x.up:
                self._union(x.node, node, {"a": x.dev, "pa": x.name, "b": x.dev, "pb": f"VLAN {x.svi_vlan}", "tag": None, "internal": True})

    # ----------------------------------------------------------- HSRP
    def _hsrp(self):
        groups: dict[tuple, list] = {}
        for d in self.dev.values():
            if not d.config or d.kind not in ("router", "l3switch"):
                continue
            for ifc in d.config.interfaces.values():
                for g, cfg in ifc.standby.items():
                    x = self.l3if(d.name, ifc.name, 4)
                    if x is None:
                        continue
                    root = self._find(x.node) if x.up else ("down", x.id)
                    groups.setdefault((root, g), []).append({"dev": d.name, "if": ifc.name, "x": x, "ip": cfg["ip"],
                                                            "priority": cfg["priority"], "preempt": cfg["preempt"],
                                                            "version": ifc.standby_version})
        for (root, g), members in groups.items():
            ups = [m for m in members if m["x"].up]
            vips = {m["ip"] for m in members if m["ip"] and m["ip"] != "auto"}
            vip = sorted(vips)[0] if vips else None
            active = standby = None
            if ups:
                order = sorted(ups, key=lambda m: (-m["priority"], -int(ipaddress.ip_address(m["x"].ip))))
                active = order[0]
                standby = order[1] if len(order) > 1 else None
            grp = {"group": g, "vip": vip, "vips": sorted(vips), "members": members,
                   "active": active["dev"] if active else None, "standby": standby["dev"] if standby else None,
                   "versions": sorted({m["version"] for m in members})}
            self.hsrp_groups.append(grp)
            if active and vip:
                x = active["x"]
                vx = L3If(x.dev, x.name, vip, x.mask, x.port, tag=x.tag, svi_vlan=x.svi_vlan, up=True,
                          kind="vip", parent=x.id, primary=False, members=list(x.members))
                if ip_in(vip, x.network) and len(grp["versions"]) == 1:
                    self._add_l3(vx)

    # ----------------------------------------------------------- STP
    def _bridge_id(self, d: Device, v: int):
        prio = d.config.stp_priority.get(v, 32768) if d.config else 32768
        mac = d.base_mac or min((m.lower() for _, m, _ in d.hw_ports if m), default="ffff.ffff.ffff")
        return (prio + v, mac)

    def _stp(self):
        sws = [d for d in self.dev.values() if d.kind in ("switch", "l3switch")]
        vlans = sorted({v for d in sws for v in (d.vlan_db or {1: ""}) if 1 <= v < 1002})
        port_idx = {}
        for d in sws:
            names = sorted(d.config.interfaces) if d.config else []
            for i, n in enumerate(names):
                port_idx[(d.name, n)] = i + 1
        for v in vlans:
            edges = []
            done_bundles = set()
            for l in self.net.links:
                da, db = self.dev[l.a], self.dev[l.b]
                if da.kind not in ("switch", "l3switch") or db.kind not in ("switch", "l3switch"):
                    continue
                ka, kb = (l.a, normalize_ifname(l.pa)), (l.b, normalize_ifname(l.pb))
                if not self.port_state.get(ka, (False,))[0]:
                    continue
                if ("vlan", l.a, v) not in self.port_map.get(ka, {}).values() or ("vlan", l.b, v) not in self.port_map.get(kb, {}).values():
                    continue
                b = self.member_of.get(ka)
                pa, pb, cost = ka[1], kb[1], port_cost(l.pa)
                if b is not None and b["formed"]:
                    if id(b) in done_bundles:
                        continue
                    done_bundles.add(id(b))
                    n = len(b["links"])
                    cost = max(1, int(cost * (0.6 if n == 2 else 0.45)))
                    pa = b["po_a"] if b["a"] == l.a else b["po_b"]
                    pb = b["po_b"] if b["a"] == l.a else b["po_a"]
                edges.append((l.a, pa, l.b, pb, cost))
            if not edges:
                continue
            nodes = sorted({e[0] for e in edges} | {e[2] for e in edges})
            # componenti connesse
            comp = {n: n for n in nodes}

            def f(x):
                while comp[x] != x:
                    comp[x] = comp[comp[x]]
                    x = comp[x]
                return x
            for a, _, b, _, _ in edges:
                comp[f(a)] = f(b)
            by_comp: dict = {}
            for n in nodes:
                by_comp.setdefault(f(n), []).append(n)
            for members in by_comp.values():
                mset = set(members)
                cedges = [e for e in edges if e[0] in mset]
                disabled = [n for n in members if self.dev[n].config and v in self.dev[n].config.stp_disabled]
                redundant = len(cedges) >= len(members)
                info = {"vlan": v, "switches": sorted(members), "redundant": redundant, "disabled": disabled,
                        "blocked": [], "root": None, "root_prio": None, "root_ports": {}, "configured_root": []}
                info["configured_root"] = [n for n in members if self.dev[n].config and v in self.dev[n].config.stp_priority
                                           and self.dev[n].config.stp_priority[v] < 32768]
                bid = {n: self._bridge_id(self.dev[n], v) for n in members}
                root = min(members, key=lambda n: bid[n])
                info["root"], info["root_prio"] = root, bid[root][0]
                # costo verso la root (Dijkstra)
                dist = {n: float("inf") for n in members}
                dist[root] = 0
                todo = set(members)
                while todo:
                    u = min(todo, key=lambda n: (dist[n], bid[n]))
                    todo.discard(u)
                    for a, pa, b, pb, c in cedges:
                        for x, y in ((a, b), (b, a)):
                            if x == u and dist[u] + c < dist[y]:
                                dist[y] = dist[u] + c
                pid = lambda n, p: port_idx.get((n, p), 999)
                root_port = {}
                for n in members:
                    if n == root:
                        continue
                    cands = []
                    for a, pa, b, pb, c in cedges:
                        for x, px, y, py in ((a, pa, b, pb), (b, pb, a, pa)):
                            if x == n:
                                cands.append((dist[y] + c, bid[y], pid(y, py), pid(x, px), px))
                    if cands:
                        root_port[n] = min(cands)[4]
                blocked = []
                for a, pa, b, pb, c in cedges:
                    if root_port.get(a) == pa or root_port.get(b) == pb:
                        # una delle due e' root port, l'altra e' designata
                        continue
                    # segmento senza root port: designata la porta con (costo, BID, port id) minore
                    ka_ = (dist[a], bid[a], pid(a, pa))
                    kb_ = (dist[b], bid[b], pid(b, pb))
                    loser = (b, pb) if ka_ < kb_ else (a, pa)
                    blocked.append(loser)
                info["blocked"] = blocked
                info["root_ports"] = root_port
                info["cost"] = {n: dist[n] for n in members}
                self.stp.setdefault(v, [])
                self.stp[v].append(info)
                if not disabled:
                    for dn, p in blocked:
                        self.stp_blocked.add((dn, p, v))
                        b = None
                        for bb in self.bundles:
                            if (bb["a"] == dn and bb["po_a"] == p) or (bb["b"] == dn and bb["po_b"] == p):
                                b = bb
                        if b:
                            for mp in (b["ports_a"] if b["a"] == dn else b["ports_b"]):
                                self.stp_blocked.add((dn, mp, v))

    def host_attachment(self, dev: str, port: str):
        """(switch, porta, modo, vlan) a cui e' collegata una porta host."""
        l = self.net.link_at(dev, port)
        if l is None:
            return None
        sn, sp = l.other(dev)
        sd = self.dev[sn]
        if sd.kind in ("switch", "l3switch") and self._is_switchport(sd, sp):
            ifc = sd.iface(sp) or Interface(normalize_ifname(sp))
            mode = self._oper_mode(sd, sp)
            return sn, sp, mode, ifc.native_vlan if mode == "trunk" else ifc.access_vlan
        return sn, sp, sd.kind, None

    def node_of(self, x: L3If):
        return x.node

    def same_domain(self, a: L3If, b: L3If) -> bool:
        return self._find(a.node) == self._find(b.node)

    def domain_members(self, x: L3If) -> list[L3If]:
        r = self._find(x.node)
        return [y for y in self.l3.values() if y.up and self._find(y.node) == r]

    # ----------------------------------------------------------- routing
    def _connected(self, d: Device) -> list[Route]:
        out = []
        seen = set()
        for x in self.l3_of(d.name):
            if x.up and x.network is not None and x.kind != "vip" and not x.ll and (x.network, x.name) not in seen:
                seen.add((x.network, x.name))
                out.append(Route(x.network, "C", 0, 0, None, x.name))
        return out

    def _ios_major(self, d: Device) -> float:
        for l in (d.config.raw if d.config else [])[:10]:
            m = re.match(r"version (\d+)\.(\d+)", l.strip())
            if m:
                return float(f"{m.group(1)}.{m.group(2)}")
        return 15.0

    def _routing(self):
        conn = {}
        for d in self.dev.values():
            if d.kind == "host":
                continue
            conn[d.name] = self._connected(d)
        statics: dict[str, list[Route]] = {}
        for d in self.dev.values():
            if not d.config or d.kind == "host":
                continue
            lst = []
            for sr in d.config.static_routes:
                try:
                    pre = ipaddress.ip_network(f"{sr.network}/{sr.mask}", strict=False)
                except ValueError:
                    continue
                valid, note, out_if = False, "", sr.interface
                if sr.next_hop and not is_ll(sr.next_hop):
                    for c in conn.get(d.name, []):
                        if ip_in(sr.next_hop, c.prefix):
                            valid, out_if = True, out_if or c.out_if
                            break
                    if not valid:
                        note = f"next-hop {sr.next_hop} non raggiungibile da reti direttamente connesse"
                if sr.interface and (not sr.next_hop or is_ll(sr.next_hop)):
                    x = self.l3if(d.name, sr.interface, pre.version)
                    if x is None:
                        x = self.l3if(d.name, sr.interface, 4) or self.l3if(d.name, sr.interface, 6)
                    valid = bool(x and x.up)
                    if not valid:
                        note = f"interfaccia di uscita {sr.interface} non attiva"
                elif sr.next_hop and is_ll(sr.next_hop) and not sr.interface:
                    note = f"next-hop link-local {sr.next_hop} senza interfaccia di uscita"
                code = "S*" if pre.prefixlen == 0 else "S"
                lst.append(Route(pre, code, sr.distance, 0, nip(sr.next_hop) if sr.next_hop else None, out_if, note, valid))
            statics[d.name] = lst
        dyn: dict[str, list[Route]] = {n: [] for n in self.dev}
        self._run_dynamic(conn, statics, dyn)
        for d in self.dev.values():
            if d.kind == "host":
                continue
            table: dict = {}
            for r in conn.get(d.name, []):
                table.setdefault(r.prefix, []).append(r)
            for r in statics.get(d.name, []) + dyn.get(d.name, []):
                v = r.prefix.version
                if not r.valid:
                    continue
                if v == 4 and not (self.is_routing(d) or d.kind in ("router", "l3switch")):
                    continue
                if v == 6 and not self.is_routing(d, 6):
                    continue
                table.setdefault(r.prefix, []).append(r)
            best = []
            for pre, rs in table.items():
                rs.sort(key=lambda r: (r.ad, r.metric))
                best.append(rs[0])
            if d.kind in ("switch", "l3switch") and not self.is_routing(d) and d.config and d.config.default_gateway:
                best.append(Route(NET("0.0.0.0/0"), "GW", 0, 0, d.config.default_gateway, None, "ip default-gateway"))
            best.sort(key=lambda r: (r.prefix.version, -r.prefix.prefixlen, int(r.prefix.network_address)))
            self.routes[d.name] = best
        self.statics = statics

    def _iface_cost(self, proto: str, x: L3If, d: Device) -> int:
        n = x.port or x.name
        if proto in ("rip", "ripng"):
            return 1
        ifc = d.iface(x.name)
        if proto in ("ospf", "ospfv3"):
            if ifc and ifc.ospf_cost:
                return ifc.ospf_cost
            if n.startswith("Serial"):
                return 64
            if n.startswith("Ethernet"):
                return 10
            return 1
        if n.startswith("Serial"):
            return 2169856
        if n.startswith("Ethernet"):
            return 281600
        if n.startswith("GigabitEthernet"):
            return 2816
        return 28160

    def _participates(self, rp, x: L3If) -> tuple[bool, str | None]:
        ip = x.ip
        if rp.v6 != (x.ver == 6) or x.ll or x.kind == "vip":
            return False, None
        if rp.v6:
            ifc = self.dev[x.dev].iface(x.name)
            if ifc is None:
                return False, None
            if rp.protocol == "ospfv3" and ifc.ipv6_ospf and str(ifc.ipv6_ospf[0]) == str(rp.pid):
                return True, ifc.ipv6_ospf[1]
            if rp.protocol == "ripng" and ifc.ipv6_rip and ifc.ipv6_rip == rp.pid:
                return True, None
            if rp.protocol == "eigrp6" and ifc.ipv6_eigrp and str(ifc.ipv6_eigrp) == str(rp.pid):
                return True, None
            return False, None
        if rp.protocol == "ospf":
            for net, wc, area in rp.networks:
                try:
                    m = int(IP(wc)) ^ 0xFFFFFFFF
                    if int(IP(ip)) & m == int(IP(net)) & m:
                        return True, area
                except ValueError:
                    continue
            return False, None
        if rp.protocol == "eigrp":
            for net, wc in rp.networks:
                try:
                    n = classful(net) if wc is None else NET(f"{net}/{wildcard_to_mask(wc)}", strict=False)
                    if IP(ip) in n:
                        return True, None
                except ValueError:
                    continue
            return False, None
        if rp.protocol == "rip":
            for net in rp.networks:
                try:
                    if IP(ip) in classful(net):
                        return True, None
                except ValueError:
                    continue
        return False, None

    def _is_passive(self, rp, ifname: str) -> bool:
        if rp.passive_default:
            return ifname not in rp.no_passive
        return ifname in rp.passive

    def processes_of(self, d: Device) -> list:
        """processi di routing del dispositivo, compresi quelli IPv6 creati dai comandi di interfaccia"""
        if d.name in self.processes:
            return self.processes[d.name]
        from .ios_config import RoutingProcess
        procs = list(d.config.routing) if d.config else []
        if d.config:
            for ifc in d.config.interfaces.values():
                for proto, pid in (("ospfv3", ifc.ipv6_ospf[0] if ifc.ipv6_ospf else None),
                                   ("ripng", ifc.ipv6_rip), ("eigrp6", ifc.ipv6_eigrp)):
                    if pid is None:
                        continue
                    if not any(p.protocol == proto and str(p.pid) == str(pid) for p in procs):
                        procs.append(RoutingProcess(proto, str(pid), lines=["(creato dal comando di interfaccia)"]))
        self.processes[d.name] = procs
        return procs

    def _process_ok(self, d: Device, rp) -> tuple[bool, str]:
        if rp.protocol in ("ospfv3", "eigrp6"):
            if rp.shutdown:
                return False, f"{d.name}: il processo {rp.protocol.upper()} {rp.pid} e' in shutdown (serve 'no shutdown')"
            has_v4 = any(x.ver == 4 and x.up for x in self.l3_of(d.name))
            if not rp.router_id and not has_v4:
                return False, (f"{d.name}: {('OSPFv3' if rp.protocol == 'ospfv3' else 'EIGRP per IPv6')} {rp.pid} non parte: "
                               f"manca il router-id (nessun indirizzo IPv4 da cui ricavarlo)")
        return True, ""

    def _run_dynamic(self, conn, statics, dyn):
        AD = {"ospf": 110, "eigrp": 90, "rip": 120, "ospfv3": 110, "eigrp6": 90, "ripng": 120}
        CODE = {"ospf": "O", "eigrp": "D", "rip": "R", "ospfv3": "O", "eigrp6": "D", "ripng": "R"}
        NAME = {"ospf": "OSPF", "eigrp": "EIGRP", "rip": "RIP", "ospfv3": "OSPFv3", "eigrp6": "EIGRPv6", "ripng": "RIPng"}
        instances: dict[tuple, list] = {}
        for d in self.dev.values():
            if not d.config:
                continue
            for rp in self.processes_of(d):
                if rp.protocol not in AD or not self.is_routing(d, 6 if rp.v6 else 4):
                    continue
                ok, why = self._process_ok(d, rp)
                if not ok:
                    self.proto_issues.append({"proto": rp.protocol, "a": d.name, "b": d.name, "msg": why, "kind": "process"})
                    continue
                key = (rp.protocol, rp.pid if rp.protocol in ("eigrp", "eigrp6") else "")
                instances.setdefault(key, []).append((d, rp))
        for (proto, asn), members in instances.items():
            v6 = proto in ("ospfv3", "ripng", "eigrp6")
            parts = []   # (dev, rp, l3if, area, passive)
            for d, rp in members:
                for x in self.l3_of(d.name):
                    if not x.up or x.kind in ("host", "vip"):
                        continue
                    ok, area = self._participates(rp, x)
                    if ok:
                        parts.append((d, rp, x, area, self._is_passive(rp, x.name)))
            edges = []
            for i, (da, rpa, xa, aa, pa) in enumerate(parts):
                for db, rpb, xb, ab, pb in parts[i + 1:]:
                    if da.name == db.name or pa or pb:
                        continue
                    if not self.same_domain(xa, xb):
                        continue
                    if not v6 and xa.network != xb.network:
                        self.proto_issues.append({"proto": proto, "a": da.name, "b": db.name,
                                                  "msg": f"{da.name} {xa.name} ({xa.ip}/{xa.network.prefixlen}) e {db.name} {xb.name} ({xb.ip}/{xb.network.prefixlen}) sono nello stesso segmento ma in subnet diverse: nessuna adiacenza"})
                        continue
                    if proto in ("ospf", "ospfv3") and str(aa) != str(ab):
                        self.proto_issues.append({"proto": proto, "a": da.name, "b": db.name,
                                                  "msg": f"Area {NAME[proto]} diversa tra {da.name} {xa.name} (area {aa}) e {db.name} {xb.name} (area {ab}): adiacenza non formata"})
                        continue
                    if proto in ("ospf", "ospfv3") and rpa.router_id and rpa.router_id == rpb.router_id:
                        self.proto_issues.append({"proto": proto, "a": da.name, "b": db.name,
                                                  "msg": f"{da.name} e {db.name} hanno lo stesso router-id {rpa.router_id}: {NAME[proto]} non forma l'adiacenza"})
                        continue
                    va, vb = rpa.version, rpb.version
                    a2b = b2a = True
                    if proto == "rip":
                        a2b = not (vb == 2 and va != 2)
                        b2a = not (va == 2 and vb != 2)
                        if not (a2b and b2a):
                            self.proto_issues.append({"proto": proto, "a": da.name, "b": db.name,
                                                      "msg": f"Versione RIP incompatibile tra {da.name} (v{va or '1 default'}) e {db.name} (v{vb or '1 default'})"})
                    self.adjacencies.append({"proto": NAME[proto].lower() if v6 else proto, "asn": asn, "a": da.name, "ia": xa.name, "b": db.name,
                                             "ib": xb.name, "area": aa, "full": a2b and b2a})
                    if a2b:
                        edges.append((da, xa, db, xb, rpb))
                    if b2a:
                        edges.append((db, xb, da, xa, rpa))
            tables: dict[str, dict] = {}
            own: dict[str, set] = {}
            for d, rp, x, area, passive in parts:
                t = tables.setdefault(d.name, {})
                t[x.network] = (0, None, None, None)
                own.setdefault(d.name, set()).add(x.network)
            for d, rp in members:
                t = tables.setdefault(d.name, {})
                fam = 6 if v6 else 4
                for red in rp.redistribute:
                    if red.startswith("connected"):
                        for r in conn.get(d.name, []):
                            if r.prefix.version == fam:
                                t.setdefault(r.prefix, (0, None, None, None))
                    if red.startswith("static"):
                        for r in statics.get(d.name, []):
                            if r.valid and r.prefix.version == fam:
                                t.setdefault(r.prefix, (0, None, None, None))
                if rp.default_originate and any(r.prefix.prefixlen == 0 and r.valid and r.prefix.version == fam
                                                 for r in statics.get(d.name, [])):
                    t.setdefault(ipaddress.ip_network("::/0" if v6 else "0.0.0.0/0"), (0, None, None, None))
            rp_of = {d.name: rp for d, rp in members}
            for _ in range(40):
                changed = False
                for da, xa, db, xb, rpb in edges:
                    rpa = rp_of[da.name]
                    summ = proto in ("rip", "eigrp") and (
                        rpa.auto_summary if rpa.auto_summary is not None else
                        (proto == "rip" and (rpa.version or 1) == 1) or self._ios_major(da) < 15)
                    cost = self._iface_cost(proto, xb, db)
                    tb = tables.setdefault(db.name, {})
                    for pre, (met, nh, oif, lf) in list(tables.get(da.name, {}).items()):
                        if lf == xa.name and proto not in ("ospf", "ospfv3"):
                            continue   # split horizon
                        adv = pre
                        if summ and pre.prefixlen > 0 and classful(str(pre.network_address)) != classful(xa.ip) \
                                and pre.prefixlen > classful(str(pre.network_address)).prefixlen:
                            adv = classful(str(pre.network_address))
                        nm = met + cost
                        if proto in ("rip", "ripng") and nm > 15:
                            continue
                        cur = tb.get(adv)
                        if cur is None or nm < cur[0]:
                            if cur is not None and cur[0] == 0:
                                continue
                            tb[adv] = (nm, xa.ip, xb.name, xb.name)
                            changed = True
                if not changed:
                    break
            for dn, t in tables.items():
                for pre, (met, nh, oif, lf) in t.items():
                    if nh is None:
                        continue
                    if pre in own.get(dn, set()):
                        continue
                    dyn[dn].append(Route(pre, CODE[proto], AD[proto], met, nh, oif, f"{NAME[proto]} {asn}".strip()))

    def lookup(self, dev: str, dst: str) -> Route | None:
        for r in self.routes.get(dev, []):
            if ip_in(dst, r.prefix):
                return r
        return None

    # ----------------------------------------------------------- ACL / NAT
    def acl_match(self, d: Device, acl_name: str, src: str, dst: str, flow: Flow | None = None):
        flow = flow or Flow()
        acl = d.config.acls.get(acl_name) if d.config else None
        if acl is None:
            return True, f"ACL {acl_name} applicata ma non definita (IOS lascia passare tutto)"
        for e in acl.entries:
            if not self._addr_match(src, e.src, e.src_wc):
                continue
            if acl.kind != "standard":
                p = e.protocol
                if p in ("ip", "ipv6"):
                    pass
                elif p in ("icmp", "icmpv6"):
                    if flow.proto != "icmp":
                        continue
                    if e.icmp_type:
                        want = {"echo": ("echo", "8", "echo-request", "128"),
                                "echo-reply": ("echo-reply", "0", "129")}[flow.icmp]
                        if e.icmp_type not in want:
                            continue
                elif p in ("tcp", "udp"):
                    if flow.proto != p:
                        continue
                    if not _port_ok(e.src_port, flow.sport) or not _port_ok(e.dst_port, flow.dport):
                        continue
                    if e.established and not (p == "tcp" and flow.reply):
                        continue
                else:
                    continue
                if not self._addr_match(dst, e.dst, e.dst_wc):
                    continue
            return e.action == "permit", f"ACL {acl_name}: '{e.line}'"
        return False, f"ACL {acl_name}: deny implicito finale (nessuna riga corrisponde)"

    # compatibilita' con il nome precedente
    def _acl_match(self, d, acl_name, src, dst, icmp="echo"):
        return self.acl_match(d, acl_name, src, dst, Flow("icmp", icmp=icmp if isinstance(icmp, str) else "echo"))

    @staticmethod
    def _addr_match(ip: str, addr: str, wc: str) -> bool:
        if addr == "any" or wc == "any":
            return True
        try:
            if wc == "prefix":
                return ipaddress.ip_address(ip) in ipaddress.ip_network(addr, strict=False)
            if ":" in ip:
                return False
            m = int(IP(wc)) ^ 0xFFFFFFFF
            return int(IP(ip)) & m == int(IP(addr)) & m
        except ValueError:
            return False

    def _nat_out(self, d: Device, in_x: L3If | None, out_x: L3If, src: str, flow: Flow):
        cfg = d.config
        if not cfg or not cfg.nat_rules or in_x is None or out_x.ver != 4:
            return None
        ii, oi = cfg.iface(in_x.name), cfg.iface(out_x.name)
        if not (ii and oi and ii.nat == "inside" and oi.nat == "outside"):
            return None
        for r in cfg.nat_rules:
            if r.kind == "static" and r.local == src:
                if r.proto:
                    if flow.proto == r.proto and flow.sport == r.lport:
                        return r.global_, r.line, r.gport
                    continue
                return r.global_, r.line, None
            if r.kind == "dynamic" and r.acl and r.acl in cfg.acls:
                ok, _ = self.acl_match(d, r.acl, src, "0.0.0.0", Flow())
                if ok:
                    if r.interface:
                        return out_x.ip, r.line, None
                    if r.pool and r.pool in cfg.nat_pools:
                        return cfg.nat_pools[r.pool][0], r.line, None
        return None

    # ----------------------------------------------------------- servizi in ascolto
    def listening(self, d: Device, dst: str, flow: Flow, src: str = "") -> tuple[bool, str]:
        if flow.proto == "icmp":
            return True, ""
        key = (flow.proto, flow.dport)
        name = SERVICE_OF.get(key, f"{flow.proto.upper()} {flow.dport}")
        if d.kind in ("host", "other", "wireless", "cloud") and not d.config:
            sv = d.services
            if sv is None:
                return False, f"{d.name} non e' un server: nessun servizio {name} in ascolto"
            lst = sv.listening()
            if key in lst.values() or (key == ("udp", 1812) and sv.aaa):
                return True, ""
            return False, f"il servizio {name} e' disattivato su {d.name} (scheda Services)"
        cfg = d.config
        if cfg is None:
            return False, f"{d.name} non offre il servizio {name}"
        if key in (("tcp", 22), ("tcp", 23)):
            ssh = key[1] == 22
            vty = cfg.line("vty")
            if vty is None or not (vty.password or vty.login_local or (cfg.aaa and vty.login_auth is not None) or cfg.aaa):
                return False, f"{d.name}: linee vty senza password/autenticazione: l'accesso remoto viene rifiutato"
            tr = (vty.transport or "all").lower()
            if tr != "all" and ("ssh" if ssh else "telnet") not in tr:
                return False, f"{d.name}: 'transport input {tr}' sulle linee vty non ammette {name}"
            if ssh and not (cfg.ssh or d.rsa_bits):
                return False, f"{d.name}: SSH non attivo (mancano le chiavi RSA: 'crypto key generate rsa')"
            if ssh and not (vty.login_local or cfg.aaa):
                return False, f"{d.name}: SSH richiede 'login local' (o AAA) sulle linee vty e un utente configurato"
            if (vty.login_local and not cfg.users and not cfg.aaa):
                return False, f"{d.name}: 'login local' senza nessun 'username': impossibile autenticarsi"
            if vty.access_class and src:
                ok, why = self.acl_match(d, vty.access_class, src, dst, flow)
                if not ok:
                    return False, f"{d.name}: access-class {vty.access_class} sulle linee vty rifiuta {src} ({why})"
            return True, ""
        if key == ("tcp", 80) and cfg.http_server or key == ("tcp", 443) and cfg.https_server:
            return True, ""
        if key == ("udp", 53) and cfg.dns_server:
            return True, ""
        if key == ("udp", 123) and cfg.ntp_master:
            return True, ""
        if key == ("udp", 67) and cfg.dhcp_pools:
            return True, ""
        return False, f"{d.name} non ha il servizio {name} attivo"

    # ----------------------------------------------------------- L2 path
    def l2_path(self, a: L3If, b: L3If) -> list[dict]:
        out = self._l2_path(a, b, True)
        return out if out is not None else (self._l2_path(a, b, False) or [])

    def _l2_path(self, a: L3If, b: L3If, use_stp: bool):
        start, goal = a.node, b.node
        prev = {start: None}
        q = deque([start])
        while q:
            n = q.popleft()
            if n == goal:
                break
            for m, info in self.adj.get(n, []):
                if m in prev:
                    continue
                if use_stp and self.stp_blocked and not info.get("internal"):
                    v = n[2] if n[0] == "vlan" else (m[2] if m[0] == "vlan" else None)
                    if v is not None and ((info["a"], normalize_ifname(info["pa"]), v) in self.stp_blocked or
                                          (info["b"], normalize_ifname(info["pb"]), v) in self.stp_blocked):
                        continue
                prev[m] = (n, info)
                q.append(m)
        if goal not in prev:
            return None
        steps = []
        n = goal
        while prev[n] is not None:
            p, info = prev[n]
            steps.append((p, n, info))
            n = p
        steps.reverse()
        out = []
        for p, n, info in steps:
            if info.get("internal"):
                continue
            src_dev = p[1].split("|")[0] if p[0] == "l3" else p[1]
            if info["a"] == src_dev:
                fr, fp, to, tp = info["a"], info["pa"], info["b"], info["pb"]
            else:
                fr, fp, to, tp = info["b"], info["pb"], info["a"], info["pa"]
            vlan = n[2] if n[0] == "vlan" else (p[2] if p[0] == "vlan" else None)
            out.append({"from": fr, "from_port": fp, "to": to, "to_port": tp,
                        "tag": info.get("tag"), "vlan": vlan})
        return out

    # ----------------------------------------------------------- diagnosi L2
    def diagnose_l2(self, x: L3If, target_ip: str) -> tuple[str, tuple, list]:
        def nh_desc(t):
            return f"{t.ip} ({t.dev} {t.name})"

        """Spiega perche' target_ip non e' raggiungibile a livello 2 da x."""
        ex = self.dev[x.dev].exercise
        targets = [t for t in self.l3.values() if t.ip == target_ip and self.dev[t.dev].exercise == ex]
        if not targets:
            if is_ll(target_ip):
                return (f"nessuna interfaccia del segmento ha l'indirizzo link-local {target_ip}",
                        ("noip", target_ip), [])
            return (f"nessun dispositivo della rete ha l'indirizzo {target_ip}",
                    ("noip", target_ip), [])
        t = targets[0]
        if not t.up:
            return (f"{t.dev} {t.name} ({t.ip}) e' down: {t.down_reason}", ("down", t.id),
                    self._fix_down(t))
        if not x.up:
            return (f"{x.dev} {x.name} e' down: {x.down_reason}", ("down", x.id), self._fix_down(x))
        path = self._phys_path(x.dev, t.dev)
        if path is None:
            path_any = self._phys_path(x.dev, t.dev, only_up=False)
            if path_any is None:
                return (f"{x.dev} e {t.dev} non sono collegati fisicamente", ("nophys", x.dev, t.dev), [])
            for l in path_any:
                up, why = self.port_up(l.a, l.pa)
                if not up:
                    return (f"collegamento {l.a} {l.pa} - {l.b} {l.pb} non attivo: {why}",
                            ("linkdown", l.a, l.pa), self._fix_link(l, why))
        cur_dev = x.dev
        inside_vlan = x.svi_vlan if x.kind == "svi" else None
        tag = x.tag
        for l in path:
            d = self.dev[cur_dev]
            out_port = l.port_of(cur_dev)
            nd, in_port = l.other(cur_dev)
            if inside_vlan is not None:
                m = self.port_map.get((cur_dev, normalize_ifname(out_port)), {})
                tags = [tg for tg, node in m.items() if node == ("vlan", cur_dev, inside_vlan)]
                if not tags:
                    return self._explain_egress(d, out_port, inside_vlan)
                tag = tags[0]
            elif cur_dev != x.dev and d.kind not in ("hub", "wireless", "cloud", "other"):
                return (f"{nh_desc(t)} si trova oltre {cur_dev} ({d.kind}), quindi non e' nello stesso "
                        f"segmento L2 di {x.dev} {x.name} ({x.network}). Indirizzo/gateway probabilmente errato.",
                        ("otherside", x.id, t.id), [])
            nm = self.port_map.get((nd, normalize_ifname(in_port)), {})
            ndev = self.dev[nd]
            if "*" in nm:
                cur_dev, inside_vlan = nd, None
                continue
            if ndev.kind in ("switch", "l3switch") and self._is_switchport(ndev, in_port):
                if tag not in nm:
                    return self._explain_ingress(ndev, in_port, tag, cur_dev, out_port)
                inside_vlan = nm[tag][2]
            else:
                if nd == t.dev:
                    if tag not in nm:
                        return self._explain_ingress(ndev, in_port, tag, cur_dev, out_port)
                    break
                if tag not in nm:
                    return self._explain_ingress(ndev, in_port, tag, cur_dev, out_port)
                inside_vlan = None
            cur_dev = nd
        if t.kind == "svi" and inside_vlan != t.svi_vlan:
            return (f"il frame arriva su {t.dev} nella VLAN {inside_vlan}, ma l'SVI {t.name} e' nella VLAN {t.svi_vlan}",
                    ("svi", t.id), [])
        if t.network != x.network and not t.ll:
            return (f"{x.dev} {x.name} ({x.ip}/{x.network.prefixlen}) e {t.dev} {t.name} ({t.ip}/{t.network.prefixlen}) "
                    f"hanno subnet diverse", ("subnet", x.id, t.id), [])
        return (f"{x.dev} ({x.ip}) e {t.dev} ({t.ip}) non sono nello stesso dominio di broadcast", ("l2", x.id, t.id), [])

    def _explain_egress(self, d: Device, port: str, vlan):
        ifc = d.iface(port) or Interface(normalize_ifname(port))
        mode = self._oper_mode(d, port)
        if mode == "trunk":
            if vlan not in d.vlan_db:
                return (f"{d.name}: la VLAN {vlan} non esiste nel database VLAN", ("novlan", d.name, vlan),
                        [(d.name, [f"vlan {vlan}", f" name {self.vlan_name(vlan)}"] if self.vlan_name(vlan) else [f"vlan {vlan}"])])
            if vlan not in ifc.trunk_allowed:
                return (f"{d.name} {port}: il trunk non permette la VLAN {vlan} (allowed vlan)",
                        ("notallowed", d.name, port, vlan),
                        [(d.name, [f"interface {ifc.name}", f" switchport trunk allowed vlan add {vlan}"])])
        else:
            return (f"{d.name} {port} e' una porta access nella VLAN {ifc.access_vlan}, ma il traffico e' nella VLAN {vlan}"
                    + (" (la porta dovrebbe probabilmente essere un trunk)" if self._looks_uplink(d, port) else ""),
                    ("accessvlan", d.name, port, vlan),
                    [(d.name, [f"interface {ifc.name}", " switchport mode trunk"])] if self._looks_uplink(d, port)
                    else [(d.name, [f"interface {ifc.name}", f" switchport access vlan {vlan}"])])
        return (f"{d.name} {port} non trasporta la VLAN {vlan}", ("egress", d.name, port, vlan), [])

    def _explain_ingress(self, d: Device, port: str, tag, from_dev, from_port):
        what = "frame senza tag (untagged)" if tag is None else f"frame con tag VLAN {tag}"
        if d.kind in ("switch", "l3switch"):
            ifc = d.iface(port) or Interface(normalize_ifname(port))
            mode = self._oper_mode(d, port)
            if mode == "trunk":
                if tag is not None and tag not in d.vlan_db:
                    name = self.vlan_name(tag)
                    return (f"{d.name}: la VLAN {tag} non esiste nel database VLAN, quindi il trunk {port} "
                            f"scarta il traffico VLAN {tag} proveniente da {from_dev}",
                            ("novlan", d.name, tag), [(d.name, [f"vlan {tag}"] + ([f" name {name}"] if name else []))])
                if tag is not None and tag not in ifc.trunk_allowed:
                    return (f"{d.name} {port}: VLAN {tag} non ammessa sul trunk", ("notallowed", d.name, port, tag),
                            [(d.name, [f"interface {ifc.name}", f" switchport trunk allowed vlan add {tag}"])])
            else:
                if tag is not None:
                    fix = [(d.name, [f"interface {ifc.name}", " switchport mode trunk"])]
                    return (f"{from_dev} {from_port} invia {what} ma {d.name} {port} e' una porta access "
                            f"(VLAN {ifc.access_vlan}): i frame taggati vengono scartati. Trunk configurato solo da un lato.",
                            ("trunkmismatch", d.name, port), fix)
                if ifc.access_vlan not in d.vlan_db:
                    return (f"{d.name} {port}: la VLAN di accesso {ifc.access_vlan} non esiste (porta inattiva)",
                            ("novlan", d.name, ifc.access_vlan), [(d.name, [f"vlan {ifc.access_vlan}"])])
        if d.kind == "router":
            pn = normalize_ifname(port)
            if tag is None:
                return (f"{d.name} {port} riceve frame untagged ma ha solo subinterfacce 802.1Q "
                        f"(la porta dello switch {from_dev} {from_port} dovrebbe essere trunk)",
                        ("trunkmismatch", from_dev, from_port),
                        [(from_dev, [f"interface {normalize_ifname(from_port)}", " switchport mode trunk"])])
            return (f"{d.name} {port}: nessuna subinterfaccia con 'encapsulation dot1Q {tag}'",
                    ("nosub", d.name, port, tag),
                    [(d.name, [f"interface {pn}.{tag}", f" encapsulation dot1Q {tag}", " ip address <IP> <MASK>"])])
        return (f"{d.name} {port} non accetta {what} da {from_dev}", ("ingress", d.name, port, tag), [])

    def _looks_uplink(self, d: Device, port: str) -> bool:
        l = self.net.link_at(d.name, port)
        if not l:
            return False
        od = self.dev[l.other(d.name)[0]]
        return od.kind in ("switch", "l3switch", "router")

    def vlan_name(self, v):
        for d in self.dev.values():
            n = d.vlan_db.get(v)
            if n and not n.startswith("VLAN"):
                return n
        return ""

    def _phys_path(self, a: str, b: str, only_up=True):
        prev = {a: None}
        q = deque([a])
        while q:
            n = q.popleft()
            if n == b:
                break
            for l in self.net.links_of(n):
                if only_up and not self.port_up(l.a, l.pa)[0]:
                    continue
                m = l.other(n)[0]
                if m not in prev:
                    prev[m] = (n, l)
                    q.append(m)
        if b not in prev:
            return None
        path = []
        n = b
        while prev[n] is not None:
            p, l = prev[n]
            path.append(l)
            n = p
        return list(reversed(path))

    def _fix_down(self, x: L3If):
        r = x.down_reason
        if "interfaccia fisica" in r:
            return [(x.dev, [f"interface {x.port}", " no shutdown"])]
        if "err-disabled" in r or "port-security" in r:
            return self._fix_link(self.net.link_at(x.dev, x.port), r) if x.port and self.net.link_at(x.dev, x.port) else []
        if "shutdown" in r and x.dev in r:
            return [(x.dev, [f"interface {x.name}", " no shutdown"])]
        if "encapsulation" in r:
            return [(x.dev, [f"interface {x.name}", f" encapsulation dot1Q {x.name.split('.')[-1]}"])]
        if "VLAN" in r and "non esiste" in r and x.svi_vlan:
            return [(x.dev, [f"vlan {x.svi_vlan}"])]
        l = self.net.link_at(x.dev, x.port) if x.port else None
        if l:
            return self._fix_link(l, r)
        return []

    def _fix_link(self, l: Link, why: str):
        if "cavo" in why and "serve" in why:
            return [("(fisico)", [f"Sostituire il cavo {l.a} {l.pa} <-> {l.b} {l.pb} con quello indicato"])]
        out = []
        for dn, p in ((l.a, l.pa), (l.b, l.pb)):
            ed = self.errdisabled.get((dn, normalize_ifname(p)))
            if ed:
                n = normalize_ifname(p)
                if ed["cause"] == "bpduguard":
                    out.append((dn, [f"interface {n}", " no spanning-tree bpduguard enable", " no spanning-tree portfast",
                                     " shutdown", " no shutdown"]))
                else:
                    ifc = self.dev[dn].iface(n)
                    cmds = [f"interface {n}"]
                    if ifc is not None and ifc.ps_macs:
                        cmds += [f" no switchport port-security mac-address {'sticky ' if ifc.ps_sticky else ''}{m}"
                                 for m in ifc.ps_macs]
                    else:
                        cmds.append(f" switchport port-security maximum {len(self._macs_behind(dn, n) or []) or 2}")
                    out.append((dn, cmds + [" shutdown", " no shutdown"]))
                continue
            d = self.dev[dn]
            ifc = d.iface(p)
            if ifc is not None and ifc.shutdown:
                out.append((dn, [f"interface {ifc.name}", " no shutdown"]))
            if d.kind == "router" and ifc is None:
                out.append((dn, [f"interface {normalize_ifname(p)}", " no shutdown"]))
        return out

    # ----------------------------------------------------------- ping / sonde
    def _source_for(self, dev: str, dst: str) -> L3If | None:
        d = self.dev[dev]
        v = ver_of(dst)
        srcs = [x for x in self.l3_of(dev) if x.ver == v and x.kind != "vip" and (not x.ll or is_ll(dst))]
        if not srcs:
            return None
        if d.kind != "host":
            out_x, nh, _, fail = self._route_out(dev, dst, None)
            if out_x is not None and not out_x.ll:
                return out_x
            if out_x is not None:
                glob = next((x for x in srcs if x.name == out_x.name and not x.ll), None)
                if glob:
                    return glob
        return next((x for x in srcs if x.up and not x.ll), None) or next((x for x in srcs if x.up), srcs[0])

    def ping(self, src_dev: str, dst_ip: str) -> Trace:
        return self.probe(src_dev, dst_ip, Flow())

    def probe(self, src_dev: str, dst_ip: str, flow: Flow | None = None, src_ip: str | None = None,
              check_service: bool = True) -> Trace:
        flow = flow or Flow()
        if flow.proto != "icmp" and flow.sport is None:
            flow = replace(flow, sport=49152 if flow.proto == "tcp" else 49153)
        dst_ip = nip(dst_ip)
        d = self.dev[src_dev]
        self._nat_table = []
        if src_ip:
            src_x = next((x for x in self.l3_of(src_dev) if x.ip == nip(src_ip)), None)
        else:
            src_x = self._source_for(src_dev, dst_ip)
        if src_x is None:
            fam = "IPv6" if ver_of(dst_ip) == 6 else "IPv4"
            return Trace(src_dev, dst_ip, False, [], [], f"{src_dev} non ha un indirizzo {fam} configurato",
                         src_dev, "host", ("noip_src", src_dev), proto=flow.label)
        if d.kind == "host" and not src_x.up:
            return Trace(src_dev, dst_ip, False, [], [], f"{src_dev}: {src_x.down_reason}", src_dev, "l1",
                         ("down", src_x.id), self._fix_down(src_x), src_x.ip, proto=flow.label)
        r = self._forward(src_dev, src_x.ip, dst_ip, flow)
        tr = Trace(src_dev, dst_ip, False, r.hops, [], r.reason, r.failed, r.cat, r.key, r.fix, src_x.ip, proto=flow.label)
        if not r.ok:
            return tr
        responder = r.hops[-1].device
        tr.responder = responder
        if check_service and flow.proto != "icmp":
            ok, why = self.listening(self.dev[responder], r.dst, r.flow, r.src)
            if not ok:
                tr.reason, tr.failed_at, tr.category = why, responder, "service"
                tr.root_key = ("service", responder, f"{r.flow.proto}/{r.flow.dport}")
                r.hops[-1].action, r.hops[-1].detail = "drop", r.hops[-1].detail + f". {why}"
                return tr
        r2 = self._forward(responder, r.dst, r.src, r.flow.reverse())
        tr.reply = r2.hops
        if not r2.ok:
            tr.reason = "la richiesta arriva ma la risposta non torna: " + r2.reason
            tr.failed_at, tr.category, tr.root_key, tr.fix = r2.failed, r2.cat, r2.key, r2.fix
            return tr
        tr.ok, tr.category, tr.reason = True, "ok", "risposta ricevuta"
        return tr

    def _route_out(self, cur: str, dst: str, in_x: L3If | None, src: str = ""):
        """Decisione di instradamento: (out_x, next_hop, testo, fallimento|None)."""
        d = self.dev[cur]
        v = ver_of(dst)
        if d.kind == "host":
            sx = next((x for x in self.l3_of(cur) if x.ip == src), None) or \
                next((x for x in self.l3_of(cur) if x.ver == v and not x.ll), None) or \
                next((x for x in self.l3_of(cur) if x.ver == v), None)
            if sx is None:
                return None, None, "", (f"{cur} non ha un indirizzo IPv{v}", "host", ("noip_src", cur), [])
            hp = d.host_port(sx.port) if sx else None
            if is_ll(dst) or (sx.network and ip_in(dst, sx.network)):
                return sx, dst, f"{dst} e' nella rete locale {sx.network}: consegna diretta", None
            gw = (hp.ipv6_gw if hp else "") if v == 6 else (hp.gateway if hp else d.gateway)
            gw = nip(gw) if gw else ""
            if not gw or gw in ("0.0.0.0", "::"):
                why = (f"{cur} non ha un default gateway {'IPv6 ' if v == 6 else ''}configurato e {dst} non e' "
                       f"nella sua rete {sx.network}")
                fix = [(cur, [f"Desktop > IP Configuration > {'IPv6 Gateway' if v == 6 else 'Default Gateway'} = "
                              f"<IP del router nella rete {sx.network}>"])]
                return None, None, "", (why, "host", ("nogw", cur), fix)
            if not is_ll(gw) and not ip_in(gw, sx.network):
                why = f"il gateway {gw} di {cur} non appartiene alla sua rete {sx.network}"
                return None, None, "", (why, "host", ("gwsubnet", cur),
                                        [(cur, [f"Default Gateway: usare un indirizzo della rete {sx.network}"])])
            if is_ll(gw):
                sx = next((x for x in self.l3_of(cur) if x.ll and x.port == sx.port), sx)
            return sx, gw, f"{dst} fuori dalla rete locale: invio al default gateway {gw}", None
        r = self.lookup(cur, dst)
        if r is None:
            for sr in self.statics.get(cur, []):
                if sr.valid or not ip_in(dst, sr.prefix):
                    continue
                down = [x for x in self.l3_of(cur) if not x.up and x.network and sr.next_hop and ip_in(sr.next_hop, x.network)]
                if down:
                    x = down[0]
                    why = (f"{cur}: la rotta statica verso {sr.prefix} via {sr.next_hop} non e' attiva perche' "
                           f"l'interfaccia {x.name} e' down ({x.down_reason})")
                    return None, None, "", (why, "l1", ("down", x.id), self._fix_down(x))
            down = [x for x in self.l3_of(cur) if not x.up and x.network and not x.ll and ip_in(dst, x.network)]
            if down:
                x = down[0]
                why = f"{cur}: la rete {x.network} e' su {x.name}, che e' down ({x.down_reason})"
                return None, None, "", (why, "l1", ("down", x.id), self._fix_down(x))
            if v == 6 and d.kind in ("router", "l3switch") and not self.is_routing(d, 6) and in_x is not None:
                why = f"{cur} non inoltra pacchetti IPv6: manca 'ipv6 unicast-routing'"
                return None, None, "", (why, "l3", ("noipv6routing", cur), [(cur, ["ipv6 unicast-routing"])])
            why = f"{cur} non ha una rotta verso {dst} (nessuna voce nella tabella di routing)"
            return None, None, "", (why, "l3", ("noroute", cur, self._dst_net(dst)), self._suggest_route(cur, dst))
        route_txt = f"{r.proto} {r.prefix}" + (f" via {r.next_hop}" if r.next_hop else "") + (f", {r.out_if}" if r.out_if else "")
        out_x = None
        if r.proto == "C":
            out_x = self.l3if(cur, r.out_if, v)
            nh = dst
        else:
            nh = r.next_hop
            if nh is None or (is_ll(nh) and r.out_if):
                out_x = self.l3if(cur, r.out_if, v)
                nh = nh or dst
            else:
                r2 = next((c for c in self.routes[cur] if c.proto == "C" and ip_in(nh, c.prefix)), None)
                if r2 is None:
                    r2 = self.lookup(cur, nh)
                    if r2 is not None and r2.proto != "C":
                        r2 = next((c for c in self.routes[cur] if c.proto == "C" and r2.next_hop and ip_in(r2.next_hop, c.prefix)), None)
                out_x = self.l3if(cur, r2.out_if, v) if r2 else None
        if out_x is None:
            why = f"{cur}: impossibile determinare l'interfaccia di uscita per {dst}"
            return None, None, "", (why, "l3", ("noout", cur, dst), [])
        return out_x, nh, route_txt, None

    def _forward(self, start_dev: str, src: str, dst: str, flow: Flow) -> _Fwd:
        hops: list[Hop] = []
        cur = start_dev
        in_x: L3If | None = None
        ttl = 32
        nat_note = ""
        flow = replace(flow)
        v = ver_of(dst)

        def fail(why, failed, cat, key, fix, **hk):
            hops.append(Hop(failed, "drop", why, src=src, dst=dst, **hk))
            return _Fwd(False, hops, why, failed, cat, key, fix, src, dst, flow)

        while True:
            d = self.dev[cur]
            mine = [x for x in self.l3_of(cur) if x.ip == dst and (x.up or cur == start_dev)]
            if mine:
                x = mine[0]
                hops.append(Hop(cur, "deliver", f"{dst} e' un indirizzo di {cur} ({x.name}): pacchetto consegnato"
                                + (f". {nat_note}" if nat_note else ""),
                                in_if=in_x.name if in_x else None, src=src, dst=dst))
                return _Fwd(True, hops, "", "", "ok", None, [], src, dst, flow)
            if cur != start_dev and not self.is_routing(d, v):
                if v == 6 and d.kind in ("router", "l3switch"):
                    why = f"{cur} ha ricevuto un pacchetto IPv6 per {dst} ma non lo inoltra: manca 'ipv6 unicast-routing'"
                    return fail(why, cur, "l3", ("noipv6routing", cur), [(cur, ["ipv6 unicast-routing"])],
                                in_if=in_x.name if in_x else None)
                why = f"{cur} ha ricevuto un pacchetto per {dst} ma non e' un router (pacchetto scartato)"
                return fail(why, cur, "l3", ("notrouter", cur), [], in_if=in_x.name if in_x else None)
            # ACL in
            if in_x is not None and d.config:
                ifc = d.config.iface(in_x.name)
                acl_in = (ifc.acl6_in if v == 6 else ifc.acl_in) if ifc else None
                if acl_in:
                    ok, why = self.acl_match(d, acl_in, src, dst, flow)
                    if not ok:
                        msg = f"bloccato in ingresso su {cur} {in_x.name} da {why}"
                        return fail(msg, cur, "acl", ("acl", cur, acl_in, "in"), [], in_if=in_x.name)
                # NAT outside -> inside (traduzione inversa)
                if ifc and ifc.nat == "outside" and d.config.nat_rules and v == 4:
                    for r in d.config.nat_rules:
                        if r.kind == "static" and r.global_ == dst:
                            if r.proto:
                                if flow.proto == r.proto and flow.dport == r.gport:
                                    nat_note = f"NAT: destinazione {dst}:{r.gport} -> {r.local}:{r.lport} ({r.line})"
                                    dst, flow.dport = r.local, r.lport
                                    break
                                continue
                            nat_note = f"NAT: destinazione {dst} -> {r.local} ({r.line})"
                            dst = r.local
                            break
                    else:
                        for (rdev, local, glob) in self._nat_table:
                            if rdev == cur and glob == dst and local != dst:
                                nat_note = f"NAT (traduzione inversa): {dst} -> {local}"
                                dst = local
                                break
                    mine = [x for x in self.l3_of(cur) if x.ip == dst]
                    if mine:
                        hops.append(Hop(cur, "deliver", f"consegnato a {cur}. {nat_note}", in_if=in_x.name, src=src, dst=dst))
                        return _Fwd(True, hops, "", "", "ok", None, [], src, dst, flow)
            out_x, nh, route_txt, fl = self._route_out(cur, dst, in_x, src)
            if fl:
                why, cat, key, fix = fl
                return fail(why, cur, cat, key, fix, in_if=in_x.name if in_x else None)
            # NAT inside -> outside
            if d.config and in_x is not None:
                t = self._nat_out(d, in_x, out_x, src, flow)
                if t:
                    self._nat_table.append((cur, src, t[0]))
                    nat_note = f"NAT: sorgente {src} -> {t[0]} ({t[1]})"
                    src = t[0]
                    if t[2] is not None:
                        flow.sport = t[2]
            # ACL out (non si applica al traffico generato dal router stesso)
            if d.config and in_x is not None:
                ifc = d.config.iface(out_x.name)
                acl_out = (ifc.acl6_out if v == 6 else ifc.acl_out) if ifc else None
                if acl_out:
                    ok, why = self.acl_match(d, acl_out, src, dst, flow)
                    if not ok:
                        msg = f"bloccato in uscita su {cur} {out_x.name} da {why}"
                        return fail(msg, cur, "acl", ("acl", cur, acl_out, "out"), [],
                                    in_if=in_x.name if in_x else None, out_if=out_x.name)
            if not out_x.up:
                why = f"interfaccia di uscita {cur} {out_x.name} down: {out_x.down_reason}"
                return fail(why, cur, "l1", ("down", out_x.id), self._fix_down(out_x))
            # ARP / Neighbor Discovery nel dominio L2
            cands = [y for y in self.domain_members(out_x) if y.ip == nh and y.node != out_x.node]
            note = ""
            if not cands and is_ll(nh):
                # link-local automatico non noto: il router IPv6 del segmento
                cands = [y for y in self.domain_members(out_x) if y.ver == 6 and y.node != out_x.node and not y.ll
                         and self.is_routing(self.dev[y.dev], 6)]
                if cands:
                    note = f" (link-local {nh} attribuito a {cands[0].dev})"
            if not cands:
                why, key, fix = self.diagnose_l2(out_x, nh)
                cat = "l1" if key[0] in ("down", "linkdown", "nophys") else "l2"
                if key[0] == "noip":
                    cat = "l3" if d.kind != "host" else "host"
                    if d.kind == "host":
                        why = f"il default gateway {nh} di {cur} non esiste: nessun dispositivo ha questo indirizzo"
                        key = ("gwmissing", cur, nh)
                        fix = [(cur, [f"Default Gateway: impostare l'IP del router nella rete {out_x.network}"])]
                proto = "Neighbor Discovery" if v == 6 else "ARP"
                msg = f"{proto} per {nh} fallita da {cur} {out_x.name}: {why}"
                return fail(msg, cur, cat, key, fix, in_if=in_x.name if in_x else None, out_if=out_x.name,
                            next_hop=nh, route=route_txt)
            nxt = cands[0]
            proxy = ""
            if len({c.dev for c in cands}) > 1 and not nxt.ll:
                proxy = f" ATTENZIONE: IP duplicato {nh} nel segmento ({', '.join(c.dev for c in cands)})"
            l2 = self.l2_path(out_x, nxt)
            if nxt.kind == "vip":
                route_txt += f" (indirizzo virtuale HSRP, router attivo {nxt.dev})"
                nxt = self.l3.get(nxt.parent) or nxt
            detail = route_txt + note + (f". {nat_note}" if nat_note else "") + proxy
            nat_note = ""
            hops.append(Hop(cur, "forward", detail, in_if=in_x.name if in_x else None, out_if=out_x.name,
                            next_hop=nh, route=route_txt, l2=l2, src=src, dst=dst))
            ttl -= 1
            if ttl <= 0:
                why = "TTL scaduto: probabile loop di routing"
                return _Fwd(False, hops, why, cur, "l3", ("loop", cur, dst), [], src, dst, flow)
            cur = nxt.dev
            in_x = self.l3if(nxt.dev, nxt.name, v) or nxt

    @staticmethod
    def _dst_net(dst):
        if ":" in dst:
            return str(ipaddress.IPv6Network(f"{dst}/64", strict=False))
        return str(NET(f"{dst}/24", strict=False))

    def _suggest_route(self, dev: str, dst: str):
        """Propone una rotta statica verso la rete di dst via un router adiacente che la conosce."""
        target = next((x for x in self.l3.values() if x.network and not x.ll and ip_in(dst, x.network) and x.kind != "host"), None)
        if target is None:
            target = next((x for x in self.l3.values() if x.network and not x.ll and ip_in(dst, x.network)), None)
        if target is None:
            return []
        net = target.network
        v6 = net.version == 6
        for x in self.l3_of(dev):
            if not x.up or x.ver != net.version or x.ll:
                continue
            for y in self.domain_members(x):
                if y.dev == dev or y.ll or y.ver != net.version or not self.is_routing(self.dev[y.dev], net.version):
                    continue
                if self.lookup(y.dev, dst):
                    if v6:
                        return [(dev, [f"ipv6 route {net} {y.ip}"])]
                    return [(dev, [f"ip route {net.network_address} {net.netmask} {y.ip}"])]
        if v6:
            return [(dev, [f"ipv6 route {net} <next-hop>  (oppure configurare OSPFv3/EIGRP/RIPng)"])]
        return [(dev, [f"ip route {net.network_address} {net.netmask} <next-hop>  (oppure configurare un protocollo di routing)"])]
