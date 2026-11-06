"""Motore di simulazione: domini L2, routing L3, ACL, NAT e tracciamento dei pacchetti.

Non e' Packet Tracer: e' un modello del comportamento IOS/PT sufficientemente
fedele per la didattica (VLAN, trunk/DTP, router-on-a-stick, SVI, statiche,
RIP/OSPF/EIGRP, ACL standard/estese, NAT statico/PAT). Ogni decisione viene
registrata per spiegare *perche'* un pacchetto passa o viene scartato.
"""
from __future__ import annotations

import ipaddress
import re
from collections import deque
from dataclasses import dataclass, field

from .ios_config import Interface, normalize_ifname, wildcard_to_mask
from .model import Device, Link, Network

IP = ipaddress.IPv4Address
NET = ipaddress.IPv4Network

DCE_LIKE = {"switch", "l3switch", "hub", "wireless"}   # lato "switch" per i cavi
DTE_LIKE = {"router", "host", "cloud", "other"}


def ip_in(ip: str, net) -> bool:
    try:
        return net is not None and IP(ip) in net
    except ValueError:
        return False


def classful(ip: str) -> NET:
    first = int(ip.split(".")[0])
    plen = 8 if first < 128 else 16 if first < 192 else 24
    return NET(f"{ip}/{plen}", strict=False)


# ===================================================================== L3 interfaces
@dataclass
class L3If:
    dev: str
    name: str
    ip: str
    mask: str
    port: str | None          # porta fisica (None per SVI/loopback)
    tag: int | None = None    # VLAN dot1Q per subinterfacce
    svi_vlan: int | None = None
    up: bool = True
    down_reason: str = ""
    kind: str = "routed"      # routed | host | svi | loopback | sub

    @property
    def id(self):
        return f"{self.dev}|{self.name}"

    @property
    def network(self):
        try:
            return ipaddress.IPv4Interface(f"{self.ip}/{self.mask}").network
        except ValueError:
            return None

    @property
    def iface(self):
        return ipaddress.IPv4Interface(f"{self.ip}/{self.mask}")


@dataclass
class Route:
    prefix: NET
    proto: str        # C L S S* R O D
    ad: int
    metric: int
    next_hop: str | None
    out_if: str | None
    note: str = ""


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
    category: str = ""            # l1 | l2 | l3 | acl | nat | host | ok
    root_key: tuple | None = None
    fix: list = field(default_factory=list)
    src_ip: str = ""


# ===================================================================== engine
class Engine:
    def __init__(self, net: Network):
        self.net = net
        self.dev = net.devices
        self.link_issues: list[dict] = []
        self.port_state: dict[tuple, tuple] = {}     # (dev, port) -> (up, reason)
        self.l3: dict[str, L3If] = {}
        self.uf: dict = {}
        self.adj: dict = {}
        self.port_map: dict[tuple, dict] = {}        # (dev, port) -> {tag: node}
        self.oper_mode: dict[tuple, str] = {}
        self.routes: dict[str, list[Route]] = {}
        self.adjacencies: list[dict] = []
        self.proto_issues: list[dict] = []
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

    def is_routing(self, d: Device) -> bool:
        if d.kind == "router":
            return not (d.config and d.config.no_ip_routing)
        if d.kind == "l3switch":
            return bool(d.config and d.config.ip_routing)
        return False

    # ------------------------------------------------------------- build
    def _build(self):
        self._port_states()
        self._l3_interfaces()
        self._l2_maps()
        self._l2_union()
        self._svi_state()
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
            self.port_state[(l.a, normalize_ifname(l.pa))] = (ok, why)
            self.port_state[(l.b, normalize_ifname(l.pb))] = (ok, why)

    def port_up(self, dev: str, port: str) -> tuple[bool, str]:
        return self.port_state.get((dev, normalize_ifname(port)), (False, f"nessun cavo collegato a {dev} {port}"))

    def _l3_interfaces(self):
        for d in self.dev.values():
            if d.kind == "host" or (d.kind in ("wireless", "cloud", "other") and d.host_ports):
                for hp in d.host_ports.values():
                    if not hp.ip or not hp.mask:
                        continue
                    up, why = self.port_up(d.name, hp.name)
                    self._add_l3(L3If(d.name, hp.name, hp.ip, hp.mask, hp.name, up=up, down_reason=why, kind="host"))
                continue
            if d.config is None:
                continue
            for ifc in d.config.interfaces.values():
                if not ifc.ip or not ifc.mask:
                    continue
                n = ifc.name
                if n.startswith("Vlan"):
                    try:
                        v = int(n[4:])
                    except ValueError:
                        continue
                    self._add_l3(L3If(d.name, n, ifc.ip, ifc.mask, None, svi_vlan=v, kind="svi",
                                      up=not ifc.shutdown, down_reason=f"{d.name} {n} in shutdown" if ifc.shutdown else ""))
                elif n.startswith("Loopback"):
                    self._add_l3(L3If(d.name, n, ifc.ip, ifc.mask, None, kind="loopback", up=not ifc.shutdown))
                elif ifc.is_sub:
                    par = d.iface(ifc.parent)
                    up, why = self.port_up(d.name, ifc.parent)
                    if ifc.shutdown:
                        up, why = False, f"{d.name} {n} in shutdown"
                    if par is not None and par.shutdown:
                        up, why = False, f"interfaccia fisica {d.name} {ifc.parent} in shutdown"
                    if ifc.encapsulation_vlan is None:
                        up, why = False, f"{d.name} {n}: manca 'encapsulation dot1Q'"
                    self._add_l3(L3If(d.name, n, ifc.ip, ifc.mask, ifc.parent,
                                      tag=None if ifc.encapsulation_native else ifc.encapsulation_vlan,
                                      up=up, down_reason=why, kind="sub"))
                else:
                    if d.kind in ("switch", "l3switch") and ifc.switchport is not False:
                        continue  # IP su porta di switch L2: ignorato da IOS
                    up, why = self.port_up(d.name, n)
                    self._add_l3(L3If(d.name, n, ifc.ip, ifc.mask, n, up=up, down_reason=why))
                for sip, smask in ifc.secondary:
                    pass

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
                        if x.kind == "host" and normalize_ifname(x.port) == pn:
                            m[None] = ("l3", x.id)
                        elif x.kind in ("routed",) and normalize_ifname(x.port) == pn:
                            m[None] = ("l3", x.id)
                        elif x.kind == "sub" and normalize_ifname(x.port) == pn and x.up:
                            m[x.tag] = ("l3", x.id)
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
        for x in self.l3.values():
            if x.kind != "svi":
                continue
            d = self.dev[x.dev]
            node = ("vlan", x.dev, x.svi_vlan)
            if not self._vlan_active(d, x.svi_vlan):
                x.up, x.down_reason = False, f"la VLAN {x.svi_vlan} non esiste su {x.dev}"
                continue
            has_port = any(node in m.values() for (dn, _), m in self.port_map.items() if dn == x.dev)
            if not has_port and x.up:
                x.up, x.down_reason = False, f"nessuna porta attiva nella VLAN {x.svi_vlan} su {x.dev}"
            if x.up:
                self._union(("l3", x.id), node, {"a": x.dev, "pa": x.name, "b": x.dev, "pb": f"VLAN {x.svi_vlan}", "tag": None, "internal": True})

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
        return ("l3", x.id)

    def same_domain(self, a: L3If, b: L3If) -> bool:
        return self._find(self.node_of(a)) == self._find(self.node_of(b))

    def domain_members(self, x: L3If) -> list[L3If]:
        r = self._find(self.node_of(x))
        return [y for y in self.l3.values() if y.up and self._find(self.node_of(y)) == r]

    # ----------------------------------------------------------- routing
    def _connected(self, d: Device) -> list[Route]:
        out = []
        for x in self.l3_of(d.name):
            if x.up and x.network is not None:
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
        # statiche
        statics: dict[str, list[Route]] = {}
        for d in self.dev.values():
            if not d.config or d.kind == "host":
                continue
            lst = []
            for sr in d.config.static_routes:
                try:
                    pre = NET(f"{sr.network}/{sr.mask}", strict=False)
                except ValueError:
                    continue
                valid, note, out_if = False, "", sr.interface
                if sr.next_hop:
                    for c in conn.get(d.name, []):
                        if ip_in(sr.next_hop, c.prefix):
                            valid, out_if = True, out_if or c.out_if
                            break
                    if not valid:
                        note = f"next-hop {sr.next_hop} non raggiungibile da reti direttamente connesse"
                if sr.interface and not sr.next_hop:
                    x = self.l3.get(f"{d.name}|{sr.interface}")
                    valid = bool(x and x.up)
                    if not valid:
                        note = f"interfaccia di uscita {sr.interface} non attiva"
                r = Route(pre, "S*" if pre.prefixlen == 0 else "S", sr.distance, 0, sr.next_hop, out_if, note)
                r.valid = valid
                lst.append(r)
            statics[d.name] = lst
        # protocolli dinamici
        dyn: dict[str, list[Route]] = {n: [] for n in self.dev}
        self._run_dynamic(conn, statics, dyn)
        for d in self.dev.values():
            if d.kind == "host":
                continue
            table: dict[NET, list[Route]] = {}
            for r in conn.get(d.name, []):
                table.setdefault(r.prefix, []).append(r)
            if self.is_routing(d) or d.kind in ("router", "l3switch"):
                for r in statics.get(d.name, []):
                    if getattr(r, "valid", True):
                        table.setdefault(r.prefix, []).append(r)
                for r in dyn.get(d.name, []):
                    table.setdefault(r.prefix, []).append(r)
            best = []
            for pre, rs in table.items():
                rs.sort(key=lambda r: (r.ad, r.metric))
                best.append(rs[0])
            if d.kind in ("switch", "l3switch") and not self.is_routing(d) and d.config and d.config.default_gateway:
                best.append(Route(NET("0.0.0.0/0"), "GW", 0, 0, d.config.default_gateway, None, "ip default-gateway"))
            best.sort(key=lambda r: (-r.prefix.prefixlen, int(r.prefix.network_address)))
            self.routes[d.name] = best
        self.statics = statics

    def _iface_cost(self, proto: str, x: L3If, d: Device) -> int:
        n = x.port or x.name
        if proto == "rip":
            return 1
        ifc = d.iface(x.name)
        if proto == "ospf":
            if ifc and ifc.ospf_cost:
                return ifc.ospf_cost
            if n.startswith("Serial"):
                return 64
            if n.startswith("Ethernet"):
                return 10
            return 1
        # eigrp (metrica semplificata: banda + ritardo)
        if n.startswith("Serial"):
            return 2169856
        if n.startswith("Ethernet"):
            return 281600
        if n.startswith("GigabitEthernet"):
            return 2816
        return 28160

    def _participates(self, rp, x: L3If) -> tuple[bool, str | None]:
        ip = x.ip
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

    def _run_dynamic(self, conn, statics, dyn):
        AD = {"ospf": 110, "eigrp": 90, "rip": 120}
        CODE = {"ospf": "O", "eigrp": "D", "rip": "R"}
        # raggruppa i processi: chiave = protocollo + (AS per EIGRP)
        instances: dict[tuple, list] = {}
        for d in self.dev.values():
            if not d.config or not self.is_routing(d):
                continue
            for rp in d.config.routing:
                if rp.protocol not in AD:
                    continue
                key = (rp.protocol, rp.pid if rp.protocol == "eigrp" else "")
                instances.setdefault(key, []).append((d, rp))
        for (proto, asn), members in instances.items():
            parts = []   # (dev, rp, l3if, area, passive)
            for d, rp in members:
                for x in self.l3_of(d.name):
                    if not x.up or x.kind == "host":
                        continue
                    ok, area = self._participates(rp, x)
                    if ok:
                        parts.append((d, rp, x, area, self._is_passive(rp, x.name)))
            # adiacenze
            edges = []   # (from_dev, from_if, to_dev, to_if)
            for i, (da, rpa, xa, aa, pa) in enumerate(parts):
                for db, rpb, xb, ab, pb in parts[i + 1:]:
                    if da.name == db.name or pa or pb:
                        continue
                    if not self.same_domain(xa, xb):
                        continue
                    if xa.network != xb.network:
                        self.proto_issues.append({"proto": proto, "a": da.name, "b": db.name,
                                                  "msg": f"{da.name} {xa.name} ({xa.ip}/{xa.network.prefixlen}) e {db.name} {xb.name} ({xb.ip}/{xb.network.prefixlen}) sono nello stesso segmento ma in subnet diverse: nessuna adiacenza"})
                        continue
                    if proto == "ospf" and str(aa) != str(ab):
                        self.proto_issues.append({"proto": proto, "a": da.name, "b": db.name,
                                                  "msg": f"Area OSPF diversa tra {da.name} {xa.name} (area {aa}) e {db.name} {xb.name} (area {ab}): adiacenza non formata"})
                        continue
                    va, vb = rpa.version, rpb.version
                    a2b = b2a = True
                    if proto == "rip":
                        a2b = not (vb == 2 and va != 2)
                        b2a = not (va == 2 and vb != 2)
                        if not (a2b and b2a):
                            self.proto_issues.append({"proto": proto, "a": da.name, "b": db.name,
                                                      "msg": f"Versione RIP incompatibile tra {da.name} (v{va or '1 default'}) e {db.name} (v{vb or '1 default'})"})
                    self.adjacencies.append({"proto": proto, "asn": asn, "a": da.name, "ia": xa.name, "b": db.name,
                                             "ib": xb.name, "area": aa, "full": a2b and b2a})
                    if a2b:
                        edges.append((da, xa, db, xb, rpb))
                    if b2a:
                        edges.append((db, xb, da, xa, rpa))
            # tabella iniziale: reti proprie
            tables: dict[str, dict] = {}
            own: dict[str, set] = {}
            for d, rp, x, area, passive in parts:
                t = tables.setdefault(d.name, {})
                t[x.network] = (0, None, None, None)   # metric, nh, out_if, learned_from_if
                own.setdefault(d.name, set()).add(x.network)
            for d, rp in members:
                t = tables.setdefault(d.name, {})
                for red in rp.redistribute:
                    if red.startswith("connected"):
                        for r in conn.get(d.name, []):
                            t.setdefault(r.prefix, (0, None, None, None))
                    if red.startswith("static"):
                        for r in statics.get(d.name, []):
                            if getattr(r, "valid", True):
                                t.setdefault(r.prefix, (0, None, None, None))
                if rp.default_originate and any(r.prefix.prefixlen == 0 and getattr(r, "valid", True)
                                                 for r in statics.get(d.name, [])):
                    t.setdefault(NET("0.0.0.0/0"), (0, None, None, None))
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
                        if lf == xa.name and proto != "ospf":
                            continue   # split horizon
                        adv = pre
                        if summ and pre.prefixlen > 0 and classful(str(pre.network_address)) != classful(xa.ip) \
                                and pre.prefixlen > classful(str(pre.network_address)).prefixlen:
                            adv = classful(str(pre.network_address))
                        if proto == "rip" and (rpa.version or 1) == 1 and adv.prefixlen > 0:
                            # RIPv1 non trasporta la maschera: il ricevente usa quella classful
                            # o quella dell'interfaccia se nella stessa major network
                            pass
                        nm = met + cost
                        if proto == "rip" and nm > 15:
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
                    dyn[dn].append(Route(pre, CODE[proto], AD[proto], met, nh, oif, f"{proto.upper()} {asn}".strip()))

    def lookup(self, dev: str, dst: str) -> Route | None:
        for r in self.routes.get(dev, []):
            if ip_in(dst, r.prefix):
                return r
        return None

    # ----------------------------------------------------------- ACL / NAT
    def _acl_match(self, d: Device, acl_name: str, src: str, dst: str, icmp_type: str):
        acl = d.config.acls.get(acl_name) if d.config else None
        if acl is None:
            return True, f"ACL {acl_name} applicata ma non definita (IOS lascia passare tutto)"
        for e in acl.entries:
            if not self._addr_match(src, e.src, e.src_wc):
                continue
            if acl.kind == "extended":
                if e.protocol not in ("ip", "icmp"):
                    continue
                if not self._addr_match(dst, e.dst, e.dst_wc):
                    continue
                if e.protocol == "icmp" and e.icmp_type:
                    want = {"echo": ("echo", "8"), "echo-reply": ("echo-reply", "0")}[icmp_type]
                    if e.icmp_type not in want:
                        continue
            return e.action == "permit", f"ACL {acl_name}: '{e.line}'"
        return False, f"ACL {acl_name}: deny implicito finale (nessuna riga corrisponde)"

    @staticmethod
    def _addr_match(ip: str, addr: str, wc: str) -> bool:
        try:
            m = int(IP(wc)) ^ 0xFFFFFFFF
            return int(IP(ip)) & m == int(IP(addr)) & m
        except ValueError:
            return False

    def _nat_out(self, d: Device, in_x: L3If | None, out_x: L3If, src: str):
        cfg = d.config
        if not cfg or not cfg.nat_rules or in_x is None:
            return None
        ii, oi = cfg.iface(in_x.name), cfg.iface(out_x.name)
        if not (ii and oi and ii.nat == "inside" and oi.nat == "outside"):
            return None
        for r in cfg.nat_rules:
            if r.kind == "static" and r.local == src:
                return r.global_, r.line
            if r.kind == "dynamic" and r.acl:
                ok, _ = self._acl_match(d, r.acl, src, "0.0.0.0", "echo") if r.acl in cfg.acls else (False, "")
                if r.acl not in cfg.acls:
                    continue
                if ok:
                    if r.interface:
                        return out_x.ip, r.line
                    if r.pool and r.pool in cfg.nat_pools:
                        return cfg.nat_pools[r.pool][0], r.line
        return None

    # ----------------------------------------------------------- L2 path
    def l2_path(self, a: L3If, b: L3If) -> list[dict]:
        start, goal = self.node_of(a), self.node_of(b)
        prev = {start: None}
        q = deque([start])
        while q:
            n = q.popleft()
            if n == goal:
                break
            for m, info in self.adj.get(n, []):
                if m not in prev:
                    prev[m] = (n, info)
                    q.append(m)
        if goal not in prev:
            return []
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
            return (f"nessun dispositivo della rete ha l'indirizzo {target_ip}",
                    ("noip", target_ip), [])
        t = targets[0]
        if not t.up:
            return (f"{t.dev} {t.name} ({t.ip}) e' down: {t.down_reason}", ("down", t.id),
                    self._fix_down(t))
        if not x.up:
            return (f"{x.dev} {x.name} e' down: {x.down_reason}", ("down", x.id), self._fix_down(x))
        # percorso fisico (solo link)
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
        # cammina lungo il percorso fisico seguendo il tag VLAN del frame
        cur_dev = x.dev
        inside_vlan = x.svi_vlan if x.kind == "svi" else None   # VLAN interna allo switch corrente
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
        if t.network != x.network:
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
                    fd = self.dev[from_dev]
                    fix = [(d.name, [f"interface {ifc.name}", " switchport mode trunk"])]
                    return (f"{from_dev} {from_port} invia {what} ma {d.name} {port} e' una porta access "
                            f"(VLAN {ifc.access_vlan}): i frame taggati vengono scartati. Trunk configurato solo da un lato.",
                            ("trunkmismatch", d.name, port), fix)
                if ifc.access_vlan not in d.vlan_db:
                    return (f"{d.name} {port}: la VLAN di accesso {ifc.access_vlan} non esiste (porta inattiva)",
                            ("novlan", d.name, ifc.access_vlan), [(d.name, [f"vlan {ifc.access_vlan}"])])
        if d.kind == "router":
            pn = normalize_ifname(port)
            subs = [x for x in self.l3_of(d.name) if x.port and normalize_ifname(x.port) == pn]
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
            d = self.dev[dn]
            ifc = d.iface(p)
            if ifc is not None and ifc.shutdown:
                out.append((dn, [f"interface {ifc.name}", " no shutdown"]))
            if d.kind == "router" and ifc is None:
                out.append((dn, [f"interface {normalize_ifname(p)}", " no shutdown"]))
        return out

    # ----------------------------------------------------------- ping
    def ping(self, src_dev: str, dst_ip: str) -> Trace:
        d = self.dev[src_dev]
        srcs = [x for x in self.l3_of(src_dev) if x.kind in ("host", "routed", "sub", "svi", "loopback")]
        if not srcs:
            return Trace(src_dev, dst_ip, False, [], [], f"{src_dev} non ha un indirizzo IP configurato",
                         src_dev, "host", ("noip_src", src_dev))
        src_x = next((x for x in srcs if x.up), srcs[0])
        if d.kind == "host" and not src_x.up:
            hp = d.host_port(src_x.port)
            return Trace(src_dev, dst_ip, False, [], [], f"{src_dev}: {src_x.down_reason}", src_dev, "l1",
                         ("down", src_x.id), self._fix_down(src_x), src_x.ip)
        ok, hops, reason, failed, cat, key, fix, final_src, final_dst = self._forward(src_dev, src_x.ip, dst_ip, "echo")
        tr = Trace(src_dev, dst_ip, False, hops, [], reason, failed, cat, key, fix, src_x.ip)
        if not ok:
            return tr
        # risposta
        responder = hops[-1].device
        ok2, hops2, reason2, failed2, cat2, key2, fix2, _, _ = self._forward(responder, final_dst, final_src, "echo-reply")
        tr.reply = hops2
        if not ok2:
            tr.reason = "la richiesta arriva ma la risposta non torna: " + reason2
            tr.failed_at, tr.category, tr.root_key, tr.fix = failed2, cat2, key2, fix2
            return tr
        tr.ok, tr.category, tr.reason = True, "ok", "risposta ricevuta"
        return tr

    def _forward(self, start_dev: str, src: str, dst: str, icmp: str):
        hops: list[Hop] = []
        cur = start_dev
        in_x: L3If | None = None
        ttl = 32
        nat_note = ""
        orig_src = src
        while True:
            d = self.dev[cur]
            mine = [x for x in self.l3_of(cur) if x.ip == dst and (x.up or cur == start_dev)]
            if mine:
                x = mine[0]
                hops.append(Hop(cur, "deliver", f"{dst} e' un indirizzo di {cur} ({x.name}): pacchetto consegnato",
                                in_if=in_x.name if in_x else None, src=src, dst=dst))
                return True, hops, "", "", "ok", None, [], src, dst
            if cur != start_dev and not self.is_routing(d):
                why = f"{cur} ha ricevuto un pacchetto per {dst} ma non e' un router (pacchetto scartato)"
                hops.append(Hop(cur, "drop", why, in_if=in_x.name if in_x else None, src=src, dst=dst))
                return False, hops, why, cur, "l3", ("notrouter", cur), [], src, dst
            # ACL in
            if in_x is not None and d.config:
                ifc = d.config.iface(in_x.name)
                if ifc and ifc.acl_in:
                    ok, why = self._acl_match(d, ifc.acl_in, src, dst, icmp)
                    if not ok:
                        msg = f"bloccato in ingresso su {cur} {in_x.name} da {why}"
                        hops.append(Hop(cur, "drop", msg, in_if=in_x.name, src=src, dst=dst))
                        return False, hops, msg, cur, "acl", ("acl", cur, ifc.acl_in, "in"), [], src, dst
                # NAT outside -> inside (traduzione inversa)
                if ifc and ifc.nat == "outside" and d.config.nat_rules:
                    for r in d.config.nat_rules:
                        if r.kind == "static" and r.global_ == dst:
                            nat_note = f"NAT: destinazione {dst} -> {r.local} ({r.line})"
                            dst = r.local
                    if getattr(self, "_nat_table", None):
                        for (rdev, local, glob) in self._nat_table:
                            if rdev == cur and glob == dst and local != dst:
                                nat_note = f"NAT (traduzione inversa): {dst} -> {local}"
                                dst = local
                                break
                    mine = [x for x in self.l3_of(cur) if x.ip == dst]
                    if mine:
                        hops.append(Hop(cur, "deliver", f"consegnato a {cur}. {nat_note}", in_if=in_x.name, src=src, dst=dst))
                        return True, hops, "", "", "ok", None, [], src, dst
            # routing
            out_x, nh, route_txt = None, None, ""
            if d.kind == "host":
                sx = next((x for x in self.l3_of(cur) if x.ip == src), None) or next(iter(self.l3_of(cur)), None)
                hp = d.host_port(sx.port) if sx else None
                if sx.network and ip_in(dst, sx.network):
                    out_x, nh, route_txt = sx, dst, f"{dst} e' nella rete locale {sx.network}: consegna diretta"
                else:
                    gw = hp.gateway if hp else d.gateway
                    if not gw:
                        why = (f"{cur} non ha un default gateway configurato e {dst} non e' nella sua rete "
                               f"{sx.network}")
                        hops.append(Hop(cur, "drop", why, src=src, dst=dst))
                        return False, hops, why, cur, "host", ("nogw", cur), [(cur, [f"Desktop > IP Configuration > Default Gateway = <IP del router nella rete {sx.network}>"])], src, dst
                    if not ip_in(gw, sx.network):
                        why = f"il gateway {gw} di {cur} non appartiene alla sua rete {sx.network}"
                        hops.append(Hop(cur, "drop", why, src=src, dst=dst))
                        return False, hops, why, cur, "host", ("gwsubnet", cur), [(cur, [f"Default Gateway: usare un indirizzo della rete {sx.network}"])], src, dst
                    out_x, nh, route_txt = sx, gw, f"{dst} fuori dalla rete locale: invio al default gateway {gw}"
            else:
                r = self.lookup(cur, dst)
                if r is None:
                    # rotta statica configurata ma inattiva? (es. interfaccia verso il next-hop down)
                    for sr in self.statics.get(cur, []):
                        if getattr(sr, "valid", True) or not ip_in(dst, sr.prefix):
                            continue
                        down = [x for x in self.l3_of(cur) if not x.up and x.network and sr.next_hop and ip_in(sr.next_hop, x.network)]
                        if down:
                            x = down[0]
                            why = (f"{cur}: la rotta statica verso {sr.prefix} via {sr.next_hop} non e' attiva perche' "
                                   f"l'interfaccia {x.name} e' down ({x.down_reason})")
                            hops.append(Hop(cur, "drop", why, in_if=in_x.name if in_x else None, src=src, dst=dst))
                            return False, hops, why, cur, "l1", ("down", x.id), self._fix_down(x), src, dst
                    # rete di destinazione che sarebbe connessa ma l'interfaccia e' down
                    down = [x for x in self.l3_of(cur) if not x.up and x.network and ip_in(dst, x.network)]
                    if down:
                        x = down[0]
                        why = f"{cur}: la rete {x.network} e' su {x.name}, che e' down ({x.down_reason})"
                        hops.append(Hop(cur, "drop", why, in_if=in_x.name if in_x else None, src=src, dst=dst))
                        return False, hops, why, cur, "l1", ("down", x.id), self._fix_down(x), src, dst
                    why = f"{cur} non ha una rotta verso {dst} (nessuna voce nella tabella di routing)"
                    hops.append(Hop(cur, "drop", why, in_if=in_x.name if in_x else None, src=src, dst=dst))
                    return False, hops, why, cur, "l3", ("noroute", cur, self._dst_net(dst)), self._suggest_route(cur, dst), src, dst
                route_txt = f"{r.proto} {r.prefix}" + (f" via {r.next_hop}" if r.next_hop else "") + (f", {r.out_if}" if r.out_if else "")
                if r.proto == "C":
                    out_x = self.l3.get(f"{cur}|{r.out_if}")
                    nh = dst
                else:
                    nh = r.next_hop
                    if nh is None:
                        out_x = self.l3.get(f"{cur}|{r.out_if}")
                        nh = dst
                    else:
                        r2 = next((c for c in self.routes[cur] if c.proto == "C" and ip_in(nh, c.prefix)), None)
                        if r2 is None:
                            r2 = self.lookup(cur, nh)
                            if r2 is not None and r2.proto != "C":
                                r2 = next((c for c in self.routes[cur] if c.proto == "C" and r2.next_hop and ip_in(r2.next_hop, c.prefix)), None)
                        out_x = self.l3.get(f"{cur}|{r2.out_if}") if r2 else None
                if out_x is None:
                    why = f"{cur}: impossibile determinare l'interfaccia di uscita per {dst}"
                    hops.append(Hop(cur, "drop", why, src=src, dst=dst))
                    return False, hops, why, cur, "l3", ("noout", cur, dst), [], src, dst
            # NAT inside -> outside
            if d.config and in_x is not None:
                t = self._nat_out(d, in_x, out_x, src)
                if t:
                    self._nat_table = getattr(self, "_nat_table", [])
                    self._nat_table.append((cur, src, t[0]))
                    nat_note = f"NAT: sorgente {src} -> {t[0]} ({t[1]})"
                    src = t[0]
            # ACL out
            if d.config:
                ifc = d.config.iface(out_x.name)
                if ifc and ifc.acl_out:
                    ok, why = self._acl_match(d, ifc.acl_out, src, dst, icmp)
                    if not ok:
                        msg = f"bloccato in uscita su {cur} {out_x.name} da {why}"
                        hops.append(Hop(cur, "drop", msg, in_if=in_x.name if in_x else None, out_if=out_x.name, src=src, dst=dst))
                        return False, hops, msg, cur, "acl", ("acl", cur, ifc.acl_out, "out"), [], src, dst
            if not out_x.up:
                why = f"interfaccia di uscita {cur} {out_x.name} down: {out_x.down_reason}"
                hops.append(Hop(cur, "drop", why, src=src, dst=dst))
                return False, hops, why, cur, "l1", ("down", out_x.id), self._fix_down(out_x), src, dst
            # ARP nel dominio L2
            cands = [y for y in self.domain_members(out_x) if y.ip == nh and y.id != out_x.id]
            proxy = ""
            if not cands:
                why, key, fix = self.diagnose_l2(out_x, nh)
                cat = "l1" if key[0] in ("down", "linkdown", "nophys") else "l2"
                if key[0] == "noip":
                    cat = "l3" if d.kind != "host" else "host"
                    if d.kind == "host":
                        why = f"il default gateway {nh} di {cur} non esiste: nessun dispositivo ha questo indirizzo"
                        key = ("gwmissing", cur, nh)
                        fix = [(cur, [f"Default Gateway: impostare l'IP del router nella rete {out_x.network}"])]
                msg = f"ARP per {nh} fallita da {cur} {out_x.name}: {why}"
                hops.append(Hop(cur, "drop", msg, in_if=in_x.name if in_x else None, out_if=out_x.name,
                                next_hop=nh, route=route_txt, src=src, dst=dst))
                return False, hops, msg, cur, cat, key, fix, src, dst
            nxt = cands[0]
            if len(cands) > 1:
                proxy = f" ATTENZIONE: IP duplicato {nh} nel segmento ({', '.join(c.dev for c in cands)})"
            l2 = self.l2_path(out_x, nxt)
            detail = route_txt + (f". {nat_note}" if nat_note else "") + proxy
            nat_note = ""
            hops.append(Hop(cur, "forward", detail, in_if=in_x.name if in_x else None, out_if=out_x.name,
                            next_hop=nh, route=route_txt, l2=l2, src=src, dst=dst))
            ttl -= 1
            if ttl <= 0:
                why = "TTL scaduto: probabile loop di routing"
                return False, hops, why, cur, "l3", ("loop", cur, dst), [], src, dst
            cur, in_x = nxt.dev, nxt

    @staticmethod
    def _dst_net(dst):
        return str(NET(f"{dst}/24", strict=False))

    def _suggest_route(self, dev: str, dst: str):
        """Propone una rotta statica verso la rete di dst via un router adiacente che la conosce."""
        target = next((x for x in self.l3.values() if x.network and ip_in(dst, x.network) and x.kind != "host"), None)
        if target is None:
            target = next((x for x in self.l3.values() if x.network and ip_in(dst, x.network)), None)
        if target is None:
            return []
        net = target.network
        for x in self.l3_of(dev):
            if not x.up:
                continue
            for y in self.domain_members(x):
                if y.dev == dev or not self.is_routing(self.dev[y.dev]):
                    continue
                if self.lookup(y.dev, dst):
                    return [(dev, [f"ip route {net.network_address} {net.netmask} {y.ip}"])]
        return [(dev, [f"ip route {net.network_address} {net.netmask} <next-hop>  (oppure configurare un protocollo di routing)"])]
