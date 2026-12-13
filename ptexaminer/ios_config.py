"""Parser delle running-config Cisco IOS (router, switch, multilayer)."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

IFACE_ABBR = [
    ("gigabitethernet", "GigabitEthernet"), ("fastethernet", "FastEthernet"),
    ("tengigabitethernet", "TenGigabitEthernet"), ("ethernet", "Ethernet"),
    ("serial", "Serial"), ("vlan", "Vlan"), ("loopback", "Loopback"),
    ("port-channel", "Port-channel"), ("tunnel", "Tunnel"),
]
_ABBR_RE = re.compile(r"^([a-zA-Z-]+)\s*([\d/.:]+)$")
_IPV4_RE = re.compile(r"^\d+\.\d+\.\d+\.\d+$")


def is_ipv4(s: str) -> bool:
    return bool(s) and bool(_IPV4_RE.match(s))


def normalize_ifname(name: str) -> str:
    """'fa0/1', 'Fa 0/1', 'g0/0.10' -> 'FastEthernet0/1', ..."""
    name = name.strip()
    m = _ABBR_RE.match(name.replace(" ", ""))
    if not m:
        return name
    prefix, num = m.group(1).lower(), m.group(2)
    for full_l, full in IFACE_ABBR:
        if full_l.startswith(prefix):
            return full + num
    return name


def parse_vlan_list(s: str) -> set[int]:
    out: set[int] = set()
    s = s.strip().lower()
    if s in ("all", ""):
        return set(range(1, 4095))
    if s == "none":
        return set()
    for part in s.split(","):
        part = part.strip()
        if "-" in part:
            a, b = part.split("-")
            out.update(range(int(a), int(b) + 1))
        elif part.isdigit():
            out.add(int(part))
    return out


@dataclass
class Interface:
    name: str
    description: str = ""
    ip: str | None = None
    mask: str | None = None
    secondary: list = field(default_factory=list)
    shutdown: bool = False
    # layer 2
    switchport: bool | None = None          # None = default per tipo device
    mode: str | None = None                 # access | trunk | dynamic auto | dynamic desirable
    access_vlan: int = 1
    trunk_allowed: set = field(default_factory=lambda: set(range(1, 4095)))
    trunk_allowed_explicit: bool = False
    native_vlan: int = 1
    nonegotiate: bool = False
    voice_vlan: int | None = None
    # port security
    port_security: bool = False
    ps_max: int = 1
    ps_sticky: bool = False
    ps_macs: list = field(default_factory=list)       # MAC statici o sticky gia' appresi
    ps_violation: str = "shutdown"
    # etherchannel
    channel_group: int | None = None
    channel_mode: str | None = None                   # on | active | passive | desirable | auto
    # spanning tree
    portfast: bool | None = None
    bpduguard: bool | None = None
    # layer 3 extras
    encapsulation_vlan: int | None = None
    encapsulation_native: bool = False
    helper: list = field(default_factory=list)
    acl_in: str | None = None
    acl_out: str | None = None
    acl6_in: str | None = None
    acl6_out: str | None = None
    nat: str | None = None                  # inside | outside
    clock_rate: str | None = None
    dhcp_client: bool = False
    ospf_cost: int | None = None
    # IPv6
    ipv6: list = field(default_factory=list)          # [(indirizzo, prefixlen)]
    ipv6_eui64: list = field(default_factory=list)    # [prefisso/len]
    ipv6_ll: str | None = None                        # link-local configurato
    ipv6_enable: bool = False
    ipv6_ospf: tuple | None = None                    # (pid, area)
    ipv6_rip: str | None = None
    ipv6_eigrp: str | None = None
    # HSRP
    standby: dict = field(default_factory=dict)       # gruppo -> {ip, priority, preempt}
    standby_version: int = 1
    lines: list = field(default_factory=list)

    @property
    def network(self):
        if self.ip and self.mask:
            try:
                return ipaddress.IPv4Interface(f"{self.ip}/{self.mask}").network
            except ValueError:
                return None
        return None

    @property
    def is_sub(self) -> bool:
        return "." in self.name

    @property
    def parent(self) -> str:
        return self.name.split(".")[0]

    @property
    def has_ipv6(self) -> bool:
        return bool(self.ipv6 or self.ipv6_eui64 or self.ipv6_ll or self.ipv6_enable)


@dataclass
class StaticRoute:
    network: str
    mask: str                     # maschera (IPv4) o lunghezza del prefisso (IPv6)
    next_hop: str | None
    interface: str | None
    distance: int = 1
    line: str = ""
    v6: bool = False


@dataclass
class RoutingProcess:
    protocol: str                 # ospf | rip | eigrp | ospfv3 | ripng | eigrp6
    pid: str = ""
    networks: list = field(default_factory=list)  # ospf: (net, wildcard, area); rip: net; eigrp: (net, wildcard|None)
    passive: set = field(default_factory=set)
    passive_default: bool = False
    no_passive: set = field(default_factory=set)
    version: int | None = None
    auto_summary: bool | None = None
    router_id: str | None = None
    redistribute: list = field(default_factory=list)
    default_originate: bool = False
    shutdown: bool = False
    lines: list = field(default_factory=list)

    @property
    def v6(self) -> bool:
        return self.protocol in ("ospfv3", "ripng", "eigrp6")


@dataclass
class AclEntry:
    action: str                  # permit | deny
    protocol: str = "ip"
    src: str = "any"
    src_wc: str = "any"          # wildcard IPv4, "prefix" per IPv6, "any"
    dst: str = "any"
    dst_wc: str = "any"
    src_port: str | None = None   # "eq 80", "range 20 21", ...
    dst_port: str | None = None
    icmp_type: str | None = None
    established: bool = False
    line: str = ""


@dataclass
class Acl:
    name: str
    kind: str                    # standard | extended | ipv6
    entries: list = field(default_factory=list)


@dataclass
class DhcpPool:
    name: str
    network: str | None = None
    mask: str | None = None
    default_router: str | None = None
    dns: str | None = None
    dns_list: list = field(default_factory=list)
    domain: str | None = None


@dataclass
class NatRule:
    kind: str                    # static | dynamic
    local: str | None = None
    global_: str | None = None
    acl: str | None = None
    pool: str | None = None
    interface: str | None = None
    overload: bool = False
    proto: str | None = None      # tcp | udp per il port forwarding
    lport: int | None = None
    gport: int | None = None
    line: str = ""


@dataclass
class LineCfg:
    kind: str                    # con | vty | aux
    password: bool = False
    login: bool = False
    login_local: bool = False
    login_auth: str | None = None
    transport: str | None = None         # None = default di IOS
    access_class: str | None = None
    exec_timeout: str | None = None


@dataclass
class AaaServer:
    proto: str                   # radius | tacacs
    ip: str
    key: str | None = None
    port: int | None = None
    name: str = ""


@dataclass
class IOSConfig:
    raw: list
    hostname: str = ""
    interfaces: dict = field(default_factory=dict)
    vlans_cfg: dict = field(default_factory=dict)      # vlan id -> name (da config)
    static_routes: list = field(default_factory=list)
    routing: list = field(default_factory=list)
    acls: dict = field(default_factory=dict)
    dhcp_pools: list = field(default_factory=list)
    dhcp_excluded: list = field(default_factory=list)
    nat_rules: list = field(default_factory=list)
    nat_pools: dict = field(default_factory=dict)
    ip_routing: bool = False
    no_ip_routing: bool = False
    ipv6_routing: bool = False
    default_gateway: str | None = None
    enable_secret: bool = False
    enable_password: bool = False
    password_encryption: bool = False
    banner: bool = False
    console_password: bool = False
    vty_password: bool = False
    vty_login_local: bool = False
    vty_transport: str | None = None
    line_cfg: dict = field(default_factory=dict)       # con/vty/aux -> LineCfg
    ssh: bool = False
    ssh_version: int | None = None
    users: list = field(default_factory=list)
    domain_name: str | None = None
    # spanning tree
    stp_mode: str | None = None
    stp_priority: dict = field(default_factory=dict)   # vlan -> priorita'
    stp_disabled: set = field(default_factory=set)
    portfast_default: bool = False
    bpduguard_default: bool = False
    vtp_mode: str | None = None
    vtp_domain: str | None = None
    # servizi IOS
    http_server: bool = False
    https_server: bool = False
    dns_server: bool = False
    name_servers: list = field(default_factory=list)
    ip_hosts: dict = field(default_factory=dict)
    domain_lookup: bool = True
    ntp_servers: list = field(default_factory=list)
    ntp_master: bool = False
    log_hosts: list = field(default_factory=list)
    aaa: bool = False
    aaa_login: dict = field(default_factory=dict)       # lista -> [metodi]
    aaa_servers: list = field(default_factory=list)     # [AaaServer]
    radius_key: str | None = None
    tacacs_key: str | None = None
    snmp_communities: list = field(default_factory=list)

    def iface(self, name: str):
        return self.interfaces.get(normalize_ifname(name))

    def line(self, kind: str) -> LineCfg | None:
        return self.line_cfg.get(kind)


def wildcard_to_mask(wc: str) -> str:
    return str(ipaddress.IPv4Address(0xFFFFFFFF ^ int(ipaddress.IPv4Address(wc))))


def _parse_acl_addr(tokens: list, i: int):
    """ritorna (addr, wildcard, nuovo_indice)"""
    t = tokens[i]
    if t == "any":
        return "any", "any", i + 1
    if t == "host":
        if ":" in tokens[i + 1]:
            return tokens[i + 1] + "/128", "prefix", i + 2
        return tokens[i + 1], "0.0.0.0", i + 2
    if "/" in t:
        return t, "prefix", i + 1
    if i + 1 < len(tokens) and is_ipv4(tokens[i + 1]):
        return t, tokens[i + 1], i + 2
    return t, "0.0.0.0", i + 1


PORT_OPS = ("eq", "neq", "gt", "lt", "range")


def parse_acl_entry(kind: str, rest: str) -> AclEntry | None:
    tok = rest.split()
    if tok and tok[0] == "sequence" and len(tok) > 2:
        tok = tok[2:]
    if tok and tok[0].isdigit():
        tok = tok[1:]
    if not tok or tok[0] not in ("permit", "deny"):
        return None
    e = AclEntry(action=tok[0], line=" ".join(tok))
    i = 1
    if kind == "standard":
        if i < len(tok):
            e.src, e.src_wc, i = _parse_acl_addr(tok, i)
        return e
    if i >= len(tok):
        return e
    e.protocol = tok[i]
    i += 1
    try:
        e.src, e.src_wc, i = _parse_acl_addr(tok, i)
        if i < len(tok) and tok[i] in PORT_OPS:
            n = 3 if tok[i] == "range" else 2
            e.src_port = " ".join(tok[i:i + n])
            i += n
        e.dst, e.dst_wc, i = _parse_acl_addr(tok, i)
        if i < len(tok) and tok[i] in PORT_OPS:
            n = 3 if tok[i] == "range" else 2
            e.dst_port = " ".join(tok[i:i + n])
            i += n
        if i < len(tok):
            if tok[i] == "established":
                e.established = True
            elif e.protocol in ("icmp", "icmpv6") and tok[i] not in ("log", "log-input"):
                e.icmp_type = tok[i]
    except IndexError:
        pass
    return e


def acl_kind_from_number(n: str) -> str:
    if n.isdigit():
        v = int(n)
        if 1 <= v <= 99 or 1300 <= v <= 1999:
            return "standard"
    return "extended"


def _parse_v6_addr(tok: str):
    """'2001:DB8::1/64' -> ('2001:DB8::1', 64) oppure None"""
    if "/" not in tok:
        return None
    a, p = tok.split("/", 1)
    try:
        ipaddress.IPv6Address(a)
        return a.upper(), int(p)
    except ValueError:
        return None


def _std_group(tok: list, i: int):
    """'standby [gruppo] comando ...' -> (gruppo, resto)"""
    if i < len(tok) and tok[i].isdigit():
        return int(tok[i]), tok[i + 1:]
    return 0, tok[i:]


def parse_config(lines: list[str]) -> IOSConfig:
    cfg = IOSConfig(raw=list(lines))
    ctx = None          # ("iface", obj) | ("router", obj) | ("vlan", id) | ("acl", obj) | ("dhcp", obj) | ("line", kind) | ("aaasrv", obj)
    for raw in lines:
        line = raw.rstrip()
        if not line or line.startswith("!"):
            if line.startswith("!"):
                ctx = None
            continue
        s = line.strip()
        indented = line.startswith(" ")
        if not indented:
            ctx = None
            tok = s.split()
            kw = tok[0]
            if kw == "hostname" and len(tok) > 1:
                cfg.hostname = tok[1]
            elif kw == "interface" and len(tok) > 1:
                name = normalize_ifname(" ".join(tok[1:]).split()[0] if len(tok) == 2 else "".join(tok[1:]))
                ifc = cfg.interfaces.setdefault(name, Interface(name))
                ctx = ("iface", ifc)
            elif kw == "router" and len(tok) > 1:
                proto = tok[1]
                if proto == "ospfv3":
                    proto = "ospfv3"
                rp = RoutingProcess(proto, tok[2] if len(tok) > 2 else "")
                cfg.routing.append(rp)
                ctx = ("router", rp)
            elif s.startswith("ipv6 router ") and len(tok) > 2:
                proto = {"ospf": "ospfv3", "rip": "ripng", "eigrp": "eigrp6"}.get(tok[2], tok[2])
                rp = RoutingProcess(proto, tok[3] if len(tok) > 3 else "")
                cfg.routing.append(rp)
                ctx = ("router", rp)
            elif kw == "vlan" and len(tok) > 1 and re.match(r"^[\d,-]+$", tok[1]):
                vs = parse_vlan_list(tok[1])
                for v in vs:
                    cfg.vlans_cfg.setdefault(v, f"VLAN{v:04d}")
                ctx = ("vlan", min(vs)) if len(vs) == 1 else None
            elif s.startswith("ip route "):
                m = tok[2:]
                if len(m) >= 3:
                    nh, ifn, dist = None, None, 1
                    if is_ipv4(m[2]):
                        nh = m[2]
                    else:
                        ifn = normalize_ifname(m[2])
                        if len(m) > 3 and is_ipv4(m[3]):
                            nh = m[3]
                    for extra in m[3:]:
                        if extra.isdigit():
                            dist = int(extra)
                    cfg.static_routes.append(StaticRoute(m[0], m[1], nh, ifn, dist, s))
            elif s.startswith("ipv6 route ") and len(tok) >= 4:
                pre = tok[2]
                if "/" in pre:
                    net, plen = pre.split("/", 1)
                    nh, ifn, dist = None, None, 1
                    rest = tok[3:]
                    for t in rest:
                        if ":" in t and nh is None:
                            nh = t.upper()
                        elif t.isdigit():
                            dist = int(t)
                        elif ifn is None and re.match(r"^[A-Za-z]", t):
                            ifn = normalize_ifname(t)
                    cfg.static_routes.append(StaticRoute(net.upper(), plen, nh, ifn, dist, s, v6=True))
            elif s == "ip routing":
                cfg.ip_routing = True
            elif s == "no ip routing":
                cfg.no_ip_routing = True
            elif s == "ipv6 unicast-routing":
                cfg.ipv6_routing = True
            elif s.startswith("ip default-gateway "):
                cfg.default_gateway = tok[2]
            elif s.startswith("access-list "):
                num = tok[1]
                acl = cfg.acls.setdefault(num, Acl(num, acl_kind_from_number(num)))
                rest = " ".join(tok[2:])
                if rest.startswith("remark"):
                    continue
                e = parse_acl_entry(acl.kind, rest)
                if e:
                    acl.entries.append(e)
            elif s.startswith("ip access-list ") and len(tok) > 2:
                kind, name = tok[2], tok[3] if len(tok) > 3 else ""
                if kind not in ("standard", "extended"):
                    kind, name = acl_kind_from_number(tok[2]), tok[2]
                acl = cfg.acls.setdefault(name, Acl(name, kind))
                ctx = ("acl", acl)
            elif s.startswith("ipv6 access-list ") and len(tok) > 2:
                acl = cfg.acls.setdefault(tok[2], Acl(tok[2], "ipv6"))
                ctx = ("acl", acl)
            elif s.startswith("ip dhcp pool "):
                pool = DhcpPool(tok[3] if len(tok) > 3 else "")
                cfg.dhcp_pools.append(pool)
                ctx = ("dhcp", pool)
            elif s.startswith("ip dhcp excluded-address "):
                cfg.dhcp_excluded.append((tok[3], tok[4] if len(tok) > 4 else tok[3]))
            elif s.startswith("ip nat inside source ") and len(tok) > 5:
                r = NatRule("dynamic", line=s)
                if tok[4] == "static":
                    r.kind = "static"
                    rest = tok[5:]
                    if rest and rest[0] in ("tcp", "udp"):
                        r.proto = rest[0]
                        if len(rest) >= 5:
                            r.local, r.global_ = rest[1], rest[3]
                            try:
                                r.lport, r.gport = int(rest[2]), int(rest[4])
                            except ValueError:
                                pass
                    elif len(rest) >= 2:
                        r.local, r.global_ = rest[0], rest[1]
                elif tok[4] == "list":
                    r.acl = tok[5]
                    if "pool" in tok:
                        r.pool = tok[tok.index("pool") + 1]
                    if "interface" in tok:
                        r.interface = normalize_ifname(tok[tok.index("interface") + 1])
                    r.overload = "overload" in tok
                cfg.nat_rules.append(r)
            elif s.startswith("ip nat pool "):
                if len(tok) >= 6:
                    cfg.nat_pools[tok[3]] = (tok[4], tok[5])
            elif s.startswith("enable secret"):
                cfg.enable_secret = True
            elif s.startswith("enable password"):
                cfg.enable_password = True
            elif s == "service password-encryption":
                cfg.password_encryption = True
            elif kw == "banner":
                cfg.banner = True
            elif kw == "username":
                cfg.users.append(tok[1] if len(tok) > 1 else "")
            elif s.startswith("ip domain-name") or s.startswith("ip domain name"):
                cfg.domain_name = tok[-1]
            elif s.startswith("spanning-tree mode"):
                cfg.stp_mode = tok[-1]
            elif s.startswith("spanning-tree vlan ") and len(tok) >= 5:
                vs = parse_vlan_list(tok[2])
                if tok[3] == "priority" and tok[4].isdigit():
                    for v in vs:
                        cfg.stp_priority[v] = int(tok[4])
                elif tok[3] == "root":
                    for v in vs:
                        cfg.stp_priority[v] = 24576 if tok[4] == "primary" else 28672
            elif s.startswith("no spanning-tree vlan ") and len(tok) >= 4:
                cfg.stp_disabled |= parse_vlan_list(tok[3])
            elif s.startswith("spanning-tree portfast") and "bpduguard" in tok:
                cfg.bpduguard_default = True
            elif s in ("spanning-tree portfast default", "spanning-tree portfast edge default"):
                cfg.portfast_default = True
            elif s.startswith("vtp mode"):
                cfg.vtp_mode = tok[-1]
            elif s.startswith("vtp domain"):
                cfg.vtp_domain = tok[-1]
            elif s.startswith("crypto key generate"):
                cfg.ssh = True
            elif s.startswith("ip ssh"):
                cfg.ssh = True
                if "version" in tok and tok[-1].isdigit():
                    cfg.ssh_version = int(tok[-1])
            elif s == "ip http server":
                cfg.http_server = True
            elif s == "ip http secure-server":
                cfg.https_server = True
            elif s == "ip dns server":
                cfg.dns_server = True
            elif s.startswith("ip name-server "):
                cfg.name_servers.extend(t for t in tok[2:] if is_ipv4(t))
            elif s.startswith("ip host ") and len(tok) >= 4:
                cfg.ip_hosts[tok[2].lower()] = tok[3]
            elif s in ("no ip domain-lookup", "no ip domain lookup"):
                cfg.domain_lookup = False
            elif s.startswith("ntp server ") and len(tok) > 2:
                cfg.ntp_servers.append(tok[2])
            elif s.startswith("ntp master"):
                cfg.ntp_master = True
            elif kw == "logging" and len(tok) > 1:
                if tok[1] == "host" and len(tok) > 2:
                    cfg.log_hosts.append(tok[2])
                elif is_ipv4(tok[1]):
                    cfg.log_hosts.append(tok[1])
            elif s == "aaa new-model":
                cfg.aaa = True
            elif s.startswith("aaa authentication login ") and len(tok) > 4:
                cfg.aaa_login[tok[3]] = tok[4:]
            elif s.startswith("radius-server host ") and len(tok) > 2:
                srv = AaaServer("radius", tok[2])
                if "key" in tok:
                    srv.key = tok[tok.index("key") + 1:][-1] if tok.index("key") + 1 < len(tok) else None
                if "auth-port" in tok and tok.index("auth-port") + 1 < len(tok):
                    try:
                        srv.port = int(tok[tok.index("auth-port") + 1])
                    except ValueError:
                        pass
                cfg.aaa_servers.append(srv)
            elif s.startswith("radius-server key ") and len(tok) > 2:
                cfg.radius_key = tok[-1]
            elif s.startswith("tacacs-server host ") and len(tok) > 2:
                srv = AaaServer("tacacs", tok[2])
                if "key" in tok and tok.index("key") + 1 < len(tok):
                    srv.key = tok[-1]
                cfg.aaa_servers.append(srv)
            elif s.startswith("tacacs-server key ") and len(tok) > 2:
                cfg.tacacs_key = tok[-1]
            elif (s.startswith("radius server ") or s.startswith("tacacs server ")) and len(tok) > 2:
                srv = AaaServer("radius" if kw == "radius" else "tacacs", "", name=tok[2])
                cfg.aaa_servers.append(srv)
                ctx = ("aaasrv", srv)
            elif s.startswith("snmp-server community ") and len(tok) > 2:
                cfg.snmp_communities.append((tok[2], tok[3] if len(tok) > 3 else "RO"))
            elif kw == "line" and len(tok) > 1:
                kind = {"console": "con", "con": "con", "vty": "vty", "aux": "aux"}.get(tok[1], tok[1])
                lc = cfg.line_cfg.setdefault(kind, LineCfg(kind))
                ctx = ("line", lc)
            continue

        # ------------------------------------------------ indented lines
        if ctx is None:
            continue
        tok = s.split()
        kind, obj = ctx
        if kind == "iface":
            _iface_line(obj, s, tok)
        elif kind == "router":
            rp: RoutingProcess = obj
            rp.lines.append(s)
            if tok[0] == "network":
                if rp.protocol == "ospf" and len(tok) >= 5:
                    rp.networks.append((tok[1], tok[2], tok[4]))
                elif rp.protocol == "eigrp" and len(tok) > 1:
                    rp.networks.append((tok[1], tok[2] if len(tok) > 2 else None))
                elif len(tok) > 1:
                    rp.networks.append(tok[1])
            elif s == "passive-interface default":
                rp.passive_default = True
            elif tok[0] == "passive-interface":
                rp.passive.add(normalize_ifname("".join(tok[1:])))
            elif s.startswith("no passive-interface "):
                rp.no_passive.add(normalize_ifname("".join(tok[2:])))
            elif tok[0] == "version" and len(tok) > 1 and tok[1].isdigit():
                rp.version = int(tok[1])
            elif s == "no auto-summary":
                rp.auto_summary = False
            elif s == "auto-summary":
                rp.auto_summary = True
            elif s.startswith("router-id") or s.startswith("eigrp router-id"):
                rp.router_id = tok[-1]
            elif tok[0] == "redistribute":
                rp.redistribute.append(" ".join(tok[1:]))
            elif s.startswith("default-information originate"):
                rp.default_originate = True
            elif s == "shutdown":
                rp.shutdown = True
            elif s == "no shutdown":
                rp.shutdown = False
        elif kind == "vlan":
            if tok[0] == "name" and len(tok) > 1:
                cfg.vlans_cfg[obj] = " ".join(tok[1:])
        elif kind == "acl":
            e = parse_acl_entry(obj.kind if obj.kind != "ipv6" else "extended", s)
            if e:
                obj.entries.append(e)
        elif kind == "dhcp":
            pool: DhcpPool = obj
            if tok[0] == "network" and len(tok) >= 3:
                pool.network, pool.mask = tok[1], tok[2]
            elif tok[0] == "network" and len(tok) == 2 and "/" in tok[1]:
                n = ipaddress.IPv4Network(tok[1], strict=False)
                pool.network, pool.mask = str(n.network_address), str(n.netmask)
            elif tok[0] == "default-router" and len(tok) > 1:
                pool.default_router = tok[1]
            elif tok[0] == "dns-server" and len(tok) > 1:
                pool.dns = tok[1]
                pool.dns_list = tok[1:]
            elif tok[0] == "domain-name" and len(tok) > 1:
                pool.domain = tok[1]
        elif kind == "aaasrv":
            srv: AaaServer = obj
            if tok[0] == "address" and len(tok) >= 3:
                srv.ip = tok[2]
                if "auth-port" in tok and tok.index("auth-port") + 1 < len(tok):
                    try:
                        srv.port = int(tok[tok.index("auth-port") + 1])
                    except ValueError:
                        pass
            elif tok[0] == "key" and len(tok) > 1:
                srv.key = tok[-1]
        elif kind == "line":
            lc: LineCfg = obj
            if tok[0] == "password":
                lc.password = True
            elif s == "login":
                lc.login = True
            elif s == "login local":
                lc.login_local = True
            elif s.startswith("login authentication ") and len(tok) > 2:
                lc.login_auth = tok[2]
            elif s.startswith("transport input"):
                lc.transport = " ".join(tok[2:])
            elif s.startswith("access-class ") and len(tok) > 1:
                lc.access_class = tok[1]
            elif s.startswith("exec-timeout"):
                lc.exec_timeout = " ".join(tok[1:])
    # compatibilita' con i campi riassuntivi
    con, vty = cfg.line_cfg.get("con"), cfg.line_cfg.get("vty")
    cfg.console_password = bool(con and con.password)
    cfg.vty_password = bool(vty and vty.password)
    cfg.vty_login_local = bool(vty and vty.login_local)
    cfg.vty_transport = vty.transport if vty else None
    for srv in cfg.aaa_servers:
        if srv.key is None:
            srv.key = cfg.radius_key if srv.proto == "radius" else cfg.tacacs_key
    return cfg


def _iface_line(ifc: Interface, s: str, tok: list) -> None:
    ifc.lines.append(s)
    if s == "shutdown":
        ifc.shutdown = True
    elif s == "no shutdown":
        ifc.shutdown = False
    elif s.startswith("description "):
        ifc.description = s[12:]
    elif s.startswith("ip address ") and len(tok) >= 4:
        if "secondary" in tok:
            ifc.secondary.append((tok[2], tok[3]))
        else:
            ifc.ip, ifc.mask = tok[2], tok[3]
    elif s == "ip address dhcp":
        ifc.dhcp_client = True
    elif s == "no switchport":
        ifc.switchport = False
    elif s.startswith("switchport mode "):
        ifc.switchport = True
        ifc.mode = " ".join(tok[2:])
    elif s.startswith("switchport access vlan ") and tok[3].isdigit():
        ifc.access_vlan = int(tok[3])
    elif s.startswith("switchport trunk allowed vlan "):
        spec = " ".join(tok[4:])
        ifc.trunk_allowed_explicit = True
        if spec.startswith("add "):
            ifc.trunk_allowed |= parse_vlan_list(spec[4:])
        elif spec.startswith("remove "):
            ifc.trunk_allowed -= parse_vlan_list(spec[7:])
        elif spec.startswith("except "):
            ifc.trunk_allowed = set(range(1, 4095)) - parse_vlan_list(spec[7:])
        else:
            ifc.trunk_allowed = parse_vlan_list(spec)
    elif s.startswith("switchport trunk native vlan ") and tok[4].isdigit():
        ifc.native_vlan = int(tok[4])
    elif s == "switchport nonegotiate":
        ifc.nonegotiate = True
    elif s.startswith("switchport voice vlan "):
        ifc.voice_vlan = int(tok[3]) if tok[3].isdigit() else None
    elif s == "switchport port-security":
        ifc.port_security = True
    elif s.startswith("switchport port-security maximum ") and tok[3].isdigit():
        ifc.ps_max = int(tok[3])
    elif s.startswith("switchport port-security mac-address"):
        rest = tok[3:]
        if rest and rest[0] == "sticky":
            ifc.ps_sticky = True
            rest = rest[1:]
        if rest:
            ifc.ps_macs.append(rest[0].lower())
    elif s.startswith("switchport port-security violation ") and len(tok) > 3:
        ifc.ps_violation = tok[3]
    elif s.startswith("channel-group ") and len(tok) > 1 and tok[1].isdigit():
        ifc.channel_group = int(tok[1])
        ifc.channel_mode = tok[3] if len(tok) > 3 and tok[2] == "mode" else "on"
    elif s.startswith("spanning-tree portfast"):
        ifc.portfast = "disable" not in tok
    elif s.startswith("no spanning-tree portfast"):
        ifc.portfast = False
    elif s.startswith("spanning-tree bpduguard"):
        ifc.bpduguard = len(tok) > 2 and tok[2] == "enable"
    elif s.startswith("encapsulation dot1q") or s.startswith("encapsulation dot1Q"):
        if len(tok) > 2 and tok[2].isdigit():
            ifc.encapsulation_vlan = int(tok[2])
            ifc.encapsulation_native = "native" in tok
    elif s.startswith("ip helper-address ") and len(tok) > 2:
        ifc.helper.append(tok[2])
    elif s.startswith("ip access-group ") and len(tok) >= 4:
        if tok[3] == "in":
            ifc.acl_in = tok[2]
        else:
            ifc.acl_out = tok[2]
    elif s.startswith("ipv6 traffic-filter ") and len(tok) >= 4:
        if tok[3] == "in":
            ifc.acl6_in = tok[2]
        else:
            ifc.acl6_out = tok[2]
    elif s.startswith("ip nat ") and len(tok) > 2:
        ifc.nat = tok[2]
    elif s.startswith("clock rate ") and len(tok) > 2:
        ifc.clock_rate = tok[2]
    elif s.startswith("ip ospf cost ") and tok[3].isdigit():
        ifc.ospf_cost = int(tok[3])
    elif s.startswith("ipv6 address ") and len(tok) >= 3:
        if len(tok) >= 4 and tok[3] == "link-local":
            ifc.ipv6_ll = tok[2].upper()
        elif len(tok) >= 4 and tok[3] == "eui-64":
            ifc.ipv6_eui64.append(tok[2].upper())
        else:
            a = _parse_v6_addr(tok[2])
            if a:
                ifc.ipv6.append(a)
    elif s == "ipv6 enable":
        ifc.ipv6_enable = True
    elif s.startswith("ipv6 ospf ") and len(tok) >= 5 and tok[3] == "area":
        ifc.ipv6_ospf = (tok[2], tok[4])
    elif s.startswith("ospfv3 ") and "area" in tok and "ipv6" in tok:
        ifc.ipv6_ospf = (tok[1], tok[tok.index("area") + 1])
    elif s.startswith("ipv6 rip ") and len(tok) >= 4 and tok[3] == "enable":
        ifc.ipv6_rip = tok[2]
    elif s.startswith("ipv6 eigrp ") and len(tok) >= 3:
        ifc.ipv6_eigrp = tok[2]
    elif tok[0] == "standby":
        if len(tok) >= 3 and tok[1] == "version":
            ifc.standby_version = int(tok[2]) if tok[2].isdigit() else 1
            return
        g, rest = _std_group(tok, 1)
        if not rest:
            return
        grp = ifc.standby.setdefault(g, {"ip": None, "priority": 100, "preempt": False})
        if rest[0] == "ip" and len(rest) > 1 and "secondary" not in rest:
            grp["ip"] = rest[1]
        elif rest[0] == "ip" and len(rest) == 1:
            grp["ip"] = "auto"
        elif rest[0] == "priority" and len(rest) > 1 and rest[1].isdigit():
            grp["priority"] = int(rest[1])
        elif rest[0] == "preempt":
            grp["preempt"] = True
