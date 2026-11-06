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
    port_security: bool = False
    channel_group: int | None = None
    # layer 3 extras
    encapsulation_vlan: int | None = None
    encapsulation_native: bool = False
    helper: list = field(default_factory=list)
    acl_in: str | None = None
    acl_out: str | None = None
    nat: str | None = None                  # inside | outside
    clock_rate: str | None = None
    dhcp_client: bool = False
    ospf_cost: int | None = None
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


@dataclass
class StaticRoute:
    network: str
    mask: str
    next_hop: str | None
    interface: str | None
    distance: int = 1
    line: str = ""


@dataclass
class RoutingProcess:
    protocol: str                 # ospf | rip | eigrp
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
    lines: list = field(default_factory=list)


@dataclass
class AclEntry:
    action: str                  # permit | deny
    protocol: str = "ip"
    src: str = "any"
    src_wc: str = "0.0.0.0"
    dst: str = "any"
    dst_wc: str = "0.0.0.0"
    dst_port: str | None = None   # "eq 80" ecc.
    icmp_type: str | None = None
    established: bool = False
    line: str = ""


@dataclass
class Acl:
    name: str
    kind: str                    # standard | extended
    entries: list = field(default_factory=list)


@dataclass
class DhcpPool:
    name: str
    network: str | None = None
    mask: str | None = None
    default_router: str | None = None
    dns: str | None = None


@dataclass
class NatRule:
    kind: str                    # static | dynamic
    local: str | None = None
    global_: str | None = None
    acl: str | None = None
    pool: str | None = None
    interface: str | None = None
    overload: bool = False
    line: str = ""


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
    default_gateway: str | None = None
    enable_secret: bool = False
    enable_password: bool = False
    password_encryption: bool = False
    banner: bool = False
    console_password: bool = False
    vty_password: bool = False
    vty_login_local: bool = False
    vty_transport: str | None = None
    ssh: bool = False
    users: list = field(default_factory=list)
    domain_name: str | None = None
    stp_mode: str | None = None
    vtp_mode: str | None = None
    vtp_domain: str | None = None

    def iface(self, name: str):
        return self.interfaces.get(normalize_ifname(name))


def wildcard_to_mask(wc: str) -> str:
    return str(ipaddress.IPv4Address(0xFFFFFFFF ^ int(ipaddress.IPv4Address(wc))))


def _parse_acl_addr(tokens: list, i: int):
    """ritorna (addr, wildcard, nuovo_indice)"""
    t = tokens[i]
    if t == "any":
        return "0.0.0.0", "255.255.255.255", i + 1
    if t == "host":
        return tokens[i + 1], "0.0.0.0", i + 2
    if i + 1 < len(tokens) and re.match(r"^\d+\.\d+\.\d+\.\d+$", tokens[i + 1]):
        return t, tokens[i + 1], i + 2
    return t, "0.0.0.0", i + 1


PORT_OPS = ("eq", "neq", "gt", "lt", "range")


def parse_acl_entry(kind: str, rest: str) -> AclEntry | None:
    tok = rest.split()
    if not tok or tok[0] not in ("permit", "deny"):
        return None
    e = AclEntry(action=tok[0], line=rest)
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
            i += 3 if tok[i] == "range" else 2
        e.dst, e.dst_wc, i = _parse_acl_addr(tok, i)
        if i < len(tok) and tok[i] in PORT_OPS:
            n = 3 if tok[i] == "range" else 2
            e.dst_port = " ".join(tok[i:i + n])
            i += n
        if i < len(tok):
            if tok[i] == "established":
                e.established = True
            elif e.protocol == "icmp":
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


def parse_config(lines: list[str]) -> IOSConfig:
    cfg = IOSConfig(raw=list(lines))
    ctx = None          # ("iface", obj) | ("router", obj) | ("vlan", id) | ("acl", obj) | ("dhcp", obj) | ("line", kind)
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
                rp = RoutingProcess(tok[1], tok[2] if len(tok) > 2 else "")
                cfg.routing.append(rp)
                ctx = ("router", rp)
            elif kw == "vlan" and len(tok) > 1 and tok[1].isdigit():
                for v in parse_vlan_list(tok[1]):
                    cfg.vlans_cfg.setdefault(v, f"VLAN{v:04d}")
                ctx = ("vlan", int(tok[1]))
            elif s.startswith("ip route "):
                m = tok[2:]
                if len(m) >= 3:
                    nh, ifn, dist = None, None, 1
                    if re.match(r"^\d+\.\d+\.\d+\.\d+$", m[2]):
                        nh = m[2]
                    else:
                        ifn = normalize_ifname(m[2])
                        if len(m) > 3 and re.match(r"^\d+\.\d+\.\d+\.\d+$", m[3]):
                            nh = m[3]
                    for extra in m[3:]:
                        if extra.isdigit():
                            dist = int(extra)
                    cfg.static_routes.append(StaticRoute(m[0], m[1], nh, ifn, dist, s))
            elif s == "ip routing":
                cfg.ip_routing = True
            elif s == "no ip routing":
                cfg.no_ip_routing = True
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
            elif s.startswith("ip access-list "):
                kind, name = tok[2], tok[3] if len(tok) > 3 else ""
                acl = cfg.acls.setdefault(name, Acl(name, kind))
                ctx = ("acl", acl)
            elif s.startswith("ip dhcp pool "):
                pool = DhcpPool(tok[3] if len(tok) > 3 else "")
                cfg.dhcp_pools.append(pool)
                ctx = ("dhcp", pool)
            elif s.startswith("ip dhcp excluded-address "):
                cfg.dhcp_excluded.append((tok[3], tok[4] if len(tok) > 4 else tok[3]))
            elif s.startswith("ip nat inside source "):
                r = NatRule("dynamic", line=s)
                if tok[4] == "static":
                    r.kind = "static"
                    if len(tok) > 6:
                        r.local, r.global_ = tok[5], tok[6]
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
            elif s.startswith("vtp mode"):
                cfg.vtp_mode = tok[-1]
            elif s.startswith("vtp domain"):
                cfg.vtp_domain = tok[-1]
            elif s.startswith("crypto key generate") or s.startswith("ip ssh"):
                cfg.ssh = True
            elif kw == "line":
                ctx = ("line", tok[1] if len(tok) > 1 else "")
            continue

        # ------------------------------------------------ indented lines
        if ctx is None:
            continue
        tok = s.split()
        kind, obj = ctx
        if kind == "iface":
            ifc: Interface = obj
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
            elif s.startswith("switchport access vlan "):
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
            elif s.startswith("switchport trunk native vlan "):
                ifc.native_vlan = int(tok[4])
            elif s == "switchport nonegotiate":
                ifc.nonegotiate = True
            elif s.startswith("switchport voice vlan "):
                ifc.voice_vlan = int(tok[3]) if tok[3].isdigit() else None
            elif s == "switchport port-security":
                ifc.port_security = True
            elif s.startswith("channel-group "):
                ifc.channel_group = int(tok[1])
            elif s.startswith("encapsulation dot1q") or s.startswith("encapsulation dot1Q"):
                ifc.encapsulation_vlan = int(tok[2])
                ifc.encapsulation_native = "native" in tok
            elif s.startswith("ip helper-address "):
                ifc.helper.append(tok[2])
            elif s.startswith("ip access-group ") and len(tok) >= 4:
                if tok[3] == "in":
                    ifc.acl_in = tok[2]
                else:
                    ifc.acl_out = tok[2]
            elif s.startswith("ip nat "):
                ifc.nat = tok[2]
            elif s.startswith("clock rate "):
                ifc.clock_rate = tok[2]
            elif s.startswith("ip ospf cost "):
                ifc.ospf_cost = int(tok[3])
        elif kind == "router":
            rp: RoutingProcess = obj
            rp.lines.append(s)
            if tok[0] == "network":
                if rp.protocol == "ospf" and len(tok) >= 5:
                    rp.networks.append((tok[1], tok[2], tok[4]))
                elif rp.protocol == "eigrp":
                    rp.networks.append((tok[1], tok[2] if len(tok) > 2 else None))
                else:
                    rp.networks.append(tok[1])
            elif s == "passive-interface default":
                rp.passive_default = True
            elif tok[0] == "passive-interface":
                rp.passive.add(normalize_ifname("".join(tok[1:])))
            elif s.startswith("no passive-interface "):
                rp.no_passive.add(normalize_ifname("".join(tok[2:])))
            elif tok[0] == "version":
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
        elif kind == "vlan":
            if tok[0] == "name" and len(tok) > 1:
                cfg.vlans_cfg[obj] = " ".join(tok[1:])
        elif kind == "acl":
            e = parse_acl_entry(obj.kind, re.sub(r"^\d+\s+", "", s))
            if e:
                obj.entries.append(e)
        elif kind == "dhcp":
            pool: DhcpPool = obj
            if tok[0] == "network" and len(tok) >= 3:
                pool.network, pool.mask = tok[1], tok[2]
            elif tok[0] == "default-router" and len(tok) > 1:
                pool.default_router = tok[1]
            elif tok[0] == "dns-server" and len(tok) > 1:
                pool.dns = tok[1]
        elif kind == "line":
            if tok[0] == "password":
                if obj == "con":
                    cfg.console_password = True
                elif obj == "vty":
                    cfg.vty_password = True
            elif s == "login local" and obj == "vty":
                cfg.vty_login_local = True
            elif s.startswith("transport input") and obj == "vty":
                cfg.vty_transport = " ".join(tok[2:])
    return cfg
