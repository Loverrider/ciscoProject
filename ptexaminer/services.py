"""Simulazione e verifica dei servizi di rete.

Copre i servizi dei Server-PT (DHCP, DNS, HTTP/HTTPS, FTP, TFTP, email SMTP/POP3,
NTP, Syslog, AAA RADIUS/TACACS+) e quelli configurati su router/switch IOS
(pool DHCP, relay con ip helper-address, ntp/logging/radius/tacacs server,
gestione remota SSH/Telnet).

Per ogni servizio non ci si limita a guardare se e' "acceso": si simula il
traffico reale (porta TCP/UDP, ACL, NAT, routing) con il motore e si verifica
la coerenza dei parametri (pool, record DNS, account, chiavi AAA...).
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field, replace
from types import SimpleNamespace

from .engine import Engine, Flow, Hop, L3If, Trace, ip_in, nip
from .ios_config import normalize_ifname
from .model import Device, Network
from .results import F, TestResult

A4 = ipaddress.IPv4Address
N4 = ipaddress.IPv4Network

# servizi mostrati nella matrice host x server
MATRIX_SERVICES = ("HTTP", "HTTPS", "FTP", "TFTP", "DNS", "SMTP", "POP3")

WHY = {
    "dhcp": "Il client DHCP invia un DHCPDISCOVER in broadcast: lo riceve solo un server nello stesso dominio di "
            "broadcast (VLAN). Se il server e' in un'altra rete serve un relay: 'ip helper-address <IP server>' "
            "sull'interfaccia del router rivolta ai client, che inoltra la richiesta in unicast indicando la rete "
            "dei client (giaddr). Il server sceglie il pool che contiene il giaddr.",
    "pool": "Un pool DHCP deve distribuire indirizzi della rete dei client, il loro default gateway (default-router) "
            "e il server DNS. Gli indirizzi assegnati staticamente (gateway, server) vanno esclusi con "
            "'ip dhcp excluded-address' o lasciati fuori dall'intervallo del pool.",
    "dns": "Il client DNS interroga il server sulla porta UDP 53: il servizio DNS deve essere attivo e contenere un "
           "record (A) per ogni nome che i client usano.",
    "mail": "Il client email invia la posta al server SMTP (TCP 25) e la scarica dal server POP3 (TCP 110). Il "
            "dominio dell'indirizzo (utente@dominio) deve essere quello del server e l'utente deve esistere sul "
            "server con la stessa password.",
    "aaa": "Con AAA il router chiede al server RADIUS/TACACS+ di verificare le credenziali: sul server il router "
           "deve essere registrato come client con il suo indirizzo IP di origine, la stessa chiave condivisa e lo "
           "stesso tipo di server.",
    "ntp": "Il router sincronizza l'orologio interrogando il server NTP (UDP 123): servono raggiungibilita' e "
           "servizio NTP attivo.",
    "syslog": "Il router invia i messaggi di log al server Syslog (UDP 514): il servizio deve essere attivo sul "
              "server e il traffico non deve essere bloccato.",
    "ssh": "SSH richiede hostname non di default, 'ip domain-name', chiavi RSA ('crypto key generate rsa', almeno "
           "768 bit per SSH v2), un utente locale ('username ... secret ...') e 'login local' + 'transport input "
           "ssh' sulle linee vty.",
    "mgmt": "Uno switch L2 e' raggiungibile da remoto solo tramite un'interfaccia VLAN (SVI) con indirizzo IP; per "
            "essere gestito da altre reti gli serve anche 'ip default-gateway'.",
    "service": "Un servizio risponde solo se e' attivo sul server e se il traffico verso la sua porta TCP/UDP non "
               "viene bloccato lungo il percorso (ACL) e la risposta riesce a tornare.",
}


def ip4(s) -> str:
    try:
        a = A4((s or "").strip())
    except ValueError:
        return ""
    return "" if a.is_unspecified else str(a)


@dataclass
class ServiceReport:
    findings: list = field(default_factory=list)
    tests: list = field(default_factory=list)
    dhcp: list = field(default_factory=list)       # simulazione DHCP per host
    servers: list = field(default_factory=list)    # inventario dei servizi
    matrix: dict = field(default_factory=dict)     # host x servizio
    mgmt: list = field(default_factory=list)       # accesso remoto ai dispositivi


def check_services(net: Network, eng: Engine, ex, slug: str) -> ServiceReport:
    return _Checker(net, eng, ex, slug).run()


def simulate_leases(net: Network, eng: Engine) -> list:
    """Indirizzi che i client DHCP ancora senza IP otterrebbero con la configurazione attuale."""
    out = []
    for ex in net.exercises:
        out.extend(_Checker(net, eng, ex, "").leases())
    return out


def apply_leases(net: Network, leases: list) -> int:
    """Assegna agli host i lease simulati (ricordando i valori originali)."""
    n = 0
    for dn, port, o in leases:
        hp = net.devices[dn].host_port(port)
        if hp is None or hp.lease_from is not None:
            continue
        hp.lease_from = (hp.ip, hp.mask, hp.gateway, hp.dns)
        hp.ip, hp.mask, hp.gateway = o["ip"], o["mask"], o["gw"]
        hp.dns = (o["dns"] or "").split(",")[0].strip()
        n += 1
    return n


class _Checker:
    def __init__(self, net: Network, eng: Engine, ex, slug: str):
        self.net, self.eng, self.ex, self.slug = net, eng, ex, slug
        self.E = ex.name
        self.devs = [net.devices[n] for n in ex.devices]
        self.names = set(ex.devices)
        self.rep = ServiceReport()
        self.n = 0
        self._pools: dict = {}
        self.host_dns: dict = {}        # (host, porta) -> IP DNS effettivo
        self.dns_tests: dict = {}       # (host, ip dns) -> Trace
        self.dhcp_res: dict = {}        # (host, porta) -> risultato
        self.multi: dict = {}           # server DHCP concorrenti -> client

    # ------------------------------------------------------------ utilita'
    def run(self) -> ServiceReport:
        self.inventory()
        self.dhcp()
        self.dns()
        self.email()
        self.device_refs()
        self.remote_mgmt()
        self.matrix()
        return self.rep

    def fnd(self, sev, cat, title, detail, devices=(), fix=(), why=""):
        self.rep.findings.append(F(sev, cat, self.E, title, detail, devices, fix, why))

    def test(self, kind, src, dst, dst_ip, expected, why, trace, service):
        t = TestResult(f"{self.slug}-s{self.n}", self.E, kind, src, dst, dst_ip, expected, why, trace, service)
        self.n += 1
        self.rep.tests.append(t)
        return t

    def owner(self, ip: str) -> L3If | None:
        ip = nip(ip)
        best = None
        for x in self.eng.l3.values():
            if x.ip == ip and x.dev in self.names:
                if x.kind != "vip":
                    return x
                best = best or x
        return best

    def up_ips(self, d: Device) -> list:
        return [x for x in self.eng.l3_of(d.name) if x.ver == 4 and x.up and not x.ll and x.kind != "vip"]

    def hostports(self, d: Device):
        for hp in d.host_ports.values():
            if self.net.link_at(d.name, hp.name) is not None:
                yield hp

    def has_ip(self, hp) -> bool:
        return bool(ip4(hp.ip)) and not hp.apipa and bool(hp.mask)

    def log_has(self, d: Device, text: str) -> bool:
        return any(l.device == d.name and text in (l.expanded or l.command or "") for l in self.net.logs)

    @staticmethod
    def fail_trace(src, dst_ip, reason, failed, key, fix=(), proto="", cat="service", src_ip=""):
        return Trace(src, dst_ip, False, [], [], reason, failed, cat, key, list(fix), src_ip, proto)

    # ------------------------------------------------------------ inventario
    def inventory(self):
        for d in self.devs:
            ips = [x.ip for x in self.up_ips(d)]
            sv = d.services
            if d.config is None and sv is not None and (sv.any_enabled or sv.dns_records or sv.dhcp):
                lst = []
                for name, on, det in (
                        ("HTTP", sv.http, "TCP 80"), ("HTTPS", sv.https, "TCP 443"),
                        ("FTP", sv.ftp, f"TCP 21 · {len(sv.ftp_accounts)} account"), ("TFTP", sv.tftp, "UDP 69"),
                        ("DNS", sv.dns, f"UDP 53 · {len(sv.dns_records)} record"),
                        ("DHCP", sv.dhcp_enabled, f"UDP 67 · {sum(len(c['pools']) for c in sv.dhcp)} pool"),
                        ("SMTP", sv.smtp, "TCP 25"), ("POP3", sv.pop3, "TCP 110"),
                        ("NTP", sv.ntp, "UDP 123"), ("Syslog", sv.syslog, "UDP 514"),
                        ("AAA", sv.aaa, f"RADIUS UDP {sv.radius_port} / TACACS+ TCP 49 · {len(sv.aaa_clients)} client")):
                    lst.append({"name": name, "on": bool(on), "detail": det})
                self.rep.servers.append({
                    "name": d.name, "kind": "server", "ips": ips, "services": lst,
                    "dns": [dict(r) for r in sv.dns_records],
                    "pools": [dict(p, enabled=c["enabled"], port=c["port"]) for c in sv.dhcp for p in c["pools"]],
                    "mail": {"domain": sv.mail_domain, "users": sorted(sv.mail_users)} if (sv.smtp or sv.pop3) else None,
                    "ftp": [a["user"] for a in sv.ftp_accounts] if sv.ftp else [],
                    "aaa": [dict(c) for c in sv.aaa_clients] if sv.aaa else [],
                    "aaa_users": [u["name"] for u in sv.aaa_users] if sv.aaa else []})
            elif d.config is not None and d.kind in ("router", "l3switch", "switch"):
                c = d.config
                vty = c.line("vty")
                lst = []
                if c.dhcp_pools:
                    lst.append({"name": "DHCP", "on": True, "detail": ", ".join(p.name for p in c.dhcp_pools)})
                relays = sorted({h for i in c.interfaces.values() for h in i.helper})
                if relays:
                    lst.append({"name": "DHCP relay", "on": True, "detail": "helper " + ", ".join(relays)})
                if c.http_server or c.https_server:
                    lst.append({"name": "HTTP", "on": True, "detail": "ip http server"})
                if c.dns_server:
                    lst.append({"name": "DNS", "on": True, "detail": "ip dns server"})
                if c.ntp_master:
                    lst.append({"name": "NTP", "on": True, "detail": "ntp master"})
                if vty and (vty.password or vty.login_local or vty.login_auth):
                    tr = (vty.transport or "all").lower()
                    lst.append({"name": "Accesso remoto", "on": True,
                                "detail": f"vty: transport {tr}" + (", login local" if vty.login_local else "")})
                refs = [("NTP client", c.ntp_servers), ("Syslog client", c.log_hosts),
                        ("AAA", [f"{s.proto} {s.ip or s.name}" for s in c.aaa_servers])]
                for name, vals in refs:
                    if vals:
                        lst.append({"name": name, "on": True, "detail": ", ".join(vals)})
                if lst:
                    self.rep.servers.append({"name": d.name, "kind": d.kind, "ips": ips, "services": lst,
                                             "dns": [{"type": "A", "name": k, "addr": v, "target": ""} for k, v in c.ip_hosts.items()],
                                             "pools": [{"name": p.name, "network": p.network or "", "mask": p.mask or "",
                                                        "router": p.default_router or "", "dns": ", ".join(p.dns_list or ([p.dns] if p.dns else [])),
                                                        "enabled": True} for p in c.dhcp_pools],
                                             "mail": None, "ftp": [], "aaa": [], "aaa_users": []})

    # ------------------------------------------------------------ pool DHCP
    def pools_of(self, d: Device) -> list:
        if d.name in self._pools:
            return self._pools[d.name]
        out = []
        if d.config is None and d.services is not None:
            for dc in d.services.dhcp:
                for p in dc["pools"]:
                    mask = ip4(p["mask"]) or p["mask"]
                    base = ip4(p["network"]) or ip4(p["start"])
                    try:
                        n = N4(f"{base}/{mask}", strict=False) if base and mask else None
                    except ValueError:
                        n = None
                    start, end = ip4(p["start"]), ip4(p["end"])
                    try:
                        mx = int(p["max"] or 0)
                    except ValueError:
                        mx = 0
                    if start and not end and mx and n is not None:
                        end = str(A4(min(int(A4(start)) + mx - 1, int(n.broadcast_address) - 1)))
                    out.append({"id": f"{d.name}/{p['name']}/{dc['port']}", "owner": d.name, "kind": "server",
                                "name": p["name"] or "serverPool", "net": n, "router": ip4(p["router"]),
                                "dns": [x for x in [ip4(p["dns"])] if x], "start": start, "end": end, "max": mx,
                                "excluded": [], "enabled": dc["enabled"], "port": dc["port"],
                                "fix_where": f"{d.name}: Services > DHCP, pool '{p['name'] or 'serverPool'}'"})
        elif d.config is not None:
            for p in d.config.dhcp_pools:
                n = None
                if p.network and p.mask:
                    try:
                        n = N4(f"{p.network}/{p.mask}", strict=False)
                    except ValueError:
                        n = None
                dns = [x for x in (p.dns_list or ([p.dns] if p.dns else [])) if ip4(x)]
                out.append({"id": f"{d.name}/{p.name}", "owner": d.name, "kind": "ios", "name": p.name, "net": n,
                            "router": ip4(p.default_router), "dns": dns, "start": "", "end": "", "max": 0,
                            "excluded": [(lo, hi) for lo, hi in d.config.dhcp_excluded if ip4(lo) and ip4(hi)],
                            "enabled": True, "port": "", "fix_where": f"ip dhcp pool {p.name}"})
        self._pools[d.name] = out
        return out

    @staticmethod
    def prange(p):
        n = p["net"]
        if n is None:
            return None
        if n.prefixlen >= 31:
            lo, hi = int(n.network_address), int(n.broadcast_address)
        else:
            lo, hi = int(n.network_address) + 1, int(n.broadcast_address) - 1
        if p["start"]:
            lo = max(lo, int(A4(p["start"])))
        if p["end"]:
            hi = min(hi, int(A4(p["end"])))
        return (lo, hi) if lo <= hi else None

    @staticmethod
    def excluded(p, i: int) -> bool:
        return any(int(A4(lo)) <= i <= int(A4(hi)) for lo, hi in p["excluded"])

    def own_ips(self, p) -> set:
        d = self.net.devices[p["owner"]]
        return {int(A4(x.ip)) for x in self.eng.l3_of(d.name) if x.ver == 4 and not x.ll}

    def capacity(self, p) -> int:
        r = self.prange(p)
        if r is None:
            return 0
        lo, hi = r
        size = hi - lo + 1
        if size > 65536:
            return size
        cnt = sum(1 for i in range(lo, hi + 1) if not self.excluded(p, i) and
                  not (p["kind"] == "ios" and i in self.own_ips(p)))
        return min(cnt, p["max"]) if p["max"] else cnt

    def offer_ip(self, p, used: set, prefer: str = "") -> str:
        r = self.prange(p)
        if r is None:
            return ""
        lo, hi = r
        own = self.own_ips(p) if p["kind"] == "ios" else set()
        if prefer and ip4(prefer):
            i = int(A4(prefer))
            if lo <= i <= hi and not self.excluded(p, i) and i not in own:
                used.add(i)
                return prefer
        for i in range(lo, min(hi, lo + 8192) + 1):
            if i in used or i in own or self.excluded(p, i):
                continue
            used.add(i)
            return str(A4(i))
        return ""

    def dhcp_server_on(self, d: Device) -> bool:
        return any(p["enabled"] for p in self.pools_of(d))

    # ------------------------------------------------------------ DHCP
    def static_map(self) -> dict:
        statics = {}
        for x in self.eng.l3.values():
            if x.dev not in self.names or x.ver != 4 or x.ll:
                continue
            d = self.net.devices[x.dev]
            hp = d.host_port(x.port) if (d.kind == "host" and x.port) else None
            if hp is not None and hp.dhcp:
                continue
            statics[int(A4(x.ip))] = f"{x.dev} {x.name}"
        return statics

    def leases(self) -> list:
        statics, allocated, out = self.static_map(), {}, []
        for d in self.devs:
            if d.kind != "host":
                continue
            for hp in self.hostports(d):
                if hp.dhcp and not self.has_ip(hp):
                    r = self.dhcp_host(d, hp, allocated, statics)
                    if r["trace"].ok and r["offer"].get("ip"):
                        out.append((d.name, hp.name, r["offer"]))
        return out

    def dhcp(self):
        statics = self.static_map()
        allocated: dict = {}
        used_pools: dict = {}
        ready, stale = [], []
        for d in self.devs:
            if d.kind != "host":
                continue
            for hp in self.hostports(d):
                if not hp.dhcp:
                    continue
                r = self.dhcp_host(d, hp, allocated, statics)
                self.dhcp_res[(d.name, hp.name)] = r
                tr = r["trace"]
                t = self.test("dhcp", d.name, r.get("server") or "DHCP", r.get("server_ip") or "", True,
                              "l'host e' configurato per ottenere l'indirizzo via DHCP", tr, "DHCP")
                row = {"test": t.id, "host": d.name, "port": hp.name, "ok": tr.ok, "mode": r.get("mode", ""),
                       "server": r.get("server", ""), "via": r.get("via", ""), "reason": tr.reason,
                       "pool": r["pool"]["name"] if r.get("pool") else "", "offer": r.get("offer", {}),
                       "current": dict(zip(("ip", "mask", "gw", "dns"), hp.lease_from)) if hp.lease_from else
                       {"ip": hp.ip, "mask": hp.mask, "gw": hp.gateway, "dns": hp.dns},
                       "simulated": hp.lease_from is not None}
                self.rep.dhcp.append(row)
                if not tr.ok:
                    continue
                p = r["pool"]
                used_pools.setdefault(p["id"], [p, []])[1].append(d.name)
                if not self.has_ip(hp) or hp.lease_from is not None:
                    ready.append((d.name, r))
                elif p["net"] is not None and not ip_in(hp.ip, p["net"]):
                    stale.append((d.name, f"{hp.ip} non appartiene alla rete del pool {p['net']}"))
                elif hp.gateway and p["router"] and nip(hp.gateway) != p["router"]:
                    stale.append((d.name, f"gateway {hp.gateway} invece di {p['router']} distribuito dal pool"))
        for srv, hs in self.multi.items():
            self.fnd("avviso", "DHCP", f"Piu' server DHCP nello stesso segmento: {', '.join(srv)}",
                     f"Ai client {', '.join(hs[:6])}{'...' if len(hs) > 6 else ''} rispondono piu' server DHCP: il client "
                     f"accetta la prima offerta, quindi indirizzo, gateway o DNS possono cambiare ad ogni rinnovo.",
                     list(srv) + hs, [], WHY["dhcp"])
        if ready:
            names = [n for n, _ in ready]
            det = "; ".join(f"{n} riceverebbe {r['offer'].get('ip', '?')} da {r['server']}" for n, r in ready[:6])
            self.fnd("avviso", "DHCP", f"DHCP funzionante ma {', '.join(names[:5])}{'...' if len(names) > 5 else ''} senza indirizzo",
                     f"Con la configurazione attuale il DHCP funziona ({det}), ma nel file l'host ha ancora un indirizzo "
                     f"APIPA/vuoto: la richiesta va ripetuta dopo aver sistemato la rete. Per i test di connettivita' "
                     f"l'analisi usa l'indirizzo che l'host otterrebbe.", names,
                     [(n, ["Desktop > IP Configuration: selezionare Static e poi di nuovo DHCP per rinnovare"]) for n in names[:3]],
                     WHY["dhcp"])
        if stale:
            self.fnd("info", "DHCP", f"Lease DHCP non aggiornato su {', '.join(n for n, _ in stale[:5])}",
                     "L'indirizzo salvato nell'host non corrisponde a quello che il DHCP distribuirebbe ora: " +
                     "; ".join(f"{n}: {w}" for n, w in stale[:6]) + ".", [n for n, _ in stale],
                     [(stale[0][0], ["Desktop > IP Configuration: rinnovare la configurazione DHCP"])])
        self.check_pools(used_pools, statics)

    def dhcp_host(self, d: Device, hp, allocated: dict, statics: dict) -> dict:
        eng = self.eng
        proto = "DHCP (UDP 67)"
        m = eng.port_map.get((d.name, normalize_ifname(hp.name)), {})
        node = m.get(None)
        if node is None:
            up, why = eng.port_up(d.name, hp.name)
            l = self.net.link_at(d.name, hp.name)
            fix = eng._fix_link(l, why) if l is not None and not up else []
            return {"trace": self.fail_trace(d.name, "255.255.255.255", f"{d.name}: la richiesta DHCP non parte: {why or 'porta non attiva'}",
                                             d.name, ("dhcp-down", d.name), fix, proto, "dhcp", "0.0.0.0")}
        root = eng._find(node)
        members = [x for x in eng.l3.values() if x.up and x.ver == 4 and not x.ll and x.kind != "vip"
                   and x.dev != d.name and eng._find(x.node) == root]
        offers, near = [], []
        for x in members:
            od = eng.dev[x.dev]
            if od.config is None and od.services is not None:
                dc = od.services.dhcp_on(x.port or x.name)
                if not dc or not dc["pools"]:
                    continue
                if not dc["enabled"]:
                    near.append((f"{od.name} e' nello stesso segmento di {d.name} ma il suo servizio DHCP e' disattivato",
                                 od.name, [(od.name, ["Services > DHCP: selezionare 'On' e premere Save"])], ("dhcp-off", od.name)))
                    continue
                pools = [p for p in self.pools_of(od) if p["enabled"] and p["port"] == dc["port"]]
                pool = next((p for p in pools if p["net"] is not None and ip_in(x.ip, p["net"])), pools[0] if pools else None)
                if pool is not None:
                    offers.append({"mode": "diretto", "server": od.name, "server_ip": x.ip, "x": x, "pool": pool,
                                   "via": f"server {od.name} nello stesso segmento"})
            elif od.config is not None:
                ifc = od.iface(x.name)
                acl = ifc.acl_in if ifc else None
                if acl and acl in od.config.acls:
                    ok, why = eng.acl_match(od, acl, "0.0.0.0", "255.255.255.255", Flow("udp", 67, 68))
                    if not ok:
                        near.append((f"l'ACL {acl} in ingresso su {od.name} {x.name} scarta le richieste DHCP ({why})",
                                     od.name, [(od.name, [f"! ACL {acl}: aggiungere prima della riga che blocca",
                                                          "permit udp any any eq bootps"])],
                                     ("dhcp-acl", od.name, acl)))
                        continue
                pools = [p for p in self.pools_of(od) if p["net"] is not None and ip_in(x.ip, p["net"])]
                if pools:
                    offers.append({"mode": "router", "server": od.name, "server_ip": x.ip, "x": x, "pool": pools[0],
                                   "via": f"pool IOS '{pools[0]['name']}' di {od.name} ({x.name})"})
                    continue
                for h in (ifc.helper if ifc else []):
                    tr = eng.probe(od.name, h, Flow("udp", 67, 67), src_ip=x.ip)
                    if not tr.ok:
                        near.append((f"{od.name} {x.name} inoltra il DHCP a {h} (ip helper-address) ma la richiesta non arriva: {tr.reason}",
                                     tr.failed_at or od.name, tr.fix, ("dhcp-relay", od.name, h, tr.root_key)))
                        continue
                    rd = eng.dev[tr.responder]
                    pools = [p for p in self.pools_of(rd) if p["enabled"] and p["net"] is not None and ip_in(x.ip, p["net"])]
                    if not pools:
                        fx = ([(rd.name, [f"Services > DHCP: aggiungere un pool per la rete {x.network}",
                                          f"Default Gateway = {x.ip}, Start IP nella rete {x.network}"])]
                              if rd.config is None else
                              [(rd.name, [f"ip dhcp pool {x.network.network_address}", f" network {x.network.network_address} {x.network.netmask}",
                                          f" default-router {x.ip}"])])
                        near.append((f"il server DHCP {rd.name} ({h}) riceve le richieste inoltrate da {od.name} ma non ha un pool "
                                     f"per la rete {x.network} (giaddr {x.ip})", rd.name, fx, ("dhcp-nopool", rd.name, str(x.network))))
                        continue
                    offers.append({"mode": "relay", "server": rd.name, "server_ip": h, "x": x, "pool": pools[0], "relay": tr,
                                   "via": f"relay {od.name} {x.name} → {rd.name} ({h})"})
        if not offers:
            if near:
                reason, failed, fix, key = near[0]
            else:
                reason, failed, fix, key = self.no_dhcp_reason(d, hp, members)
            row = {"trace": self.fail_trace(d.name, "255.255.255.255", reason, failed, key, fix, proto, "dhcp", "0.0.0.0")}
            return row
        if len({o["server"] for o in offers}) > 1:
            self.multi.setdefault(tuple(sorted({o["server"] for o in offers})), []).append(d.name)
        order = {"router": 0, "diretto": 1, "relay": 2}
        o = sorted(offers, key=lambda o: order[o["mode"]])[0]
        p = o["pool"]
        used = allocated.setdefault(p["id"], set(statics))
        ip = self.offer_ip(p, used, hp.ip if self.has_ip(hp) else "")
        x = o["x"]
        if not ip:
            reason = f"il pool '{p['name']}' di {p['owner']} ha esaurito gli indirizzi disponibili"
            return {"trace": self.fail_trace(d.name, o["server_ip"], reason, p["owner"], ("dhcp-full", p["id"]),
                                             [(p["owner"], [f"{p['fix_where']}: ampliare l'intervallo o ridurre le esclusioni"])],
                                             proto, "dhcp", "0.0.0.0"), **o}
        offer = {"ip": ip, "mask": str(p["net"].netmask) if p["net"] else "", "gw": p["router"], "dns": ", ".join(p["dns"])}
        l2 = eng.l2_path(SimpleNamespace(node=node), x)
        vlan = next((s["vlan"] for s in l2 if s["vlan"] is not None), None)
        seg = f"VLAN {vlan}" if vlan is not None else "proprio segmento"
        hops = [Hop(d.name, "forward", f"DHCPDISCOVER in broadcast (0.0.0.0 → 255.255.255.255) nella {seg}",
                    out_if=hp.name, l2=l2, src="0.0.0.0", dst="255.255.255.255")]
        reply = []
        what = f"DHCPOFFER: {ip}/{offer['mask']}, gateway {offer['gw'] or 'nessuno'}, DNS {offer['dns'] or 'nessuno'}"
        if o["mode"] == "relay":
            tr = o["relay"]
            relay_txt = (f"{x.name} riceve il broadcast e con 'ip helper-address {o['server_ip']}' lo inoltra in unicast "
                         f"al server, indicando la rete dei client (giaddr {x.ip})")
            req = list(tr.request)
            if req:
                req[0] = replace(req[0], detail=f"{relay_txt}. {req[0].detail}", in_if=x.name)
                last = req[-1]
                req[-1] = replace(last, detail=f"{last.detail}. Pool '{p['name']}' scelto perche' contiene il giaddr {x.ip} → {what}")
            else:
                req = [Hop(x.dev, "forward", relay_txt, in_if=x.name, src=x.ip, dst=o["server_ip"])]
            hops.extend(req)
            reply = list(tr.reply)
        else:
            src_txt = f"il pool '{p['name']}' ({p['net']}) corrisponde alla rete di {x.name}" if o["mode"] == "router" else \
                f"il servizio DHCP risponde dal pool '{p['name']}'"
            hops.append(Hop(o["server"], "deliver", f"{src_txt} → {what}", in_if=x.name if o["mode"] == "router" else x.port,
                            src="0.0.0.0", dst="255.255.255.255"))
        tr = Trace(d.name, o["server_ip"], True, hops, reply, f"indirizzo ottenuto: {ip} ({o['via']})", "", "ok", None, [],
                   "0.0.0.0", proto, o["server"])
        return dict(o, trace=tr, offer=offer)

    def no_dhcp_reason(self, d: Device, hp, members):
        eng = self.eng
        servers = []
        for od in self.devs:
            if od.name == d.name:
                continue
            if od.config is None and od.services is not None and od.services.dhcp_enabled:
                ip = next((x.ip for x in self.up_ips(od)), "")
                if ip:
                    servers.append((od.name, ip))
            elif od.config is not None and od.config.dhcp_pools:
                ip = next((x.ip for x in self.up_ips(od)), "")
                if ip:
                    servers.append((od.name, ip))
        routers = [x for x in members if eng.dev[x.dev].kind in ("router", "l3switch") and eng.dev[x.dev].config]
        att = eng.host_attachment(d.name, hp.name)
        seg = f"VLAN {att[3]} di {att[0]}" if att and att[3] is not None else "segmento"
        if not members:
            if att and att[3] is not None and att[3] not in self.net.devices[att[0]].vlan_db:
                return (f"{d.name}: la VLAN {att[3]} assegnata alla porta {att[0]} {att[1]} non esiste: la richiesta DHCP non "
                        f"esce dallo switch", att[0], [(att[0], [f"vlan {att[3]}"])], ("dhcp-novlan", att[0], att[3]))
            return (f"{d.name}: nessun server DHCP e nessun router raggiungibile nella {seg}", d.name, [],
                    ("dhcp-none", d.name, seg))
        if not servers:
            fix = []
            if routers:
                x = routers[0]
                net_ = x.network
                fix = [(x.dev, [f"ip dhcp excluded-address {x.ip}", f"ip dhcp pool LAN{(x.svi_vlan or x.tag or '')}",
                                f" network {net_.network_address} {net_.netmask}", f" default-router {x.ip}"])]
            return (f"nell'esercizio non c'e' nessun server DHCP attivo: {d.name} non puo' ottenere un indirizzo", d.name, fix,
                    ("dhcp-noserver", self.E))
        if routers:
            x = routers[0]
            sname, sip = servers[0]
            return (f"il server DHCP {sname} e' in un'altra rete e {x.dev} {x.name} (rete di {d.name}) non ha "
                    f"'ip helper-address': la richiesta broadcast non attraversa il router", x.dev,
                    [(x.dev, [f"interface {x.name}", f" ip helper-address {sip}"])], ("dhcp-nohelper", x.dev, x.name))
        sname, _ = servers[0]
        return (f"il server DHCP {sname} non e' nella {seg} di {d.name} e non c'e' un router che faccia da relay", d.name,
                [], ("dhcp-unreach", d.name, seg))

    def check_pools(self, used_pools: dict, statics: dict):
        dns_servers = [x.ip for d in self.devs for x in self.up_ips(d)
                       if (d.services is not None and d.services.dns and d.config is None) or (d.config and d.config.dns_server)]
        routers = [d for d in self.devs if d.kind in ("router", "l3switch")]
        relay_targets = {h for d in self.devs if d.config for i in d.config.interfaces.values() for h in i.helper}
        for d in self.devs:
            for p in self.pools_of(d):
                if not p["enabled"]:
                    continue
                users = used_pools.get(p["id"], [p, []])[1]
                where = p["fix_where"]
                ios = p["kind"] == "ios"
                cmd = (lambda *c: [f"ip dhcp pool {p['name']}"] + [" " + x for x in c]) if ios else \
                    (lambda *c: [f"Services > DHCP, pool '{p['name']}': " + "; ".join(c)])
                if p["net"] is None:
                    self.fnd("errore", "DHCP", f"{d.name}: pool DHCP '{p['name']}' senza rete",
                             "Il pool non ha 'network' (o maschera valida): non puo' assegnare indirizzi.", [d.name],
                             [(d.name, cmd("network <rete> <maschera>"))], WHY["pool"])
                    continue
                pn = p["net"]
                if not p["router"]:
                    if routers or users:
                        self.fnd("errore" if routers else "avviso", "DHCP", f"{d.name}: pool '{p['name']}' senza default gateway",
                                 f"I client ({', '.join(users) or 'nessuno per ora'}) riceverebbero un IP di {pn} ma nessun "
                                 f"gateway: non potrebbero uscire dalla propria rete.", [d.name],
                                 [(d.name, cmd("default-router <IP del router nella rete>"))], WHY["pool"])
                elif not ip_in(p["router"], pn):
                    self.fnd("errore", "DHCP", f"{d.name}: il gateway {p['router']} del pool '{p['name']}' non e' nella rete {pn}",
                             "I client riceverebbero un gateway irraggiungibile.", [d.name],
                             [(d.name, cmd(f"default-router <IP del router in {pn}>"))], WHY["pool"])
                else:
                    gx = self.owner(p["router"])
                    if gx is None:
                        self.fnd("errore", "DHCP", f"{d.name}: il gateway {p['router']} distribuito dal pool '{p['name']}' non esiste",
                                 f"Nessuna interfaccia ha l'indirizzo {p['router']}: i client di {pn} non potranno uscire dalla rete.",
                                 [d.name], [(d.name, cmd("default-router <IP reale del router>"))], WHY["pool"])
                if not p["dns"] and dns_servers:
                    self.fnd("avviso", "DHCP", f"{d.name}: il pool '{p['name']}' non distribuisce il server DNS",
                             f"Nell'esercizio c'e' un server DNS ({dns_servers[0]}) ma i client DHCP non lo ricevono: "
                             f"non potranno usare i nomi.", [d.name], [(d.name, cmd(f"dns-server {dns_servers[0]}"))], WHY["pool"])
                for ds in p["dns"]:
                    o = self.owner(ds)
                    od = self.net.devices[o.dev] if o else None
                    is_dns = od is not None and ((od.config is None and od.services is not None and od.services.dns) or
                                                 (od.config is not None and od.config.dns_server))
                    if not is_dns:
                        self.fnd("avviso", "DHCP", f"{d.name}: il DNS {ds} distribuito dal pool '{p['name']}' non e' un server DNS attivo",
                                 ("Nessun dispositivo ha questo indirizzo." if od is None else f"{od.name} non ha il servizio DNS attivo."),
                                 [d.name] + ([od.name] if od else []),
                                 [(d.name, cmd(f"dns-server {dns_servers[0]}"))] if dns_servers else [], WHY["pool"])
                rng = self.prange(p)
                if rng is None:
                    self.fnd("errore", "DHCP", f"{d.name}: intervallo del pool '{p['name']}' non valido",
                             f"Start/End IP non appartengono alla rete {pn}.", [d.name], [], WHY["pool"])
                    continue
                if p["start"] and not ip_in(p["start"], pn):
                    self.fnd("errore", "DHCP", f"{d.name}: lo Start IP {p['start']} del pool '{p['name']}' non e' nella rete {pn}",
                             "", [d.name], [], WHY["pool"])
                own = self.own_ips(p) if ios else set()
                lo, hi = rng
                clash = sorted((i, w) for i, w in statics.items()
                               if lo <= i <= hi and not self.excluded(p, i) and i not in own)
                if clash:
                    lst = ", ".join(f"{A4(i)} ({w})" for i, w in clash[:5])
                    fix = [(d.name, [f"ip dhcp excluded-address {A4(i)}" for i, _ in clash[:5]])] if ios else \
                        [(d.name, [f"{where}: spostare Start IP oltre gli indirizzi statici"])]
                    self.fnd("avviso", "DHCP", f"{d.name}: il pool '{p['name']}' puo' assegnare indirizzi gia' usati",
                             f"Indirizzi statici dentro l'intervallo assegnabile: {lst}. Un client DHCP potrebbe ricevere "
                             f"lo stesso IP (conflitto).", [d.name], fix, WHY["pool"])
                cap = self.capacity(p)
                if users and len(users) > cap:
                    self.fnd("errore", "DHCP", f"{d.name}: il pool '{p['name']}' non basta per tutti i client",
                             f"{len(users)} client ma solo {cap} indirizzi assegnabili.", [d.name] + users,
                             [(d.name, [f"{where}: ampliare l'intervallo/ridurre le esclusioni"])], WHY["pool"])
                if ios and not users:
                    local = any(x.network == pn for x in self.eng.l3_of(d.name) if x.ver == 4)
                    targeted = any(x.ip in relay_targets for x in self.eng.l3_of(d.name))
                    if not local and not targeted:
                        self.fnd("info", "DHCP", f"{d.name}: pool '{p['name']}' ({pn}) non raggiungibile dai client",
                                 "Nessuna interfaccia del router e' in questa rete e nessun router inoltra le richieste a "
                                 "questo dispositivo con 'ip helper-address'.", [d.name], [], WHY["dhcp"])

    # ------------------------------------------------------------ DNS
    def dns_device(self, ip: str):
        o = self.owner(ip)
        if o is None:
            return None, None
        return self.net.devices[o.dev], o

    def records_of(self, d: Device) -> list:
        if d.config is None and d.services is not None:
            return d.services.dns_records
        if d.config is not None:
            return [{"type": "A", "name": k, "addr": v, "target": ""} for k, v in d.config.ip_hosts.items()]
        return []

    def lookup(self, d: Device, name: str):
        name = name.strip().lower().rstrip(".")
        recs = self.records_of(d)
        for _ in range(6):
            r = next((r for r in recs if r["name"].rstrip(".") == name and r["type"] in ("A", "AAAA", "CNAME")), None)
            if r is None:
                return None
            if r["type"] == "CNAME":
                name = r["target"].rstrip(".")
                continue
            return r["addr"]
        return None

    def dns(self):
        for d in self.devs:
            if d.kind != "host":
                continue
            for hp in self.hostports(d):
                ds = ""
                if hp.dhcp:
                    r = self.dhcp_res.get((d.name, hp.name))
                    if r and r["trace"].ok:
                        ds = (r.get("offer") or {}).get("dns", "").split(",")[0].strip()
                    else:
                        ds = ip4(hp.dns)
                else:
                    ds = ip4(hp.dns) or (ip4(d.dns_client) if len(d.host_ports) == 1 else "")
                if not ds:
                    continue
                self.host_dns[(d.name, hp.name)] = ds
        missing: dict = {}
        for (h, port), ds in self.host_dns.items():
            sd, o = self.dns_device(ds)
            if sd is None:
                missing.setdefault(ds, []).append(h)
                continue
            if (h, ds) in self.dns_tests:
                continue
            if sd.name == h:
                continue
            tr = self.eng.probe(h, ds, Flow("udp", 53))
            self.dns_tests[(h, ds)] = tr
            self.test("service", h, sd.name, ds, True, f"{h} usa {ds} come server DNS", tr, "DNS")
        for ds, hs in missing.items():
            self.fnd("errore", "Servizi di rete", f"Server DNS {ds} inesistente (usato da {', '.join(sorted(set(hs))[:5])})",
                     f"Gli host interrogano {ds} per risolvere i nomi, ma nessun dispositivo dell'esercizio ha questo indirizzo.",
                     sorted(set(hs)), [(sorted(set(hs))[0], ["Desktop > IP Configuration: DNS Server = <IP del server DNS>"])], WHY["dns"])
        # coerenza dei record sui server DNS
        all_ips = {x.ip for x in self.eng.l3.values() if x.dev in self.names}
        for d in self.devs:
            sv = d.services
            if d.config is not None or sv is None:
                continue
            if sv.dns and not sv.dns_records:
                self.fnd("avviso", "Servizi di rete", f"{d.name}: servizio DNS attivo ma senza record",
                         "Il server risponde alle richieste ma non conosce nessun nome.", [d.name],
                         [(d.name, ["Services > DNS: aggiungere i record A (nome → IP)"])], WHY["dns"])
            seen = {}
            for r in sv.dns_records:
                if r["type"] in ("A", "AAAA") and r["addr"]:
                    if nip(r["addr"]) not in all_ips:
                        self.fnd("avviso", "Servizi di rete", f"{d.name}: il record {r['name']} punta a {r['addr']}, che non esiste",
                                 "Nessun dispositivo dell'esercizio ha questo indirizzo: i client risolveranno il nome ma non "
                                 "raggiungeranno nulla.", [d.name], [(d.name, [f"Services > DNS: correggere l'indirizzo di {r['name']}"])], WHY["dns"])
                    if r["name"] in seen and seen[r["name"]] != r["addr"]:
                        self.fnd("avviso", "Servizi di rete", f"{d.name}: nome {r['name']} definito due volte",
                                 f"Record con indirizzi diversi ({seen[r['name']]} e {r['addr']}).", [d.name], [], WHY["dns"])
                    seen[r["name"]] = r["addr"]
                if r["type"] == "CNAME" and r["target"] and self.lookup(d, r["target"]) is None:
                    self.fnd("avviso", "Servizi di rete", f"{d.name}: l'alias {r['name']} punta a {r['target']}, che non ha un record",
                             "", [d.name], [(d.name, [f"Services > DNS: aggiungere un record A per {r['target']}"])], WHY["dns"])

    def owner_ip(self, d: Device) -> str:
        return next((x.ip for x in self.up_ips(d)), "")

    def resolve(self, d: Device, name: str):
        """(ip, motivo, dispositivo responsabile, fix) per un nome usato da un host"""
        if ip4(name):
            return name, "", "", []
        port = next((hp.name for hp in self.hostports(d)), "")
        ds = self.host_dns.get((d.name, port), "")
        if not ds:
            return None, f"{d.name} usa il nome '{name}' ma non ha un server DNS configurato", d.name, \
                [(d.name, ["Desktop > IP Configuration: DNS Server = <IP del server DNS>"])]
        sd, _ = self.dns_device(ds)
        if sd is None:
            return None, f"il server DNS {ds} di {d.name} non esiste: impossibile risolvere '{name}'", d.name, []
        tr = self.dns_tests.get((d.name, ds))
        if tr is not None and not tr.ok:
            return None, f"impossibile risolvere '{name}': {tr.reason}", tr.failed_at or sd.name, tr.fix
        ip = self.lookup(sd, name)
        if not ip:
            fix = [(sd.name, [f"Services > DNS: aggiungere il record A {name} → <IP del server>"])] if sd.config is None else \
                [(sd.name, [f"ip host {name} <IP>"])]
            return None, f"il server DNS {sd.name} non ha un record per '{name}'", sd.name, fix
        return ip, "", "", []

    # ------------------------------------------------------------ email
    def email(self):
        for d in self.devs:
            ec = d.email_client
            if d.kind != "host" or not ec:
                continue
            mail_id, user, pwd = ec.get("mail_id", ""), ec.get("user", ""), ec.get("password", "")
            dom = mail_id.split("@", 1)[1].lower() if "@" in mail_id else ""
            for role, name, port in (("SMTP", ec.get("smtp", ""), 25), ("POP3", ec.get("pop3", ""), 110)):
                flow = Flow("tcp", port)
                label = f"{role} TCP {port}"
                if not name:
                    tr = self.fail_trace(d.name, "", f"{d.name}: il client email non ha il server {role} configurato", d.name,
                                         ("mail-noserver", d.name, role), [(d.name, [f"Desktop > Email: {role} Server = <nome o IP>"])], label)
                    self.test("service", d.name, "?", "", True, f"client email configurato ({mail_id or 'senza indirizzo'})", tr, role)
                    continue
                ip, why, who, fix = self.resolve(d, name)
                if not ip:
                    tr = self.fail_trace(d.name, name, why, who, ("dnsname", who, name.lower()), fix, label)
                    self.test("service", d.name, name, name, True, f"client email: server {role} '{name}'", tr, role)
                    continue
                tr = self.eng.probe(d.name, ip, flow)
                if tr.ok:
                    sv = self.eng.dev[tr.responder].services
                    srv = tr.responder
                    prob = None
                    if sv is not None:
                        if not mail_id or "@" not in mail_id:
                            prob = (f"{d.name}: indirizzo email '{mail_id}' non valido (serve utente@dominio)", d.name,
                                    [(d.name, ["Desktop > Email: Email Address = utente@dominio"])], ("mail-id", d.name))
                        elif sv.mail_domain and dom != sv.mail_domain:
                            prob = (f"il dominio di {mail_id} non e' quello gestito da {srv} ({sv.mail_domain})", d.name,
                                    [(d.name, [f"Desktop > Email: Email Address = {user or 'utente'}@{sv.mail_domain}"])],
                                    ("mail-domain", srv, dom))
                        elif user.lower() not in sv.mail_users:
                            prob = (f"l'utente '{user}' non esiste sul server email {srv}", srv,
                                    [(srv, [f"Services > EMAIL: aggiungere l'utente {user} con la sua password"])],
                                    ("mail-user", srv, user.lower()))
                        elif sv.mail_users[user.lower()] != pwd:
                            prob = (f"la password dell'utente '{user}' su {d.name} non coincide con quella sul server {srv}", d.name,
                                    [(d.name, ["Desktop > Email: correggere la password"])], ("mail-pwd", srv, user.lower()))
                    if prob:
                        tr = replace(tr, ok=False, reason=prob[0], failed_at=prob[1], category="service", root_key=prob[3], fix=prob[2])
                self.test("service", d.name, tr.responder or name, ip, True, f"client email: server {role} '{name}'", tr, role)

    # ------------------------------------------------------------ riferimenti dei dispositivi IOS
    def device_refs(self):
        for d in self.devs:
            c = d.config
            if c is None or d.kind not in ("router", "switch", "l3switch"):
                continue
            for ip in c.ntp_servers:
                self.ref_test(d, ip, Flow("udp", 123), "NTP", f"ntp server {ip}", WHY["ntp"])
            for ip in c.log_hosts:
                self.ref_test(d, ip, Flow("udp", 514), "Syslog", f"logging host {ip}", WHY["syslog"])
            for ip in c.name_servers:
                self.ref_test(d, ip, Flow("udp", 53), "DNS", f"ip name-server {ip}", WHY["dns"])
            for s in c.aaa_servers:
                if not ip4(s.ip):
                    self.fnd("errore", "AAA", f"{d.name}: server {s.proto.upper()} '{s.name}' senza indirizzo", "", [d.name],
                             [(d.name, [f"{s.proto} server {s.name}", " address ipv4 <IP del server>"])], WHY["aaa"])
                    continue
                flow = Flow("udp", s.port or 1645) if s.proto == "radius" else Flow("tcp", 49)
                svc = "RADIUS" if s.proto == "radius" else "TACACS+"
                tr = self.ref_test(d, s.ip, flow, svc, f"{s.proto}-server host {s.ip}", WHY["aaa"], check_only=True)
                if tr is None:
                    continue
                if tr.ok:
                    sd = self.eng.dev[tr.responder]
                    sv = sd.services
                    prob = None
                    if sv is not None and d.config is not None:
                        src = tr.src_ip
                        cl = next((c_ for c_ in sv.aaa_clients if nip(c_["ip"]) == src), None)
                        if cl is None:
                            prob = (f"il server AAA {sd.name} non ha {d.name} ({src}) tra i client: la richiesta viene ignorata",
                                    sd.name, [(sd.name, [f"Services > AAA: Client Name {d.name}, Client IP {src}, "
                                                         f"Secret = chiave del router, Server Type {svc.replace('+', '')}"])],
                                    ("aaa-client", sd.name, src))
                        elif (cl["key"] or "") != (s.key or ""):
                            prob = (f"la chiave condivisa di {d.name} non coincide con quella registrata su {sd.name}", d.name,
                                    [(d.name, [f"{s.proto}-server key <stessa chiave del server>"])], ("aaa-key", sd.name, d.name))
                        elif cl["type"] and svc.replace("+", "").lower() not in cl["type"].lower().replace("+", ""):
                            prob = (f"su {sd.name} il client {d.name} e' registrato come {cl['type']} ma il router usa {svc}", sd.name,
                                    [(sd.name, [f"Services > AAA: Server Type = {svc.replace('+', '')}"])], ("aaa-type", sd.name, d.name))
                        elif not sv.aaa_users:
                            prob = (f"il server AAA {sd.name} non ha utenti: nessun login puo' riuscire", sd.name,
                                    [(sd.name, ["Services > AAA: aggiungere almeno un utente"])], ("aaa-users", sd.name))
                    if prob:
                        tr = replace(tr, ok=False, reason=prob[0], failed_at=prob[1], category="service", root_key=prob[3], fix=prob[2])
                self.test("service", d.name, tr.responder or s.ip, s.ip, True, f"{d.name} autentica gli utenti con {svc}", tr, svc)
            self.aaa_methods(d)

    def ref_test(self, d: Device, ip: str, flow: Flow, svc: str, cmd: str, why: str, check_only: bool = False):
        o = self.owner(ip)
        if o is None:
            self.fnd("errore", "Servizi di rete", f"{d.name}: '{cmd}' punta ad un indirizzo inesistente",
                     f"Nessun dispositivo dell'esercizio ha l'indirizzo {ip}: il servizio {svc} non puo' funzionare.",
                     [d.name], [(d.name, [f"no {cmd}", cmd.replace(ip, "<IP del server>")])], why)
            return None
        tr = self.eng.probe(d.name, ip, flow)
        if not check_only:
            self.test("service", d.name, o.dev, ip, True, f"configurato con '{cmd}'", tr, svc)
        return tr

    def aaa_methods(self, d: Device):
        c = d.config
        vty = c.line("vty")
        con = c.line("con")
        protos = {s.proto for s in c.aaa_servers}
        for lst, methods in c.aaa_login.items():
            ms = " ".join(methods).lower()
            for g, pr in (("group radius", "radius"), ("group tacacs+", "tacacs")):
                if g in ms and pr not in protos:
                    self.fnd("errore", "AAA", f"{d.name}: 'aaa authentication login {lst}' usa {g} ma non c'e' nessun server",
                             f"Manca '{pr}-server host' / '{pr} server': il login fallisce" +
                             (" (rimane solo 'local')." if "local" in methods else "."), [d.name],
                             [(d.name, [f"{pr}-server host <IP server> key <chiave>"])], WHY["aaa"])
            if "group" in ms and "local" not in methods and "none" not in methods:
                self.fnd("info", "AAA", f"{d.name}: nessun metodo di riserva nella lista '{lst}'",
                         "Se il server AAA non risponde nessuno puo' accedere: conviene aggiungere 'local' in coda.",
                         [d.name], [(d.name, [f"aaa authentication login {lst} {' '.join(methods)} local"])], WHY["aaa"])
            if "local" in methods and not c.users:
                self.fnd("avviso", "AAA", f"{d.name}: la lista '{lst}' usa 'local' ma non ci sono utenti locali", "", [d.name],
                         [(d.name, ["username admin secret <password>"])], WHY["aaa"])
        for ln in (vty, con):
            if ln is None or not ln.login_auth:
                continue
            if ln.login_auth != "default" and ln.login_auth not in c.aaa_login:
                self.fnd("errore", "AAA", f"{d.name}: line {ln.kind} usa la lista '{ln.login_auth}' che non esiste",
                         "La lista di autenticazione indicata con 'login authentication' non e' definita.", [d.name],
                         [(d.name, [f"aaa authentication login {ln.login_auth} local"])], WHY["aaa"])
            if not c.aaa:
                self.fnd("errore", "AAA", f"{d.name}: 'login authentication' senza 'aaa new-model'", "", [d.name],
                         [(d.name, ["aaa new-model"])], WHY["aaa"])
        if c.aaa and not c.aaa_login and not c.users and not c.aaa_servers:
            self.fnd("avviso", "AAA", f"{d.name}: 'aaa new-model' senza liste di autenticazione ne' utenti",
                     "Con AAA attivo il login usa il database locale: senza utenti nessuno puo' entrare via vty.", [d.name],
                     [(d.name, ["username admin secret <password>", "aaa authentication login default local"])], WHY["aaa"])

    # ------------------------------------------------------------ gestione remota (SSH/Telnet)
    def remote_mgmt(self):
        hosts = [(d, hp) for d in self.devs if d.kind == "host" for hp in self.hostports(d) if self.has_ip(hp)]
        for d in self.devs:
            c = d.config
            if c is None or d.kind not in ("router", "switch", "l3switch"):
                continue
            vty = c.line("vty")
            if vty is None:
                continue
            auth = vty.password or vty.login_local or vty.login_auth or c.aaa
            tr_in = (vty.transport or "all").lower().split()
            keys = d.rsa_bits > 0 or self.log_has(d, "crypto key generate")
            wants_ssh = "ssh" in tr_in or c.ssh_version is not None or keys
            if not auth and not vty.transport and not wants_ssh:
                continue
            if vty.login and not vty.password and not vty.login_local and not c.aaa:
                self.fnd("errore", "Accesso remoto", f"{d.name}: linee vty con 'login' ma senza password",
                         "IOS rifiuta ogni connessione remota ('Password required, but none set').", [d.name],
                         [(d.name, ["line vty 0 4", " password <password>", " login"])], WHY["ssh"])
            if vty.login_local and not c.users and not c.aaa:
                self.fnd("errore", "Accesso remoto", f"{d.name}: 'login local' senza utenti locali",
                         "Le linee vty chiedono utente e password del database locale, ma non c'e' nessun 'username'.",
                         [d.name], [(d.name, ["username admin secret <password>"])], WHY["ssh"])
            if wants_ssh:
                if not keys:
                    self.fnd("errore", "Accesso remoto", f"{d.name}: SSH richiesto ma chiavi RSA assenti",
                             "Senza chiavi RSA il server SSH non si avvia: le connessioni SSH vengono rifiutate.", [d.name],
                             [(d.name, ([f"hostname {d.name}"] if c.hostname in ("Router", "Switch", "") else []) +
                               ([] if c.domain_name else ["ip domain-name esempio.local"]) +
                               ["crypto key generate rsa", "  (modulo 1024)", "ip ssh version 2"])], WHY["ssh"])
                elif d.rsa_bits and d.rsa_bits < 768 and c.ssh_version == 2:
                    self.fnd("avviso", "Accesso remoto", f"{d.name}: chiave RSA di {d.rsa_bits} bit troppo corta per SSH v2",
                             "SSH versione 2 richiede chiavi di almeno 768 bit.", [d.name],
                             [(d.name, ["crypto key generate rsa", "  (modulo 1024)"])], WHY["ssh"])
                if "ssh" in tr_in or "all" in tr_in:
                    if not vty.login_local and not c.aaa:
                        self.fnd("errore", "Accesso remoto", f"{d.name}: SSH senza 'login local'",
                                 "SSH richiede un nome utente: le linee vty devono autenticare con il database locale (o AAA).",
                                 [d.name], [(d.name, ["username admin secret <password>", "line vty 0 4", " login local"])], WHY["ssh"])
                if c.ssh_version != 2:
                    self.fnd("info", "Accesso remoto", f"{d.name}: SSH versione 2 non forzata", "La versione 1 ha debolezze note.",
                             [d.name], [(d.name, ["ip ssh version 2"])], WHY["ssh"])
            if ("telnet" in tr_in or "all" in tr_in) and auth:
                self.fnd("info", "Sicurezza", f"{d.name}: Telnet ammesso sulle linee vty",
                         "Telnet trasmette password e comandi in chiaro: se l'esercizio richiede accesso sicuro usare solo SSH.",
                         [d.name], [(d.name, ["line vty 0 4", " transport input ssh"])], WHY["ssh"])
            if vty.access_class and vty.access_class not in c.acls:
                self.fnd("avviso", "Accesso remoto", f"{d.name}: access-class {vty.access_class} su vty non definita",
                         "L'ACL indicata non esiste: IOS non filtra le connessioni remote.", [d.name],
                         [(d.name, [f"access-list {vty.access_class} permit <rete di amministrazione> <wildcard>"])], WHY["ssh"])
            mg = self.up_ips(d)
            if d.kind == "switch" or (d.kind == "l3switch" and not c.ip_routing):
                if not mg:
                    self.fnd("avviso", "Accesso remoto", f"{d.name}: accesso remoto configurato ma lo switch non ha un IP di gestione",
                             "Manca un'interfaccia VLAN attiva con indirizzo IP: lo switch non e' raggiungibile via rete.",
                             [d.name], [(d.name, ["interface vlan 1", " ip address <IP> <maschera>", " no shutdown"])], WHY["mgmt"])
                elif not c.default_gateway and any(h for h, hp in hosts if not ip_in(hp.ip, mg[0].network)):
                    self.fnd("avviso", "Accesso remoto", f"{d.name}: manca 'ip default-gateway'",
                             "Lo switch e' gestibile solo da host della sua rete: le risposte verso altre reti non hanno un gateway.",
                             [d.name], [(d.name, ["ip default-gateway <IP del router nella VLAN di gestione>"])], WHY["mgmt"])
            if not mg or not auth:
                continue
            ssh_ok_tr = "ssh" in tr_in or "all" in tr_in
            port, svc = (22, "SSH") if (wants_ssh and ssh_ok_tr) else (23, "Telnet")
            flow = Flow("tcp", port)
            row = {"device": d.name, "service": svc, "acl": vty.access_class or "", "cells": []}
            acl_ok = vty.access_class and vty.access_class in c.acls
            for h, hp in hosts[:16]:
                tgt = next((x for x in mg if x.network and ip_in(hp.gateway or "", x.network)), mg[0])
                tr = self.eng.probe(h.name, tgt.ip, flow)
                exp = None
                if acl_ok:
                    exp, _ = self.eng.acl_match(d, vty.access_class, hp.ip, tgt.ip, flow)
                    self.test("service", h.name, d.name, tgt.ip, exp,
                              f"access-class {vty.access_class} sulle vty {'permette' if exp else 'nega'} {hp.ip}", tr, svc)
                row["cells"].append({"host": h.name, "ip": tgt.ip, "ok": tr.ok, "exp": exp, "reason": tr.reason})
            self.rep.mgmt.append(row)

    # ------------------------------------------------------------ matrice host x servizi
    def matrix(self):
        cols = []
        for d in self.devs:
            sv = d.services
            if d.config is not None or sv is None:
                continue
            ip = self.owner_ip(d)
            if not ip:
                continue
            for name, (proto, port) in sv.listening().items():
                if name in MATRIX_SERVICES:
                    cols.append({"server": d.name, "service": name, "ip": ip, "proto": proto, "port": port})
        rows = [(d, hp) for d in self.devs if d.kind == "host" for hp in self.hostports(d) if self.has_ip(hp)]
        cells = []
        dead: dict = {}
        for c in cols:
            line = []
            for d, hp in rows:
                if d.name == c["server"]:
                    line.append(None)
                    continue
                tr = self.eng.probe(d.name, c["ip"], Flow(c["proto"], c["port"]))
                line.append({"ok": tr.ok, "reason": tr.reason, "cat": tr.category, "at": tr.failed_at,
                             "fix": [{"dev": a, "cmds": b} for a, b in tr.fix], "tr": tr})
            cells.append(line)
            done = [x for x in line if x is not None]
            if not done or any(x["ok"] for x in done):
                continue
            first = done[0]
            acl = all(x["cat"] == "acl" for x in done)
            key = (c["server"], acl, first["reason"] if not acl else "acl")
            dead.setdefault(key, {"first": first, "cols": []})["cols"].append(c)
        for (server, acl, _), g in dead.items():
            first, cs = g["first"], g["cols"]
            names = ", ".join(f"{c['service']} ({c['proto'].upper()} {c['port']})" for c in cs)
            title = (f"{cs[0]['service']} di {server} non raggiungibile da nessun host" if len(cs) == 1 else
                     f"{len(cs)} servizi di {server} non raggiungibili da nessun host")
            det = (f"Servizi bloccati da ACL per tutti gli host: {names}. Verificare che sia voluto. Esempio: {first['reason']}"
                   if acl else f"Servizi attivi ma irraggiungibili: {names}. Motivo: {first['reason']}")
            self.fnd("info" if acl else "avviso", "Servizi di rete", title, det,
                     [server] + ([first["at"]] if first["at"] and first["at"] != server else []),
                     [] if acl else [(f["dev"], f["cmds"]) for f in first["fix"]], WHY["service"])
        for line in cells:
            for x in line:
                if x is not None:
                    x.pop("tr", None)
        self.rep.matrix = {"cols": cols, "rows": [d.name for d, _ in rows], "cells": cells}
