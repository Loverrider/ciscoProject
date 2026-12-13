"""Controlli sugli argomenti avanzati: EtherChannel, Spanning Tree, VTP, HSRP, IPv6,
port-security e analisi statica delle ACL; test di connettivita' IPv6."""
from __future__ import annotations

import ipaddress
import itertools
from collections import defaultdict

from .engine import Engine, Flow, ip_in, is_ll, nip
from .ios_config import normalize_ifname
from .model import Network
from .results import F, TestResult

WHY = {
    "etherchannel": "Un EtherChannel unisce piu' collegamenti fisici in un unico link logico (Port-channel). Si forma "
                    "solo se i due lati sono compatibili: LACP (active/passive, almeno un lato active), PAgP "
                    "(desirable/auto, almeno un lato desirable) oppure 'on' su entrambi; le porte membro devono avere "
                    "la stessa configurazione (modo, VLAN, velocita').",
    "stp": "Lo Spanning Tree elimina i loop di livello 2: elegge un root bridge (priorita' + MAC piu' bassi) e blocca "
           "le porte ridondanti. Senza STP un collegamento ridondante genera broadcast storm.",
    "portfast": "PortFast porta subito in forwarding una porta access: va usato solo verso host. Verso uno switch "
                "puo' creare loop temporanei; con BPDU guard la porta va in err-disabled se riceve BPDU.",
    "vtp": "VTP propaga le VLAN dagli switch server ai client solo se hanno lo stesso nome di dominio (e la stessa "
           "password) e sono collegati da trunk.",
    "hsrp": "HSRP fornisce un gateway virtuale ridondante: i router dello stesso gruppo condividono un indirizzo "
            "IP virtuale (che deve essere identico e nella subnet dell'interfaccia) e gli host devono usare quello "
            "come default gateway. Il router con priorita' piu' alta diventa attivo (con preempt lo ridiventa dopo un guasto).",
    "ipv6": "Un router inoltra pacchetti IPv6 solo con 'ipv6 unicast-routing'. OSPFv3 ed EIGRP per IPv6 si attivano "
            "sulle interfacce ('ipv6 ospf <pid> area <a>') e richiedono un router-id a 32 bit.",
    "portsec": "La port-security limita i MAC ammessi su una porta access: un MAC non autorizzato provoca la "
               "violazione (shutdown = err-disabled, restrict/protect = traffico scartato).",
    "acl": "Le ACL vengono lette dall'alto in basso e si fermano alla prima riga che corrisponde: una riga coperta "
           "da una precedente non viene mai usata. Alla fine c'e' sempre un 'deny' implicito.",
}


def _sw(d):
    return d.kind in ("switch", "l3switch")


def check_advanced(net: Network, eng: Engine, ex, hosts: list) -> list:
    E = ex.name
    names = set(ex.devices)
    devs = [net.devices[n] for n in ex.devices]
    out = []

    def fnd(sev, cat, title, detail, devices=(), fix=(), why=""):
        out.append(F(sev, cat, E, title, detail, devices, fix, why))

    # ------------------------------------------------------------ EtherChannel
    for b in eng.bundles:
        if b["a"] not in names:
            continue
        if b["formed"]:
            continue
        pa = ", ".join(b["ports_a"])
        pb = ", ".join(b["ports_b"])
        g, gb = b["group_a"], b["group_b"] if b["group_b"] is not None else b["group_a"]
        fix = [(b["a"], [f"interface range {pa}", f" channel-group {g} mode active"]),
               (b["b"], [f"interface range {pb}", f" channel-group {gb} mode active"])]
        fnd("errore", "EtherChannel", f"EtherChannel non formato tra {b['a']} e {b['b']}",
            "; ".join(b["issues"]) + f". Porte: {b['a']} {pa} ↔ {b['b']} {pb}.", [b["a"], b["b"]], fix, WHY["etherchannel"])

    # ------------------------------------------------------------ Spanning Tree
    stp_info = []
    for v, comps in sorted(eng.stp.items()):
        for c in comps:
            if not set(c["switches"]) & names:
                continue
            if c["redundant"] and c["disabled"]:
                fnd("critico", "Spanning Tree", f"Loop di livello 2 nella VLAN {v} con STP disattivato",
                    f"I collegamenti tra {', '.join(c['switches'])} formano un anello ma su {', '.join(c['disabled'])} "
                    f"lo Spanning Tree e' disattivato per la VLAN {v}: broadcast storm.", c["disabled"],
                    [(n, [f"spanning-tree vlan {v}"]) for n in c["disabled"]], WHY["stp"])
            cr = c["configured_root"]
            if cr and c["root"] not in cr:
                fnd("avviso", "Spanning Tree", f"VLAN {v}: il root bridge e' {c['root']}, non {', '.join(cr)}",
                    f"{', '.join(cr)} ha una priorita' ridotta ma {c['root']} ha comunque il Bridge ID piu' basso "
                    f"(priorita' {c['root_prio']}).", [c["root"]] + cr,
                    [(cr[0], [f"spanning-tree vlan {v} root primary"])], WHY["stp"])
            elif len(cr) > 1:
                prios = {n: net.devices[n].config.stp_priority.get(v) for n in cr}
                if len(set(prios.values())) == 1:
                    fnd("info", "Spanning Tree", f"VLAN {v}: piu' switch con la stessa priorita' di root ({', '.join(cr)})",
                        f"A parita' di priorita' vince il MAC piu' basso ({c['root']}): conviene usare 'root primary' "
                        f"su uno e 'root secondary' sull'altro.", cr, [], WHY["stp"])
            if c["redundant"] and not c["disabled"]:
                blk = ", ".join(f"{dn} {p}" for dn, p in c["blocked"]) or "nessuna"
                stp_info.append(f"VLAN {v}: root {c['root']}{' (scelto per MAC)' if not cr else ''}, porte bloccate: {blk}")
    if stp_info:
        fnd("info", "Spanning Tree", "Topologia ridondante: elezione dello Spanning Tree",
            "Calcolo STP (PVST): " + "; ".join(stp_info[:8]) + (" ..." if len(stp_info) > 8 else "") +
            ". Il root bridge dovrebbe essere scelto esplicitamente ('spanning-tree vlan X root primary') "
            "sullo switch centrale.", [], [], WHY["stp"])
    for d in devs:
        if not _sw(d) or d.config is None:
            continue
        for ifc in d.config.interfaces.values():
            if ifc.portfast is not True:
                continue
            l = net.link_at(d.name, ifc.name)
            if l is None:
                continue
            on, op = l.other(d.name)
            if _sw(net.devices[on]) and (d.name, normalize_ifname(ifc.name)) not in eng.errdisabled:
                fnd("avviso", "Spanning Tree", f"{d.name} {ifc.name}: PortFast su un collegamento verso lo switch {on}",
                    "PortFast salta le fasi di listening/learning: verso un altro switch puo' creare loop temporanei.",
                    [d.name], [(d.name, [f"interface {ifc.name}", " no spanning-tree portfast"])], WHY["portfast"])

    # ------------------------------------------------------------ VTP
    def vtp_of(d):
        v = dict(d.vtp) if d.vtp else {}
        if d.config:
            if d.config.vtp_mode:
                v["mode"] = d.config.vtp_mode
            if d.config.vtp_domain:
                v["domain"] = d.config.vtp_domain
        return v
    seen = set()
    for l in ex.links:
        da, db = net.devices[l.a], net.devices[l.b]
        if not (_sw(da) and _sw(db)) or eng._oper_mode(da, l.pa) != "trunk":
            continue
        va, vb = vtp_of(da), vtp_of(db)
        if not va or not vb or "transparent" in (va.get("mode"), vb.get("mode")) or "off" in (va.get("mode"), vb.get("mode")):
            continue
        key = tuple(sorted((l.a, l.b)))
        if key in seen:
            continue
        seen.add(key)
        modes = {va.get("mode"), vb.get("mode")}
        if "client" not in modes:
            continue
        if (va.get("domain") or "") != (vb.get("domain") or ""):
            fnd("avviso", "VTP", f"Dominio VTP diverso tra {l.a} ('{va.get('domain') or '-'}') e {l.b} ('{vb.get('domain') or '-'}')",
                "Le VLAN create sul server non vengono propagate al client.", [l.a, l.b],
                [(l.b if vb.get("mode") == "client" else l.a, [f"vtp domain {va.get('domain') or vb.get('domain')}"])], WHY["vtp"])
        elif (va.get("password") or "") != (vb.get("password") or ""):
            fnd("avviso", "VTP", f"Password VTP diversa tra {l.a} e {l.b}",
                "Con password diverse gli aggiornamenti VTP vengono scartati.", [l.a, l.b], [], WHY["vtp"])

    # ------------------------------------------------------------ HSRP
    gw_of = {h.name: h.gateway for h in hosts if h.gateway}
    for g in eng.hsrp_groups:
        mem = g["members"]
        if not {m["dev"] for m in mem} & names:
            continue
        devs_g = sorted({m["dev"] for m in mem})
        label = f"HSRP gruppo {g['group']}"
        if len(g["vips"]) > 1:
            fnd("errore", "HSRP", f"{label}: indirizzi virtuali diversi ({', '.join(g['vips'])})",
                "Tutti i router del gruppo devono avere lo stesso 'standby <gruppo> ip'.", devs_g,
                [(m["dev"], [f"interface {m['if']}", f" standby {g['group']} ip {g['vips'][0]}"]) for m in mem if m["ip"] != g["vips"][0]],
                WHY["hsrp"])
        if not g["vips"]:
            fnd("errore", "HSRP", f"{label}: nessun indirizzo virtuale", "Manca 'standby <gruppo> ip <VIP>'.", devs_g, [], WHY["hsrp"])
        for m in mem:
            if g["vip"] and m["x"].network is not None and not ip_in(g["vip"], m["x"].network):
                fnd("errore", "HSRP", f"{m['dev']} {m['if']}: VIP {g['vip']} fuori dalla subnet {m['x'].network}",
                    "", [m["dev"]], [], WHY["hsrp"])
        if len(g["versions"]) > 1:
            fnd("errore", "HSRP", f"{label}: versioni HSRP diverse", "Router con 'standby version' diverso non si vedono.",
                devs_g, [(m["dev"], [f"interface {m['if']}", " standby version 2"]) for m in mem], WHY["hsrp"])
        if len(mem) == 1:
            fnd("info", "HSRP", f"{label}: un solo router ({mem[0]['dev']})",
                "Senza un secondo router nel gruppo HSRP non c'e' ridondanza del gateway.", devs_g, [], WHY["hsrp"])
        ups = sorted([m for m in mem if m["x"].up], key=lambda m: -m["priority"])
        if len(ups) > 1 and ups[0]["priority"] > ups[1]["priority"] and not ups[0]["preempt"]:
            fnd("info", "HSRP", f"{label}: {ups[0]['dev']} ha la priorita' piu' alta ma non ha 'preempt'",
                "Dopo un guasto e il ripristino il router non riprende il ruolo di attivo.", [ups[0]["dev"]],
                [(ups[0]["dev"], [f"interface {ups[0]['if']}", f" standby {g['group']} preempt"])], WHY["hsrp"])
        phys = {m["x"].ip: m["dev"] for m in mem}
        wrong = sorted(h for h, gw in gw_of.items() if gw in phys)
        if wrong and g["vip"]:
            fnd("avviso", "HSRP", f"Host che usano l'IP fisico del router invece del VIP {g['vip']}: {', '.join(wrong[:6])}",
                "Se quel router si guasta questi host perdono il gateway: la ridondanza HSRP non viene sfruttata.",
                wrong, [(h, [f"Default Gateway = {g['vip']}"]) for h in wrong[:3]], WHY["hsrp"])

    # ------------------------------------------------------------ IPv6
    host_v6 = any(x.ver == 6 and not x.ll and net.devices[x.dev].kind == "host" for x in eng.l3.values() if x.dev in names)
    for d in devs:
        if d.kind not in ("router", "l3switch") or d.config is None:
            continue
        v6ifs = [x for x in eng.l3_of(d.name) if x.ver == 6 and not x.ll]
        if len({x.name for x in v6ifs}) >= 2 and not d.config.ipv6_routing:
            fnd("errore" if host_v6 else "avviso", "IPv6", f"{d.name}: indirizzi IPv6 configurati ma manca 'ipv6 unicast-routing'",
                "Senza questo comando il router non inoltra pacchetti IPv6 tra le sue interfacce e non invia i "
                "Router Advertisement.", [d.name], [(d.name, ["ipv6 unicast-routing"])], WHY["ipv6"])
    by_ip = defaultdict(list)
    for x in eng.l3.values():
        if x.dev in names and x.ver == 6 and not x.ll and x.kind != "vip":
            by_ip[x.ip].append(x)
    for ip, xs in by_ip.items():
        doms = defaultdict(list)
        for x in xs:
            doms[eng._find(x.node)].append(x)
        for v in doms.values():
            if len({x.dev for x in v}) > 1:
                fnd("critico", "IPv6", f"Indirizzo IPv6 duplicato {ip}", ", ".join(f"{x.dev} {x.name}" for x in v),
                    sorted({x.dev for x in v}), [], WHY["ipv6"])

    # ------------------------------------------------------------ port-security
    for d in devs:
        if not _sw(d) or d.config is None:
            continue
        for ifc in d.config.interfaces.values():
            if not ifc.port_security:
                continue
            l = net.link_at(d.name, ifc.name)
            mode = eng._oper_mode(d, ifc.name) if l else (ifc.mode or "dynamic auto")
            if ifc.mode != "access":
                fnd("errore", "Port-security", f"{d.name} {ifc.name}: port-security su una porta non access",
                    f"La porta e' in modo '{ifc.mode or 'dynamic auto'}' (operativo: {mode}): IOS accetta la "
                    f"port-security solo con 'switchport mode access'.", [d.name],
                    [(d.name, [f"interface {ifc.name}", " switchport mode access", " switchport port-security"])], WHY["portsec"])
            if l is not None and _sw(net.devices[l.other(d.name)[0]]):
                fnd("avviso", "Port-security", f"{d.name} {ifc.name}: port-security su un collegamento verso uno switch",
                    "Dietro uno switch ci sono molti MAC: la porta andra' in violazione appena il traffico cresce.",
                    [d.name], [], WHY["portsec"])

    # ------------------------------------------------------------ ACL (analisi statica)
    for d in devs:
        if d.config is None:
            continue
        applied = defaultdict(list)
        for ifc in d.config.interfaces.values():
            for a, dirn in ((ifc.acl_in, "in"), (ifc.acl_out, "out"), (ifc.acl6_in, "in"), (ifc.acl6_out, "out")):
                if a:
                    applied[a].append(f"{ifc.name} {dirn}")
        vty = d.config.line("vty")
        if vty and vty.access_class:
            applied[vty.access_class].append("line vty")
        for name, acl in d.config.acls.items():
            if not acl.entries:
                continue
            if applied.get(name) and all(e.action == "deny" for e in acl.entries):
                fnd("errore", "ACL", f"{d.name}: l'ACL {name} contiene solo righe 'deny'",
                    f"Applicata su {', '.join(applied[name])}: con il deny implicito finale blocca TUTTO il traffico.",
                    [d.name], [(d.name, [f"! aggiungere in fondo all'ACL {name}",
                                         "permit ipv6 any any" if acl.kind == "ipv6" else ("permit any" if acl.kind == "standard" else "permit ip any any")])],
                    WHY["acl"])
            for j, ej in enumerate(acl.entries):
                for ei in acl.entries[:j]:
                    if _covers(ei, ej, acl.kind):
                        same = ei.action == ej.action
                        fnd("info" if same else "avviso", "ACL",
                            f"{d.name}: ACL {name}, la riga '{ej.line}' non viene mai usata",
                            f"E' gia' coperta dalla riga precedente '{ei.line}'" +
                            (" (ridondante)." if same else f": il traffico viene gia' {'permesso' if ei.action == 'permit' else 'bloccato'} prima."),
                            [d.name], [], WHY["acl"])
                        break
    return out


def _wc_set(addr: str, wc: str):
    """(valore, wildcard) come interi IPv4, None per 'any', 'v6' per IPv6"""
    if addr == "any" or wc == "any":
        return None
    if wc == "prefix" or ":" in addr:
        return "v6"
    try:
        w = int(ipaddress.IPv4Address(wc))
        return int(ipaddress.IPv4Address(addr)) & ~w & 0xFFFFFFFF, w
    except ValueError:
        return "v6"


def _addr_covers(a1, w1, a2, w2) -> bool:
    s1, s2 = _wc_set(a1, w1), _wc_set(a2, w2)
    if s1 is None:
        return True
    if s2 is None or s1 == "v6" or s2 == "v6":
        if s1 == "v6" and s2 == "v6":
            try:
                return ipaddress.ip_network(a2, strict=False).subnet_of(ipaddress.ip_network(a1, strict=False))
            except (ValueError, TypeError):
                return False
        return False
    v1, m1 = s1
    v2, m2 = s2
    return (m2 & ~m1) == 0 and (v2 & ~m1 & 0xFFFFFFFF) == v1


def _covers(ei, ej, kind: str) -> bool:
    if not _addr_covers(ei.src, ei.src_wc, ej.src, ej.src_wc):
        return False
    if kind == "standard":
        return True
    if ei.protocol not in ("ip", "ipv6") and ei.protocol != ej.protocol:
        return False
    if not _addr_covers(ei.dst, ei.dst_wc, ej.dst, ej.dst_wc):
        return False
    if ei.src_port and ei.src_port != ej.src_port:
        return False
    if ei.dst_port and ei.dst_port != ej.dst_port:
        return False
    if ei.icmp_type and ei.icmp_type != ej.icmp_type:
        return False
    if ei.established and not ej.established:
        return False
    return True


def ipv6_tests(net: Network, eng: Engine, ex, slug: str) -> list:
    """Test di connettivita' IPv6 tra gli host che hanno un indirizzo globale."""
    names = set(ex.devices)
    hs, seen = [], set()
    for x in eng.l3.values():
        if x.dev in names and x.ver == 6 and not x.ll and net.devices[x.dev].kind == "host" and x.dev not in seen:
            seen.add(x.dev)
            hp = net.devices[x.dev].host_port(x.port)
            hs.append((x, nip(hp.ipv6_gw) if hp and hp.ipv6_gw else ""))
    out = []
    n = 0
    for (a, ga), (b, gb) in itertools.permutations(hs, 2):
        if a.dev == b.dev:
            continue
        same = a.network is not None and ip_in(b.ip, a.network)
        if same:
            exp, why = True, "stesso prefisso IPv6"
        elif ga and gb:
            exp, why = True, "prefissi IPv6 diversi con gateway configurati"
        else:
            exp, why = None, "prefissi diversi e almeno un host senza gateway IPv6"
        t = eng.probe(a.dev, b.ip, Flow())
        out.append(TestResult(f"{slug}-v{n}", ex.name, "ipv6", a.dev, b.dev, b.ip, exp, why, t))
        n += 1
    for a, ga in hs:
        if ga and ga not in ("::",):
            gx = next((x for x in eng.l3.values() if x.ip == ga and x.dev in names and not (is_ll(ga) and not x.ll)), None)
            t = eng.probe(a.dev, ga, Flow())
            out.append(TestResult(f"{slug}-v{n}", ex.name, "gateway", a.dev, gx.dev if gx else "?", ga, True,
                                  "ping verso il proprio gateway IPv6", t))
            n += 1
    return out
