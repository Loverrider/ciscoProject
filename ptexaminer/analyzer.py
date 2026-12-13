"""Analisi completa: controlli statici, test di connettivita', intento atteso, punteggio."""
from __future__ import annotations

import ipaddress
import itertools
import re
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field

from .advanced import check_advanced, ipv6_tests
from .engine import Engine, Trace, ip_in
from .ios_config import normalize_ifname
from .model import Network, parse_log_time
from .results import SEV_ORDER, SEV_PENALTY, F, Finding, HostInfo, TestResult  # noqa: F401 (riesportati)
from .services import ServiceReport, apply_leases, check_services, simulate_leases


@dataclass
class ExerciseResult:
    name: str
    devices: list
    hosts: list
    tests: list
    findings: list
    score: float = 0.0
    conn_score: float = 0.0
    quality: float = 0.0
    grade: float = 0.0
    summary: str = ""
    topics: list = field(default_factory=list)
    services: ServiceReport | None = None


@dataclass
class Analysis:
    file: str
    version: str
    net: Network
    engine: Engine
    exercises: list
    findings: list
    pdu_tests: list
    score: float
    grade: float
    log_stats: dict
    leases: list = field(default_factory=list)


# ====================================================================== helpers
WHY = {
    "novlan": "Uno switch inoltra il traffico di una VLAN solo se la VLAN esiste nel suo database locale. "
              "Su un trunk, i frame taggati con una VLAN sconosciuta vengono scartati, anche se lo switch e' "
              "solo di transito.",
    "accessvlan": "Una porta access appartiene ad una sola VLAN: i dispositivi in VLAN diverse sono in domini "
                  "di broadcast separati e non si vedono a livello 2.",
    "trunkmismatch": "Un trunk 802.1Q aggiunge un tag ai frame. Se dall'altra parte c'e' una porta access, i frame "
                     "taggati vengono scartati: entrambi i lati devono essere trunk.",
    "notallowed": "Il comando 'switchport trunk allowed vlan' limita le VLAN trasportate dal trunk.",
    "nogw": "Per raggiungere host in un'altra rete un PC invia i pacchetti al default gateway; senza gateway "
            "conosce solo la propria rete locale.",
    "gwmissing": "Il default gateway deve essere l'indirizzo IP di un'interfaccia del router presente nella stessa rete del PC.",
    "gwsubnet": "Il default gateway deve appartenere alla stessa subnet dell'host, altrimenti l'host non puo' raggiungerlo via ARP.",
    "noroute": "Un router inoltra solo verso reti presenti nella tabella di routing: reti direttamente connesse, "
               "rotte statiche o rotte apprese da un protocollo dinamico.",
    "down": "Un'interfaccia in shutdown (default sulle porte dei router) non trasmette: serve 'no shutdown'.",
    "linkdown": "Se un collegamento e' inattivo nessun frame lo attraversa.",
    "acl": "Le ACL vengono valutate riga per riga; alla fine c'e' sempre un 'deny any' implicito.",
    "nosub": "Nel router-on-a-stick ogni VLAN richiede una subinterfaccia con 'encapsulation dot1Q <vlan>' e un IP nella rete della VLAN.",
    "otherside": "L'host puo' contattare via ARP solo indirizzi nel proprio segmento: l'IP o il gateway configurato appartiene ad un altro segmento.",
    "subnet": "Dispositivi nello stesso segmento devono usare la stessa rete e la stessa subnet mask.",
}


def norm_cfg(lines):
    out = []
    for l in lines:
        s = l.rstrip()
        if not s or s.startswith("!") or s.startswith("Building") or s.startswith("Current configuration"):
            continue
        out.append(s)
    return out


# ====================================================================== analisi
def analyze(net: Network, file: str = "") -> Analysis:
    eng = Engine(net)
    # i client DHCP ancora senza indirizzo ricevono quello che otterrebbero con la configurazione attuale
    leases = simulate_leases(net, eng)
    if apply_leases(net, leases):
        eng = Engine(net)
    exercises = []
    all_findings = []
    for ex in net.exercises:
        er = _analyze_exercise(net, eng, ex)
        exercises.append(er)
        all_findings.extend(er.findings)
    # PDU salvati dallo studente
    pdu_tests = []
    for i, p in enumerate(net.pdus):
        if p.source not in net.devices or not p.dst_ip:
            continue
        t = eng.ping(p.source, p.dst_ip)
        pdu_tests.append(TestResult(f"pdu{i}", net.devices[p.source].exercise, "pdu", p.source, p.dest_device,
                                    p.dst_ip, None, f"PDU salvato nello scenario '{p.scenario}'", t))
    score = round(sum(e.score for e in exercises) / len(exercises), 1) if exercises else 0.0
    grade = _grade(score)
    return Analysis(file, net.version, net, eng, exercises, all_findings, pdu_tests, score, grade,
                    _log_stats(net), leases)


def _grade(score: float) -> float:
    return max(1.0, min(10.0, int(score / 10 * 2 + 1e-9) / 2))


def _hosts(net, eng, ex):
    hosts = []
    for dn in ex.devices:
        d = net.devices[dn]
        if d.kind != "host":
            continue
        for hp in d.host_ports.values():
            l = net.link_at(dn, hp.name)
            if l is None and not hp.ip:
                continue
            if l is None:
                continue
            ok_ip = hp.ip if (hp.ip and not hp.apipa and hp.ip != "0.0.0.0") else ""
            h = HostInfo(dn, hp.name, ok_ip, hp.mask if ok_ip else "", hp.gateway, hp.dhcp, lease=hp.lease_from is not None)
            att = eng.host_attachment(dn, hp.name)
            if att:
                h.switch, h.sw_port, h.mode, h.vlan = att
            hosts.append(h)
    return hosts


def _intent(a: HostInfo, b: HostInfo, eng: Engine, ex_routers_ips: set):
    try:
        na = ipaddress.IPv4Interface(f"{a.ip}/{a.mask}").network
        nb = ipaddress.IPv4Interface(f"{b.ip}/{b.mask}").network
    except ValueError:
        return None, "indirizzamento non valido"
    same = ip_in(b.ip, na) and ip_in(a.ip, nb)
    if same:
        if a.vlan is not None and b.vlan is not None and a.vlan != b.vlan:
            return False, f"stessa rete ma VLAN diverse ({a.vlan} / {b.vlan}): isolamento atteso"
        return True, "stessa rete" + (f" e stessa VLAN {a.vlan}" if a.vlan is not None else "")
    if a.gateway and b.gateway and a.gateway in ex_routers_ips and b.gateway in ex_routers_ips:
        return True, "reti diverse con gateway configurati: routing atteso"
    if not a.gateway or not b.gateway:
        return None, "reti diverse e almeno un host senza gateway: comunicazione non prevista"
    return True, "reti diverse con gateway configurati"


def _analyze_exercise(net: Network, eng: Engine, ex) -> ExerciseResult:
    E = ex.name
    findings: list[Finding] = []
    devs = [net.devices[n] for n in ex.devices]
    hosts = _hosts(net, eng, ex)
    routers = [d for d in devs if d.kind in ("router", "l3switch")]
    switches = [d for d in devs if d.kind in ("switch", "l3switch")]
    router_ips = {x.ip for d in devs if d.kind in ("router", "l3switch") for x in eng.l3_of(d.name)}

    # --------------------------------------------------------- fisico
    for l in ex.links:
        up, why = eng.port_up(l.a, l.pa)
        if not up:
            cat = "Cablaggio" if "cavo" in why else "Interfacce"
            findings.append(F("errore", cat, E, f"Collegamento inattivo {l.a} {l.pa} ↔ {l.b} {l.pb}", why,
                              [l.a, l.b], eng._fix_link(l, why), WHY["linkdown"] + (" " + WHY["down"] if "shutdown" in why else "")))
    for d in devs:
        if not d.power:
            findings.append(F("errore", "Dispositivi", E, f"{d.name} spento", "Il dispositivo e' spento: nessuna porta e' attiva.", [d.name]))

    # --------------------------------------------------------- L2 / VLAN
    for li in eng.link_issues:
        l = li["link"]
        if l.a not in ex.devices:
            continue
        if "native_mismatch" in li:
            va, vb = li["native_mismatch"]
            a_mode = eng._oper_mode(net.devices[l.a], l.pa)
            if a_mode == "trunk":
                title = f"Native VLAN diversa sul trunk {l.a} {l.pa} ↔ {l.b} {l.pb}"
                det = f"Il traffico non taggato passa dalla VLAN {va} di {l.a} alla VLAN {vb} di {l.b} (VLAN leaking)."
            else:
                title = f"Porte access in VLAN diverse collegate tra loro: {l.a} {l.pa} (VLAN {va}) ↔ {l.b} {l.pb} (VLAN {vb})"
                det = "Le due VLAN vengono fuse in un unico dominio di broadcast: configurazione quasi certamente errata."
            findings.append(F("avviso", "VLAN", E, title, det, [l.a, l.b],
                              [(l.b, [f"interface {normalize_ifname(l.pb)}", f" switchport {'trunk native' if a_mode == 'trunk' else 'access'} vlan {va}"])]))
            continue
        for side, other, tags, mside, port, oport in (("a", "b", li["only_a"], li["ma"], l.pa, l.pb), ("b", "a", li["only_b"], li["mb"], l.pb, l.pa)):
            if not tags:
                continue
            dn, on = (l.a, l.b) if side == "a" else (l.b, l.a)
            od = net.devices[on]
            labels = ["untagged" if t is None else f"VLAN {t}" for t in tags]
            reason, fix = "", []
            omode = eng._oper_mode(od, oport) if od.kind in ("switch", "l3switch") else od.kind
            if od.kind in ("switch", "l3switch"):
                missing = [t for t in tags if t is not None and t not in od.vlan_db]
                if missing:
                    reason = f"su {on} non esistono le VLAN {', '.join(map(str, missing))}"
                    for t in missing:
                        nm = eng.vlan_name(t)
                        fix.append((on, [f"vlan {t}"] + ([f" name {nm}"] if nm else [])))
                elif omode != "trunk":
                    reason = f"{on} {oport} non e' un trunk (modo operativo: {omode})"
                    fix.append((on, [f"interface {normalize_ifname(oport)}", " switchport mode trunk"]))
                else:
                    ifc = od.iface(oport)
                    reason = f"{on} {oport} non permette queste VLAN sul trunk"
                    fix.append((on, [f"interface {normalize_ifname(oport)}", f" switchport trunk allowed vlan add {','.join(str(t) for t in tags if t)}"]))
            findings.append(F("errore", "VLAN / Trunk", E,
                              f"Il collegamento {dn} {port} → {on} {oport} non trasporta: {', '.join(labels)}",
                              f"{dn} invia traffico per {', '.join(labels)} ma {reason}.", [dn, on], fix,
                              WHY["novlan"] if "non esistono" in reason else WHY["trunkmismatch"]))

    for d in switches:
        if not d.config:
            continue
        used_vlans = Counter()
        for ifc in d.config.interfaces.values():
            if ifc.name.startswith(("Vlan", "Loopback")) or ifc.switchport is False:
                continue
            l = net.link_at(d.name, ifc.name)
            if l is None:
                continue
            mode = eng._oper_mode(d, ifc.name)
            if mode != "trunk":
                used_vlans[ifc.access_vlan] += 1
                if ifc.access_vlan not in d.vlan_db:
                    nm = eng.vlan_name(ifc.access_vlan)
                    findings.append(F("errore", "VLAN", E, f"{d.name} {ifc.name}: VLAN {ifc.access_vlan} inesistente",
                                      f"La porta e' assegnata alla VLAN {ifc.access_vlan} che non esiste nel database VLAN: la porta e' inattiva.",
                                      [d.name], [(d.name, [f"vlan {ifc.access_vlan}"] + ([f" name {nm}"] if nm else []))], WHY["novlan"]))
        created = {v for v in d.vlan_db if 1 < v < 1002}
        unused = sorted(v for v in created if v not in used_vlans and not any(
            eng._oper_mode(d, p) == "trunk" for (dn, p) in eng.port_map if dn == d.name))
        if unused:
            findings.append(F("info", "VLAN", E, f"{d.name}: VLAN create ma non usate: {', '.join(map(str, unused))}",
                              "Nessuna porta e' assegnata a queste VLAN e lo switch non ha trunk che le trasportino.", [d.name]))

    # link inter-switch: uno per VLAN / auto-auto
    pairs = defaultdict(list)
    for l in ex.links:
        da, db = net.devices[l.a], net.devices[l.b]
        if da.kind in ("switch", "l3switch") and db.kind in ("switch", "l3switch"):
            pairs[tuple(sorted((l.a, l.b)))].append(l)
    for (a, b), ls in pairs.items():
        modes = [(eng._oper_mode(net.devices[l.a], l.pa), eng._oper_mode(net.devices[l.b], l.pb)) for l in ls]
        if len(ls) > 1 and all(m == ("access", "access") for m in modes):
            vl = []
            for l in ls:
                ifc = net.devices[l.a].iface(l.pa)
                vl.append(ifc.access_vlan if ifc else 1)
            if len(set(vl)) == len(vl):
                findings.append(F("info", "VLAN / Trunk", E, f"{a} e {b}: un cavo per ogni VLAN ({', '.join(map(str, vl))})",
                                  "La soluzione funziona, ma non scala: con un trunk 802.1Q un solo cavo trasporta tutte le VLAN.",
                                  [a, b], [(a, [f"interface {normalize_ifname(ls[0].pa if ls[0].a == a else ls[0].pb)}", " switchport mode trunk"]),
                                           (b, [f"interface {normalize_ifname(ls[0].pb if ls[0].b == b else ls[0].pa)}", " switchport mode trunk"])],
                                  "Un trunk trasporta piu' VLAN sullo stesso collegamento aggiungendo un tag 802.1Q ad ogni frame."))
            else:
                findings.append(F("avviso", "Spanning Tree", E, f"Collegamenti ridondanti nella stessa VLAN tra {a} e {b}",
                                  "STP blocchera' uno dei collegamenti per evitare loop.", [a, b]))
        for l, m in zip(ls, modes):
            if m == ("access", "access"):
                ia, ib = net.devices[l.a].iface(l.pa), net.devices[l.b].iface(l.pb)
                both_dyn = (not ia or not ia.mode or ia.mode.startswith("dynamic auto")) and (not ib or not ib.mode or ib.mode.startswith("dynamic auto"))
                if both_dyn and len(set(net.devices[l.a].vlan_db) & set(range(2, 1002))) > 0:
                    findings.append(F("avviso", "VLAN / Trunk", E, f"{l.a} {l.pa} ↔ {l.b} {l.pb}: entrambi 'dynamic auto' → link access in VLAN 1",
                                      "Due porte in dynamic auto non negoziano il trunk (DTP): il collegamento trasporta solo la VLAN 1.",
                                      [l.a, l.b], [(l.a, [f"interface {normalize_ifname(l.pa)}", " switchport mode trunk"]),
                                                   (l.b, [f"interface {normalize_ifname(l.pb)}", " switchport mode trunk"])]))

    # nomi VLAN incoerenti
    names = defaultdict(set)
    for d in switches:
        for v, n in d.vlan_db.items():
            if 1 < v < 1002:
                names[v].add(n)
    for v, ns in names.items():
        if len(ns) > 1:
            findings.append(F("info", "VLAN", E, f"VLAN {v} con nomi diversi sugli switch: {', '.join(sorted(ns))}",
                              "Il nome non influisce sul funzionamento ma rende la documentazione incoerente.",
                              [d.name for d in switches if v in d.vlan_db]))

    # --------------------------------------------------------- IP host
    by_ip = defaultdict(list)
    no_gw = []
    for h in hosts:
        if not h.ip:
            if h.dhcp:
                continue   # la causa viene spiegata dalla simulazione DHCP (servizi)
            else:
                findings.append(F("errore", "Indirizzamento IP", E, f"{h.name}: nessun indirizzo IP", "L'host non ha un indirizzo IP configurato.",
                                  [h.name], [(h.name, ["Desktop > IP Configuration: impostare IP, subnet mask e gateway"])]))
            continue
        by_ip[h.ip].append(h)
        try:
            itf = ipaddress.IPv4Interface(f"{h.ip}/{h.mask}")
        except ValueError:
            findings.append(F("errore", "Indirizzamento IP", E, f"{h.name}: IP/maschera non validi ({h.ip}/{h.mask})", "", [h.name]))
            continue
        if itf.network.prefixlen < 31 and itf.ip in (itf.network.network_address, itf.network.broadcast_address):
            findings.append(F("errore", "Indirizzamento IP", E, f"{h.name}: {h.ip} e' l'indirizzo di rete o di broadcast di {itf.network}",
                              "Non e' assegnabile ad un host.", [h.name]))
        if h.gateway and not ip_in(h.gateway, itf.network):
            findings.append(F("errore", "Indirizzamento IP", E, f"{h.name}: gateway {h.gateway} fuori dalla rete {itf.network}",
                              "Il gateway deve stare nella stessa subnet dell'host.", [h.name],
                              [(h.name, [f"Default Gateway = IP del router nella rete {itf.network}"])], WHY["gwsubnet"]))
        elif h.gateway and h.gateway not in router_ips and not any(x.ip == h.gateway for x in eng.l3.values() if net.devices[x.dev].exercise == E):
            findings.append(F("errore", "Indirizzamento IP", E, f"{h.name}: il gateway {h.gateway} non esiste",
                              "Nessun dispositivo dell'esercizio ha questo indirizzo.", [h.name], [], WHY["gwmissing"]))
        elif not h.gateway and routers:
            no_gw.append(h.name)
    if no_gw:
        findings.append(F("info", "Indirizzamento IP", E, f"Default gateway non configurato su {', '.join(no_gw)}",
                          "Questi host possono comunicare solo con la propria rete locale.", no_gw))
    for ip, hs in by_ip.items():
        if len(hs) < 2:
            continue
        xs = [eng.l3.get(f"{h.name}|{h.port}") for h in hs]
        doms = defaultdict(list)
        for h, x in zip(hs, xs):
            if x is not None:
                doms[eng.domain(eng.node_of(x))].append(h.name)
        clash = [v for v in doms.values() if len(v) > 1]
        if clash:
            for c in clash:
                findings.append(F("critico", "Indirizzamento IP", E, f"IP duplicato {ip}: {', '.join(c)}",
                                  "Due host con lo stesso IP nello stesso dominio di broadcast: ARP e comunicazioni imprevedibili.", c,
                                  [(c[-1], ["Assegnare un indirizzo IP libero della stessa rete"])]))
        else:
            findings.append(F("info", "Indirizzamento IP", E, f"IP {ip} riutilizzato in VLAN separate: {', '.join(h.name for h in hs)}",
                              "Funziona perche' i domini di broadcast sono separati, ma rende la rete ambigua e impedisce il futuro inter-VLAN routing.",
                              [h.name for h in hs]))
    # stessa subnet in VLAN diverse / subnet diverse nella stessa VLAN
    net_vlans = defaultdict(set)
    vlan_nets = defaultdict(set)
    for h in hosts:
        if h.ip and h.vlan is not None:
            try:
                n = ipaddress.IPv4Interface(f"{h.ip}/{h.mask}").network
            except ValueError:
                continue
            net_vlans[n].add(h.vlan)
            vlan_nets[h.vlan].add(n)
    for n, vs in net_vlans.items():
        if len(vs) > 1:
            findings.append(F("info", "Indirizzamento IP", E, f"La rete {n} e' usata in piu' VLAN ({', '.join(map(str, sorted(vs)))})",
                              "Le VLAN isolano comunque gli host, ma per poter fare inter-VLAN routing ogni VLAN deve avere una subnet propria.",
                              [], [], "Buona pratica: una VLAN = una subnet IP."))
    for v, ns in vlan_nets.items():
        if len(ns) > 1:
            findings.append(F("avviso", "Indirizzamento IP", E, f"VLAN {v} contiene piu' subnet: {', '.join(map(str, sorted(ns)))}",
                              "Host di subnet diverse nella stessa VLAN non comunicano senza router.", []))

    # --------------------------------------------------------- router
    for d in routers:
        if not d.config:
            continue
        nets = []
        for x in eng.l3_of(d.name):
            if x.network is None or x.ll or x.kind == "vip":
                continue
            for (oname, onet) in nets:
                if oname != x.name and onet.version == x.network.version and x.network.overlaps(onet):
                    findings.append(F("errore", "Indirizzamento IP", E, f"{d.name}: subnet sovrapposte su {oname} e {x.name}",
                                      f"{onet} e {x.network} si sovrappongono: IOS rifiuta o rende ambiguo l'instradamento.", [d.name]))
            nets.append((x.name, x.network))
        for x in eng.l3_of(d.name):
            if x.kind == "sub" and "encapsulation" in x.down_reason:
                findings.append(F("errore", "Inter-VLAN routing", E, f"{d.name} {x.name}: manca encapsulation dot1Q",
                                  "Senza incapsulamento la subinterfaccia non e' associata a nessuna VLAN.", [d.name], eng._fix_down(x), WHY["nosub"]))
            if x.kind == "sub" and "fisica" in x.down_reason:
                findings.append(F("errore", "Interfacce", E, f"{d.name} {x.port} in shutdown: le subinterfacce sono inattive",
                                  x.down_reason, [d.name], eng._fix_down(x), WHY["down"]))
            if x.kind == "svi" and not x.up:
                findings.append(F("avviso", "Interfacce", E, f"{d.name} {x.name} down", x.down_reason, [d.name], eng._fix_down(x)))
        for r in eng.statics.get(d.name, []):
            if not getattr(r, "valid", True):
                findings.append(F("errore", "Routing statico", E, f"{d.name}: rotta statica non valida verso {r.prefix}",
                                  r.note, [d.name], [], "Il next-hop di una rotta statica deve appartenere ad una rete direttamente connessa e attiva."))
        for rp in d.config.routing:
            if getattr(rp, "v6", False):
                continue   # OSPFv3/RIPng/EIGRPv6 si attivano sulle interfacce
            matched = [x for x in eng.l3_of(d.name) if eng._participates(rp, x)[0]]
            if not rp.networks:
                findings.append(F("avviso", "Routing dinamico", E, f"{d.name}: router {rp.protocol} {rp.pid} senza comandi network", "", [d.name]))
            elif not matched:
                findings.append(F("avviso", "Routing dinamico", E, f"{d.name}: i comandi network di {rp.protocol.upper()} non corrispondono a nessuna interfaccia",
                                  "; ".join(map(str, rp.networks)), [d.name]))
            if rp.protocol == "rip" and rp.version != 2:
                findings.append(F("info", "Routing dinamico", E, f"{d.name}: RIP versione 1 (classful)",
                                  "RIPv1 non trasporta la subnet mask: con VLSM o reti discontigue usare 'version 2' e 'no auto-summary'.",
                                  [d.name], [(d.name, ["router rip", " version 2", " no auto-summary"])]))
        acls_applied = {a for ifc in d.config.interfaces.values() for a in (ifc.acl_in, ifc.acl_out) if a}
        for name in d.config.acls:
            nat_use = any(r.acl == name for r in d.config.nat_rules)
            if name not in acls_applied and not nat_use:
                findings.append(F("info", "ACL", E, f"{d.name}: ACL {name} definita ma non applicata", "", [d.name]))
        for name in acls_applied:
            if name not in d.config.acls:
                findings.append(F("avviso", "ACL", E, f"{d.name}: ACL {name} applicata ma non definita", "IOS lascia passare tutto il traffico.", [d.name]))
        if d.config.nat_rules:
            ins = [i for i in d.config.interfaces.values() if i.nat == "inside"]
            outs = [i for i in d.config.interfaces.values() if i.nat == "outside"]
            if not ins or not outs:
                findings.append(F("errore", "NAT", E, f"{d.name}: NAT configurato ma mancano 'ip nat inside/outside' sulle interfacce", "", [d.name]))
    for pi in eng.proto_issues:
        if pi["a"] in ex.devices:
            cat = "IPv6" if pi["proto"] in ("ospfv3", "eigrp6", "ripng") else "Routing dinamico"
            if pi.get("kind") == "process":
                findings.append(F("errore", cat, E, pi["msg"], "Il processo di routing non e' attivo: nessuna rotta viene scambiata.", [pi["a"]]))
            else:
                findings.append(F("errore", cat, E, f"{pi['proto'].upper()}: adiacenza non formata tra {pi['a']} e {pi['b']}", pi["msg"], [pi["a"], pi["b"]]))

    # --------------------------------------------------------- configurazione salvata / buone pratiche
    default_host, no_sec = [], []
    for d in devs:
        if not d.config or d.kind not in ("router", "switch", "l3switch"):
            continue
        run = norm_cfg(d.config.raw)
        if d.startup_lines == 0:
            findings.append(F("avviso", "Configurazione", E, f"{d.name}: running-config non salvata",
                              "La startup-config e' vuota: al riavvio del dispositivo tutta la configurazione andrebbe persa.",
                              [d.name], [(d.name, ["end", "copy running-config startup-config"])]))
        else:
            st = norm_cfg(d.startup.raw) if d.startup else []
            diff = len(set(run) ^ set(st))
            if diff:
                findings.append(F("info", "Configurazione", E, f"{d.name}: startup-config diversa dalla running-config ({diff} righe)",
                                  "Le ultime modifiche non sono state salvate.", [d.name], [(d.name, ["end", "copy running-config startup-config"])]))
        if d.config.hostname in ("Router", "Switch", ""):
            default_host.append(d)
        if not d.config.enable_secret or not d.config.console_password:
            no_sec.append(d)
    if default_host:
        findings.append(F("info", "Buone pratiche", E, f"Hostname di default su {len(default_host)} dispositivi",
                          "Il nome IOS e' rimasto 'Router'/'Switch' (diverso dal nome in Packet Tracer). Un hostname significativo facilita la gestione.",
                          [d.name for d in default_host],
                          [(d.name, [f"hostname {re.sub(r'[^A-Za-z0-9-]+', '-', d.name).strip('-')}"]) for d in default_host]))
    if no_sec:
        findings.append(F("info", "Sicurezza", E, f"Accesso non protetto su {len(no_sec)} dispositivi",
                          "Mancano 'enable secret' e/o la password della console: chiunque puo' entrare in modalita' privilegiata.",
                          [d.name for d in no_sec],
                          [(no_sec[0].name, ["enable secret <password>", "line console 0", " password <password>", " login"])]))

    # --------------------------------------------------------- test connettivita'
    tests: list[TestResult] = []
    hs = [h for h in hosts if h.ip]
    tid = 0
    for a, b in itertools.permutations(hs, 2):
        if a.name == b.name:
            continue
        exp, why = _intent(a, b, eng, router_ips)
        t = eng.ping(a.name, b.ip)
        tests.append(TestResult(f"{_slug(E)}-t{tid}", E, "host-host", a.name, b.name, b.ip, exp, why, t))
        tid += 1
    for h in hs:
        if h.gateway and ip_in(h.gateway, ipaddress.IPv4Interface(f"{h.ip}/{h.mask}").network if h.mask else None):
            gdev = next((x.dev for x in eng.l3.values() if x.ip == h.gateway and net.devices[x.dev].exercise == E), "?")
            t = eng.ping(h.name, h.gateway)
            tests.append(TestResult(f"{_slug(E)}-t{tid}", E, "gateway", h.name, gdev, h.gateway, True, "ping verso il proprio gateway", t))
            tid += 1

    tests.extend(ipv6_tests(net, eng, ex, _slug(E)))
    svc = check_services(net, eng, ex, _slug(E))
    tests.extend(svc.tests)
    findings.extend(svc.findings)
    findings.extend(check_advanced(net, eng, ex, hosts))

    # findings dai test falliti (raggruppati per causa radice)
    groups = defaultdict(list)
    for t in tests:
        v = t.verdict
        if v == "fail":
            groups[t.trace.root_key or ("?", t.trace.reason)].append(t)
    for key, ts in groups.items():
        t0 = ts[0].trace
        sev = "critico" if len(ts) >= 4 else "errore"
        cat = {"l1": "Connettivita' (fisico)", "l2": "Connettivita' (VLAN/L2)", "l3": "Connettivita' (routing)",
               "acl": "Connettivita' (ACL)", "host": "Connettivita' (host)", "nat": "NAT", "dhcp": "DHCP",
               "service": "Servizi di rete"}.get(t0.category, "Connettivita'")
        cause = t0.reason.split(": ", 1)[-1] if t0.reason.startswith("ARP") else t0.reason
        pairs_txt = ", ".join(f"{t.src}→{t.dst}" for t in ts[:8]) + (f" (+{len(ts) - 8})" if len(ts) > 8 else "")
        findings.append(F(sev, cat, E, cause[0].upper() + cause[1:],
                          f"{len(ts)} test attesi falliscono per questa causa: {pairs_txt}.",
                          sorted({t0.failed_at} | ({key[1]} if len(key) > 1 and isinstance(key[1], str) and key[1] in net.devices else set())),
                          t0.fix, WHY.get(key[0], "") or _why_test(t0), [t.id for t in ts], True))
    leaks = [t for t in tests if t.verdict == "leak"]
    if leaks:
        findings.append(F("avviso", "Connettivita' (VLAN/L2)", E, "Comunicazione tra VLAN diverse non attesa",
                          "Host nella stessa rete ma in VLAN diverse riescono a comunicare: " +
                          ", ".join(f"{t.src}→{t.dst}" for t in leaks[:8]), [], [], "Indica VLAN fuse (access-access con VLAN diverse o native mismatch).",
                          [t.id for t in leaks], True))
    # dedup findings statici duplicati dai test (stessa causa novlan)
    findings = _dedup(findings)
    findings.sort(key=lambda f: (SEV_ORDER[f.severity], f.category, f.title))

    # --------------------------------------------------------- punteggio
    exp_tests = [t for t in tests if t.expected is not None]
    passed = sum(1 for t in exp_tests if t.verdict in ("ok", "isolato"))
    conn = passed / len(exp_tests) if exp_tests else 1.0
    pen = sum(SEV_PENALTY[f.severity] for f in findings if not f.from_tests)
    quality = max(0.0, 100.0 - pen)
    score = round(0.65 * conn * 100 + 0.35 * quality, 1)
    er = ExerciseResult(E, ex.devices, hosts, tests, findings, score, round(conn * 100, 1), quality, _grade(score),
                        services=svc)
    er.topics = _topics(devs, eng)
    er.summary = _summary(er)
    return er


def _why_test(t: Trace) -> str:
    from .services import WHY as SW
    if t.category == "dhcp":
        return SW["dhcp"]
    if t.category == "service":
        p = (t.proto or "").split()[0].lower()
        return SW.get({"radius": "aaa", "tacacs+": "aaa", "smtp": "mail", "pop3": "mail", "ssh": "ssh", "telnet": "ssh"}.get(p, p), SW["service"])
    return ""


def _slug(s):
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")


def _dedup(findings):
    seen = {}
    out = []
    for f in findings:
        key = (f.title.lower(), f.severity)
        if key in seen:
            continue
        seen[key] = f
        out.append(f)
    # se un finding statico "novlan" duplica uno da test, tieni quello da test ma conserva la fix
    test_titles = [f for f in out if f.from_tests]
    final = []
    for f in out:
        if not f.from_tests and f.fix and any(t.fix == f.fix for t in test_titles):
            for t in test_titles:
                if t.fix == f.fix:
                    if not t.why and f.why:
                        t.why = f.why
            continue
        final.append(f)
    return final


def _topics(devs, eng):
    t = []
    sw = [d for d in devs if d.kind in ("switch", "l3switch")]
    if any(len([v for v in d.vlan_db if 1 < v < 1002]) for d in sw):
        t.append("VLAN")
    if any(eng._oper_mode(d, p) == "trunk" for (dn, p) in eng.port_map for d in sw if d.name == dn):
        t.append("Trunk 802.1Q")
    if any(x.kind == "sub" for d in devs for x in eng.l3_of(d.name)):
        t.append("Router-on-a-stick")
    routers = [d for d in devs if d.kind == "router"]
    if routers and "Router-on-a-stick" not in t and any(len([x for x in eng.l3_of(d.name) if x.up]) > 1 for d in routers):
        t.append("Routing tra reti")
    for d in devs:
        if d.config:
            for rp in d.config.routing:
                n = rp.protocol.upper()
                if n not in t:
                    t.append(n)
            if d.config.static_routes and "Rotte statiche" not in t:
                t.append("Rotte statiche")
            if d.config.acls and "ACL" not in t:
                t.append("ACL")
            if d.config.nat_rules and "NAT" not in t:
                t.append("NAT")
            if d.config.dhcp_pools and "DHCP" not in t:
                t.append("DHCP")
    if any(x.kind == "svi" for d in devs for x in eng.l3_of(d.name)):
        t.append("SVI")
    names = {d.name for d in devs}

    def add(x):
        if x not in t:
            t.append(x)
    if any(b["a"] in names for b in eng.bundles):
        add("EtherChannel")
    if any(c["redundant"] and set(c["switches"]) & names for comps in eng.stp.values() for c in comps):
        add("Spanning Tree")
    if any(set(m["dev"] for m in g["members"]) & names for g in eng.hsrp_groups):
        add("HSRP")
    if any(x.ver == 6 and not x.ll for d in devs for x in eng.l3_of(d.name)):
        add("IPv6")
    for d in devs:
        c = d.config
        if c is not None:
            if c.vtp_mode in ("client", "transparent") or (d.vtp and d.vtp.get("domain")):
                add("VTP")
            if any(i.port_security for i in c.interfaces.values()):
                add("Port-security")
            if any(i.helper for i in c.interfaces.values()):
                add("DHCP relay")
            vty = c.line("vty")
            if c.ssh_version or (vty and vty.transport and "ssh" in vty.transport):
                add("SSH")
            if c.aaa or c.aaa_servers:
                add("AAA")
            if c.ntp_servers or c.log_hosts:
                add("NTP/Syslog")
            if any(r.proto for r in c.nat_rules):
                add("Port forwarding")
        sv = d.services
        if c is None and sv is not None:
            for name, on in (("DHCP", sv.dhcp_enabled), ("DNS", sv.dns), ("Email", sv.smtp or sv.pop3), ("AAA", sv.aaa)):
                if on:
                    add(name if name != "DHCP" else "DHCP")
    if any(d.email_client for d in devs):
        add("Email")
    return t or ["LAN commutata"]


def _summary(er: ExerciseResult) -> str:
    exp = [t for t in er.tests if t.expected is not None]
    fails = [t for t in er.tests if t.verdict == "fail"]
    crit = sum(1 for f in er.findings if f.severity in ("critico", "errore"))
    if not exp:
        return "Nessun test di connettivita' determinabile."
    if not fails and not crit:
        return f"Esercizio corretto: tutti i {len(exp)} test con esito atteso sono superati."
    if not fails:
        return f"Connettivita' corretta ({len(exp)} test superati), ma con {crit} problemi di configurazione."
    return f"{len(fails)} test su {len(exp)} non danno l'esito atteso; {crit} errori rilevati."


def _log_stats(net: Network) -> dict:
    per_dev = Counter(l.device for l in net.logs)
    times = [parse_log_time(l.time) for l in net.logs]
    times = [t for t in times if t]
    errors = []
    for l in net.logs:
        if l.command and not l.expanded:
            errors.append(l)
    return {
        "count": len(net.logs),
        "per_device": per_dev.most_common(),
        "first": min(times).isoformat(" ") if times else "",
        "last": max(times).isoformat(" ") if times else "",
        "minutes": round((max(times) - min(times)).total_seconds() / 60) if len(times) > 1 else 0,
    }
