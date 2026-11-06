"""Generazione del report HTML unico (autocontenuto, nessuna dipendenza esterna)."""
from __future__ import annotations

import html
import json
from datetime import datetime
from pathlib import Path

from .analyzer import SEV_ORDER, Analysis
from .ios_config import Interface, normalize_ifname


def vlan_ranges(vs) -> str:
    vs = sorted(v for v in vs if isinstance(v, int))
    if not vs:
        return "nessuna"
    if vs == list(range(1, 4095)):
        return "tutte"
    out, start, prev = [], vs[0], vs[0]
    for v in vs[1:] + [None]:
        if v is not None and v == prev + 1:
            prev = v
            continue
        out.append(str(start) if start == prev else f"{start}-{prev}")
        if v is not None:
            start = prev = v
    return ",".join(out)


def short_if(n: str) -> str:
    for full, ab in (("FastEthernet", "Fa"), ("GigabitEthernet", "Gi"), ("Ethernet", "Eth"), ("Serial", "Se"),
                     ("TenGigabitEthernet", "Te"), ("Wireless", "Wl")):
        if n.startswith(full):
            return ab + n[len(full):]
    return n


def _hop(h):
    return {"dev": h.device, "action": h.action, "detail": h.detail, "in": h.in_if, "out": h.out_if,
            "nh": h.next_hop, "src": h.src, "dst": h.dst,
            "l2": [{"from": s["from"], "fp": short_if(s["from_port"]), "to": s["to"], "tp": short_if(s["to_port"]),
                    "vlan": s["vlan"], "tag": s["tag"]} for s in h.l2]}


def _test(t):
    tr = t.trace
    return {"id": t.id, "kind": t.kind, "src": t.src, "dst": t.dst, "ip": t.dst_ip, "exp": t.expected,
            "why": t.expect_reason, "verdict": t.verdict, "ok": tr.ok, "reason": tr.reason, "cat": tr.category,
            "failed_at": tr.failed_at, "src_ip": tr.src_ip,
            "root": [k for k in (tr.root_key or ())[1:] if isinstance(k, str) and "|" not in k][:1]
                    + [k.split("|")[0] for k in (tr.root_key or ())[1:] if isinstance(k, str) and "|" in k][:1],
            "req": [_hop(h) for h in tr.request], "rep": [_hop(h) for h in tr.reply],
            "fix": [{"dev": d, "cmds": c} for d, c in tr.fix]}


def _finding(f):
    return {"sev": f.severity, "cat": f.category, "title": f.title, "detail": f.detail, "devices": f.devices,
            "fix": [{"dev": d, "cmds": c} for d, c in f.fix], "tests": f.tests, "why": f.why, "ex": f.exercise}


def _device(a: Analysis, name: str):
    net, eng = a.net, a.engine
    d = net.devices[name]
    j = {"name": d.name, "kind": d.kind, "model": d.model, "type": d.pt_type, "hostname": d.hostname,
         "x": d.x, "y": d.y, "power": d.power, "saved": d.startup_lines > 0 if d.config else None,
         "ifaces": [], "vlans": [], "routes": [], "config": d.config.raw if d.config else [],
         "label": ""}
    if d.kind == "host":
        for hp in d.host_ports.values():
            l = net.link_at(d.name, hp.name)
            if l is None and not hp.ip:
                continue
            nb = l.other(d.name) if l else None
            up, why = eng.port_up(d.name, hp.name) if l else (False, "non collegata")
            j["ifaces"].append({"name": hp.name, "ip": hp.ip, "mask": hp.mask, "gw": hp.gateway, "dhcp": hp.dhcp,
                                "mac": hp.mac, "up": up, "why": why, "nb": f"{nb[0]} {short_if(nb[1])}" if nb else ""})
            if hp.ip and l:
                j["label"] = hp.ip
        return j
    if d.config:
        for ifc in d.config.interfaces.values():
            l = net.link_at(d.name, ifc.name) if not ifc.is_sub else None
            nb = l.other(d.name) if l else None
            e = {"name": ifc.name, "short": short_if(ifc.name), "ip": ifc.ip or "", "mask": ifc.mask or "",
                 "shut": ifc.shutdown, "nb": f"{nb[0]} {short_if(nb[1])}" if nb else "", "desc": ifc.description}
            x = eng.l3.get(f"{d.name}|{ifc.name}")
            if x is not None:
                e["up"], e["why"] = x.up, x.down_reason
            elif l is not None:
                e["up"], e["why"] = eng.port_up(d.name, ifc.name)
            else:
                e["up"], e["why"] = None, "non collegata"
            if d.kind in ("switch", "l3switch") and ifc.switchport is not False and not ifc.name.startswith(("Vlan", "Loopback")):
                mode = eng._oper_mode(d, ifc.name) if l else (ifc.mode or "dynamic auto")
                e["mode"] = mode
                e["cfgmode"] = ifc.mode or "dynamic auto (default)"
                if mode == "trunk":
                    e["vlan"] = f"native {ifc.native_vlan}; allowed {vlan_ranges(ifc.trunk_allowed)}"
                else:
                    e["vlan"] = str(ifc.access_vlan)
            if ifc.encapsulation_vlan is not None:
                e["vlan"] = f"dot1Q {ifc.encapsulation_vlan}" + (" native" if ifc.encapsulation_native else "")
            if ifc.acl_in or ifc.acl_out:
                e["acl"] = " ".join(x for x in (f"in:{ifc.acl_in}" if ifc.acl_in else "", f"out:{ifc.acl_out}" if ifc.acl_out else "") if x)
            if ifc.nat:
                e["nat"] = ifc.nat
            j["ifaces"].append(e)
    if d.vlan_db:
        for v, n in sorted(d.vlan_db.items()):
            if v >= 1002:
                continue
            ports = []
            for (dn, p), m in eng.port_map.items():
                if dn != d.name:
                    continue
                if ("vlan", dn, v) in m.values():
                    tagged = [t for t, node in m.items() if node == ("vlan", dn, v) and t is not None]
                    ports.append(short_if(p) + ("(T)" if tagged or eng._oper_mode(d, p) == "trunk" else ""))
            j["vlans"].append({"id": v, "name": n, "ports": sorted(ports)})
    for r in eng.routes.get(d.name, []):
        j["routes"].append({"code": r.proto, "prefix": str(r.prefix), "ad": r.ad, "metric": r.metric,
                            "nh": r.next_hop or "", "out": r.out_if or "", "note": r.note})
    rp = []
    if d.config:
        for p in d.config.routing:
            rp.append({"proto": p.protocol, "pid": p.pid, "lines": p.lines})
    j["rprocs"] = rp
    j["adj"] = [x for x in eng.adjacencies if x["a"] == d.name or x["b"] == d.name]
    return j


def _link(a: Analysis, l):
    eng = a.engine
    up, why = eng.port_up(l.a, l.pa)
    da, db = a.net.devices[l.a], a.net.devices[l.b]
    carry = ""
    for dev, p in ((da, l.pa), (db, l.pb)):
        if dev.kind in ("switch", "l3switch") and eng._is_switchport(dev, p):
            mode = eng._oper_mode(dev, p)
            ifc = dev.iface(p) or Interface(normalize_ifname(p))
            carry = "trunk" if mode == "trunk" else f"VLAN {ifc.access_vlan}"
            if mode == "trunk":
                break
    issue = any(li["link"] is l for li in eng.link_issues)
    return {"a": l.a, "pa": short_if(l.pa), "b": l.b, "pb": short_if(l.pb), "up": up, "why": why,
            "cable": l.cable, "medium": l.medium, "carry": carry, "issue": issue}


def build_data(a: Analysis) -> dict:
    exs = []
    for er in a.exercises:
        ex = next(e for e in a.net.exercises if e.name == er.name)
        exs.append({
            "name": er.name, "score": er.score, "conn": er.conn_score, "quality": er.quality, "grade": er.grade,
            "summary": er.summary, "topics": er.topics,
            "devices": [_device(a, n) for n in er.devices],
            "links": [_link(a, l) for l in ex.links],
            "hosts": [{"name": h.name, "port": h.port, "ip": h.ip, "mask": h.mask, "gw": h.gateway, "dhcp": h.dhcp,
                       "sw": h.switch, "swp": short_if(h.sw_port) if h.sw_port else "", "mode": h.mode, "vlan": h.vlan}
                      for h in er.hosts],
            "tests": [_test(t) for t in er.tests],
            "findings": [_finding(f) for f in er.findings],
        })
    sev = {k: 0 for k in SEV_ORDER}
    for f in a.findings:
        sev[f.severity] += 1
    all_tests = [t for er in a.exercises for t in er.tests if t.expected is not None]
    return {
        "meta": {"file": Path(a.file).name if a.file else "", "version": a.version,
                 "generated": datetime.now().strftime("%d/%m/%Y %H:%M"), "score": a.score, "grade": a.grade,
                 "devices": len(a.net.devices) - len(a.net.isolated), "links": len(a.net.links),
                 "tests": len(all_tests), "passed": sum(1 for t in all_tests if t.verdict in ("ok", "isolato")),
                 "sev": sev, "isolated": a.net.isolated},
        "exercises": exs,
        "pdus": [dict(_test(t), scenario=t.expect_reason) for t in a.pdu_tests],
        "logs": [{"t": l.time, "dev": l.device, "p": l.prompt, "c": l.command} for l in a.net.logs],
        "logstats": a.log_stats,
    }


def render_html(a: Analysis) -> str:
    data = build_data(a)
    payload = json.dumps(data, ensure_ascii=False).replace("</", "<\\/")
    title = f"Report {html.escape(data['meta']['file'] or 'Packet Tracer')}"
    return TEMPLATE.replace("{{TITLE}}", title).replace("{{DATA}}", payload)


def write_report(a: Analysis, path: str | Path) -> Path:
    p = Path(path)
    p.write_text(render_html(a), encoding="utf-8")
    return p


TEMPLATE = r"""<!doctype html>
<html lang="it">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{TITLE}}</title>
<style>
:root{
  color-scheme:light;
  --page:#f9f9f7;--surface:#fcfcfb;--surface-2:#f1f0ec;--ink:#0b0b0b;--ink-2:#52514e;--muted:#898781;
  --grid:#e1e0d9;--axis:#c3c2b7;--ring:rgba(11,11,11,.10);
  --good:#0ca30c;--warn:#fab219;--serious:#ec835a;--crit:#d03b3b;--good-ink:#006300;--crit-ink:#b02a2a;
  --accent:#2a78d6;--accent-soft:rgba(42,120,214,.12);
  --k-router:#2a78d6;--k-switch:#1baf7a;--k-host:#6250d6;--k-other:#898781;--k-l3switch:#eb6834;
  --code:#f4f3ef;
}
@media (prefers-color-scheme:dark){:root:where(:not([data-theme="light"])){
  color-scheme:dark;--page:#0d0d0d;--surface:#1a1a19;--surface-2:#242422;--ink:#f0efec;--ink-2:#c3c2b7;--muted:#898781;
  --grid:#2c2c2a;--axis:#383835;--ring:rgba(255,255,255,.10);--good-ink:#0ca30c;--crit-ink:#e66767;
  --accent:#3987e5;--accent-soft:rgba(57,135,229,.18);--k-router:#3987e5;--k-switch:#199e70;--k-host:#9085e9;--k-l3switch:#d95926;--code:#121211;}}
:root[data-theme="dark"]{
  color-scheme:dark;--page:#0d0d0d;--surface:#1a1a19;--surface-2:#242422;--ink:#f0efec;--ink-2:#c3c2b7;--muted:#898781;
  --grid:#2c2c2a;--axis:#383835;--ring:rgba(255,255,255,.10);--good-ink:#0ca30c;--crit-ink:#e66767;
  --accent:#3987e5;--accent-soft:rgba(57,135,229,.18);--k-router:#3987e5;--k-switch:#199e70;--k-host:#9085e9;--k-l3switch:#d95926;--code:#121211;}
*{box-sizing:border-box}
body{margin:0;background:var(--page);color:var(--ink);font:14px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
header{position:sticky;top:0;z-index:5;background:var(--surface);border-bottom:1px solid var(--grid)}
.bar{display:flex;align-items:center;gap:12px;padding:10px 16px;max-width:1280px;margin:0 auto}
.bar h1{font-size:16px;margin:0;font-weight:650;white-space:nowrap}
.bar .sub{color:var(--ink-2);font-size:12px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.bar .sp{flex:1}
button,.btn{font:inherit;background:var(--surface-2);color:var(--ink);border:1px solid var(--ring);border-radius:6px;padding:5px 10px;cursor:pointer}
button:hover{border-color:var(--axis)}
nav.tabs{display:flex;gap:2px;overflow-x:auto;padding:0 16px;max-width:1280px;margin:0 auto}
nav.tabs a{padding:8px 12px;color:var(--ink-2);text-decoration:none;border-bottom:2px solid transparent;white-space:nowrap;cursor:pointer}
nav.tabs a.on{color:var(--ink);border-color:var(--accent);font-weight:600}
main{max-width:1280px;margin:0 auto;padding:16px}
.card{background:var(--surface);border:1px solid var(--ring);border-radius:10px;padding:16px;margin-bottom:16px}
.card h2{font-size:15px;margin:0 0 12px}
.card h3{font-size:14px;margin:16px 0 8px}
.grid{display:grid;gap:12px}
.kpis{grid-template-columns:repeat(auto-fit,minmax(150px,1fr))}
.kpi{background:var(--surface);border:1px solid var(--ring);border-radius:10px;padding:12px 14px}
.kpi .l{color:var(--ink-2);font-size:12px}
.kpi .v{font-size:26px;font-weight:650;line-height:1.2}
.kpi .s{color:var(--muted);font-size:12px}
.hero{display:flex;gap:24px;align-items:center;flex-wrap:wrap}
.hero .big{font-size:56px;font-weight:700;line-height:1}
.muted{color:var(--muted)} .ink2{color:var(--ink-2)}
table{border-collapse:collapse;width:100%}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--grid);vertical-align:top}
th{font-weight:600;color:var(--ink-2);font-size:12px}
td.num,th.num{text-align:right;font-variant-numeric:tabular-nums}
.tw{overflow-x:auto}
.pill{display:inline-flex;align-items:center;gap:4px;border-radius:999px;padding:1px 8px;font-size:12px;border:1px solid var(--ring);background:var(--surface-2);white-space:nowrap}
.sev{display:inline-flex;align-items:center;gap:5px;font-size:12px;font-weight:600;white-space:nowrap}
.sev i{width:10px;height:10px;border-radius:50%;display:inline-block}
.sev.critico i{background:var(--crit)} .sev.errore i{background:var(--serious)} .sev.avviso i{background:var(--warn)} .sev.info i{background:var(--axis)}
.scorebar{height:8px;border-radius:4px;background:var(--grid);overflow:hidden;min-width:80px}
.scorebar b{display:block;height:100%;border-radius:4px}
.f{border:1px solid var(--ring);border-left:4px solid var(--axis);border-radius:8px;padding:10px 12px;margin-bottom:10px;background:var(--surface)}
.f.critico{border-left-color:var(--crit)} .f.errore{border-left-color:var(--serious)} .f.avviso{border-left-color:var(--warn)}
.f .t{font-weight:600;margin:2px 0}
.f .why{background:var(--accent-soft);border-radius:6px;padding:6px 10px;margin-top:6px;font-size:13px}
pre{background:var(--code);border:1px solid var(--ring);border-radius:6px;padding:8px 10px;overflow:auto;margin:6px 0;font:12.5px/1.45 ui-monospace,SFMono-Regular,Consolas,monospace}
.fix{position:relative} .fix .dev{font-size:12px;color:var(--ink-2);margin-top:6px}
.fix button{position:absolute;right:6px;top:22px;font-size:11px;padding:2px 6px}
.topo{width:100%;background:var(--surface);border:1px solid var(--ring);border-radius:8px}
.topo text{font-size:11px;fill:var(--ink);paint-order:stroke;stroke:var(--surface);stroke-width:3px;stroke-linejoin:round} .topo .pl{font-size:9.5px;fill:var(--muted)}
.topo .dev{cursor:pointer}
.topo line.lk{stroke:var(--axis);stroke-width:2}
.topo line.lk.down{stroke:var(--crit);stroke-dasharray:6 4}
.topo line.lk.issue{stroke:var(--warn);stroke-width:3}
.topo line.lk.path{stroke:var(--accent);stroke-width:5;stroke-linecap:round}
.topo .ring{fill:none;stroke:var(--crit);stroke-width:3}
.mx td,.mx th{padding:0;border:none}
.mx th{font-size:11px;font-weight:500;padding:2px 4px;white-space:nowrap}
.mx th.c{writing-mode:vertical-rl;transform:rotate(180deg);height:90px;text-align:left}
.mx td .c{width:30px;height:28px;margin:1px;border-radius:4px;display:flex;align-items:center;justify-content:center;cursor:pointer;font-weight:700;font-size:13px;border:2px solid transparent}
.mx td .c:hover,.mx td .c.sel{border-color:var(--ink)}
.v-ok{background:var(--good);color:#fff}.v-fail{background:var(--crit);color:#fff}.v-leak{background:var(--warn);color:#0b0b0b}
.v-isolato{background:var(--surface-2);color:var(--ink-2)}.v-info{background:var(--surface-2);color:var(--muted)}.v-self{background:transparent}
.legend{display:flex;gap:14px;flex-wrap:wrap;font-size:12px;color:var(--ink-2);margin:8px 0}
.legend span{display:inline-flex;gap:5px;align-items:center}
.legend .c{width:18px;height:16px;border-radius:3px;display:inline-flex;align-items:center;justify-content:center;font-size:10px;font-weight:700}
.hops{display:flex;flex-direction:column;gap:8px}
.hop{border:1px solid var(--ring);border-radius:8px;padding:8px 10px;background:var(--surface)}
.hop.drop{border-color:var(--crit);background:color-mix(in srgb,var(--crit) 8%,var(--surface))}
.hop.deliver{border-color:var(--good)}
.hop .h{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.hop .d{font-weight:600}
.l2{display:flex;flex-wrap:wrap;gap:4px;margin-top:4px}
.l2 span{font-size:11.5px;background:var(--surface-2);border-radius:4px;padding:1px 6px}
.cols{display:grid;grid-template-columns:minmax(0,1.4fr) minmax(0,1fr);gap:16px}
@media (max-width:900px){.cols{grid-template-columns:1fr}}
details{border:1px solid var(--ring);border-radius:8px;margin-bottom:8px;background:var(--surface)}
details>summary{cursor:pointer;padding:8px 12px;font-weight:600;list-style:none;display:flex;gap:8px;align-items:center}
details>summary::-webkit-details-marker{display:none}
details>summary:before{content:"▸";color:var(--muted)} details[open]>summary:before{content:"▾"}
details>.in{padding:0 12px 12px}
.kdot{width:10px;height:10px;border-radius:3px;display:inline-block}
.up{color:var(--good-ink);font-weight:600}.down{color:var(--crit-ink);font-weight:600}
input[type=search],select{font:inherit;padding:5px 8px;border-radius:6px;border:1px solid var(--ring);background:var(--surface);color:var(--ink)}
.cfg .k{color:var(--accent)} .cfg .c{color:var(--muted)}
.empty{color:var(--muted);font-style:italic}
.flex{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
@media print{header nav,.noprint{display:none}.card{break-inside:avoid}}
@media (max-width:600px){.hero .big{font-size:44px}main{padding:12px}.bar .sub{display:none}}
</style>
</head>
<body>
<header>
  <div class="bar">
    <h1>Packet Tracer Examiner</h1>
    <span class="sub" id="sub"></span>
    <span class="sp"></span>
    <button class="noprint" onclick="window.print()">Stampa</button>
    <button class="noprint" id="theme" title="Tema chiaro/scuro">◐</button>
  </div>
  <nav class="tabs" id="tabs"></nav>
</header>
<main id="main"></main>
<script type="application/json" id="data">{{DATA}}</script>
<script>
const D=JSON.parse(document.getElementById('data').textContent);
const $=s=>document.querySelector(s);
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const SEV={critico:'Critico',errore:'Errore',avviso:'Avviso',info:'Info'};
const KIND={router:'Router',switch:'Switch',l3switch:'Switch L3',host:'Host',hub:'Hub',wireless:'Wireless',cloud:'Cloud',other:'Altro',power:'Altro'};
const VERD={ok:['✓','Riuscito (atteso)'],fail:['✕','Fallito (doveva riuscire)'],isolato:['⊘','Bloccato (isolamento atteso)'],leak:['!','Riuscito (doveva essere bloccato)'],info:['·','Fallito, esito non prescritto']};
const sevBadge=s=>`<span class="sev ${s}"><i></i>${SEV[s]}</span>`;
const scoreColor=s=>s>=85?'var(--good)':s>=60?'var(--warn)':'var(--crit)';
const scoreLbl=s=>s>=85?'buono':s>=60?'sufficiente':'insufficiente';
const scorebar=s=>`<div class="flex"><div class="scorebar" style="flex:1"><b style="width:${s}%;background:${scoreColor(s)}"></b></div><span class="num" style="min-width:70px;text-align:right">${s.toFixed(1)} <span class="muted">${scoreLbl(s)}</span></span></div>`;
const fixBlock=fix=>(fix||[]).map(f=>`<div class="fix"><div class="dev">${esc(f.dev)}</div><pre>${esc(f.cmds.join('\n'))}</pre><button class="noprint" onclick="copyTxt(this)">Copia</button></div>`).join('');
function copyTxt(b){const t=b.previousElementSibling.textContent;navigator.clipboard?.writeText(t);b.textContent='Copiato';setTimeout(()=>b.textContent='Copia',1200)}
// tema
(function(){let t=null;try{t=localStorage.getItem('pte-theme')}catch(e){}if(t)document.documentElement.dataset.theme=t;
$('#theme').onclick=()=>{const cur=document.documentElement.dataset.theme||(matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light');const n=cur==='dark'?'light':'dark';document.documentElement.dataset.theme=n;try{localStorage.setItem('pte-theme',n)}catch(e){}}})();
$('#sub').textContent=`${D.meta.file} · Packet Tracer ${D.meta.version} · analisi del ${D.meta.generated}`;

const TABS=[['overview','Panoramica'],...D.exercises.map((e,i)=>['ex'+i,e.name]),['pdu','Test dello studente'],['logs','Log comandi'],['cfg','Configurazioni']];
$('#tabs').innerHTML=TABS.map(([k,l])=>`<a data-k="${k}">${esc(l)}</a>`).join('');
$('#tabs').onclick=e=>{const a=e.target.closest('a');if(a)go(a.dataset.k)};
function go(k,extra){location.hash=k;document.querySelectorAll('#tabs a').forEach(a=>a.classList.toggle('on',a.dataset.k===k));
  const m=$('#main');window.scrollTo(0,0);
  if(k==='overview')m.innerHTML=overview();else if(k.startsWith('ex'))renderEx(+k.slice(2),extra);else if(k==='pdu')m.innerHTML=pdus();else if(k==='logs')renderLogs();else if(k==='cfg')renderCfg();}

function overview(){
  const M=D.meta;const allF=D.exercises.flatMap(e=>e.findings);
  const top=allF.filter(f=>f.sev==='critico'||f.sev==='errore');
  return `<div class="card"><div class="hero">
    <div><div class="muted">Voto complessivo</div><div class="big">${M.grade.toFixed(1)}<span class="muted" style="font-size:22px"> / 10</span></div></div>
    <div style="flex:1;min-width:240px"><div class="muted">Punteggio medio degli esercizi</div>${scorebar(M.score)}
    <div class="ink2" style="margin-top:6px">${M.passed} test su ${M.tests} con l'esito atteso · ${top.length} errori da correggere</div></div></div></div>
  <div class="grid kpis">
    ${kpi('Esercizi',D.exercises.length,'gruppi di rete indipendenti')}${kpi('Dispositivi',M.devices,M.links+' collegamenti')}
    ${kpi('Test eseguiti',M.tests,M.passed+' con esito atteso')}${kpi('Critici / errori',(M.sev.critico+M.sev.errore),M.sev.avviso+' avvisi · '+M.sev.info+' info')}
  </div><div style="height:16px"></div>
  <div class="card"><h2>Esercizi</h2><div class="tw"><table><thead><tr><th>Esercizio</th><th>Argomenti</th><th style="min-width:200px">Punteggio</th><th class="num">Voto</th><th class="num">Connettività</th><th>Esito</th></tr></thead><tbody>
  ${D.exercises.map((e,i)=>`<tr><td><a href="#ex${i}" onclick="go('ex${i}');return false"><b>${esc(e.name)}</b></a></td><td>${e.topics.map(t=>`<span class="pill">${esc(t)}</span>`).join(' ')}</td><td>${scorebar(e.score)}</td><td class="num"><b>${e.grade.toFixed(1)}</b></td><td class="num">${e.conn.toFixed(0)}%</td><td class="ink2">${esc(e.summary)}</td></tr>`).join('')}
  </tbody></table></div></div>
  <div class="card"><h2>Problemi principali</h2>${top.length?top.map(f=>findingHtml(f,true)).join(''):'<p class="empty">Nessun errore critico: restano solo avvisi e suggerimenti.</p>'}</div>
  ${M.isolated.length?`<div class="card"><h2>Dispositivi non collegati</h2><p class="ink2">${M.isolated.map(esc).join(', ')} (esclusi dall'analisi)</p></div>`:''}
  <div class="card"><h2>Come leggere il report</h2><p class="ink2">Per ogni esercizio il programma ricostruisce la topologia dal file .pkt, simula il comportamento di switch e router (VLAN, trunk, routing, ACL, NAT) ed esegue un ping tra ogni coppia di host e verso i gateway. L'<b>esito atteso</b> viene dedotto dalla configurazione: host della stessa rete e della stessa VLAN devono comunicare; host della stessa rete in VLAN diverse devono restare isolati; host di reti diverse con gateway configurato devono comunicare attraverso il router. Il punteggio pesa al 65% la connettività e al 35% la qualità della configurazione (critico −20, errore −10, avviso −3).</p></div>`;
}
const kpi=(l,v,s)=>`<div class="kpi"><div class="l">${l}</div><div class="v">${v}</div><div class="s">${s}</div></div>`;
function findingHtml(f,showEx){
  return `<div class="f ${f.sev}"><div class="flex">${sevBadge(f.sev)}<span class="pill">${esc(f.cat)}</span>${showEx?`<span class="pill">${esc(f.ex)}</span>`:''}${f.devices.map(d=>`<span class="muted" style="font-size:12px">${esc(d)}</span>`).join(' · ')}</div>
  <div class="t">${esc(f.title)}</div>${f.detail?`<div class="ink2">${esc(f.detail)}</div>`:''}
  ${f.why?`<div class="why"><b>Perché:</b> ${esc(f.why)}</div>`:''}
  ${f.fix.length?`<div style="margin-top:6px"><b style="font-size:12px">Correzione</b>${fixBlock(f.fix)}</div>`:''}
  ${f.tests.length&&!showEx?`<a href="#" class="noprint" style="font-size:12px" onclick="showTest('${f.tests[0]}');return false">Vedi il percorso del pacchetto →</a>`:''}</div>`;
}

// ---------------------------------------------------------------- esercizio
let CUR=null;
function renderEx(i,testId){
  const e=D.exercises[i];CUR={i,e};
  const hosts=e.hosts.filter(h=>h.ip);
  const sevCount=s=>e.findings.filter(f=>f.sev===s).length;
  $('#main').innerHTML=`<div class="card"><div class="hero"><div><div class="muted">${esc(e.name)}</div><div class="big">${e.grade.toFixed(1)}<span class="muted" style="font-size:20px"> / 10</span></div></div>
    <div style="flex:1;min-width:240px">${scorebar(e.score)}<div class="ink2" style="margin-top:6px">${esc(e.summary)}</div>
    <div class="flex" style="margin-top:6px">${e.topics.map(t=>`<span class="pill">${esc(t)}</span>`).join('')}<span class="muted" style="font-size:12px">connettività ${e.conn.toFixed(0)}% · qualità ${e.quality.toFixed(0)}/100 · ${sevCount('critico')} critici · ${sevCount('errore')} errori · ${sevCount('avviso')} avvisi</span></div></div></div></div>
  <div class="cols"><div class="card"><h2>Topologia</h2><div id="topo"></div>
    <div class="legend"><span><i class="kdot" style="background:var(--k-router)"></i>Router</span><span><i class="kdot" style="background:var(--k-switch)"></i>Switch</span><span><i class="kdot" style="background:var(--k-host)"></i>Host</span>
    <span><svg width="22" height="6"><line x1="0" y1="3" x2="22" y2="3" stroke="var(--crit)" stroke-width="2" stroke-dasharray="5 3"/></svg>link inattivo</span><span><svg width="22" height="6"><line x1="0" y1="3" x2="22" y2="3" stroke="var(--warn)" stroke-width="3"/></svg>VLAN non coerenti</span><span><svg width="22" height="6"><line x1="0" y1="3" x2="22" y2="3" stroke="var(--accent)" stroke-width="5"/></svg>percorso del test selezionato</span></div>
    <div id="devpanel"></div></div>
  <div class="card"><h2>Matrice di connettività</h2>${matrix(e,hosts)}
    <div class="legend">${Object.entries(VERD).map(([k,[s,l]])=>`<span><i class="c v-${k}">${s}</i>${l}</span>`).join('')}</div>
    <p class="muted" style="font-size:12px;margin:0">Riga = host che invia il ping, colonna = destinazione. Clicca una cella per vedere il percorso del pacchetto.</p></div></div>
  <div class="card" id="inspector"><h2>Ispettore pacchetti</h2><p class="empty">Seleziona un test dalla matrice o dall'elenco.</p></div>
  <div class="card"><h2>Errori e correzioni (${e.findings.length})</h2>${e.findings.length?e.findings.map(f=>findingHtml(f,false)).join(''):'<p class="empty">Nessun problema rilevato.</p>'}</div>
  <div class="card"><h2>Piano di indirizzamento</h2><div class="tw"><table><thead><tr><th>Host</th><th>IP</th><th>Maschera</th><th>Gateway</th><th>Switch / porta</th><th>VLAN</th></tr></thead><tbody>
    ${e.hosts.map(h=>`<tr><td>${esc(h.name)}</td><td>${esc(h.ip)||'<span class="down">—</span>'}${h.dhcp?' <span class="pill">DHCP</span>':''}</td><td>${esc(h.mask)}</td><td>${esc(h.gw)||'<span class="muted">—</span>'}</td><td>${esc(h.sw)} ${esc(h.swp)}</td><td>${h.vlan??'<span class="muted">—</span>'}</td></tr>`).join('')}</tbody></table></div></div>
  <div class="card"><h2>Tutti i test (${e.tests.length})</h2>${testTable(e.tests)}</div>
  <div class="card"><h2>Dispositivi</h2>${e.devices.filter(d=>d.kind!=='host').map(devDetails).join('')}</div>`;
  drawTopo(e,null);
  if(testId)showTest(testId);
}
function matrix(e,hosts){
  if(hosts.length<2)return '<p class="empty">Meno di due host con IP.</p>';
  const idx={};e.tests.filter(t=>t.kind==='host-host').forEach(t=>idx[t.src+'>'+t.dst]=t);
  return `<div class="tw"><table class="mx"><thead><tr><th></th>${hosts.map(h=>`<th class="c">${esc(h.name)}</th>`).join('')}</tr></thead><tbody>
  ${hosts.map(a=>`<tr><th style="text-align:right">${esc(a.name)} <span class="muted">${esc(a.ip)}</span></th>${hosts.map(b=>{if(a.name===b.name)return '<td><div class="c v-self"></div></td>';const t=idx[a.name+'>'+b.name];if(!t)return '<td></td>';const[s,l]=VERD[t.verdict];return `<td><div class="c v-${t.verdict}" data-t="${t.id}" title="${esc(a.name)} → ${esc(b.name)} (${esc(b.ip)}): ${l}" onclick="showTest('${t.id}')">${s}</div></td>`}).join('')}</tr>`).join('')}
  </tbody></table></div>`;
}
function testTable(ts){
  if(!ts.length)return '<p class="empty">Nessun test.</p>';
  return `<div class="tw"><table><thead><tr><th>Esito</th><th>Tipo</th><th>Da</th><th>A</th><th>Atteso</th><th>Dettaglio</th></tr></thead><tbody>${ts.map(t=>{const[s,l]=VERD[t.verdict];return `<tr><td><span class="legend" style="margin:0"><span><i class="c v-${t.verdict}">${s}</i>${l}</span></span></td><td>${t.kind==='gateway'?'gateway':t.kind==='pdu'?'PDU':'host→host'}</td><td>${esc(t.src)}</td><td>${esc(t.dst)} <span class="muted">${esc(t.ip)}</span></td><td class="ink2">${esc(t.why)}</td><td><a href="#" onclick="showTest('${t.id}');return false">${esc(t.ok?'percorso':t.reason)}</a></td></tr>`}).join('')}</tbody></table></div>`;
}
function findTest(id){for(const[i,e]of D.exercises.entries()){const t=e.tests.find(t=>t.id===id);if(t)return{t,i}}const p=D.pdus.find(t=>t.id===id);return p?{t:p,i:null}:null}
function showTest(id){
  const r=findTest(id);if(!r)return;
  if(r.i!==null&&(!CUR||CUR.i!==r.i)){go('ex'+r.i,id);return}
  const t=r.t;document.querySelectorAll('.mx .c.sel').forEach(c=>c.classList.remove('sel'));
  document.querySelector(`.mx .c[data-t="${id}"]`)?.classList.add('sel');
  const [s,l]=VERD[t.verdict];
  const box=$('#inspector');
  box.innerHTML=`<h2>Ispettore pacchetti</h2><div class="flex"><span class="legend" style="margin:0"><span><i class="c v-${t.verdict}">${s}</i><b>${l}</b></span></span><span>ICMP echo da <b>${esc(t.src)}</b> (${esc(t.src_ip)}) a <b>${esc(t.dst)}</b> (${esc(t.ip)})</span></div>
  <p class="ink2" style="margin:6px 0">Esito atteso: ${t.exp===null?'non prescritto':t.exp?'deve riuscire':'deve essere bloccato'} — ${esc(t.why)}</p>
  ${!t.ok?`<div class="f ${t.verdict==='fail'?'errore':'info'}"><div class="t">Causa: ${esc(t.reason)}</div><div class="muted" style="font-size:12px">Rilevato su: ${esc(t.failed_at)}${(t.root||[]).length?' · dispositivo da correggere: '+esc(t.root.join(', ')):''} · livello ${esc({l1:'fisico',l2:'data link / VLAN',l3:'rete / routing',acl:'ACL',host:'configurazione host'}[t.cat]||t.cat)}</div>${t.fix.length?`<b style="font-size:12px">Correzione proposta</b>${fixBlock(t.fix)}`:''}</div>`:''}
  <div class="cols"><div><h3>Richiesta (echo request)</h3>${hops(t.req)}</div><div><h3>Risposta (echo reply)</h3>${t.rep.length?hops(t.rep):'<p class="empty">'+(t.ok?'—':'Nessuna risposta')+'</p>'}</div></div>`;
  if(CUR)drawTopo(CUR.e,t);
  box.scrollIntoView({behavior:'smooth',block:'start'});
}
function hops(hs){
  if(!hs.length)return '<p class="empty">Il pacchetto non parte.</p>';
  return '<div class="hops">'+hs.map((h,n)=>`<div class="hop ${h.action}"><div class="h"><span class="pill">${n+1}</span><span class="d">${esc(h.dev)}</span>${h.in?`<span class="muted">in ${esc(h.in)}</span>`:''}${h.out?`<span class="muted">→ out ${esc(h.out)}</span>`:''}<span class="sp"></span><span class="${h.action==='drop'?'down':h.action==='deliver'?'up':'ink2'}" style="font-size:12px">${{forward:'inoltra',deliver:'consegnato',drop:'scartato'}[h.action]}</span></div>
  <div class="ink2" style="font-size:13px">${esc(h.detail)}</div><div class="muted" style="font-size:11.5px">src ${esc(h.src)} → dst ${esc(h.dst)}${h.nh&&h.action==='forward'?' · next-hop '+esc(h.nh):''}</div>
  ${h.l2.length?`<div class="l2">${h.l2.map(s=>`<span>${esc(s.from)} ${esc(s.fp)} → ${esc(s.to)} ${esc(s.tp)}${s.vlan!=null?' · VLAN '+s.vlan:''}${s.tag!=null?' (tag '+s.tag+')':''}</span>`).join('')}</div>`:''}</div>`).join('')+'</div>';
}

// ---------------------------------------------------------------- topologia SVG
function drawTopo(e,test){
  const devs=e.devices;if(!devs.length)return;
  const xs=devs.map(d=>d.x),ys=devs.map(d=>d.y);
  const minx=Math.min(...xs),maxx=Math.max(...xs),miny=Math.min(...ys),maxy=Math.max(...ys);
  const W=760,pad=60,sx=Math.max(1,maxx-minx),sy=Math.max(1,maxy-miny);
  const k=Math.min((W-2*pad)/sx,(420)/sy,3.2);
  const H=Math.max(200,sy*k+2*pad);
  const P={};devs.forEach(d=>P[d.name]=[pad+(d.x-minx)*k+(W-2*pad-sx*k)/2,pad+(d.y-miny)*k]);
  const onPath=new Set(),bad=new Set();
  if(test){[...test.req,...test.rep].forEach(h=>{h.l2.forEach(s=>{onPath.add(s.from+'|'+s.fp+'|'+s.to+'|'+s.tp);onPath.add(s.to+'|'+s.tp+'|'+s.from+'|'+s.fp)});if(h.action==='drop')bad.add(h.dev)});
    const roots=(test.root||[]).filter(r=>P[r]);if(roots.length)roots.forEach(r=>bad.add(r));else if(test.failed_at)bad.add(test.failed_at);}
  let s=`<svg class="topo" viewBox="0 0 ${W} ${H}" role="img" aria-label="Topologia ${esc(e.name)}">`;
  e.links.forEach(l=>{const[a,b]=[P[l.a],P[l.b]];if(!a||!b)return;
    const cls=onPath.has(l.a+'|'+l.pa+'|'+l.b+'|'+l.pb)?'path':!l.up?'down':l.issue?'issue':'';
    s+=`<line class="lk ${cls}" x1="${a[0]}" y1="${a[1]}" x2="${b[0]}" y2="${b[1]}"><title>${esc(l.a)} ${esc(l.pa)} ↔ ${esc(l.b)} ${esc(l.pb)}\n${l.up?'attivo':'INATTIVO: '+esc(l.why)}${l.carry?'\n'+esc(l.carry):''}\ncavo: ${esc(l.cable.replace(/^e/,''))}</title></line>`;
    const lab=(p,q,t)=>{const dx=q[0]-p[0],dy=q[1]-p[1],L=Math.hypot(dx,dy)||1;const f=Math.min(30,L*0.3);return `<text class="pl" x="${p[0]+dx/L*f}" y="${p[1]+dy/L*f-3}" text-anchor="middle">${esc(t)}</text>`};
    s+=lab(a,b,l.pa)+lab(b,a,l.pb);
    if(l.carry){const mx=(a[0]+b[0])/2,my=(a[1]+b[1])/2;s+=`<text class="pl" x="${mx}" y="${my+12}" text-anchor="middle">${esc(l.carry)}</text>`}
  });
  devs.forEach(d=>{const[x,y]=P[d.name];const col=`var(--k-${['router','switch','host','l3switch'].includes(d.kind)?d.kind:'other'})`;
    const ico={router:'R',switch:'S',l3switch:'L3',host:'PC',hub:'H'}[d.kind]||'?';
    s+=`<g class="dev" onclick="devPanel('${esc(d.name).replace(/'/g,"\\'")}')"><title>${esc(d.name)} (${esc(d.model)})</title>`;
    if(bad.has(d.name))s+=`<circle class="ring" cx="${x}" cy="${y}" r="21"/>`;
    s+=d.kind==='router'?`<circle cx="${x}" cy="${y}" r="15" fill="${col}"/>`:d.kind==='host'?`<rect x="${x-14}" y="${y-11}" width="28" height="22" rx="4" fill="${col}"/>`:`<rect x="${x-17}" y="${y-11}" width="34" height="22" rx="4" fill="${col}"/>`;
    s+=`<text x="${x}" y="${y+4}" text-anchor="middle" style="fill:#fff;stroke:none;font-weight:700;font-size:10px">${ico}</text>`;
    s+=`<text x="${x}" y="${y+27}" text-anchor="middle">${esc(d.name)}</text>`;
    if(d.label)s+=`<text class="pl" x="${x}" y="${y+38}" text-anchor="middle">${esc(d.label)}</text>`;
    s+='</g>';});
  $('#topo').innerHTML=s+'</svg>';
}
function devPanel(n){const d=CUR.e.devices.find(x=>x.name===n);$('#devpanel').innerHTML=d?`<h3>${esc(d.name)}</h3>`+devBody(d):''}
function devDetails(d){return `<details><summary><i class="kdot" style="background:var(--k-${['router','switch','l3switch'].includes(d.kind)?d.kind:'other'})"></i>${esc(d.name)} <span class="muted" style="font-weight:400">${esc(KIND[d.kind]||d.kind)} · ${esc(d.model)} · hostname ${esc(d.hostname)}${d.saved===false?' · <span class="down">config non salvata</span>':''}</span></summary><div class="in">${devBody(d)}</div></details>`}
function devBody(d){
  let h='';
  if(d.kind==='host'){h+=`<table><thead><tr><th>Porta</th><th>IP</th><th>Maschera</th><th>Gateway</th><th>Collegata a</th><th>Stato</th></tr></thead><tbody>${d.ifaces.map(i=>`<tr><td>${esc(i.name)}</td><td>${esc(i.ip)}</td><td>${esc(i.mask)}</td><td>${esc(i.gw)}</td><td>${esc(i.nb)}</td><td>${i.up?'<span class="up">up</span>':'<span class="down">down</span> '+esc(i.why)}</td></tr>`).join('')}</tbody></table>`;return h}
  const ifs=d.ifaces.filter(i=>i.nb||i.ip||i.name.includes('.')||i.name.startsWith('Vlan'));
  h+=`<h3>Interfacce</h3><div class="tw"><table><thead><tr><th>Interfaccia</th><th>Stato</th><th>IP</th><th>Modo / VLAN</th><th>Collegata a</th></tr></thead><tbody>${ifs.map(i=>`<tr><td>${esc(i.name)}</td><td>${i.up===null||i.up===undefined?'<span class="muted">—</span>':i.up?'<span class="up">up</span>':'<span class="down">down</span><div class="muted" style="font-size:11px">'+esc(i.why)+'</div>'}</td><td>${i.ip?esc(i.ip)+' '+esc(i.mask):''}</td><td>${i.mode?esc(i.mode)+' · ':''}${esc(i.vlan||'')}${i.acl?' · ACL '+esc(i.acl):''}${i.nat?' · NAT '+esc(i.nat):''}</td><td>${esc(i.nb)}</td></tr>`).join('')||'<tr><td colspan=5 class="empty">nessuna</td></tr>'}</tbody></table></div>`;
  if(d.vlans.length)h+=`<h3>Database VLAN</h3><table><thead><tr><th>VLAN</th><th>Nome</th><th>Porte attive (T = trunk)</th></tr></thead><tbody>${d.vlans.map(v=>`<tr><td>${v.id}</td><td>${esc(v.name)}</td><td>${esc(v.ports.join(', '))||'<span class="muted">—</span>'}</td></tr>`).join('')}</tbody></table>`;
  if(d.routes.length&&d.kind!=='switch')h+=`<h3>Tabella di routing (calcolata)</h3><table><thead><tr><th>Cod.</th><th>Rete</th><th>[AD/metrica]</th><th>Next-hop</th><th>Interfaccia</th></tr></thead><tbody>${d.routes.map(r=>`<tr><td>${esc(r.code)}</td><td>${esc(r.prefix)}</td><td>${r.code==='C'?'':'['+r.ad+'/'+r.metric+']'}</td><td>${esc(r.nh)}</td><td>${esc(r.out)}</td></tr>`).join('')}</tbody></table>`;
  if(d.adj&&d.adj.length)h+=`<h3>Adiacenze di routing</h3><ul>${d.adj.map(a=>`<li>${esc(a.proto.toUpperCase())}: ${esc(a.a)} ${esc(a.ia)} ↔ ${esc(a.b)} ${esc(a.ib)}${a.area?' (area '+esc(a.area)+')':''}${a.full?'':' <span class="down">unidirezionale</span>'}</li>`).join('')}</ul>`;
  if(d.config.length)h+=`<details><summary>running-config</summary><div class="in">${cfgHtml(d.config)}</div></details>`;
  return h;
}
function cfgHtml(lines){return `<pre class="cfg">${lines.map(l=>l.startsWith('!')?`<span class="c">${esc(l)}</span>`:/^(interface|router|vlan|line|ip route|hostname|access-list|ip access-list|ip dhcp|ip nat)/.test(l)?`<span class="k">${esc(l)}</span>`:esc(l)).join('\n')}</pre>`}

// ---------------------------------------------------------------- PDU
function pdus(){
  if(!D.pdus.length)return '<div class="card"><h2>Test dello studente</h2><p class="empty">Il file non contiene PDU salvati in modalità simulazione.</p></div>';
  return `<div class="card"><h2>PDU salvati dallo studente (${D.pdus.length})</h2><p class="ink2">Sono i pacchetti che lo studente ha creato in Packet Tracer (Simple PDU). Il programma li riesegue sulla configurazione attuale.</p><div class="tw"><table><thead><tr><th>Esito</th><th>Scenario</th><th>Da</th><th>A</th><th>Dettaglio</th></tr></thead><tbody>
  ${D.pdus.map(t=>{const ex=D.exercises.findIndex(e=>e.devices.some(d=>d.name===t.src));return `<tr><td>${t.ok?'<span class="up">✓ riuscito</span>':'<span class="down">✕ fallito</span>'}</td><td>${esc(t.scenario.replace(/^PDU salvato nello scenario /,''))}</td><td>${esc(t.src)} <span class="muted">${ex>=0?esc(D.exercises[ex].name):''}</span></td><td>${esc(t.dst)} <span class="muted">${esc(t.ip)}</span></td><td class="ink2">${esc(t.ok?'risposta ricevuta':t.reason)}</td></tr>`}).join('')}</tbody></table></div></div>`;
}

// ---------------------------------------------------------------- log
function renderLogs(){
  const L=D.logs,S=D.logstats;
  if(!L.length){$('#main').innerHTML='<div class="card"><h2>Log comandi</h2><p class="empty">Nessun comando registrato nel file.</p></div>';return}
  const max=Math.max(...S.per_device.map(x=>x[1]));
  $('#main').innerHTML=`<div class="grid kpis">${kpi('Comandi digitati',S.count,'')}${kpi('Durata del lavoro',S.minutes+' min','dal primo all\'ultimo comando')}${kpi('Inizio',S.first.slice(11,16),S.first.slice(0,10))}${kpi('Fine',S.last.slice(11,16),S.last.slice(0,10))}</div><div style="height:16px"></div>
  <div class="cols"><div class="card"><h2>Comandi per dispositivo</h2><table><tbody>${S.per_device.map(([d,n])=>`<tr><td style="width:40%">${esc(d)}</td><td><div class="flex"><div class="scorebar" style="flex:1"><b style="width:${n/max*100}%;background:var(--accent)"></b></div><span class="num" style="min-width:34px;text-align:right">${n}</span></div></td></tr>`).join('')}</tbody></table></div>
  <div class="card"><h2>Cronologia</h2><div class="flex" style="margin-bottom:8px"><select id="ld"><option value="">Tutti i dispositivi</option>${S.per_device.map(([d])=>`<option>${esc(d)}</option>`).join('')}</select><input type="search" id="lq" placeholder="Cerca comando…"></div><div id="ll" style="max-height:560px;overflow:auto"></div></div></div>`;
  const draw=()=>{const dv=$('#ld').value,q=$('#lq').value.toLowerCase();const rows=L.filter(l=>(!dv||l.dev===dv)&&(!q||l.c.toLowerCase().includes(q)));
    $('#ll').innerHTML=`<table><thead><tr><th>Ora</th><th>Dispositivo</th><th>Comando</th></tr></thead><tbody>${rows.map(l=>`<tr><td class="muted" style="white-space:nowrap">${esc(l.t.slice(11,19))}</td><td>${esc(l.dev)}</td><td><code><span class="muted">${esc(l.p)}</span> ${esc(l.c)}</code></td></tr>`).join('')}</tbody></table>`};
  $('#ld').onchange=draw;$('#lq').oninput=draw;draw();
}
// ---------------------------------------------------------------- configurazioni
function renderCfg(){
  const devs=D.exercises.flatMap(e=>e.devices.filter(d=>d.config.length).map(d=>[e.name,d]));
  $('#main').innerHTML=`<div class="card"><h2>Configurazioni</h2><div class="flex"><select id="cd">${devs.map(([e,d],i)=>`<option value="${i}">${esc(e)} · ${esc(d.name)}</option>`).join('')}</select></div><div id="cc"></div></div>`;
  const draw=()=>{const[e,d]=devs[+$('#cd').value];$('#cc').innerHTML=devBody(d)};$('#cd').onchange=draw;if(devs.length)draw();
}
go((location.hash||'#overview').slice(1).split('?')[0]||'overview');
</script>
</body>
</html>
"""
