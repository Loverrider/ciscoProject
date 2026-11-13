# Cisco Packet Tracer Examiner

Analizza automaticamente i file **.pkt / .pka** di Packet Tracer, simula il traffico,
individua gli errori con la loro causa e genera un **report HTML unico** con voto,
topologia, matrice di connettività, ispettore pacchetti e comandi di correzione.

Solo libreria standard Python (≥ 3.9): nessuna dipendenza, funziona su Windows, macOS e Linux.

## Uso

### Windows (il modo più semplice)

1. Scarica il progetto (*Code › Download ZIP* su GitHub, poi estrai) oppure `git clone`.
2. Fai **doppio clic su `avvia.bat`**: si apre la finestra per scegliere i file `.pkt` e il report si apre nel browser.

Da terminale, **entra prima nella cartella del progetto** (altrimenti Python risponde
`No module named ptexaminer`):

```bat
cd C:\percorso\ciscoProject
python -m ptexaminer
python -m ptexaminer C:\consegne\esercizio.pkt --open
```

Per usarlo da qualunque cartella, installalo una volta: `python -m pip install .` (dalla cartella del progetto).
Da quel momento bastano i comandi `ptexaminer file.pkt` e `ptexaminer-gui`.

### Comandi

```bash
python -m ptexaminer                               # interfaccia grafica
python -m ptexaminer esercizio.pkt --open          # report accanto al file, aperto nel browser
python -m ptexaminer consegne/ -o report/          # intera cartella + riepilogo della classe
python -m ptexaminer esercizio.pkt --xml --json    # salva anche XML decifrato e analisi JSON
```

Test: `python -m unittest discover -s tests -v`.

## Cosa fa

1. **Legge il .pkt** (`pkt_reader.py`, `twofish.py`). Il formato, verificato su PT 9.0, è
   `inversione+XOR → Twofish‑128/EAX (chiave 0x89×16, nonce 0x10×16, tag 16 B) → XOR → qCompress(zlib) → XML`.
   Il tag EAX autentica il file: se la decifratura riesce, il contenuto è integro.
   Twofish è implementato in Python puro e verificato sui vettori ufficiali (128/192/256 bit + catena a 49 iterazioni).
   È possibile anche **riscrivere** un .pkt (`write_pkt`), il che apre la strada alla correzione diretta del file.
2. **Ricostruisce la rete** (`model.py`, `ios_config.py`): dispositivi, porte, cavi, IP degli host,
   running/startup-config, database VLAN, PDU salvati dallo studente, log dei comandi digitati.
   Divide il file in **esercizi** (componenti connesse) e li nomina con le note "ES 1", "ES 2"… presenti nel progetto.
3. **Simula** (`engine.py`): domini di broadcast con VLAN, access/trunk, DTP, native VLAN, allowed VLAN,
   switch di transito, router-on-a-stick, SVI; routing connesso/statico/RIP (v1/v2, auto-summary, split horizon)/
   OSPF (aree)/EIGRP (AS); ACL standard ed estese; NAT statico e PAT; ARP; TTL. Ogni ping registra hop L3 e
   percorso L2 (porte e VLAN attraversate). Se fallisce, la diagnosi cammina lungo il percorso fisico seguendo il
   tag VLAN e trova **il punto esatto** (es. *“Switch8: la VLAN 3 non esiste nel database VLAN”*) con il comando correttivo.
4. **Valuta** (`analyzer.py`):
   * deduce l'**esito atteso** di ogni coppia di host (stessa rete + stessa VLAN → deve comunicare; stessa rete +
     VLAN diverse → deve essere isolato; reti diverse con gateway → deve passare dal router);
   * esegue ping host↔host, host→gateway e i PDU salvati dallo studente;
   * oltre 40 controlli statici: cavi errati, interfacce in shutdown, VLAN inesistenti, trunk asimmetrici, native
     mismatch, link “un cavo per VLAN”, IP duplicati / non validi / fuori subnet, gateway inesistenti, subnet
     sovrapposte, subinterfacce senza dot1Q, rotte statiche non valide, adiacenze OSPF/RIP/EIGRP non formate,
     ACL non applicate, NAT incompleto, pool DHCP, configurazione non salvata, hostname e sicurezza;
   * raggruppa i test falliti per **causa radice** (un errore = una voce, non venti);
   * punteggio = 65% connettività + 35% qualità (critico −20, errore −10, avviso −3), voto in decimi.
5. **Report** (`report.py` + `report_template.html`): un unico file HTML offline, tema chiaro/scuro, stampabile,
   organizzato per rispondere a tre domande — *com'è andata, cosa non va, come si corregge*:
   * **Panoramica**: voto, giudizio in una frase, problemi da correggere in ordine di gravità, schede degli esercizi
     con anteprima della topologia e una **mappa per argomento** (esercizi × aree: cablaggio, VLAN, IP, routing,
     sicurezza, salvataggio);
   * **ogni esercizio** è diviso in schede: *Riepilogo* (topologia colorata per VLAN, cosa funziona / cosa no,
     prima cosa da fare, valutazione per area), *Problemi* (filtrabili per gravità e area, con spiegazione e comandi),
     *Connettività* (matrice cliccabile + ispettore che segue il pacchetto hop per hop e lo evidenzia sulla topologia),
     *Dispositivi* (interfacce, VLAN, routing calcolato, configurazione), *Indirizzi IP* (raggruppati per rete),
     *Comandi correttivi* (tutti i comandi per dispositivo, pronti da copiare);
   * **ricerca globale** (tasto `/`) su dispositivi, IP, reti, VLAN e problemi; glossario dei termini;
     test salvati dallo studente; cronologia dei comandi digitati.

## Limiti attuali

* È una **simulazione** del comportamento IOS/PT, non Packet Tracer stesso: copre gli argomenti tipici di
  CCNA 1‑2 ma non ancora STP dettagliato, EtherChannel, HSRP, IPv6, wireless, servizi dei server (DHCP/DNS/HTTP),
  VTP, port-security.
* L'automazione diretta di Packet Tracer (PTMP / ExApp) non è usata: richiede PT installato e licenza;
  è il passo successivo per verificare i risultati sul simulatore ufficiale.
* File salvati con Packet Tracer < 5.0 usano un formato diverso e non sono supportati.

## Struttura

```
ptexaminer/
  twofish.py     cifrario Twofish + modalità EAX (puro Python)
  pkt_reader.py  decifra/cifra .pkt/.pka
  ios_config.py  parser running-config IOS
  model.py       modello dati + parser XML + raggruppamento esercizi
  engine.py      simulatore L2/L3, ACL, NAT, diagnosi
  analyzer.py    controlli, test, intento, punteggio
  report.py      dati del report
  report_template.html  interfaccia del report (HTML/CSS/JS)
  cli.py gui.py  interfacce
tests/           22 test (crittografia, scenari sintetici, file reale)
samples/         file di esempio
```
