# Cisco Packet Tracer Examiner

Analizza automaticamente i file **.pkt / .pka** di Packet Tracer, simula il traffico,
individua gli errori con la loro causa e genera un **report HTML unico** con voto,
topologia, matrice di connettività, verifica dei servizi di rete, ispettore pacchetti
e comandi di correzione.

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
2. **Ricostruisce la rete** (`model.py`, `ios_config.py`): dispositivi, porte, cavi, IP e IPv6 degli host,
   running/startup-config, database VLAN, stato VTP, chiavi RSA, PDU salvati dallo studente, log dei comandi digitati.
   Legge anche la scheda **Services** dei server (HTTP/HTTPS, FTP con account, TFTP, DNS con i record, DHCP con i
   pool, Email con dominio e utenti, NTP, Syslog, AAA con client e utenti) e i client DNS/Email dei PC.
   Divide il file in **esercizi** (componenti connesse) e li nomina con le note "ES 1", "ES 2"… presenti nel progetto.
3. **Simula** (`engine.py`):
   * **livello 2**: VLAN, access/trunk, DTP, native VLAN, allowed VLAN, switch di transito, SVI, **EtherChannel**
     (LACP/PAgP/on, compatibilità dei modi e delle porte membro, Port-channel L2 e L3), **Spanning Tree** per VLAN
     (elezione del root bridge da priorità e MAC, root port, porte bloccate, costi), **port-security**
     (MAC statici/sticky, violazione shutdown/restrict/protect) e **BPDU guard** con err-disabled;
   * **livello 3**: router-on-a-stick, routing connesso/statico/RIP (v1/v2, auto-summary, split horizon)/OSPF (aree,
     router-id duplicati)/EIGRP (AS); **IPv6** (indirizzi globali, EUI-64, link-local, `ipv6 unicast-routing`,
     statiche, OSPFv3, RIPng, EIGRP per IPv6); **HSRP** (elezione dell'attivo, IP virtuale come gateway);
   * **filtri e traduzioni**: ACL standard, estese (con **porte TCP/UDP**, `established`, tipi ICMP) e IPv6, ACL sulle
     linee vty (`access-class`); NAT statico, PAT e **port forwarding**;
   * **traffico applicativo**: ogni test simula un flusso reale (ICMP o TCP/UDP verso una porta), con andata, ritorno
     e controllo che il servizio sia davvero in ascolto sul destinatario.

   Ogni test registra hop L3 e percorso L2 (porte e VLAN attraversate). Se fallisce, la diagnosi cammina lungo il
   percorso fisico seguendo il tag VLAN e trova **il punto esatto** (es. *“Switch8: la VLAN 3 non esiste nel database
   VLAN”*) con il comando correttivo.
4. **Verifica i servizi** (`services.py`), simulando il traffico e non solo leggendo se un servizio è acceso:
   * **DHCP**: per ogni PC in DHCP simula il DHCPDISCOVER nella sua VLAN e trova chi risponde (server nello stesso
     segmento, pool IOS del router, **relay con `ip helper-address`** fino al server, scelta del pool tramite giaddr).
     Spiega perché fallisce (manca l'helper, servizio spento, ACL che blocca bootps, nessun pool per quella rete,
     VLAN inesistente, pool esaurito) e controlla i pool: default gateway mancante/fuori rete/inesistente, DNS non
     distribuito o non valido, indirizzi statici dentro l'intervallo (`excluded-address`), capienza, più server in
     concorrenza. Se il DHCP funzionerebbe ma il PC è rimasto in APIPA, l'analisi usa l'indirizzo che otterrebbe;
   * **DNS**: server esistente, servizio attivo, raggiungibile su UDP 53, record A/CNAME coerenti;
   * **Email**: risoluzione dei nomi SMTP/POP3 tramite il DNS del PC, TCP 25/110, dominio dell'indirizzo uguale a
     quello del server, utente e password presenti sul server;
   * **HTTP/HTTPS, FTP, TFTP, DNS, SMTP, POP3**: matrice host × servizio con l'esito di ogni connessione;
   * **NTP, Syslog, `ip name-server`** configurati sui router: indirizzo esistente, servizio attivo, raggiungibilità;
   * **AAA RADIUS/TACACS+**: raggiungibilità, router registrato come client sul server con il suo IP di origine,
     stessa chiave, stesso tipo, utenti presenti; liste `aaa authentication login` coerenti;
   * **SSH/Telnet**: chiavi RSA (anche lunghezza minima), `ip domain-name`, `login local` con utenti, `transport
     input`, versione SSH, IP di gestione e `ip default-gateway` sugli switch; con un'`access-class` verifica per ogni
     host se deve e se riesce ad entrare.
5. **Valuta** (`analyzer.py`, `advanced.py`):
   * deduce l'**esito atteso** di ogni coppia di host (stessa rete + stessa VLAN → deve comunicare; stessa rete +
     VLAN diverse → deve essere isolato; reti diverse con gateway → deve passare dal router);
   * esegue ping host↔host (IPv4 e IPv6), host→gateway, i test dei servizi e i PDU salvati dallo studente;
   * oltre 90 controlli statici: cavi errati, interfacce in shutdown, VLAN inesistenti, trunk asimmetrici, native
     mismatch, link “un cavo per VLAN”, IP duplicati / non validi / fuori subnet, gateway inesistenti, subnet
     sovrapposte, subinterfacce senza dot1Q, rotte statiche non valide, adiacenze OSPF/RIP/EIGRP non formate,
     ACL non applicate, NAT incompleto, configurazione non salvata, hostname e sicurezza; inoltre
     EtherChannel non formati, loop senza STP, root bridge diverso da quello configurato, PortFast verso switch,
     dominio/password VTP diversi, HSRP (VIP diversi o fuori subnet, versioni diverse, un solo router, preempt,
     host che usano l'IP fisico invece del VIP), IPv6 (manca `ipv6 unicast-routing`, router-id, indirizzi duplicati),
     port-security su porte non access o verso switch, ACL con righe mai usate perché coperte da righe precedenti
     e ACL con soli `deny`;
   * raggruppa i test falliti per **causa radice** (un errore = una voce, non venti);
   * punteggio = 65% connettività + 35% qualità (critico −20, errore −10, avviso −3), voto in decimi.
6. **Report** (`report.py` + `report_template.html`): un unico file HTML offline, tema chiaro/scuro, stampabile,
   organizzato per rispondere a tre domande — *com'è andata, cosa non va, come si corregge*:
   * **Panoramica**: voto, giudizio in una frase, problemi da correggere in ordine di gravità, schede degli esercizi
     con anteprima della topologia e una **mappa per argomento** (esercizi × aree: cablaggio, VLAN e switching,
     IP e IPv6, routing e ridondanza, servizi di rete, sicurezza, salvataggio);
   * **ogni esercizio** è diviso in schede: *Riepilogo* (topologia colorata per VLAN, cosa funziona / cosa no,
     prima cosa da fare, valutazione per area), *Problemi* (filtrabili per gravità e area, con spiegazione e comandi),
     *Connettività* (matrice cliccabile + ispettore che segue il pacchetto hop per hop e lo evidenzia sulla topologia),
     *Servizi* (server e servizi attivi, simulazione DHCP per host, matrice host × servizi, accesso remoto SSH/Telnet,
     elenco dei test dei servizi), *Dispositivi* (interfacce IPv4/IPv6, VLAN, routing calcolato, STP/HSRP/EtherChannel,
     configurazione), *Indirizzi IP* (raggruppati per rete, anche IPv6),
     *Comandi correttivi* (tutti i comandi per dispositivo, pronti da copiare);
   * **ricerca globale** (tasto `/`) su dispositivi, IP, reti, VLAN e problemi; glossario dei termini;
     test salvati dallo studente; cronologia dei comandi digitati.

## Limiti attuali

* È una **simulazione** del comportamento IOS/PT, non Packet Tracer stesso. Copre CCNA 1‑2 e buona parte di CCNA 3
  (vedi sopra), con alcune semplificazioni:
  * STP: un'istanza per VLAN (PVST); il bridge ID usa il MAC del dispositivo salvato nel file (o il MAC più basso
    delle porte), quindi a parità di priorità il root eletto può differire da quello mostrato da PT se il MAC non
    è disponibile; non sono simulati i tempi di convergenza né Rapid-PVST/MST;
  * EUI-64 e link-local automatici dipendono dall'associazione porta ↔ MAC ricavata dall'ordine delle porte nel file;
  * le modalità VTP sono lette dai valori numerici del file (0 = server, 1 = client, 2 = transparent);
  * i lease DHCP simulati scelgono il primo indirizzo libero del pool: PT può assegnarne un altro;
  * restano fuori: wireless, VPN/IPsec, QoS, BGP, multicast, DHCPv6/SLAAC con stato, IoT e scripting dei server,
    autenticazione HTTP/FTP lato client (l'analisi verifica la raggiungibilità e la configurazione, non i contenuti).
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
  engine.py      simulatore L2/L3 (VLAN, STP, EtherChannel, HSRP, IPv4/IPv6), ACL, NAT, diagnosi
  services.py    simulazione DHCP e verifica di DNS, email, HTTP/FTP/TFTP, NTP, Syslog, AAA, SSH/Telnet
  advanced.py    controlli su EtherChannel, STP, VTP, HSRP, IPv6, port-security, ACL; test IPv6
  results.py     strutture dati comuni (finding, test)
  analyzer.py    controlli, test, intento, punteggio
  report.py      dati del report
  report_template.html  interfaccia del report (HTML/CSS/JS)
  cli.py gui.py  interfacce
tests/           40 test (crittografia, scenari sintetici, servizi e argomenti avanzati, file reale)
samples/         file di esempio
```
