# vpn-setup

WireGuard-Netze (Stern, Geräte mit Netzen dahinter), VLESS/Reality, Hysteria2 und OpenVPN mit Webinterface:
Nutzer, Tarife, Datenvolumen, Drosselung und Login mit 2FA. Für Debian 13 oder als Docker-Image.

## Oberfläche

**Menü** (Seitenleiste, links): neun Bereiche, jeder mit seinen Unterseiten. Der Seitentitel heißt wie der Menüpunkt.

| Bereich | Unterseiten |
|---|---|
| **Übersicht** | Startseite mit Fenstern (frei anpassbar) |
| **Nutzer** | Nutzer, Tarife |
| **Server** | Server, WireGuard-Netze (Geräte, Sternkarte, Zugriffsmatrix), Zugriff zwischen Netzen |
| **Routing** | Übersicht, Karte (Aufbau/Live), Ausgänge, Gruppen, Ziel-Regeln, IP-Listen, Proxy-Server |
| **DNS** | Übersicht, Protokoll, Filterprofile, Blocklisten, SmartDNS, Ohne VPN |
| **Verkehrsanalyse** | Übersicht (Datenfluss), Geräte, Anwendungen, Ziele, Verbindungen (live) |
| **Statistik** | Verkehr (heute, Woche, Monat, Jahr), Live, Server und Ausgänge (Vergleich, je Server/Ausgang live und Verlauf), DNS, SmartDNS |
| **System** | Zustand, Was gilt?, Ereignisse, Updates, Sicherung |
| **Einstellungen** | Alle Einstellungen, Allgemein, Sicherheit, DNS, E-Mail, Alarme, Administratoren, Mein Konto |

- **Einstellungen → Alle Einstellungen** listet jede Einstellung mit ihrem aktuellen Wert, durchsuchbar; ein Klick
  führt direkt zum Feld. Dasselbe findet die Schnellsuche (Strg+K).
- Die Seitenleiste lässt sich einklappen (Knopf oben); eingeklappt öffnen die Symbole die Unterseiten als
  kleines Menü. Unten stehen CPU, RAM, Disk und der aktuelle Durchsatz, darunter Konto, **Dichte**
  (normal/kompakt), hell/dunkel und Abmelden. Auf dem Handy öffnet ☰ das Menü.
- Alte Adressen (Lesezeichen wie `#/proxy`, `#/network` oder `#/system/settings`) leiten auf die neuen Seiten weiter.

**Fenster anpassen:** Auf der Übersicht, den Statistik-Seiten und der Nutzer-Seite ordnet **Anpassen** die
Fenster: verschieben (ziehen oder Pfeile), Breite (¼ ⅓ ½ ⅔ ganz), ausblenden und über **Fenster hinzufügen**
weitere einblenden (z. B. verbundene Geräte, Ausgänge live, DNS live, Schnellaktionen, Updates).
**Zurücksetzen** stellt die Vorgabe wieder her. Gespeichert wird je Admin auf dem Server.

**Grafiken** (Verkehr, Live, Ausgänge, DNS) sind überall gleich aufgebaut und bedienbar:

- **Zeitraum** über die Knöpfe oben (live: 2–30 Minuten) bzw. **Verlauf** mit freier Zeitraum-Wahl (seit v0.38.0):
  - *Die letzten …* 24 Stunden, 7, 30 oder 90 Tage, 12 Monate,
  - *Kalender:* Tag, Woche (Montag–Sonntag, mit Kalenderwoche), Monat, Jahr,
  - *Frei:* von – bis per Kalender.

  Mit **◀ ▶** wird geblättert (gestern, letzte Woche, März …), **Jetzt** springt zurück. Die **Gliederung**
  („je …“) ist frei wählbar: Stunden (bis ~3 Monate), Tage, Wochen oder Monate; *Automatisch* passt sie
  an die Länge an. Tage, Wochen und Monate beginnen um Mitternacht in der Zeitzone des Browsers. Die Wahl wird je
  Grafik und Admin gespeichert. Den Verkehr bewahrt das Panel stündlich **400 Tage** auf (Einstellungen → Allgemein,
  „Verlauf aufbewahren“; wer die alte Vorgabe 180 hatte, bekommt einmalig 400).
- **Zoom:** Bereich mit der Maus aufziehen, Strg+Mausrad, Knöpfe +/−; Umschalt+Ziehen verschiebt,
  Doppelklick setzt zurück. Beim Verlauf lädt der Zoom feinere Daten nach.
- **Anhalten** friert die Live-Anzeige ein, **Vergrößern** zeigt die Grafik groß.
- **Menü (…):** Darstellung (Fläche, Linie, Balken), Einheit bit/s oder Byte/s, Höhe (S/M/L), Reihen ein-
  und ausblenden, als **CSV** herunterladen, Einstellungen zurücksetzen.
- Ein Klick auf einen Eintrag der Legende blendet die Reihe aus.
- Die Einstellungen jeder Grafik werden je Admin gespeichert.

**Statistik je Server** (seit v0.39.0): Jede Server-Karte zeigt den Verkehr heute, im Monat und im Jahr; der Knopf
**Statistik** öffnet **Statistik → Server** mit diesem Server:

- **Server im Vergleich:** Datenmenge je Server heute, diese Woche, diesen Monat, dieses Jahr und 30 Tage,
  sortierbar, mit Summe. Klick auf eine Zeile öffnet den Server darunter.
- **Server im Detail:** Zustand, Zugänge online, Verbrauch heute/Woche/Monat/Jahr (↓/↑) und eine Grafik mit
  **Geschwindigkeit live** (2–30 Minuten, Summe der Zugänge des Servers) und **Verlauf** mit freiem Zeitraum und
  Gliederung (siehe „Grafiken“).

## Installation

Läuft auf jedem Server mit **Debian 13**: VPS, eigene Hardware oder Container (z. B. Proxmox-LXC).
Alternativ als Docker-Container, siehe [Docker](#docker-seit-v0370).

```bash
curl -fsSLO https://raw.githubusercontent.com/syncip/vpn-setup/main/vpn-setup.sh
bash vpn-setup.sh
```

Beim ersten Start fragt das Script nach:

- **Server-Adresse** – Domain mit A-/AAAA-Eintrag auf den Server (ohne Cloudflare-Proxy) oder die
  öffentliche IP. Sie steht in allen Links und Konfigurationen.
- **Abo-Domain** (optional) – z. B. `sub.example.org` über Cloudflare-Proxy. Leer = Abo-Links über die
  Panel-Domain bzw. direkt über `https://<IP>:9443/sub/…`.
- **Panel-Domain** (optional) – z. B. `panel.example.org` über Cloudflare-Proxy.

Die ausgehende Netzwerkschnittstelle erkennt das Script selbst. Das Panel-Programm kommt aus dem
neuesten Release und wird gegen dessen SHA-256-Prüfsumme geprüft. Erneut ausführen aktualisiert alles; Daten
und Einstellungen bleiben. Das Panel (und damit der DNS der Geräte) steht dabei nur für den Programmwechsel
am Ende kurz still; bricht das Script ab, läuft das Panel danach wieder.

Für TCP-Verbindungen (VLESS, OpenVPN über TCP, Proxy) schaltet das Script die Staukontrolle **BBR** ein, wenn
der Kernel sie anbietet (`BBR=0 bash vpn-setup.sh` lässt sie weg). In einem Container muss der Host dafür das
Modul `tcp_bbr` laden, siehe unten.

```bash
bash vpn-setup.sh --neu                                   # Domains neu abfragen
SERVER_HOST=vpn.example.org SUB_HOST=sub.example.org bash vpn-setup.sh   # ohne Rückfragen
vpn config                                                # Einstellungen anzeigen
vpn config server_host=vpn.example.org                    # ändern und anwenden
```

Danach läuft das Webinterface auf **https://<IP>:9443**, dazu der Befehl `vpn help`.
Die erste Anmeldung steht in `/etc/vpn/panel-admin.txt`.

**Offene Ports:** TCP 443 und 9443, UDP 51820 (WireGuard), UDP 443 (Hysteria2, bei Port-Hopping
zusätzlich der UDP-Bereich), UDP 1194 bzw. der eingestellte Port (OpenVPN).

**Cloudflare (optional):** Für Abo- und Panel-Domain hinter Cloudflare das Origin-Zertifikat als
`/etc/vpn/sub-cert.pem` und `/etc/vpn/sub-key.pem` ablegen (muss beide Domains abdecken) und
SSL auf „Vollständig (streng)“ stellen. Ohne Zertifikat nutzt das Panel ein selbstsigniertes.

## Server hinter NAT (z. B. Proxmox-Container)

Erkennt das Script einen Container, zeigt es am Ende die nötigen Befehle für den Host an. Der Host muss
die Ports an den Container weiterleiten (Beispiel Container 10.10.10.3):

```bash
iptables -t nat -A PREROUTING -i vmbr0 -p tcp --dport 9443 -j DNAT --to-destination 10.10.10.3:9443
```

Genauso TCP 443, UDP 443 und UDP 51820. Dauerhaft z. B. als `post-up`/`post-down` in
`/etc/network/interfaces`. Außerdem lädt der Host die Kernelmodule (WireGuard, BBR, Drosselung) und setzt
größere UDP-Puffer für Hysteria2 – beides geht im unprivilegierten Container nicht.

## Docker (seit v0.37.0)

Statt `vpn-setup.sh` geht auch ein fertiges Image: `ghcr.io/syncip/vpn-setup` (Debian 13 mit Panel, Xray,
Hysteria2, OpenVPN, nginx, Unbound, Tor). GitHub baut es bei jedem Release aus genau dem Programm des Releases.
Das Panel steuert seine Dienste über systemd, deshalb läuft im Container systemd; der Container nutzt das
**Netz des Hosts** (`network_mode: host`) – alle Ports liegen direkt auf dem Host, Portfreigaben entfallen.

`docker-compose.yml` (liegt auch unter [`docker/docker-compose.yml`](docker/docker-compose.yml)):

```yaml
services:
  vpnpanel:
    image: ghcr.io/syncip/vpn-setup:latest   # oder fest: ghcr.io/syncip/vpn-setup:0.37.0
    container_name: vpnpanel
    hostname: vpn
    network_mode: host        # alle Ports direkt auf dem Host, keine Portfreigaben nötig
    privileged: true          # WireGuard, iptables/nftables, tc, TUN
    cgroup: host              # systemd im Container
    restart: unless-stopped
    stop_signal: SIGRTMIN+3   # systemd sauber herunterfahren (Statistik wird gesichert)
    stop_grace_period: 60s
    tmpfs:
      - /run
      - /run/lock
      - /tmp
    volumes:
      - ./data:/etc/vpn                      # Datenbank, Schlüssel, Zertifikate, Sicherungen
      - /sys/fs/cgroup:/sys/fs/cgroup:rw
      - /lib/modules:/lib/modules:ro         # Kernelmodule laden (wireguard, ifb …)
    environment:
      SERVER_HOST: vpn.example.org           # Domain oder IP in allen Links und Configs
      SUB_HOST: sub.example.org              # optional: Abo-Links über diese Domain (Port 443)
      PANEL_HOST: panel.example.org          # optional: Webinterface über diese Domain (Port 443)
      # OUT_IF: eth0                         # ausgehende Schnittstelle (Vorgabe: die mit der Standardroute)
      # PANEL_DIRECT: 0.0.0.0:9443           # Webinterface direkt: https://<IP>:9443
      # TLS_CERT: /etc/vpn/sub-cert.pem      # eigenes Zertifikat (Vorgabe: sub-cert.pem/sub-key.pem im Datenordner,
      # TLS_KEY: /etc/vpn/sub-key.pem        #  sonst selbstsigniert)
      TZ: Europe/Berlin
```

```bash
docker compose up -d
docker compose exec vpnpanel cat /etc/vpn/panel-admin.txt   # erste Anmeldung
docker compose exec vpnpanel vpn help                       # Befehl vpn wie gewohnt
docker compose exec vpnpanel journalctl -u vpnpanel -f      # Protokoll des Panels
```

Danach läuft das Webinterface auf **https://<IP>:9443**.

**Umgebungsvariablen:** `SERVER_HOST`, `SUB_HOST`, `PANEL_HOST` und `OUT_IF` werden bei jedem Start übernommen,
wenn sie gesetzt sind und vom Stand im Panel abweichen – leer lassen, wenn die Werte nur im Panel gepflegt werden
sollen. `PANEL_DIRECT` und `PANEL_LISTEN` (Vorgabe `127.0.0.1:8480`) landen in `/etc/vpn/panel.env`.

**Daten:** Alles Dauerhafte liegt im Ordner `./data` (`/etc/vpn` im Container): Datenbank, Schlüssel, Zertifikate,
`secrets.env` (Cloudflare-Token, SMTP-Passwort), Wiederherstellungspunkte. Die Konfigurationen der Dienste
(WireGuard, Xray, Hysteria2, OpenVPN, nginx) erzeugt das Panel bei jedem Start neu aus der Datenbank.
Ein bestehendes Setup lässt sich übernehmen: im alten Panel eine Sicherung herunterladen und im Container unter
**System → Sicherung** einspielen – oder den Ordner `/etc/vpn` des alten Servers nach `./data` kopieren
(dann den alten Dienst vorher stoppen).

**Cloudflare:** Origin-Zertifikat als `./data/sub-cert.pem` und `./data/sub-key.pem` ablegen, dann
`docker compose restart`. Ohne Zertifikat nutzt das Panel ein selbstsigniertes (`./data/panel-selfsigned.pem`).

**Updates:** nicht aus dem Panel, sondern mit einem neuen Image – das bringt auch neue Xray-, Hysteria2- und
Debian-Pakete mit:

```bash
docker compose pull && docker compose up -d
```

Startet eine andere Version als zuletzt, legt das Panel **vor** den Datenbank-Änderungen automatisch einen
Wiederherstellungspunkt an (Art „Update“). Zurück geht es mit dem vorherigen Tag in `image:`
(z. B. `ghcr.io/syncip/vpn-setup:0.36.0`) und, falls nötig, dem Einspielen dieses Punktes.

**Voraussetzungen auf dem Host:**

- Linux mit **amd64**, Docker mit Compose v2 und cgroup v2 (Debian 12/13, Ubuntu 22.04+ u. a.).
- Frei sein müssen die Ports, die das Panel nutzt: TCP 443 und 9443, UDP 443 und 51820, UDP 1194 (OpenVPN)
  sowie Port 53, falls das Panel-DNS für Geräte ohne VPN genutzt wird – kein anderer Webserver auf 443.
- Kernelmodul `wireguard` (in allen aktuellen Kerneln). Der Container lädt die Module selbst, wenn `/lib/modules`
  eingebunden ist; sonst auf dem Host:
  `printf '%s\n' wireguard tcp_bbr ifb act_connmark act_mirred sch_htb sch_ingress cls_fw cls_u32 cls_matchall > /etc/modules-load.d/vpn.conf`.
- `privileged` und das Host-Netz sind nötig, weil das Panel Schnittstellen, Routen, Firewall (nftables/iptables)
  und Drosselung (tc) einrichtet – genau wie auf einem eigenen Server. Die Weiterleitung (`ip_forward`) und die
  größeren UDP-Puffer gelten damit für den ganzen Host. Die Firewall-Regeln des Panels stehen vor denen von Docker.
- In einem Proxmox-LXC braucht Docker selbst Verschachtelung (`nesting=1`); einfacher ist dort `vpn-setup.sh`.

Das Image selbst bauen (Programm vorher bauen, siehe „Entwicklung“):

```bash
docker build -f docker/Dockerfile -t vpnpanel .
```

Einmalig nach dem ersten Image-Build: auf GitHub unter **Packages → vpn-setup → Package settings** die
Sichtbarkeit auf **Public** stellen, damit `docker compose pull` ohne Anmeldung klappt.

## Hysteria2

Jeder Hysteria2-Server läuft als eigene Instanz (`vpn-hysteria@hy<ID>`), Vorgabe UDP 443.
Im Container: auf dem Host den UDP-Port weiterleiten und größere UDP-Puffer setzen
(auf normalen Servern erledigt das Script):

```bash
iptables -t nat -A PREROUTING -i vmbr0 -p udp --dport 443 -j DNAT --to-destination 10.10.10.3:443
printf '%s\n' net.core.rmem_max=16777216 net.core.wmem_max=16777216 > /etc/sysctl.d/90-hysteria.conf && sysctl --system
```

### Port-Hopping (optional)

Unter Server → Hysteria2 → Erweitert einen UDP-Bereich eintragen, z. B. `20000-50000`. Der Client
wechselt dann regelmäßig den Zielport (hilft, wenn Anbieter einzelne UDP-Verbindungen drosseln).
Das Panel leitet den Bereich auf den Hysteria-Port um. Läuft es in einem Container, muss der Host
den Bereich an den Container weiterleiten:

```bash
iptables  -t nat -A PREROUTING -i vmbr0 -p udp --dport 20000:50000 -j DNAT --to-destination 10.10.10.3
ip6tables -t nat -A PREROUTING -i vmbr0 -d 2001:41d0:203:4a76::10 -p udp --dport 20000:50000 -j DNAT --to-destination fd10:10:10::3
```

Links bekommen `mport=20000-50000` (NekoBox, v2rayN); Hiddify erhält im Abo automatisch die
Form `host:443,20000-50000`. Apps ohne Unterstützung nutzen weiter den normalen Port.

## OpenVPN

Für Geräte, die nur OpenVPN können (Router, Firewalls wie OPNsense/pfSense, Firmen-PCs mit
OpenVPN Connect). Jeder OpenVPN-Server läuft als eigene Instanz (`vpn-openvpn@ovpn<ID>`,
Konfiguration in `/etc/openvpn/vpn/`), Vorgabe UDP 1194, Tunnelnetz `10.66.0.0/24` und `fd66:66:66::/64`.

- Eigene CA pro Server (ECDSA P-256), ein Zertifikat pro Zugang, `tls-crypt`: ohne Profil antwortet
  der Server gar nicht.
- Gesperrte, deaktivierte oder gelöschte Zugänge weist der Server sofort ab (`ccd-exclusive`) und trennt
  laufende Verbindungen. „Neue Schlüssel“ beim Zugang macht das alte Profil ungültig, beim Server alle.
- Profil: unter Zugänge → Konfiguration als `.ovpn`-Datei, als Download-Link oder als QR-Code für
  OpenVPN Connect. OpenVPN steht nicht im Abo (die Abo-Apps können es nicht).
- Geschwindigkeitslimits gelten wie bei WireGuard (tc auf `ovpn<ID>`).

Im Container braucht OpenVPN `/dev/net/tun`. Auf dem Proxmox-Host in `/etc/pve/lxc/<ID>.conf`
ergänzen und den Container neu starten, außerdem den Port weiterleiten:

```
lxc.cgroup2.devices.allow: c 10:200 rwm
lxc.mount.entry: /dev/net/tun dev/net/tun none bind,create=file
```

```bash
iptables -t nat -A PREROUTING -i vmbr0 -p udp --dport 1194 -j DNAT --to-destination 10.10.10.3:1194
```

## Proxy und Ausgänge (externe VPNs)

Der Bereich **Routing** hat die Unterseiten **Übersicht** (Ziel-Regeln → Gruppen → Ausgänge mit Zahlen,
Störungen und dem aktiven Ausgang je Gruppe), **Karte**, **Ausgänge**, **Gruppen**, **Ziel-Regeln**, **IP-Listen** und
**Proxy-Server**. Den Verkehr je Ausgang zeigt **Statistik → Ausgänge** (seit v0.38.0):

- **Ausgänge im Vergleich:** Datenmenge je Ausgang heute, diese Woche, diesen Monat, dieses Jahr und 30 Tage,
  sortierbar per Klick auf die Spalte, mit Summe. Klick auf eine Zeile öffnet den Ausgang darunter.
- **Ausgang im Detail:** Ausgang wählen → Zustand, Gruppen, Verbrauch heute/Woche/Monat/Jahr (↓/↑),
  **Geschwindigkeit live** (2–30 Minuten) und **Verkehr** mit freiem Zeitraum und Gliederung (siehe „Grafiken“).
- Dazu wie bisher alle Ausgänge live und der Verkehr aller Ausgänge (Summe oder gestapelt je Ausgang).

**Routing → Proxy-Server**: SOCKS5- und HTTP-Proxy mit Benutzername und Passwort, z. B. für Fernseher und Apps.
Der Verkehr läuft direkt über den Server oder über eine **Ausgangsgruppe** – also über externe
VPN-Verbindungen, deren WireGuard- oder OpenVPN-Konfiguration (z. B. vom VPN-Anbieter) hochgeladen wird.

- **Ausgänge:** Hochgeladene Konfigurationen werden bereinigt: übernommen werden nur Schlüssel, Adresse,
  Gegenstelle und Verschlüsselung. Skripte (`PostUp`, `up`/`down`), Routen, DNS-Änderungen,
  `redirect-gateway`, Plugins und Verweise auf fremde Dateien fallen weg (die Oberfläche zeigt, was
  entfernt wurde). Jeder Ausgang bekommt eine Schnittstelle `ex<ID>` ohne Route in der Haupttabelle –
  der Server selbst bleibt unverändert erreichbar. Eingehende Verbindungen über einen Ausgang werden
  verworfen, TCP-MSS wird angepasst. Nur IPv4.
- **Verbindung je Ausgang:** *Immer verbunden* (Vorgabe, Prüfung alle 30 Sekunden, Umschalten sofort)
  oder *Bereitschaft*: verbunden nur, solange eine Gruppe den Ausgang gerade nutzt. Sonst verbindet der
  Server ihn im gewählten Abstand (5 Minuten bis täglich) kurz, prüft ihn und trennt wieder – sinnvoll,
  wenn der Anbieter viele dauerhafte Verbindungen ungern sieht. Fällt der aktive Ausgang einer Gruppe aus,
  werden Ausgänge in Bereitschaft der Reihe nach verbunden und geprüft, bevor umgeschaltet wird (dauert
  einige Sekunden länger).
- **Kaskade in Ziel-Regeln (Stufen):** Bei „Über“ bis zu drei Stufen, z. B. *1. Cloudflare WARP,
  2. Tor* oder *1. WARP, 2. Gruppe Schweiz* – für Alle, Server, Nutzer oder Gerät; ohne Stufe =
  direkt. Daraus setzt das Panel „Verbunden über“ der beteiligten Ausgänge (Stufe 1 direkt, jede
  weitere über die vorige; eine Gruppe nur als letzte Stufe, alle ihre Ausgänge laufen über die
  Stufe davor). Ein Ausgang ist ein Tunnel und hat nur einen Weg: Verlangen zwei Regeln für ihn
  Verschiedenes, wird die zweite nicht gespeichert (dann einen zweiten Ausgang anlegen). Endet eine
  Kette mit einem einzelnen Ausgang, legt das Panel dafür eine Gruppe an („automatisch“), die wieder
  verschwindet, wenn keine Regel sie braucht. Von einer Regel bestimmte Wege lassen sich am Ausgang
  nicht von Hand ändern; Regeln ohne Stufen (ältere, per Karte angelegte) bestimmen keinen Weg.
- **Kaskade („Verbunden über“):** Ein Ausgang kann durch einen anderen laufen, z. B. *Server →
  Cloudflare WARP → Windscribe*. Die Tunnelpakete bekommen die Markierung des Vorgängers (WireGuard
  `FwMark`, OpenVPN `mark`) und gehen über dessen Tabelle samt Sperr-Route hinaus. Der letzte Anbieter
  sieht nur die Adresse des Vorgängers, der Vorgänger nur verschlüsselten Verkehr. Höchstens drei
  Ausgänge hintereinander, keine Kreise; die MTU wird je Stufe um 80 verkleinert. Vorgänger werden
  mit verbunden (auch in Bereitschaft). Ist ein Vorgänger abgeschaltet oder weg, bleibt der Ausgang
  getrennt – nie direkt. Ein Ausgang, über den ein anderer läuft, lässt sich erst löschen, wenn dort
  „Verbunden über“ geändert ist. **Routing → Karte:** Vorgänger (und Ausgänge ohne Gruppe) stehen
  in einer eigenen Spalte zwischen den Gruppen und dem Internet; einen Ausgang auf einen anderen
  ziehen = darüber verbinden, auf „Direkt“ ziehen = ohne Vorgänger.
- **Tor-Ausgang** („Ausgang anlegen“ → *Tor*): eine eigene Tor-Instanz je Ausgang (Dienst
  `vpn-tor@ex<ID>`, Benutzer `vpntor-ex<ID>`, SOCKS/DNS/Steuerung nur auf 127.0.0.1). Die Schnittstelle
  `ex<ID>` ist ein TUN-Gerät; `vpnpanel tun2socks` (Dienst `vpn-t2s@ex<ID>`) gibt TCP an Tors SOCKS-Port
  und DNS (UDP 53) an Tors DNSPort weiter. Anderes UDP (QUIC, Anrufe) und Ping werden verworfen – Apps
  weichen meist auf TCP aus. Gruppen, Limits (Tempo und Datenvolumen), Prüfung, Block-Prüfung, Wechsel
  und Kaskade gelten wie bei anderen Ausgängen; die Antwortzeit-Grenze der Gruppe gilt bei Tor nicht.
  Einstellungen: **Ausgangsländer**, **Eingangsländer**, **nie benutzte Länder**, **Streng**
  (StrictNodes; Länder brauchen das Paket `tor-geoipdb`, installiert `vpn-setup.sh`), **neue Identität** nach 1 Minute bis täglich, **eigener Kreis je Ziel**
  (IsolateDestAddr) und **Brücken** (obfs4/webtunnel brauchen das Paket `obfs4proxy`, snowflake
  `snowflake-client` – beide installiert `vpn-setup.sh` nicht). Knopf ⟳ in der Liste: sofort neue
  Identität. **Tor über einen anderen Ausgang** (z. B. *Server → WARP → Tor*): Eine Routing-Regel für
  den Benutzer der Instanz führt Tors Verbindungen über den Vorgänger, dahinter sperrt eine Regel alles
  andere (IPv4 und IPv6); ohne diese Sperre startet der Dienst nicht. **Über Tor** kann nur TCP laufen:
  kein WireGuard, OpenVPN nur mit `proto tcp`. Hinweis: Unbound je Gruppe passt nicht zu Tor (DNSSEC
  und rekursive Auflösung über den DNSPort) – für Tor-Gruppen „DNS-Server“ statt Unbound wählen.
  **.onion-Adressen:** Läuft ein Gerät per Ziel-Regel über einen Tor-Ausgang (z. B. *Alles über
  Windscribe → Tor* oder nur Ziel `*.onion`), löst der Panel-DNS `.onion`-Namen über den DNSPort dieser
  Tor-Instanz auf. Tor gibt dafür eine Schein-Adresse aus `198.18.0.0/15` zurück und setzt sie beim
  Verbinden wieder in den Onion-Namen um. Das Panel bindet die Adresse fest an diese Instanz, auch bei
  „Wechsel je Ziel“. Ohne Tor in der Regel antwortet der Panel-DNS mit NXDOMAIN und fragt keinen DNS-Server
  (RFC 7686). Voraussetzung im Gerät: System-DNS statt eigenem DoH im Browser; Firefox blockiert `.onion`
  von sich aus (`network.dns.blockDotOnion`). Gilt für Geräte, deren DNS über den Panel-DNS läuft
  (WireGuard, OpenVPN); über VLESS, Hysteria2 und den eingebauten Proxy geht `.onion` (noch) nicht.
- **Ping und Speedtest von Hand:** Knöpfe je Ausgang; ein Ausgang in Bereitschaft wird dafür kurz verbunden.
- **Verkehr je Ausgang:** gezählt an der Schnittstelle `ex<ID>` (stündlich gespeichert), in der Tabelle
  24 Stunden / 30 Tage, darunter ein Diagramm über 24 h bis 90 Tage, gesamt oder je Ausgang.
- **Limits je Ausgang** (Knopf „Limit“ bzw. Spalte *Limit*): wie bei Nutzern Datenvolumen je Zeitraum
  (täglich, wöchentlich, monatlich ab Stichtag oder gesamt), Grundgeschwindigkeit und Drosselstufen.
  Gezählt wird hoch + runter an `ex<ID>` (auch Prüfungen und Speedtests). Ist das Volumen verbraucht,
  wird der Ausgang **gedrosselt** (tc auf `ex<ID>`: ausgehend HTB = Upload zum Anbieter, eingehend Policer
  = Download) oder **abgeschaltet**: der Tunnel wird getrennt und Gruppen schalten wie bei einem Ausfall
  auf den nächsten Ausgang um. Im nächsten Zeitraum, bei höherem Limit oder nach „Verbrauch zurücksetzen“
  (der Verlauf bleibt) verbindet er sich von selbst wieder. Geprüft wird bei jeder Statistik-Runde
  (Vorgabe 60 s); ein neu verbundener Ausgang bekommt die Drosselung dabei wieder. Wird der aktive
  Ausgang einer Gruppe abgeschaltet (Limit oder von Hand), schaltet die Gruppe **sofort** um – ohne auf
  die nächste Prüfung zu warten.
- **Limits je Gruppe** (Knopf „Limit“ auf der Gruppenkarte oder im Gruppen-Editor): gezählt wird
  hoch + runter am jeweils aktiven Ausgang der Gruppe (stündlich gespeichert, Verkehr heute / 30 Tage
  auf der Karte). **Drosseln** bremst den aktiven Ausgang (nutzen ihn weitere Gruppen, sind sie
  mitgebremst; gilt auch ein eigenes Ausgangs-Limit, zählt das langsamere). **Sperren** lässt keinen
  Verkehr mehr über die Gruppe – auch nicht direkt, selbst bei „Bei Ausfall: direkt“.
- **Zustand** je Ausgang als farbiges Abzeichen: *Verbunden*, *Instabil*, *Gestört*, *Getrennt*,
  *Bereitschaft*, *Wird geprüft*, *Abgeschaltet* (Limit), *Deaktiviert*, dazu *gedrosselt*; darunter
  der Grund. Gruppen zeigen ihre Mitglieder genauso.
- **Live-Anzeige** (Routing-Übersicht, Ausgänge, Statistik → Live): Durchsatz je Ausgang und Gruppe alle 2 Sekunden,
  Diagramm der letzten 2–30 Minuten (sammelt das Panel, solange eine Live-Anzeige offen ist – bleibt beim
  Neuladen erhalten); Zeile anklicken = nur
  dieser Ausgang bzw. diese Gruppe.
- **Gruppen:** mehrere Ausgänge in fester Reihenfolge. Alle 30 Sekunden prüft der Server jeden Ausgang
  (Ping, HTTPS-Abruf über den Tunnel → öffentliche IP und Land; auf Wunsch ein Geschwindigkeitstest mit
  5 MB, Einstellung `exit_speedtest`). Überschreitet der aktive Ausgang die Grenzen (Verlust,
  Antwortzeit, Mindesttempo) in zwei Prüfungen hintereinander, übernimmt der nächste – ein einzelner
  Aussetzer schaltet nicht um. Antwortet nur der Ping nicht (manche Anbieter blockieren ICMP), zählt das
  nicht als Verlust. Zurück geht es, wenn der bevorzugte Ausgang 10 Minuten stabil war. Fallen alle aus:
  **sperren** (kein Verkehr) oder **direkt** über den Server. Bei „sperren“ greift die Sperre auch in der
  kurzen Zeit, in der ein OpenVPN-Ausgang neu verbindet (kein kurzes Durchrutschen mit der Server-Adresse).
  Von Hand umschalten macht den gewählten Ausgang zum bevorzugten; Ausgang 1 wählen = normale Reihenfolge.
- **Weiches Umschalten:** Jede Verbindung über eine Gruppe merkt sich bei ihrem Aufbau den Ausgang
  (conntrack-Markierung, eigene nftables-Tabelle `inet vpnexits`) und bleibt auf ihm, bis sie endet –
  bei der Rückkehr zum bevorzugten Ausgang, beim Umschalten von Hand und beim Wechsel. Nur neue Verbindungen
  nehmen den neuen Ausgang. Der alte Ausgang bleibt so lange verbunden („läuft aus“), höchstens die
  eingestellte Zeit. Ist der alte Ausgang gestört, sind seine Verbindungen ohnehin verloren; dann trennt der
  Proxy sie sofort. Fehlt der Tunnel eines Ausgangs, gehen festgelegte Verbindungen nie direkt hinaus.
- **Wechsel innerhalb der Gruppe** (Gruppen-Editor → „Wechsel“), damit der Verkehr nicht dauerhaft über
- **Block-Prüfung:** Ziele werden über jeden Ausgang der Gruppe geprüft (Captcha, Sperrseite, 4 Fehler in Folge). Gesperrte Ziele laufen automatisch über einen funktionierenden Ausgang. Die Ergebnisse liegen in der Datenbank und werden nur selten erneuert. Der Proxy weicht in Echtzeit aus. Passive Erkennung: Hängt der Verbindungsaufbau über einen Ausgang (conntrack), zählt das ebenfalls als Fehlversuch – ohne eigene Prüfanfragen.
  dieselbe Adresse läuft:
  - *Ganze Gruppe:* nach einer zufälligen Zeit (von–bis Minuten) und/oder Datenmenge (von–bis GB) wechselt
    die Gruppe auf einen zufällig gewählten anderen gesunden Ausgang. Ausgänge in Bereitschaft werden
    rechtzeitig vorher verbunden und geprüft (Vorlauf, mindestens 45 s; bei Datenmenge ab 85 %). Es gibt
    dann keine feste Reihenfolge mehr; fällt der Ausgang aus, übernimmt ein zufälliger gesunder.
  - *Je Ziel:* neue Verbindungen werden nach Zieladresse auf alle gesunden Ausgänge verteilt (jede Website
    sieht eine andere Adresse, ein Ziel bleibt beim selben Ausgang). Nach Zeit/Datenmenge wird neu gemischt.
    Alle Ausgänge der Gruppe bleiben dafür verbunden.
  - Knopf „Jetzt wechseln“ bzw. „Neu mischen“ auf der Gruppenkarte, dort auch der nächste Zeitpunkt.
  - Auf Wunsch wird der DNS-Zwischenspeicher der Gruppe (Unbound je Gruppe) beim Wechsel geleert.
  - Hysteria2-Server, die die Gruppe nutzen, binden sich an den aktiven Ausgang und bauen beim Wechsel kurz
    neu auf.
- **DNS** der Proxy-Nutzer wird über den aktiven Ausgang aufgelöst (DNS-Server je Gruppe).
- **Proxy-Zugänge** hängen wie alle Zugänge am Nutzer (Limits, Drosselung, Statistik, Sperre).
  Geräte ohne Passwort-Unterstützung (viele Fernseher): beim Zugang „Anmeldung per IP“ mit der festen
  öffentlichen Adresse des Anschlusses.
- Über den Proxy sind lokale Ziele (Container, Proxmox-Host, private Netze, Tailscale), die öffentlichen
  Adressen des Servers selbst und Port 25 (Mailversand) gesperrt. Eine Sperre nach Fehlversuchen gibt es
  nicht (sie traf vor allem die eigenen Geräte); die zufälligen 24-stelligen Passwörter sind nicht zu erraten.
- Abgelehnte Verbindungen und Anmeldungen stehen mit Grund unter **Ereignisse** (Übersicht bzw.
  System → Ereignisse): IP-Liste, falsches Passwort, Zugang gesperrt, Verbindungsgrenze, Ziel nicht
  erreichbar (mit Fehler, auch bei 502/SOCKS-Fehlern) … – je Adresse und Grund höchstens alle 10 Minuten.
  Der Grund steht auch im Text der Fehlerantwort (`curl -v`).
- Ziele: **direkt** über den Server IPv4 und IPv6, über eine **Ausgangsgruppe** nur IPv4. Die Zugangsdaten
  zeigen deshalb `socks5h://…` – damit löst der Proxy die Namen auf (DNS über den Ausgang). Test mit curl:
  `curl -x socks5h://BENUTZER:PASSWORT@HOST:1080 https://www.cloudflare.com/cdn-cgi/trace` bzw.
  `-x http://BENUTZER:PASSWORT@HOST:8080`.
- Die Proxy-Verbindung selbst ist **unverschlüsselt** (Benutzername/Passwort können mitgelesen werden;
  HTTPS-Inhalte bleiben verschlüsselt).

Ports auf dem Proxmox-Host weiterleiten (Vorgabe SOCKS5 1080, HTTP 8080, beide TCP):

```bash
iptables -t nat -A PREROUTING -i vmbr0 -p tcp --dport 1080 -j DNAT --to-destination 10.10.10.3:1080
iptables -t nat -A PREROUTING -i vmbr0 -p tcp --dport 8080 -j DNAT --to-destination 10.10.10.3:8080
```

OpenVPN-Ausgänge brauchen wie der OpenVPN-Server `/dev/net/tun` (siehe oben).

## Ziel-Regeln: Verkehr über Ausgänge leiten (alle Protokolle)

Unter **Routing → Ziel-Regeln** legen **Ziel-Regeln** fest, welcher Verkehr über welche
Ausgangsgruppe läuft – nicht nur beim Proxy, sondern auch bei WireGuard, OpenVPN, VLESS und Hysteria2.

- **Gilt für:** alle, einen Server, einen Nutzer (alle seine Zugänge) oder ein einzelnes Gerät.
- **Ziele:** alles – oder nur bestimmte Ziele: Domains (genau, Unterdomains mit `*.domain`), IPv4-Netze und Ziellisten
  (IP-Listen der Art „Zielliste“, auch als Online-Liste).
- **Über:** eine Ausgangsgruppe – oder „direkt über den Server“ als Ausnahme (z. B. alles über Mullvad,
  nur die Bank direkt).
- **Rangfolge:** Gerät vor Nutzer vor Server vor „alle“; innerhalb einer Ebene Ziel-Regeln vor „alles“.
  Die erste passende Regel gilt. Regeln mit deaktivierter Gruppe wirken nicht (Verkehr geht direkt).

So wird es je Protokoll umgesetzt:

| Protokoll | Umsetzung | Hinweise |
|-----------|-----------|----------|
| WireGuard, OpenVPN | nftables markiert Pakete je Quelle und Ziel, die Markierung wählt die Routing-Tabelle der Gruppe | Domains über die DNS-Anfragen des Geräts (siehe unten) |
| VLESS | Xray-Routing je Zugang | Domains per Sniffing, sehr zuverlässig |
| Hysteria2 | Ausgang wird an die Schnittstelle des aktiven Ausgangs gebunden, Ziele per Hysteria-ACL | nur Regeln für Server und „alle“ (Hysteria kann Nutzer nicht einzeln leiten); wechselt die Gruppe den Ausgang, startet der Dienst kurz neu |
| Proxy | im Panel-Prozess je Zugang | die Server-Einstellung „Ausgang“ wirkt wie eine „alles“-Regel am Server |

- **Domains bei WireGuard/OpenVPN:** Der Kernel sieht nur Adressen. Die DNS-Anfragen der Geräte laufen
  deshalb über den Panel-DNS (siehe „DNS“), der die Adressen der passenden Namen lernt (24 Stunden) –
  unabhängig davon, welcher DNS-Server im Gerät eingetragen ist, auch bei DNS über IPv6. Für Namen aus
  Regeln gibt er keine IPv6-Adressen heraus, damit das Gerät IPv4 nimmt (nur das kann über Ausgänge laufen).
  DNS über TLS (Port 853) wird für diese Geräte abgewiesen, und die Namen bekannter DoH-Server
  (Cloudflare, Google, Quad9 …) gibt es für sie nicht – Browser, die DoH von selbst einschalten
  (Chrome, Firefox in der Standardeinstellung), fallen so auf normales DNS zurück. Wer DoH oder ein
  „Privates DNS“ mit festem Anbieter ausdrücklich erzwingt, muss es ausschalten oder Netze/Listen verwenden.
  Hat das Gerät den Namen schon vor dem Anlegen der Regel aufgelöst, greift sie erst, wenn dessen
  DNS-Zwischenspeicher abläuft (meist Minuten; VPN kurz trennen und neu verbinden hilft).
- **IPv6:** Ausgänge können nur IPv4. Läuft bei einem Gerät *alles* über eine Gruppe, wird IPv6 ins
  Internet für dieses Gerät gesperrt (sonst ginge es am Ausgang vorbei); für Domains aus Regeln gibt es
  keine IPv6-Adressen. Ziellisten und Netze zählen nur mit ihren IPv4-Einträgen.
- **Private Ziele** (andere VPN-Geräte, Heimnetze hinter Geräten, der Server selbst) laufen nie über Ausgänge.
- **Drosselung:** Tempo-Limits von VLESS-Nutzern wirken nicht für Verkehr, der über Ausgänge läuft.
- Fällt die Gruppe aus, gilt ihre Einstellung „sperren“ oder „direkt“ wie beim Proxy.

## Netzwerk-Karte

**Routing → Karte** hat zwei Ansichten: **Aufbau** (Vorgabe) und **Live**.

### Aufbau

Spalten von links nach rechts: **Server → Stufe 1 → Stufe 2 → Stufe 3 → Internet**. Stufe 1 verbindet
sich direkt, jede weitere über die vorige – so ist sofort zu sehen, welcher Ausgang durch welchen anderen
läuft. Das Panel ordnet alles selbst an. Blaue Linien sind der Weg der Server, gestrichelte sind ungenutzt;
Zeigen auf einen Server hebt seinen Weg hervor.

- **Server ziehen** auf einen Ausgang, eine Gruppe oder „Direkt“ → der ganze Verkehr des Servers läuft
  darüber (samt der Stufen davor). Dahinter steht eine Ziel-Regel „Alles“ für diesen Server; Regeln für
  bestimmte Ziele, Nutzer und Geräte gehen weiter vor.
- **Ausgang auf Ausgang** → dahinter schalten (Kaskade, höchstens 3 Stufen). **Auf „Direkt“** → Kaskade
  aufheben. Bestimmt eine Ziel-Regel den Weg, sagt die Karte das und ändert nichts.
- **Ausgang auf Gruppe** → aufnehmen (aus einer anderen Gruppe gezogen: verschieben). **Auf „Nicht verwendet“**
  → aus der Gruppe nehmen.
- **Anlegen:** „Server“, „Ausgang“ oder „Gruppe“ aus der Leiste oben hineinziehen (oder anklicken). „Ausgang“
  auf einem Ausgang = neuer Ausgang dahinter, auf einer Gruppe = darin. Nach dem Dialog geht es zur Karte zurück.
- **Eigener Weg für Nutzer und Geräte:** Unter den Servern stehen nur Nutzer und Geräte mit eigener Ziel-Regel
  „Alles“ (Linien in Koralle) – alle anderen nehmen den Weg ihres Servers.
  - **Anlegen:** „Nutzer/Gerät“ aus der Leiste auf einen Ausgang, eine Gruppe oder „Direkt“ ziehen und
    danach in der Auswahl „Für wen?“ den Nutzer oder das Gerät wählen.
  - **Ändern:** Den Nutzer bzw. das Gerät auf einen anderen Ausgang ziehen.
  - **Entfernen:** Auf „Nicht verwendet“ ziehen. Danach gilt wieder der Weg des Servers (bei Geräten zuerst
    der des Nutzers).
  - Ein Nutzer-Weg gilt für alle Zugänge des Nutzers außer Hysteria2 (Hysteria2 folgt nur Server-Regeln).
    Regeln für bestimmte Ziele gehen vor.
- **Weg verlängern (Kaskade aus Sicht der Quelle):** Einen Server, Nutzer oder ein Gerät anklicken, dann sitzt
  am Ende des Wegs ein **„+“**.
  - Das „+“ auf einen Ausgang oder eine Gruppe ziehen = weitere Stufe anhängen, z. B. Nutzer1 → Ausgang A →
    Ausgang B. **„−“** nimmt die letzte Stufe wieder weg.
  - Höchstens 3 Stufen; eine Gruppe nur am Ende.
  - Ein Ausgang hat nur einen Weg: Läuft B schon über einen anderen Ausgang, sagt die Karte das. Für den
    zweiten Weg ist dann ein zweiter Ausgang nötig.
- **Anklicken** zeigt Einzelheiten; dort lassen sich Weg bzw. „Verbunden über“ auch ohne Ziehen wählen.
- Jede Änderung fragt vorher nach.

### Live

Eine Karte über alle Server und Protokolle – links Nutzer und Geräte,
dann die Server, die Ausgänge („Direkt“ und die Ausgangsgruppen mit ihren Ausgängen) und das Internet.

- **Verkehr:** Linien zeigen, wer verbunden ist; fließt gerade Verkehr, bewegen sie sich und werden mit
  der Menge dicker (alle 2 Sekunden aktualisiert). An Geräten, Servern, Gruppen und Ausgängen steht die
  aktuelle Geschwindigkeit – bei Ausgängen aus den Zählern der Schnittstelle, also der tatsächliche Durchsatz.
- **Wo hakt es?** Über der Karte stehen Auffälligkeiten: Server, die nicht laufen, Fehler beim Anwenden,
  gestörte Ausgänge, Gruppen im Ausweich- oder Sperrzustand, Ziel-Regeln, die nicht wirken, fehlgeschlagene
  Online-Listen sowie gesperrte, abgelaufene und gedrosselte Nutzer.
- **Anklicken** eines Geräts, Nutzers, Servers oder einer Gruppe hebt dessen Weg hervor und zeigt Einzelheiten
  (Weg nach außen samt der Ebene der Regel, bei WireGuard auch, welche Geräte es erreichen darf).
- **Ziehen – Ausgang zuweisen:** Gerät, Nutzer oder Server auf eine Gruppe ziehen → der ganze Verkehr läuft
  darüber; auf „Direkt“ ziehen → wieder direkt über den Server. Dahinter steht eine „alles“-Ziel-Regel der
  jeweiligen Ebene (ersetzt die bisherige; Regeln für bestimmte Ziele bleiben). Erbt das Gerät sonst eine
  weiter gefasste Regel, entsteht beim Ziehen auf „Direkt“ eine Ausnahme. Alles lässt sich danach unter
  „Routing“ → Ziel-Regeln ansehen und ändern. Hysteria2-Geräte lassen sich nicht einzeln zuweisen
  (den Server ziehen).
- **Ziehen – Zugriff:** Ein WireGuard-Gerät auf ein anderes Gerät desselben Servers ziehen erlaubt den
  Zugriff bzw. entzieht ihn, wenn er schon besteht. Der Zugriff des Geräts wird dabei auf „Ausgewählte
  Geräte“ umgestellt (bisher erreichbare Geräte bleiben erreichbar). Vor jeder Änderung fragt die Seite nach.

**Server → WireGuard-Netze** zeigt je WireGuard-Server die Geräte (nach Nutzer gruppiert, mit Filter und Suche),
die Sternkarte und die Zugriffsmatrix (bis 40 Geräte).

### Zugriff zwischen Netzen

**Netzwerk** → **Zugriff**: Die Netze der WireGuard-Server sind voneinander getrennt. Eine **Freigabe**
erlaubt Nutzern, Tarifen oder einzelnen Geräten (WireGuard, OpenVPN, VLESS) den Zugriff auf ein anderes
WireGuard-Netz samt der Netze hinter dessen Geräten (z. B. Homelab). Das Panel ergänzt dafür die
Firewall, NAT auf dem Ziel-Netz, bei Split-Tunnel die AllowedIPs bzw. die OpenVPN-Routen und bei VLESS
die Xray-Regeln. Hysteria2 und Proxy können Nutzer nicht einzeln leiten – für sie wirken Freigaben nicht.

### Lokale Netze für VPN-Nutzer gesperrt

**Einstellungen** → **Sicherheit**: VPN-Nutzer erreichen private Adressen (10/8, 172.16/12, 192.168/16,
100.64/10, Loopback, fc00::/7 …) und die eigene Server-Adresse nicht – weder über WireGuard/OpenVPN
(Firewall) noch über VLESS (Xray), Hysteria2 (ACL) oder den Proxy. So bleibt z. B. das interne Netz des
Proxmox-Hosts geschützt. Ausnahmen (Netze, eine pro Zeile) lassen sich eintragen; Freigaben unter
„Zugriff“ gehen vor. Abschalten geht, ist aber nicht empfohlen. **Loopback** (127.0.0.0/8, ::1) bleibt
für VLESS und Hysteria2 auch dann gesperrt und lässt sich nicht als Ausnahme eintragen – dort laufen die
internen Dienste des Servers (Panel, Xray-API, Anmelde-Endpunkt).

Weitere Schutzmaßnahmen: DNS über TCP und DoT begrenzen gleichzeitige Verbindungen (insgesamt und je
Adresse); ein Fehler in einer einzelnen DNS-, DoT-, SmartDNS- oder Proxy-Verbindung wird abgefangen und
im Ereignisprotokoll gemeldet, statt das Panel zu beenden. Der Test `inject_test.go` belegt jedes
Eingabefeld aller Protokolle mit präparierten Werten und prüft, dass nichts als eigene Zeile oder
Befehlsargument in erzeugte Konfigurationen gelangt.

## DNS (Panel-DNS, Werbefilter)

Menü **DNS**: Das Panel ist DNS-Server für alle WireGuard- und OpenVPN-Geräte. Die Firewall leitet ihre
DNS-Anfragen (Port 53, IPv4 und IPv6) an das Panel, egal welcher DNS-Server im Gerät steht. Neue Configs
nennen gleich die Tunneladresse des Servers (DNS-Einstellung „auto“, Vorgabe; die frühere Vorgabe
„1.1.1.1, 2606:4700:4700::1111“ gilt ebenso als „auto“). Wichtig: Steht im Gerät ein öffentlicher
DNS-Server wie 1.1.1.1 oder 8.8.8.8, schalten Chrome, Brave & Co. gern selbst auf verschlüsseltes DNS
um – deshalb nach dem Update die Config neu laden.

- **Filterprofile** fassen Blocklisten und eigene Regeln zusammen und gelten für alle Geräte, einen
  Server, einen Nutzer oder ein Gerät (Rangfolge wie bei Ziel-Regeln). Eigene Regeln, eine pro Zeile:
  `werbung.de` sperrt (samt Unterdomains), `allow cdn.beispiel.de` gibt frei (geht vor Listen),
  `nas.home = 192.168.1.10` liefert eine eigene Antwort. Gesperrte Namen bekommen 0.0.0.0 bzw. ::
  (oder wahlweise „gibt es nicht“).
- **Blocklisten:** eigene Domains und/oder Online-Listen mit Aktualisierung (Hosts-Dateien,
  Adblock-Format `||domain^` mit Ausnahmen `@@`, eine Domain pro Zeile; bis 1 Mio. Einträge). Bekannte
  Listen (HaGeZi, OISD, AdGuard, StevenBlack) lassen sich mit einem Klick hinzufügen.
- **Blocklisten durchsuchen und anpassen:** „Durchsuchen“ an jeder Liste zeigt ihren Inhalt seitenweise
  mit Suche und Filter (eigene Einträge, Online-Liste, Ausnahmen `@@`, herausgenommen).
  - **Herausnehmen:** Eine Domain der Online-Liste wird nicht mehr gesperrt und bleibt auch nach dem
    Neuladen der Liste draußen; „Wieder aufnehmen“ macht das rückgängig.
  - Eigene Einträge lassen sich ergänzen (mehrere auf einmal) und löschen.
  - **Bekannte Listen** lassen sich vor dem Hinzufügen ansehen (die Vorschau lädt die Liste einmal und
    hält sie 15 Minuten im Speicher).
  - **In allen Listen suchen** zeigt, welche Liste eine Domain enthält – auch wenn sie nur über einen
    übergeordneten Namen erfasst ist (z. B. `ads.example.com` über `example.com`).
- **Verschlüsseltes DNS sperren** (je Profil, für Geräte mit Domain-Regeln immer): DNS über TLS
  (Port 853), DoH per Adresse (1.1.1.1, 8.8.8.8, 9.9.9.9 …) und die Namen bekannter DoH-Server werden
  abgewiesen. Browser in der Einstellung „automatisch“ fallen auf normales DNS zurück; ist dagegen ein
  fester Anbieter erzwungen (z. B. Brave „Sicheres DNS: Cloudflare“, Android „Privates DNS“ mit
  Hostname), lädt keine Seite mehr – dort auf „automatisch“ bzw. „aus“ stellen.
- **Protokoll** (Aufbewahrung einstellbar, Vorgabe 7 Tage, 0 = aus): jede Anfrage mit Gerät, Domain,
  Ergebnis und Weg; Suche und Filter, Sperren/Freigeben mit einem Klick. Die **Übersicht** zeigt
  Anfragen je Stunde, Anteil gesperrt, häufigste und gesperrte Domains, Geräte und „Domain prüfen“.
- Die **Übersicht** zeigt außerdem: verschiedene Domains und Geräte, Antwortzeit (Median/95 %),
  Anteil „gibt es nicht“ und Fehler, Abfragetypen, Sperrgründe, Weg (direkt/Gruppe), häufige Namen ohne
  Antwort und die Geräte mit den meisten Sperren. Die Karte „So wird gefiltert“ zeigt, welches Profil für
  wen gilt und welche Listen in keinem Profil stecken (eine Liste wirkt nur in einem aktiven Profil).
- **Zwischenspeicher** (Einstellungen → DNS): Größe, Mindest- und Höchstdauer und Domains, die nie gespeichert
  werden. **Verteilung** auf die DNS-Server: Reihenfolge, schnellster (laufend gemessen), reihum oder
  parallel.
- **Auflösung:** über öffentliche DNS-Server oder **Unbound** (läuft im Container, löst selbst rekursiv
  auf, 127.0.0.1:5335; das Setup-Script installiert das Paket, das Panel schreibt die Konfiguration und
  startet den Dienst nur, wenn Unbound gewählt ist). Antwortet Unbound nicht, springen die eingestellten
  DNS-Server ein; eine Selbstprüfung überspringt einen ausgefallenen Unbound sofort und versucht alle
  5 Minuten, ihn zu reparieren.
- **Unbound je Ausgangsgruppe:** Mit Unbound bekommt jede aktive Ausgangsgruppe eine eigene Instanz
  (`vpn-unbound@g<ID>`, 127.0.0.1:5400+Slot, eigener Systembenutzer `vpnub<ID>`). Sie fragt die
  Nameserver **über den Ausgang der Gruppe** – Geräte mit Ausgangsgruppe (ganzer Verkehr oder Ziel-Regel/
  SmartDNS) bekommen so Antworten passend zum Land des Ausgangs, und kein DNS dieser Geräte verlässt den
  Server direkt. Eine Routing-Regel für den Instanz-Benutzer (`ip rule … uidrange … lookup <Gruppe>`)
  legt den Weg schon beim Senden fest (Absender = Adresse am Tunnel). Dahinter steht als **Kill-Switch**
  eine Sperr-Regel (`uidrange … blackhole`, IPv4 und IPv6): Fehlt die Regel der Gruppe oder ist ihre
  Tabelle leer, endet die Anfrage dort statt direkt im Internet; IPv6 ist immer gesperrt, Loopback bleibt
  frei. Bewusst keine Firewall-Regel nach Benutzer – WireGuard behält beim Verpacken den Benutzer der
  Instanz, eine solche Regel verwürfe auch die Tunnelpakete des Ausgangs (Fehler bis v0.14.2). Die Instanzen
  startet nur das Panel, nachdem diese Regeln geladen sind (der Dienst verweigert ohne sie den Start, kein
  Autostart beim Booten); lassen sich die Regeln nicht laden, hält das Panel sie an. Fällt eine Instanz aus,
  springen die DNS-Server der Gruppe ein (ebenfalls über den Ausgang). Geprüft im Labortest
  `unbound_lab_test.go` (Netzwerk-Namespaces, als root).
- **DNS-Speedtest:** misst die Server einer bearbeitbaren Liste (hinzufügen/entfernen, eingebaute Liste
  wiederherstellen) plus die eingestellten Server und Unbound – bekannte Namen und neue (zufällige)
  Namen getrennt. **Automatische Wahl** (abschaltbar): misst regelmäßig (stündlich bis wöchentlich) und
  übernimmt die schnellsten 1–4 Server; gewechselt wird nur bei mindestens 15 % Vorteil oder wenn ein
  Server nicht zuverlässig antwortet. Jeder Wechsel steht im Ereignisprotokoll.
- **Ohne VPN** (Fernseher, Konsole, Router zu Hause): „DNS von außen“ leitet Port 53 der
  Außenschnittstelle an den Panel-DNS. Antworten bekommen nur **freigegebene Geräte** (IP-Adressen,
  Netze oder DynDNS-Namen, die alle 5 Minuten neu aufgelöst werden), jeweils mit eigenem Filterprofil.
  Alle anderen Anfragen werden verworfen. **„Wer fragt von außen?“** (mit Suche, Filter freigegeben/gesperrt,
  Sortierung nach Aktivität, Anfragen, Gefiltert, IP, Land oder Hostname und Seiten) listet jeden Absender als
  *freigegeben* oder *gesperrt* mit IP, Hostname (Rückwärtsauflösung), Land, Anzahl und Weg (Port 53 an
  die Server-IP, DoH oder DoT – mit oder ohne Kennung); ein Klick auf die Zeile zeigt alle angefragten
  Domains (bis 500 je freigegebenem, 50 je gesperrtem Absender) – so sieht man, ob das eigene Gerät
  ankommt oder Fremde es versuchen; mit einem Klick freigeben. Das Land kommt aus den öffentlichen
  Vergabelisten der fünf Regional-Registries (RIPE, ARIN, APNIC, LACNIC, AFRINIC), die das Panel wöchentlich
  lädt und lokal auswertet – keine IP geht an einen fremden Dienst. Im DNS-Protokoll steht bei Geräten ohne
  VPN die zugreifende IP und der Weg.
  - **Große Netze** bis `0.0.0.0/0` / `::/0` lassen sich freigeben; die Oberfläche warnt ab /23 bzw. /55
    (bei `0.0.0.0/0` als „offener DNS-Server“). Jeder in dem Netz kann den DNS dann nutzen, SmartDNS leitet
    auch dessen Verkehr über die Ausgänge, und offene DNS-Server werden gezielt für Verstärkungsangriffe
    gesucht.
  - **Schutz vor Missbrauch** (Karte in „Ohne VPN“): Über UDP (Port 53) beantwortet das Panel je Absender
    (IPv4-Adresse bzw. IPv6-/64) höchstens so viele Anfragen je Sekunde wie eingestellt (Vorgabe 20, kurzzeitig 60;
    0 = keine Begrenzung) und lehnt auf Wunsch ANY-Anfragen ab. Je freigegebenem Gerät lässt sich ein eigener
    Wert oder „unbegrenzt“ setzen (z. B. für einen Router mit vielen Geräten dahinter). Verworfene Anfragen werden
    je Gerät gezählt und angezeigt. TCP, DoH und DoT sind nicht begrenzt, dort ist der Absender echt.
  Auf dem Proxmox-Host UDP und TCP 53 an den Container weiterleiten (die Seite zeigt die Befehle,
  mit der internen IPv6 des Containers und der öffentlichen IPv6 aus der Server-Adresse).
- **DoH und DoT** (Reiter „Ohne VPN“): Jedes freigegebene Gerät bekommt eine Kennung und damit eigene
  Adressen – `https://<kennung>.dns.example.org/dns-query` (Browser, iOS, Router) und
  `<kennung>.dns.example.org` (Android „Privates DNS“, Port 853). Das funktioniert von jedem Netz aus,
  ohne feste IP; feste Adressen sind dann optional. Mit **Adresse merken** darf die Adresse, von der ein
  Gerät per DoH/DoT fragt, 24 Stunden lang auch normales DNS nutzen (z. B. der Fernseher im selben
  Heimnetz). DoH läuft über nginx auf Port 443, DoT direkt am Panel (TCP 853 auf dem Host weiterleiten).
  Das **Zertifikat** für `dns.example.org` und `*.dns.example.org` holt das Panel bei Let's Encrypt über
  die DNS-Prüfung mit der Cloudflare-API und erneuert es 30 Tage vor Ablauf; fehlende A-/AAAA-Einträge
  (ohne Cloudflare-Proxy) legt es an. Das API-Token (Recht „Zone → DNS → Bearbeiten“) lässt sich direkt in
  der DoH/DoT-Karte eintragen, prüfen und entfernen. Es steht nur auf dem Server in `/etc/vpn/secrets.env`
  (`CF_API_TOKEN=…`, Rechte 600) – nicht in der Datenbank – und wird in der Oberfläche nie wieder angezeigt.
- **SmartDNS** (eigene Unterseite **DNS → SmartDNS**, getrennt von den Filterprofilen): SmartDNS-Profile mit
  eigener Zuordnung – alle Geräte, alle VPN-Geräte, alle Geräte ohne VPN, Server, Nutzer, einzelne Geräte (alle
  Protokolle) oder einzelne Geräte ohne VPN. Alle passenden Profile wirken zusammen; steht eine Domain in mehreren,
  gilt die genauere Zuordnung (Gerät vor Nutzer vor Server vor „alle mit/ohne VPN“ vor „alle“). Domains wie
  `netflix.com` laufen über eine Ausgangsgruppe (Vorlagen für Netflix, Disney+, Prime Video, Max, BBC iPlayer
  u. a.). Bis v0.30.0 stand SmartDNS im Filterprofil; beim Update übernimmt das Panel diese Einträge in eigene
  SmartDNS-Profile mit derselben Zuordnung (Geräte ohne VPN, die das Filterprofil nutzten, werden einzeln
  zugeordnet). Eine Gruppe, die SmartDNS nutzt, lässt sich nicht löschen. Für VPN-Geräte wirkt das wie eine Ziel-Regel.
  Geräte ohne VPN (Port 53, DoH, DoT) bekommen für diese Namen die Adresse des Servers; nginx reicht die
  HTTPS-Verbindungen anhand des Namens an das Panel, das sie über die Gruppe weiterleitet (Ende-zu-Ende
  verschlüsselt, nur Port 443 – HTTP und QUIC nicht). Die SmartDNS-Seite zeigt Verbindungen und Fehler je Domain.
  - **Genau oder mit Platzhalter** (SmartDNS-Profile und Ziel-Regeln, seit v0.33.0): `netflix.com` gilt nur für
    genau diesen Namen. Platzhalter wirken nur, wo ein „*“ steht: `*.netflix.com` (alle Unterdomains, nicht
    netflix.com selbst – meist trägt man beides ein), `netflix.*` (andere Endungen), `ipv4-*.nflxvideo.net`.
    „*“ steht für beliebige Zeichen. Feste Einträge haben Vorrang vor `*.domain`, das vor anderen Mustern. Wirkt im
    DNS, in den Ziel-Regeln (Firewall), bei VLESS (Xray: `full:` bzw. regulärer Ausdruck), Hysteria2 und im
    nginx-Proxy. Die Vorlagen tragen jede Domain samt `*.`-Eintrag ein. **Beim Update** bekommt jeder bestehende
    Eintrag ohne „*“ einmalig sein `*.`-Gegenstück dazu – bisherige Profile und Regeln wirken also unverändert.
    Für **Geräte ohne VPN** (Antwort mit der Serveradresse und Proxy) steht „*“ nur für Zeichen innerhalb eines
    Namensteils, also ohne Punkte – außer `*.` am Anfang: `netflix.*` passt auf `netflix.de`, nicht aber auf
    `netflix.co.uk` oder `netflix.boese-domain.com` – sonst ließe sich der Proxy über ein Muster zu fremden Servern
    öffnen.
  - **Geräte ohne VPN – wer darf den Proxy nutzen?** Freigegebene Adressen (auch wenn nur DoH/DoT an ist) und – mit
    der Einstellung „Proxy-Freigabe über SmartDNS-Antworten“ (Vorgabe an, Schalter auf der SmartDNS-Seite) – jede
    Adresse, die per SmartDNS die Serveradresse bekommen hat: nur für genau diesen Namen und 30 Minuten, jede neue
    Antwort verlängert das (IPv6 je /64). So klappt es auch über DoH/DoT mit der Kennung von unterwegs. Wer die
    Kennung kennt, kann damit den Proxy für die SmartDNS-Domains des Geräts nutzen; ohne den Schalter dürfen nur
    freigegebene Adressen und VPN-Geräte. Die IPv6 des Servers bekommt nur, wer auch über IPv6 fragt; sonst würde
    das Gerät über eine unbekannte IPv6-Adresse kommen. Abgewiesene Verbindungen stehen mit Grund auf der
    SmartDNS-Seite („Zuletzt abgewiesen“).
  - **Statistik → SmartDNS** (live, alle 5 Sekunden): was gerade über SmartDNS läuft – Tempo jetzt (↓/↑, davon
    ohne VPN) mit Verlauf der letzten 5 Minuten, Verkehr in 24 Stunden und gesamt (VPN und ohne VPN je ↑/↓), offene
    Verbindungen am Proxy, die zuletzt über den Proxy genutzten Domains und die Detailstatistik je Profil.
  - **SmartDNS in den Verkehrsgrafiken** (seit v0.35.0): Die Gesamtgrafik (Übersicht, Statistik → Verkehr, live und
    im Verlauf) zeigt SmartDNS als eigene grüne Reihe neben Download und Upload. Der VPN-Anteil wird dort aus dem
    Verkehr der Zugänge herausgerechnet, Geräte ohne VPN (Proxy) kommen dazu – gestapelt ergibt das den ganzen
    Verkehr. Die Kacheln „Heute“ und „Dieser Monat“ zählen den Proxy-Verkehr mit und zeigen „davon SmartDNS“.
    Der Verlauf liegt stundenweise in der Tabelle `smart_traffic` (aufgeräumt wie der übrige Verkehr). Die
    nft-Zähler werden vor jedem Neuladen der Firewall noch gelesen; nach einem Neustart setzt das erste Lesen nur den
    Ausgangsstand, damit nichts doppelt gezählt wird.
  - **Statistik je Profil** (Zeile auf jeder Profilkarte, Knopf „Statistik“; live, alle 5 Sekunden neu, solange die Seite offen ist): Anfragen und Geräte der letzten
    24 Stunden, Verkehr, zuletzt gegriffen; im Dialog der Verlauf der letzten 7 Tage (Anfragen oder Verkehr je
    Stunde), eine Wochenansicht „Wann wird es genutzt?“ (Wochentag × Stunde), Weiterleitungen im Vergleich, alle
    Domains des Profils mit Anfragen, Verkehr und Fehlern – auch solche, die noch nie gegriffen haben (Tippfehler?) –,
    die meistgefragten Namen und die aktivsten Geräte (mit Link zu „Was gilt?“). Gezählt werden A-Anfragen, die
    SmartDNS über eine Gruppe geleitet hat. Verkehr: VPN-Geräte (WireGuard, OpenVPN) über Zähler der Firewall je
    Weiterleitung (zu den Zielen bzw. Antworten von den Zieladressen), Geräte ohne VPN genau über den Proxy (↑/↓ getrennt, laufend alle 5 Sekunden); VLESS
    und Hysteria2 leiten selbst, dort zählen nur die Anfragen. Gespeichert in `smartstats.json` im Datenordner
    (7 Tage Verlauf), je Profil oder für alle zurücksetzbar.
- **Live** (DNS-Übersicht und Statistik → DNS): Anfragen je Sekunde der letzten 1–10 Minuten (beantwortet, Speicher, gesperrt),
  aktive Geräte, Antwortzeit und welcher DNS-Server bzw. Unbound wie oft geantwortet hat. Das Protokoll
  vermerkt den antwortenden Server je Anfrage; die Übersicht zeigt die Anteile je Zeitraum.
- VLESS, Hysteria2 und Proxy nutzen den Panel-DNS (noch) nicht.

- **Übersicht** (neu in v0.40.0): oben vier Kennzahlen mit kleinem Verlauf (Anfragen, gesperrt, Domains auf den
  Blocklisten, Antwortzeit; anklicken öffnet Protokoll, Listen bzw. Einstellungen), darunter Verlauf und Aufteilung der
  Antworten, aktivste Geräte, häufigste und am häufigsten gesperrte Domains (mit Sperren/Freigeben je Zeile), DNS-Server
  und Filterprofile. Alles Weitere folgt darunter und lässt sich mit „Anpassen“ verschieben oder ausblenden.
- **Filter pausieren:** setzt die Sperren aller Filterprofile für 5 Minuten bis 8 Stunden aus, danach schalten sie sich
  von selbst wieder ein (auch nach einem Neustart). Eigene Antworten, SmartDNS und die DoH-Sperre gelten weiter.
- **Unzuverlässige DNS-Server:** Antwortzeit und Ausfälle werden je Server und Weg (direkt bzw. je Ausgangsgruppe)
  gemessen. Wer dreimal in Folge oder bei etwa jeder dritten Anfrage ausfällt, pausiert 15 Sekunden bis 2 Minuten und wird
  solange nur als letzter gefragt. Nachgemessen wird mit Kopien echter Anfragen im Hintergrund. Bei „reihum“ setzen
  außerdem deutlich langsamere Server aus.

## Verkehrsanalyse (Deep Packet Inspection)

**Verkehrsanalyse** zeigt, wer welche Anwendung nutzt, wie viel dabei fließt und über welchen Ausgang es in welches Land
geht. Sie ist **ab Werk aus**. Einschalten: auf der Seite selbst oder unter Einstellungen → Allgemein → Verkehrsanalyse.
Beim Umschalten startet Xray einmal neu, VLESS-Verbindungen brechen dabei kurz ab.

- **Übersicht:** Flussbild *Nutzer → Anwendung → Weg → Land*, Verlauf je Kategorie und Ranglisten (Anwendungen, Geräte,
  Ziele, Kategorien, Länder, Wege, Protokolle). Fast alles lässt sich anklicken und wird dann zum Filter; Filter lassen
  sich kombinieren und gelten auf allen Unterseiten. Ist ein Nutzer gewählt, zeigt das Flussbild seine Geräte.
- **Geräte, Anwendungen, Ziele:** vollständige Tabellen mit Suche und Sortierung.
- **Verbindungen:** laufende Verbindungen mit Gerät, Anwendung, Ziel, Port, Weg, Land und Tempo (alle 3 Sekunden).
- **Zugeordnet:** Anteil des gezählten Verkehrs, den die Analyse erklären kann. Ausgenommene Nutzer senken ihn.

**So funktioniert es:** Das Panel liest nur den Anfang jeder Verbindung mit und erkennt daran Protokoll und Zielnamen
(TLS, QUIC, HTTP, SSH, BitTorrent, STUN, WireGuard). Fehlt der Name, hilft die Antwort des Panel-DNS an dieses Gerät.
Die Mengen kommen aus der Verbindungstabelle des Kernels (`conntrack`, `nf_conntrack_acct` schaltet das Panel ein).
Alles läuft auf dem Server; es wird nichts verschickt und nichts entschlüsselt.

**Datenschutz:** Gespeichert werden Mengen je Stunde, Gerät, Anwendung, Ziel (Domain), Land und Weg, nie Inhalte oder
vollständige Adressen. Das sind trotzdem personenbezogene Daten: Informiere deine Nutzer vorher. Einstellbar sind die
Aufbewahrung (Vorgabe 30 Tage), **Zielnamen speichern** (aus = nur Anwendung, Land und Weg) und **ausgenommene Nutzer**.
**Aufzeichnung löschen** entfernt alles oder nur die Daten des gerade gefilterten Nutzers.

**Grenzen:**

- **Hysteria2** meldet nur TCP-Verbindungen und keinen Weg („Weg unbekannt“); UDP und damit QUIC fehlt.
- **VLESS** ist je Nutzer unterscheidbar, nicht je Zugang. Mehrere VLESS-Zugänge eines Nutzers erscheinen zusammen.
- Bei verschlüsseltem Zielnamen (ECH) und fremdem DNS bleibt nur die Adresse.
- Die Zuordnung zu Anwendungen beruht auf einer eingebauten Domain-Liste (`panel/internal/dpi/apps.go`).

## IP-Listen

**Routing → IP-Listen**: Sperrlisten (diese Adressen nie) und Freigabelisten (nur diese Adressen), je Liste
für alle Dienste oder ausgewählte Server. Gibt es für einen Dienst eine Freigabeliste, kommen nur deren
Adressen hinein; Sperrlisten gelten zusätzlich. Dazu **Ziellisten** für Ziel-Regeln (siehe oben).

- **Online-Listen:** Jede Liste kann zusätzlich eine Adresse (http/https) haben, von der der Server
  regelmäßig eine Textdatei lädt (eine Adresse oder ein Netz pro Zeile, Kommentare mit `#` oder `;`) –
  z. B. Sperrlisten von FireHOL oder Spamhaus. Intervall: von Hand, stündlich bis wöchentlich. Bis
  300 000 Einträge; nicht lesbare Zeilen werden übersprungen und gezählt. Schlägt ein Abruf fehl oder
  ist die Antwort leer, bleibt der letzte Stand aktiv (neuer Versuch spätestens nach einer Stunde).
  Geladen wird nur von öffentlichen Adressen.
- **Durchsetzung:** eigene nftables-Tabelle `inet vpnpanel` (pro Liste ein Set – auch große Listen
  kosten pro Paket nur eine Suche), geprüft auf den Ports des Dienstes; bestehende Verbindungen
  gesperrter Adressen brechen sofort ab. VLESS teilt sich Port 443 mit Panel und Abo und regelt es
  deshalb in Xray. Webinterface und Abo-Links sind nie betroffen. Braucht das Paket `nftables`
  (installiert das Setup-Script; beim Update von 0.7 `vpn-setup.sh` erneut ausführen).

## Mein Konto und Anmeldungen

Ein Klick auf den eigenen Namen unten links öffnet **Mein Konto**: Benutzername und E-Mail ändern (beides
nur mit dem aktuellen Passwort), Passwort ändern (meldet alle anderen Sitzungen ab), Zwei-Faktor-Anmeldung,
angemeldete Sitzungen und das **Anmeldeprotokoll** – alle Anmeldeversuche mit Zeit, Benutzername, Adresse,
Gerät und Grund (Passwort falsch, unbekannter Name, 2FA-Code falsch, gesperrt), dazu die Zahl der
erfolgreichen und fehlgeschlagenen Anmeldungen der letzten 24 Stunden und 30 Tage. Aufbewahrt werden 90 Tage.
Bei fehlgeschlagenen Anmeldungen kann man die Adresse direkt sperren (Schloss neben der Adresse).

### Login-Sperre

Gesperrt wird immer nur die **Adresse**, nie der Benutzername – wer den Namen kennt, kann den Admin also
nicht aussperren. Vorgabe: 8 Fehlversuche (auch falsche 2FA-Codes) in 15 Minuten sperren die Adresse für
15 Minuten; kommt sie innerhalb eines Tages wieder in die Sperre, verdoppelt sich die Dauer (höchstens
24 Stunden). IPv4 zählt je Adresse, IPv6 je /64-Netz. Alles einstellbar unter **Einstellungen → Sicherheit →
Login-Sperre**, dazu eine Liste von Adressen/Netzen, die nie gesperrt werden (z. B. das eigene Zuhause oder
100.64.0.0/10 für Tailscale). Unter **Gesperrte Adressen** stehen die aktiven Sperren mit Grund und Ende;
dort lässt sich entsperren und eine Adresse oder ein Netz von Hand sperren (1 Stunde bis dauerhaft – die
eigene Adresse lehnt das Panel ab). Jede Sperre landet im Ereignisprotokoll und – falls eingerichtet – per Mail.

## Was gilt? (wirksame Einstellungen)

Viele Einstellungen lassen sich für alle, je Server, je Nutzer oder je Gerät setzen. **System → Was gilt?** zeigt,
was am Ende wirklich gilt und woher es kommt. Oben einen Nutzer, ein Gerät, einen Server, eine Ausgangsgruppe oder
ein Gerät ohne VPN suchen; das zweite Suchfeld filtert die angezeigten Einstellungen.

- **Gerät:** Routing in der wirksamen Reihenfolge (welche Ziele über welche Gruppe, aktiver Ausgang, Herkunft:
  Ziel-Regel mit Ebene, SmartDNS-Profil oder Proxy-Einstellung; „alles andere“ zuletzt), DNS (Filterprofil mit
  Ebene, Blocklisten, DoH-Sperre, Antwort bei Sperre, SmartDNS), Limits vom Nutzer bzw. Tarif, Zugriff (private
  Netze, erreichbare Netze, Netzfreigaben, IP-Listen des Servers) und die Einstellungen des Geräts.
- **Nutzer:** Status, Ablauf, Limits (eigene oder Tarif), alle Geräte mit ihrem Weg, Ziel-Regeln und DNS des Nutzers.
- **Server:** Zustand, Routing für Server und alle, DNS, IP-Listen, Netzfreigaben (WireGuard), Einstellungen.
- **Gruppe:** Zustand, Ausgänge in Reihenfolge, aktiver Ausgang, Datenlimit, und wer sie nutzt (Regeln, SmartDNS, Proxy-Server).
- **Gerät ohne VPN:** Adressen, Filterprofil, SmartDNS und Begrenzung über UDP.

Die Werte stammen aus denselben Daten, mit denen das Panel die Konfiguration erzeugt. Verknüpfte Einträge (Pfeil)
öffnen deren Übersicht, der Stift die Seite zum Ändern.

## Updates

**System → Updates** zeigt neue Versionen von Panel, Xray, Hysteria2 und den Debian-Paketen
(Sicherheitsupdates und vom Panel genutzte Pakete hervorgehoben); die Übersicht hat dazu ein Fenster und
„Braucht Aufmerksamkeit“ meldet Sicherheitsupdates. Eingespielt werden das Panel per Knopf (siehe „Version und
Updates“), Xray und Hysteria2 mit `bash vpn-setup.sh`, Debian-Pakete automatisch oder mit `apt full-upgrade` im Container.

**Automatisch einspielen** (seit v0.40.0): Aus, **Sicherheitsupdates** (Vorgabe) oder alle Debian-Updates, täglich ab einer
wählbaren Stunde (Vorgabe 4 Uhr, bis zu 20 Minuten später). Das macht Debians `unattended-upgrades`; das Panel schreibt
die Einstellung nach `/etc/apt/apt.conf.d/52vpnpanel` (sie ersetzt die Auswahl aus `50unattended-upgrades`) und zeigt den
letzten Lauf an. Ergebnis und Fehler stehen im Ereignisprotokoll, Fehler kommen wie andere auch als Mail.
Der Server startet nie von selbst neu, geänderte Konfigurationsdateien bleiben erhalten; Dienste wie nginx können beim
Update kurz neu starten. Läuft ein Dienst danach noch mit einer alten Bibliothek, nennt die Seite ihn samt Befehl.
Fehlt das Paket (Installation vor v0.40.0), installiert es der Knopf „Einrichten und einspielen“ oder `bash vpn-setup.sh`.
Im Docker-Image gibt es das nicht, dort kommen Pakete mit dem nächsten Image.

Geprüft wird alle 12 Stunden (Panel, Xray und Hysteria2 per GitHub, abschaltbar mit dem Schalter auf derselben
Seite); die Debian-Prüfung ist eine Simulation (`apt-get -s dist-upgrade`) und sieht, was
in den Paketlisten steht. Die Listen aktualisiert Debian meist selbst; sonst „Paketlisten aktualisieren“ oder
den Schalter für tägliches `apt-get update`. Das WireGuard-Kernelmodul liegt auf dem Proxmox-Host und lässt
sich aus dem Container nicht prüfen.

## Schnellsuche

**Strg+K** (Mac: ⌘K) oder „Suchen …“ in der Seitenleiste öffnet die Suche über Seiten, jede einzelne Einstellung
(z. B. „mailserver“, „2fa“, „cache“), Nutzer, Geräte, Server, Ausgänge, Gruppen und Tarife.
Pfeiltasten wählen, Enter öffnet.

## Benachrichtigungen per E-Mail

Unter **Einstellungen → E-Mail** den Mailserver eintragen (SMTP mit STARTTLS oder TLS,
Benutzer, Absender) und eine Testmail schicken. Das Passwort des Mailservers liegt nur in
`/etc/vpn/secrets.env` (`SMTP_PASSWORD`, Rechte 600) und wird nie angezeigt. Empfänger ist jeder
Administrator, der in „Mein Konto“ eine Adresse einträgt und Benachrichtigungen einschaltet.
Anlässe (einzeln wählbar): Ausgangsgruppe ohne Ausgang bzw. wieder da, Unbound (auch je Gruppe) antwortet
nicht bzw. wieder, DoH/DoT-Zertifikat läuft in weniger als 14 Tagen ab oder ließ sich nicht holen, neue
Panel-Version, Fehler im Ereignisprotokoll, Anmeldung nach Fehlversuchen gesperrt, jede erfolgreiche
Anmeldung (Vorgabe aus), Sicherung erstellt oder eingespielt. Ausfälle werden nach zwei Prüfungen in Folge
(etwa 2 Minuten) gemeldet, gleiche Meldungen höchstens alle 30 Minuten.

Die Testmail zeigt die Antwort des Mailservers mit Queue-ID und steht im Ereignisprotokoll. Ist sie
angenommen, kommt aber nicht an, liegt es an der Zustellung: Spam-Ordner prüfen und für die Absender-Domain
SPF, DKIM und einen DMARC-Eintrag setzen (z. B. TXT `_dmarc` = `v=DMARC1; p=none; adkim=r; aspf=r`).

## Alarme

**Einstellungen → Alarme**: eigene Regeln, die jede Minute geprüft und per E-Mail gemeldet werden –
unabhängig von den Anlässen unter „E-Mail“ (nur der Mailserver muss eingerichtet sein).

- **Arten:** CPU, Arbeitsspeicher, Speicherplatz (%), Durchsatz (Mbit/s), Fehler beim Anwenden,
  Sicherheitsupdates, Unbound, Ablauf des DoH/DoT-Zertifikats, Login-Sperren; je Ausgang Verbrauch in %
  vom Limit oder in GB, Limit erreicht, Ausgang gestört; je Gruppe Verbrauch in % vom Limit, Limit erreicht, Gruppe ohne Ausgang; je Nutzer Verbrauch
  in % vom Datenlimit und Limit erreicht. Für Ausgänge, Gruppen und Nutzer: alle oder ein bestimmter.
- **Dauer:** gemeldet wird erst, wenn die Bedingung so viele Minuten ohne Unterbrechung gilt (gegen Spitzen).
- **Melden:** einmal oder wiederholt (stündlich bis wöchentlich), solange der Alarm besteht; auf Wunsch
  mit **Entwarnung**, wenn er vorbei ist.
- **Empfänger:** eigene Adressen je Alarm oder – leer – alle Administratoren mit Benachrichtigungen.
  Testmail je Alarm über den Briefumschlag.
- Bestehende Alarme stehen oben auf der Seite und unter „Braucht Aufmerksamkeit“.
- Beim ersten Start legt das Panel einige Alarme an (Speicherplatz, Arbeitsspeicher, CPU, Ausgangs-Limits;
  „Ausgang gestört“ und „Sicherheitsupdates“ ausgeschaltet) – alle änderbar oder löschbar.

## Sicherung

**System → Sicherung → Sicherung herunterladen** lädt eine verschlüsselte Sicherung herunter (`.vpnbak`: AES-256-GCM, Schlüssel
per scrypt aus einem eigenen Passwort mit mindestens 12 Zeichen). Enthalten sind die Datenbank (als
konsistente Kopie im laufenden Betrieb), `secrets.env`, `panel.env`, Zertifikate und die übrigen Dateien
aus `/etc/vpn` – nicht enthalten sind neu ladbare Listen und Zwischenspeicher. DNS- und Anmeldeprotokoll
sind optional. Herunterladen und Einspielen verlangen das Panel-Passwort (und bei 2FA einen Code).

**Sicherung einspielen** steht daneben: Die Datei wird geprüft (Passwort, Prüfsummen, Datenbank-Version,
mindestens ein Administrator) und abgelegt; danach startet das Panel neu und tauscht die Dateien aus, bevor
es die Datenbank öffnet. Die bisherigen Dateien bleiben in `/etc/vpn/restore-bak-<zeit>/`. Anschließend mit
den Zugangsdaten aus der Sicherung anmelden. Auf der Kommandozeile:

```bash
VPNPANEL_BACKUP_PASSWORD='…' vpn backup create /root/panel.vpnbak [--ohne-protokolle]
vpn backup restore /root/panel.vpnbak && systemctl restart vpnpanel
```

Ohne `VPNPANEL_BACKUP_PASSWORD` fragt `vpn backup` das Passwort ab. Eine Sicherung einer neueren
Panel-Version lässt sich erst nach einem Update einspielen.

### Automatische externe Sicherung

**System → Sicherung → Ziel einrichten**: Das Panel überträgt einmal am Tag eine verschlüsselte Sicherung an einen
Speicher außerhalb des Servers – per **WebDAV** (Nextcloud, ownCloud, NAS) oder **SFTP** (jeder Server mit SSH).

- Verschlüsselt wird vor dem Versand mit einem eigenen Passwort (mindestens 12 Zeichen). **Dieses Passwort getrennt vom
  Server aufbewahren** – ohne es lässt sich die Datei nicht einspielen. DNS- und Anmeldeprotokoll sind nicht enthalten.
- **WebDAV** braucht https (http nur im eigenen Netz). Bei Nextcloud ein App-Passwort benutzen.
- **SFTP:** Anmeldung mit Passwort oder einem Schlüssel, den das Panel erzeugt. Beim ersten Verbinden zeigt es den
  Fingerabdruck des Servers; erst nach der Bestätigung werden Zugangsdaten übertragen. Ändert sich der Schlüssel des
  Servers, bricht die Übertragung ab.
- Die letzten 14 Sicherungen bleiben (einstellbar 1 bis 365), fremde Dateien im Ordner bleiben unberührt.
- Schlägt es fehl, versucht das Panel es stündlich erneut und meldet es unter „Braucht Aufmerksamkeit“.
- **Dateien am Ziel** zeigt die vorhandenen Sicherungen und lädt sie herunter. Ziel ändern und Herunterladen verlangen
  das Panel-Passwort (und bei 2FA einen Code). Zugangsdaten liegen nur in `/etc/vpn/secrets.env`.

### Wiederherstellungspunkte (seit v0.36.0)

Auf derselben Seite legt das Panel Sicherungen selbst auf dem Server ab (`/etc/vpn/backups/`):

- **täglich** (abschaltbar, die letzten 7 bleiben – einstellbar 1 bis 90; der erste wenige Minuten nach dem Start),
- **vor jedem Update** aus dem Panel und **vor jeder Wiederherstellung** (je die letzten 5),
- **von Hand** mit Notiz – diese löscht das Panel nie selbst.

Inhalt wie bei „Sicherung herunterladen“, aber ohne DNS- und Anmeldeprotokoll. Verschlüsselt sind die Punkte mit
einem Schlüssel dieser Installation (`/etc/vpn/backup.key`, wird nie mitgesichert). **Herunterladen** verschlüsselt
mit einem eigenen Passwort neu, damit sich die Datei auch auf einem anderen Server einspielen lässt.
**Einspielen** sichert den aktuellen Stand vorher als eigenen Punkt und startet das Panel neu; Herunterladen und
Einspielen verlangen das Panel-Passwort (und bei 2FA einen Code). Auch beim Einspielen einer hochgeladenen
Sicherung entsteht vorher ein Punkt. Von den Ordnern `restore-bak-*` bleiben die letzten drei.

## Portweiterleitungen prüfen

**System → Zustand → Portweiterleitungen auf dem Host → Prüfen** testet jeden Port der aktiven Server
von außen, ohne fremden Prüfdienst: Das Panel spricht die eigene öffentliche Adresse (aus der Server-Adresse)
über einen verbundenen **Ausgang** an. Die Pakete kommen so wie von einem fremden Gerät aus dem Internet und
laufen über die Weiterleitung auf dem Host. Eine vorübergehende nft-Tabelle `vpnpanel_portcheck` zählt nur
mit (verändert keinen Verkehr) und wird danach entfernt.

- **erreichbar** – TCP: Verbindung angenommen; UDP: das Prüfpaket kam im Container an (WireGuard und
  Hysteria2 antworten auf fremde Pakete absichtlich nicht).
- **kein Dienst** – die Pakete kommen an, aber kein Dienst nimmt an.
- **kommt nicht an** – Weiterleitung auf dem Host fehlt oder eine Firewall blockiert.

Voraussetzung ist mindestens ein verbundener Ausgang. IPv6 lässt sich so nicht prüfen (Ausgänge nur IPv4),
bei Portbereichen (Port-Hopping) wird der erste Port geprüft.

## Version und Updates

Die Seitenleiste und die Übersicht zeigen die Version. Das Panel fragt alle 12 Stunden bei GitHub nach
dem neuesten Release (ohne Daten mitzuschicken) und zeigt ein verfügbares Update an; abschaltbar in den
Einstellungen.

**Update aus dem Panel** (seit v0.36.0, **System → Updates → Panel aktualisieren**, mit Panel-Passwort und ggf. 2FA):

1. Das Panel lädt `vpnpanel-linux-<arch>` des neuesten Releases nach `/usr/local/bin/.vpnpanel.new` und prüft es
   gegen die SHA-256-Prüfsumme, die GitHub zur Release-Datei angibt; danach muss `.vpnpanel.new version` die
   erwartete Version melden.
2. Es legt einen Wiederherstellungspunkt an und hebt das laufende Programm als `/usr/local/bin/vpnpanel.prev` auf.
3. Ein Wächter (`systemd-run --unit=vpnpanel-update`, außerhalb des Dienstes, mit dem **alten** Programm) tauscht
   das Programm aus und startet `vpnpanel` neu.
4. Meldet sich die neue Version nicht innerhalb von 2 Minuten oder startet der Dienst in den 20 Sekunden danach
   neu (Absturz), setzt der Wächter das alte Programm und den Wiederherstellungspunkt zurück und startet erneut.
   Ablauf und Ergebnis stehen auf der Karte und im Ereignisprotokoll (Benachrichtigung „Update“).

Nach einem erfolgreichen Update gibt es „Zurück zu <vorherige Version>“ (Programm und Daten wie vor dem Update,
der aktuelle Stand wird vorher gesichert). Der Zustand liegt in `/etc/vpn/update.json`.
`vpn-setup.sh` führt das Panel nicht aus (Pakete, Xray, Hysteria2, systemd-Einheiten): Ändert ein Release auch
das Script, zeigt die Karte das an – dann wie bisher Programm und Script kopieren und `bash vpn-setup.sh`.
Aus dem Panel aktualisieren lässt sich erst **ab** der Version mit dieser Funktion; das Update darauf läuft noch
von Hand.
Im **Docker-Container** ist der Knopf aus – dort kommt das Update als neues Image (siehe [Docker](#docker-seit-v0370)).

## Abo (Hiddify, v2rayN, NekoBox)

Das Abo eines Nutzers enthält alle aktiven Zugänge: VLESS (ein Eintrag je Tarnziel), Hysteria2 und
WireGuard-Geräte vom Typ „Handy / Laptop“ als `wireguard://`-Link. Einträge heißen „Server - Gerät“.
v2RayTun liest keine `wireguard://`-Links; erkennt das Panel die App (User-Agent `v2raytun`), steht
WireGuard dort als einzeilige Xray-JSON-Konfiguration im Abo.
Denselben WireGuard-Zugang nicht gleichzeitig in zwei Apps (oder App + WireGuard-App) nutzen.

**sing-box-App:** Die offizielle sing-box-App liest keine Link-Listen. `<Abo-Link>?format=singbox` liefert
stattdessen ein fertiges Profil (Hysteria2 mit eingebettetem Zertifikat, WireGuard „Handy / Laptop“ mit
vollem Tunnel, automatische Serverwahl). Den passenden QR-Code (`sing-box://import-remote-profile?…`)
zeigt die Nutzerseite.

**VLESS und sing-box/Hiddify:** Xray ab v26.9.9 nimmt bei Reality nur noch Client Hellos mit
`X25519MLKEM768` an; sing-box (und damit Hiddify) wird abgelehnt (`reality verification failed`).
VLESS deshalb mit Xray-basierten Apps nutzen (v2RayTun, v2rayNG).

Die Anmeldung läuft über das Panel (interner Endpunkt `127.0.0.1:8479`). So werden gesperrte
Nutzer sofort abgewiesen, und gedrosselte Nutzer werden über ihre Client-Adresse begrenzt.

## Entwicklung

- `panel/` – Go-Backend (`internal/…`) und Svelte-Oberfläche (`panel/web`)
- Bauen: `bash panel/build.sh` → `panel/dist/vpnpanel-linux-amd64`
- Lokal testen (Trockenlauf mit Demo-Daten): `go run . serve -dev -demo -data devdata`
- Code-Karte (welche Datei wofür): [`panel/ARCHITEKTUR.md`](panel/ARCHITEKTUR.md)
- Docker: `docker/` (Dockerfile, Start-Script, Compose-Beispiel); `.github/workflows/docker.yml` baut das Image
  bei jedem Release und veröffentlicht es unter `ghcr.io/syncip/vpn-setup`
- GitHub Actions (`.github/workflows/ci.yml`) prüft jeden Push: svelte-check, Build und `npm audit` der
  Oberfläche; `go vet`, Tests mit Race-Detektor und `govulncheck`; die Labortests (Netzwerk-Namespaces,
  WireGuard, nftables) laufen als root in einem eigenen Schritt, vorerst ohne den Lauf scheitern zu lassen.
