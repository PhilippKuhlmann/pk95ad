# PK95 AD

Ein Active-Directory-Domänencontroller (Samba 4.22) für Heimnetz und kleine Firmen: Windows-Rechner treten der
Domäne bei, Benutzer melden sich zentral an, Gruppenrichtlinien verteilen Einstellungen, Laufwerke, Drucker und
Verknüpfungen.

Teil von PK95 – läuft eigenständig oder unter [PK95 Core](https://github.com/PhilippKuhlmann/pk95core). Mehr auf [pk95.de](https://pk95.de/produkte/ad/). Online ausprobieren: [Demo](https://ad.demo.pk95.de/) mit Beispieldaten, sie setzt sich jede volle Stunde zurück.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/users-dark.png">
  <img alt="PK95 AD: Benutzer der Domäne in PK95 Core" src="docs/screenshots/users-light.png">
</picture>

## Funktionen

- Eigene Windows-Domäne in wenigen Minuten: ein Assistent richtet Realm, Domänencontroller und Administrator ein.
- Benutzer anlegen, sperren, entsperren, Kennwörter setzen (auch „muss beim nächsten Anmelden ändern“), Ablaufdatum,
  Basisordner und Anmeldeskript.
- Gruppen (Sicherheit und Verteiler, global, lokal, universell) mit verschachtelten Mitgliedern; integrierte Gruppen
  sind geschützt.
- Organisationseinheiten als Baum, Objekte verschieben, Computer der Domäne verwalten.
- Gruppenrichtlinien wie in der Windows-GPMC: Bildschirmsperre, Firewall, Defender, Remotedesktop, Windows Update,
  Energie, Edge, OneDrive und mehr – dazu Netzlaufwerke, Drucker, Verknüpfungen und lokale Gruppen, gezielt für
  einzelne Sicherheitsgruppen.
- DNS der AD-Zone pflegen, Kennwortrichtlinie und Kontosperre einstellen, Datenbankprüfung auf Knopfdruck.
- Zeit für die Domänenmitglieder (signiertes NTP) mit Warnung, wenn die Uhr des Hosts abweicht.
- Läuft im unprivilegierten Proxmox-LXC; Benachrichtigungen bei Kontosperren und Ausfällen über PK95 Core.

## Screenshots

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/gpo-dark.png">
  <img alt="PK95 AD: Gruppenrichtlinien mit Verknüpfungen" src="docs/screenshots/gpo-light.png">
</picture>

Gruppenrichtlinien mit ihren Verknüpfungen (Domäne oder Organisationseinheit) und Einstellungen.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/groups-dark.png">
  <img alt="PK95 AD: Gruppen der Domäne" src="docs/screenshots/groups-light.png">
</picture>

Gruppen der Domäne mit Typ, Bereich und Mitgliederzahl; integrierte Gruppen sind markiert.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/domain-dark.png">
  <img alt="PK95 AD: Domäne mit Diensten und Uhrzeit" src="docs/screenshots/domain-light.png">
</picture>

Die Domäne auf einen Blick: Domänencontroller, Dienste, Uhrzeit und Abgleich mit den Zeitservern.

## Demo

Zum Ausprobieren ohne eigene Domäne: Mit `PK95_DEMO=1` zeigt PK95 AD die Beispieldomäne der Muster GmbH
(dieselben Daten wie die Demo von PK95 Core), ohne Samba und ohne Volumes.

```bash
docker run --rm -p 8389:8389 -e PK95_DEMO=1 ghcr.io/philippkuhlmann/pk95-ad:1.12.0
```

Dann <http://localhost:8389> öffnen und mit Benutzer `demo`, Passwort `pk95-demo-2026` anmelden (die
Anmeldeseite zeigt beides, jede Seite trägt den Hinweis „Demo“).

- **Nichts ist echt:** Samba und chrony starten nicht, es gibt keinen Domänenbeitritt, keine DNS- oder NTP-Abfrage,
  keine Meldung an Core und keine Verbindung nach außen. Die Daten liegen im Speicher und in einem temporären
  Verzeichnis, nie in den Volumes; das Host-Netz ist nicht nötig.
- **Nur lesen** (ab 1.9.0): Alle Seiten, Filter, Suchen und Dialoge lassen sich öffnen und ausfüllen, auch der
  Editor für Gruppenrichtlinien. Speichern, Anlegen, Löschen und Hochladen beantwortet die Demo mit „In der Demo
  nicht möglich.“, ebenso Kennwörter, Passkeys und den Offline-Beitritt. Schreibend gehen nur An- und Abmelden. Die
  Sperre nach Fehlversuchen beim Anmelden bleibt aktiv.
- Die `PK95_UI_*`-Zugangsdaten gelten in der Demo nicht; die API mit Bearer-Token nur mit `PK95AD_TOKEN`. Unter
  PK95 Core (`PK95_CORE_MODE=1`) wird `PK95_DEMO` ignoriert.

Alle Routen und was die Demo mit ihnen macht: [docs/design.md → Demo mode](docs/design.md#demo-mode).

## Installation über PK95 Core (empfohlen)

1. PK95 Core installieren: ein Befehl auf dem Proxmox-Host, siehe
   [PK95 Core → Installation](https://github.com/PhilippKuhlmann/pk95core#installation).
2. In Core links auf **Apps** gehen, unter **Verfügbar** bei „PK95 AD“ auf **Installieren** klicken.
   Für die DNS-Namen der Domäne sollte auch **PK95 DNS** installiert sein (es beantwortet Port 53 im LXC).
3. Links unter **PK95 AD → Domäne** erscheint der Assistent **Domäne einrichten**:
   - **Domäne (Realm)**: z. B. `ad.muster.example` – eine Subdomain einer eigenen Domain, nicht `.local`.
   - **NetBIOS-Name**: kurzer Domänenname, z. B. `MUSTER`.
   - **Name des Domänencontrollers**: z. B. `dc1`.
   - **IP-Adresse des DC**: eine der festen Adressen des LXC (Core schlägt sie vor); unter ihr erreichen die
     Windows-Rechner den DC.
   - **DNS-Weiterleitung für alles außerhalb der AD**: Standard `127.0.0.1` (PK95 DNS im selben LXC).
   - **Kennwort für Administrator**: das Kennwort des Domänen-Administrators (mindestens 8 Zeichen, drei von vier
     Zeichenarten). PK95 AD speichert es nirgends; du brauchst es für den Domänenbeitritt der Rechner und für die
     Windows-Verwaltungstools. Gut aufbewahren.

   Mit **Domäne einrichten** startet die Einrichtung (etwa eine Minute).
4. Danach zeigt dieselbe Seite **Weiterleitung in PK95 DNS**: auf **In PK95 DNS eintragen** klicken. Erst dann finden
   die Rechner, die PK95 DNS als DNS-Server nutzen, den Domänencontroller.
5. Optional unter **Domäne → Zeitserver (Referenz)** eigene NTP-Server eintragen oder **PK95 Time übernehmen**.

Windows-Rechner treten dann normal bei (Einstellungen → Konto → Auf Arbeit oder Schule zugreifen, oder
`Add-Computer`), mit PK95 DNS als DNS-Server und dem Konto `Administrator`.

Core zieht das Image, startet den Container im Core-LXC, spricht über die API mit ihm und zeigt die Seiten
**Domäne**, **Benutzer**, **Gruppen**, **Computer**, **Organisationseinheiten**, **Gruppenrichtlinien**, **DNS** und
**Anmeldeskripte** in der Seitenleiste. Updates laufen unter **Apps** oder automatisch nach der Update-Richtlinie;
Core sichert die Volumes und stoppt Samba dafür kurz. PK95 AD braucht das Host-Netz des LXC: Ein Domänencontroller
muss auf seiner echten Adresse mit den Standard-Ports erreichbar sein (Liste unten). Port 53 bleibt bei PK95 DNS;
Samba-DNS läuft auf Port 5300, PK95 DNS leitet die AD-Zone dorthin weiter.

## Eigenständig installieren (ohne Core)

Ohne Core richtest du die Domäne über die JSON-API ein ([docs/api.md](docs/api.md)) und verwaltest sie danach über
die API, mit den Windows-Verwaltungstools (RSAT: „Active Directory-Benutzer und -Computer“,
Gruppenrichtlinienverwaltung, DNS) von einem Domänenrechner aus oder mit `samba-tool` im Container. Mit einem
Passwort für die Oberfläche bringt PK95 AD dieselben Seiten wie in Core selbst mit, siehe
[Eigenständig mit Oberfläche](#eigenständig-mit-oberfläche).

**Voraussetzungen**

- Linux mit Docker (auch ein unprivilegierter Proxmox-LXC mit Docker/nesting), `network_mode: host`.
- Eine feste IPv4-Adresse des Hosts für den Domänencontroller.
- Ein Dateisystem mit `user.*`-xattrs und POSIX-ACLs unter den Docker-Volumes (ext4, ZFS mit `acltype=posixacl`).
- Freie Ports auf der DC-Adresse: 88 (tcp/udp), 123/udp, 135, 137–138/udp, 139, 389 (tcp/udp), 445, 464 (tcp/udp),
  636, 3268, 3269, 49152–49200 sowie DNS (53 oder 5300, siehe unten) und die API auf 8389. Kein anderes Samba,
  Kerberos oder LDAP auf dem Host.

**DNS** – Windows-Rechner müssen die AD-Zone über DNS finden. Zwei Wege:

- Nichts anderes nutzt Port 53 auf dem Host: `PK95AD_DNS_PORT: "53"` setzen und den Rechnern die DC-Adresse als
  DNS-Server geben. Dann darf die DNS-Weiterleitung **nicht** `127.0.0.1` sein (das wäre Samba selbst), sondern z. B.
  der Router.
- Es läuft schon ein DNS-Server auf Port 53: Samba bleibt auf 5300 (Standard), und dein DNS-Server leitet die
  Domäne (`ad.muster.example`, deckt `_msdcs.ad.muster.example` mit ab) an `<DC-Adresse>:5300` weiter.

**compose.yaml**

```yaml
services:
  ad:
    image: ghcr.io/philippkuhlmann/pk95-ad:1.5.1
    container_name: pk95-ad
    restart: unless-stopped
    network_mode: host
    environment:
      PK95AD_TOKEN: "bitte-durch-mindestens-32-zufaellige-zeichen-ersetzen"   # z. B. openssl rand -hex 24
      PK95AD_DNS_PORT: "53"        # oder "5300" (Standard) mit Weiterleitung im eigenen DNS-Server
      TZ: Europe/Berlin
    volumes:
      - ad_samba:/var/lib/samba    # Domänendatenbank und SYSVOL
      - ad_config:/etc/samba       # smb.conf (wird bei jedem Start neu geschrieben)
      - ad_data:/var/lib/pk95ad    # Einstellungen der App
volumes:
  ad_samba:
  ad_config:
  ad_data:
```

**Erster Start** – `docker compose up -d`, dann die Domäne über die API einrichten. Jede Anfrage braucht den
Token aus `PK95AD_TOKEN` (mindestens 32 Zeichen; ohne Token antwortet nur `/core/health`):

```bash
TOKEN=bitte-durch-mindestens-32-zufaellige-zeichen-ersetzen
curl -s -H "Authorization: Bearer $TOKEN" http://192.0.2.10:8389/api/setup   # Vorschläge, u. a. host_ips
curl -s -X POST http://192.0.2.10:8389/api/setup \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"realm": "ad.muster.example", "netbios_domain": "MUSTER", "hostname": "dc1",
       "host_ip": "192.0.2.10", "dns_forwarder": "192.0.2.1", "admin_password": "…"}'
curl -s -H "Authorization: Bearer $TOKEN" http://192.0.2.10:8389/api/setup   # bis "state": "ready"
```

`host_ip` muss eine der unter `host_ips` vorgeschlagenen Adressen sein. Danach verwaltest du die Domäne über die
Endpunkte in [docs/api.md](docs/api.md) (Benutzer, Gruppen, Gruppenrichtlinien, DNS …) oder mit RSAT bzw.
`docker exec pk95-ad samba-tool …` (bei Gruppenrichtlinien mit `-H ldap://127.0.0.1`).

**Daten, Update, Sicherung**

- Alle Daten liegen in den drei Volumes; der Container selbst ist austauschbar.
- Update: `docker compose pull && docker compose up -d`.
- Sicherung: `docker compose stop`, die drei Volumes sichern (z. B. mit
  `docker run --rm -v ad_samba:/v -v "$PWD":/b debian tar czf /b/ad_samba.tgz -C /v .`, ebenso `ad_config` und
  `ad_data`), dann `docker compose start`. Nur bei gestopptem Container ist die Datenbank sicher konsistent.

## Eigenständig mit Oberfläche

Ohne Core kann PK95 AD seine Seiten selbst zeigen, im Design von PK95 Core: Domäne mit Einrichtungsassistent,
Benutzer, Gruppen, Computer, Organisationseinheiten, Gruppenrichtlinien (mit Netzlaufwerken, Druckern,
Verknüpfungen und lokalen Gruppen), DNS und Anmeldeskripte. Die Oberfläche ist nur aktiv, wenn
`PK95_UI_PASSWORD` oder `PK95_UI_PASSWORD_HASH` gesetzt ist; sonst bleibt alles wie oben (nur die API). Sie läuft
auf demselben Port wie die API (8389), Anmeldung mit `PK95_UI_USER` (Standard `admin`) und dem Passwort, oder mit
einem Passkey, sobald `PK95_UI_URL` die HTTPS-Adresse der Oberfläche nennt (siehe
[Passkeys und „Angemeldet bleiben“](#passkeys-und-angemeldet-bleiben)).

> Die Oberfläche gibt es seit 1.6.0, Passkeys und „Angemeldet bleiben“ ab 1.7.0; `1.7.0` in den Beispielen steht
> für dieses Release. Bis dahin enthält nur das Image `:main` die Passkeys.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/ui-users-dark.png">
  <img alt="PK95 AD eigenständig: Benutzer der Domäne in der eigenen Oberfläche" src="docs/screenshots/ui-users-light.png">
</picture>

Benutzer der Domäne in der eigenen Oberfläche: dieselbe Seite wie in PK95 Core.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/ui-gpo-dark.png">
  <img alt="PK95 AD eigenständig: Einstellungen einer Gruppenrichtlinie mit Netzlaufwerken und Druckern" src="docs/screenshots/ui-gpo-light.png">
</picture>

Einstellungen einer Gruppenrichtlinie: Katalog nach Computer und Benutzer, dazu Netzlaufwerke, Drucker,
Verknüpfungen und lokale Gruppen.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/ui-domain-dark.png">
  <img alt="PK95 AD eigenständig: Domäne mit Diensten, Uhrzeit und Zeitservern" src="docs/screenshots/ui-domain-light.png">
</picture>

Die Domäne mit Diensten, Uhrzeit und Zeitservern; vor der Einrichtung steht hier der Assistent.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/ui-login-dark.png">
  <img alt="PK95 AD eigenständig: Anmeldung" src="docs/screenshots/ui-login-light.png">
</picture>

Die Anmeldung der Oberfläche: Passwort mit „Angemeldet bleiben“, mit `PK95_UI_URL` darunter „Mit Passkey
anmelden“. Hier im Demo-Modus, der die Zugangsdaten zeigt; die Bilder oben stammen ebenfalls aus der [Demo](#demo).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/ui-account-dark.png">
  <img alt="PK95 AD eigenständig: Passkeys des Benutzers der Oberfläche" src="docs/screenshots/ui-account-light.png">
</picture>

Die Passkeys im Benutzermenü unter **Passkeys**: anlegen, mit Anbieter, Anlage und letzter Nutzung, entfernen.

**docker run**

```bash
docker run -d --name pk95-ad --restart unless-stopped --network host \
  -e PK95_UI_USER=admin \
  -e PK95_UI_PASSWORD='bitte-ein-langes-passwort-waehlen' \
  -e PK95_UI_URL=https://ad.example.com \
  -e PK95AD_TOKEN=bitte-durch-mindestens-32-zufaellige-zeichen-ersetzen \
  -e TZ=Europe/Berlin \
  -v ad_samba:/var/lib/samba -v ad_config:/etc/samba -v ad_data:/var/lib/pk95ad \
  ghcr.io/philippkuhlmann/pk95-ad:1.7.0
```

Danach `https://ad.example.com/` (über den Reverse-Proxy, siehe unten) oder `http://192.0.2.10:8389/` öffnen (die
Adresse des Hosts; dort ohne Passkeys), anmelden und unter **Domäne** den Assistenten **Domäne einrichten**
ausfüllen (Felder wie oben unter „Installation über PK95 Core“). `PK95_UI_URL` ist optional: ohne sie gibt es nur
die Anmeldung mit Passwort.

**compose.yaml**

```yaml
services:
  ad:
    image: ghcr.io/philippkuhlmann/pk95-ad:1.7.0
    container_name: pk95-ad
    restart: unless-stopped
    network_mode: host
    environment:
      PK95_UI_USER: admin
      PK95_UI_URL: "https://ad.example.com"   # HTTPS-Adresse der Oberfläche: schaltet Passkeys ein (optional)
      # entweder das Passwort im Klartext …
      PK95_UI_PASSWORD: "bitte-ein-langes-passwort-waehlen"
      # … oder als bcrypt-Hash (dann PK95_UI_PASSWORD weglassen; $ in compose als $$ schreiben):
      # PK95_UI_PASSWORD_HASH: "$$2b$$12$$…"
      # PK95_UI_SECURE_COOKIE: "1"   # Cookie nur über HTTPS (hinter einem Reverse-Proxy mit TLS)
      PK95AD_TOKEN: "bitte-durch-mindestens-32-zufaellige-zeichen-ersetzen"   # optional: die API für Skripte
      PK95AD_DNS_PORT: "53"        # oder "5300" (Standard) mit Weiterleitung im eigenen DNS-Server
      TZ: Europe/Berlin
    volumes:
      - ad_samba:/var/lib/samba
      - ad_config:/etc/samba
      - ad_data:/var/lib/pk95ad
volumes:
  ad_samba:
  ad_config:
  ad_data:
```

Einen bcrypt-Hash erzeugt z. B. `htpasswd -nbBC 12 admin 'passwort' | cut -d: -f2` (Paket `apache2-utils`) oder
`python3 -c 'import bcrypt; print(bcrypt.hashpw(b"passwort", bcrypt.gensalt()).decode())'`.

### Passkeys und „Angemeldet bleiben“

**Passkeys** (Fingerabdruck, Gesicht oder Geräte-PIN statt Passwort) gehören zu genau einer HTTPS-Adresse. Die
Oberfläche selbst spricht nur HTTP auf Port 8389; für Passkeys gehört deshalb ein Reverse-Proxy mit TLS davor, und
`PK95_UI_URL` nennt dessen Adresse, z. B. `https://ad.example.com`. Ein Beispiel mit Caddy (holt das Zertifikat selbst
und setzt `X-Forwarded-Proto`):

```
ad.example.com {
    reverse_proxy 192.0.2.10:8389
}
```

- Ohne `PK95_UI_URL`, mit einer `http://`-Adresse oder mit einer IP-Adresse gibt es keine Passkeys: Die Anmeldeseite
  zeigt dann keinen Passkey-Knopf, die Seite **Passkeys** sagt, warum. Die Anmeldung mit Passwort bleibt immer.
- Anlegen: anmelden, im Benutzermenü **Passkeys** öffnen, einen Namen vergeben (z. B. „MacBook“), **Passkey
  hinzufügen**. Anlegen und Entfernen fragen nach dem Passwort, wenn die letzte Eingabe länger als 15 Minuten her ist
  (eine Anmeldung per Passkey zählt dafür nicht).
- Anmelden: **Mit Passkey anmelden** unter dem Formular. Fehlversuche zählen wie falsche Passwörter.
- Die Passkeys liegen im Volume `ad_data` (`/var/lib/pk95ad/ui-passkeys.json`, nur für root lesbar): öffentliche
  Schlüssel, Zähler, Namen, keine Geheimnisse. Wer `PK95_UI_URL` auf eine andere Domain ändert, muss die Passkeys
  neu anlegen.

**„Angemeldet bleiben“** beim Anmelden (mit Passwort oder Passkey) hält die Sitzung 30 Tage, auch über das Schließen
des Browsers und Neustarts oder Updates des Containers hinaus. PK95 AD merkt sich dafür in `ad_data`
(`/var/lib/pk95ad/ui-sessions.json`, nur für root lesbar) nur einen Hash des Sitzungs-Cookies, nie das Cookie selbst.
Ändern sich `PK95_UI_USER`, `PK95_UI_PASSWORD` oder `PK95_UI_PASSWORD_HASH`, sind diese Sitzungen beim nächsten
Start abgemeldet; Abmelden beendet sie sofort. Ohne den Haken endet die Sitzung mit dem Browser, nach 12 Stunden
ohne Aktivität, spätestens nach 24 Stunden und bei einem Neustart des Containers.

Gut zu wissen:

- Die Oberfläche spricht unverschlüsselt HTTP. Außerhalb eines vertrauenswürdigen Netzes gehört ein Reverse-Proxy
  mit TLS davor (für Passkeys ohnehin); er sollte `X-Forwarded-Proto: https` setzen, dann bekommt das
  Sitzungs-Cookie `Secure` (oder `PK95_UI_SECURE_COOKIE=1`).
- Nach fünf falschen Anmeldungen (Passwort, Passkey oder Passwortabfrage unter **Passkeys**) von einer Adresse
  innerhalb von 15 Minuten wartet die Anmeldung, bis die 15 Minuten um sind. Hinter einem Reverse-Proxy gehört
  dessen Adresse in `PK95_TRUSTED_PROXIES`, sonst sperren die Fehlversuche eines Besuchers alle.
- Kennwörter (Administrator, Benutzer) gehen nur vom Browser zu PK95 AD, nie zurück; die Felder sind nie vorbelegt.
  Den Offline-Beitritt für Mitgliedsserver (`POST /api/computers/odj`) gibt es nur über die API mit Token.
- Was Core zusätzlich zeigt, weil es andere Apps braucht, fehlt hier: die Weiterleitung in PK95 DNS eintragen,
  „PK95 Time übernehmen“ und „Als Netzlaufwerk verteilen“ aus PK95 File. Die bedingte Weiterleitung der Domäne
  richtest du im eigenen DNS-Server ein (siehe oben unter **DNS**).

## Konfiguration

| Variable | Standard | Bedeutung |
|---|---|---|
| `PK95AD_TOKEN` | – | Bearer-Token der API im eigenständigen Betrieb (mindestens 32 Zeichen) |
| `PK95_UI_PASSWORD` | – | Passwort der Oberfläche; schaltet sie ein (ab 1.6.0) |
| `PK95_UI_PASSWORD_HASH` | – | stattdessen das Passwort als bcrypt-Hash (`$2b$…`); hat Vorrang vor `PK95_UI_PASSWORD` |
| `PK95_UI_USER` | `admin` | Benutzername der Oberfläche |
| `PK95_UI_URL` | – | HTTPS-Adresse der Oberfläche hinter dem Reverse-Proxy, z. B. `https://ad.example.com`; schaltet Passkeys ein (ab 1.7.0) |
| `PK95_UI_SECURE_COOKIE` | `0` | `1`: Sitzungs-Cookie immer mit `Secure` (nur über HTTPS) |
| `PK95_TRUSTED_PROXIES` | – | Reverse-Proxys vor der Oberfläche, deren `X-Forwarded-For` als Besucheradresse gilt (Sperre nach Fehlversuchen, Protokoll): IPs oder CIDRs mit Komma, z. B. `192.0.2.10` (ab 1.10.0). Ohne Angabe zählt die Adresse des Proxys für alle Besucher |
| `PK95AD_LISTEN` | `0.0.0.0:8389` | Adresse und Port der API |
| `PK95AD_DNS_PORT` | `5300` | Port von Samba-DNS |
| `PK95AD_RPC_PORTS` | `49152-49200` | Bereich der dynamischen RPC-Ports |
| `PK95AD_NTP` | `1` | `0` schaltet den Zeitdienst (chrony) ab |
| `PK95AD_DATA_DIR` | `/var/lib/pk95ad` | Daten der App |
| `PK95AD_SAMBA_DIR` | `/var/lib/samba` | Samba-Daten (Volume) |
| `TZ` | – | Zeitzone, z. B. für die tägliche Datenbankprüfung um 03:30 |
| `PK95_DEMO` | `0` | `1`: Demo mit Beispieldaten, ohne Samba (siehe [Demo](#demo); ab 1.8.0, unter Core ignoriert) |
| `PK95_CORE_MODE`, `PK95_CORE_URL`, `PK95_CORE_TOKEN` | – | setzt PK95 Core; im eigenständigen Betrieb weglassen |

## Gut zu wissen

- **Zeit:** chrony liefert den Domänenmitgliedern signiertes NTP (Port 123/udp) und stellt die Uhr nie – im LXC
  gehört sie dem Host. Es lauscht nur auf der Adresse des DC und auf `::1`, nie auf allen Adressen; so kann eine
  eigene NTP-App wie PK95 Time im selben LXC Port 123 auf ihrer eigenen Adresse nutzen. Den Kommando-Port 323
  öffnet chrony nicht (`cmdport 0`), `chronyc` spricht über den Unix-Socket im Container. Ist Port 123 belegt,
  läuft Samba trotzdem; Core zeigt dann „NTP nicht verfügbar“.
- **DNS-Updates der Clients:** Windows-Rechner schicken ihre dynamischen DNS-Updates an Port 53, also an PK95 DNS,
  das `UPDATE` nicht weiterleitet. Ihre A-/PTR-Einträge registrieren sich deshalb nicht selbst. Für die Anmeldung
  ist das unkritisch; braucht man Einträge, legt man sie unter **DNS** an (`/api/dns/…`).
- **Mitgliedsserver** wie PK95 File treten per Offline-Beitritt bei (`POST /api/computers/odj`), ohne
  Administrator-Kennwort.
- **Einstellungen weg, Domäne noch da:** Fehlt `settings.json` im Datenverzeichnis oder ist sie beschädigt,
  während die Domänendatenbank noch existiert, sperrt PK95 AD die Einrichtung, statt die Domäne zu überschreiben
  (ab 1.11.1). Die Seite **Domäne** sagt dann, was fehlt: die Datei aus einer Sicherung zurückholen und neu starten.
- Aufbau, Netz, LXC-Annahmen, Unix-IDs und Backup im Detail: [docs/design.md](docs/design.md).
  Katalog-Eintrag für PK95 Core: [catalog/ad.yaml](catalog/ad.yaml). Image: `ghcr.io/philippkuhlmann/pk95-ad`
  (amd64, arm64).

## Entwicklung

Reines Python 3 (nur Standardbibliothek) plus die Samba-Bindings aus Debian (`python3-samba`); `python3-bcrypt` nur
für `PK95_UI_PASSWORD_HASH`, `webauthn` 2.2.0 (py_webauthn, mit `python3-cryptography`, `python3-cbor2`,
`python3-asn1crypto` und `python3-openssl` aus Debian) nur für die Passkeys. Die Oberfläche nutzt das Paket von PK95
Design (`ui/` in `pk95ad/web/ui`), die Seiten liegen in `pk95ad/web/pages`, ihr Skript in `pk95ad/web/static/ad.js`
und `ad-gpo.js` (docs/design.md → Web interface).

```bash
pip install pyflakes bcrypt webauthn==2.2.0   # optional: Lint, Tests von bcrypt und der Passkeys (wie die CI)
python3 -m unittest discover -s tests -t .
PK95_DEMO=1 PK95AD_LISTEN=127.0.0.1:8390 python3 -m pk95ad   # Demo: Oberfläche mit Beispieldaten, ohne Samba
```

Die Unit-Tests laufen ohne Samba. Der Ende-zu-Ende-Test `tests/integration/run.py` läuft in GitHub Actions gegen
das gebaute Image unter `userns-remap` (wie im unprivilegierten LXC): Er richtet eine Domäne ein und prüft alle
API-Bereiche, die NT-ACLs, Backup und Neustart.

## Lizenz

PK95 AD ist freie Software unter der [GNU Affero General Public License, Version 3](LICENSE)
(AGPL-3.0-only), Copyright © 2026 Philipp Kuhlmann. Du darfst es nutzen, ändern und weitergeben. Gibst du es weiter
oder bietest du eine geänderte Version über ein Netzwerk an, gehört der Quellcode unter derselben Lizenz dazu.
Mitgelieferte Bibliotheken, Schriften und Daten behalten ihre eigenen Lizenzen.
